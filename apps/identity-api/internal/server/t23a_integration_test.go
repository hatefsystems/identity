//go:build integration

package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/password"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification/securitynotice"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// A separate, disposable restricted repair writer. The synthetic grant table
// is deliberately local to the fixture. No T29 grant or endpoint is installed.
type t23aFixture struct {
	*t22aFixture
	repair  *pgxpool.Pool
	notices *securitynotice.Writer
}

func newT23AFixture(t *testing.T) *t23aFixture {
	t.Helper()
	f := newT22AFixture(t, time.Minute)
	dsn, _, id := sessionRoleFixture(t, f.realLoginFixture)
	grants, err := os.ReadFile("../../db/roles/session_actions.sql")
	if err != nil {
		t.Fatal(err)
	}
	role := pgx.Identifier{id.Role}.Sanitize()
	if _, err = f.pool.Exec(f.ctx, strings.ReplaceAll(string(grants), `:"api_role"`, role)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `CREATE TABLE public.t23a_fixture_grant (
		id uuid PRIMARY KEY, account uuid NOT NULL, version bigint NOT NULL, consumed boolean NOT NULL DEFAULT false);
		GRANT SELECT, UPDATE (consumed) ON public.t23a_fixture_grant TO `+role+`;
		GRANT INSERT (repair_id,account,factor,credential_ref,previous_credential_ref,generation,repair_version,repair_epoch,policy_revision,requires_mfa,totp_generation)
		ON session_auth.repair_barrier TO `+role); err != nil {
		t.Fatal(err)
	}
	p, err := pgxpool.New(f.ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	if err := p.Ping(f.ctx); err != nil {
		t.Fatal(err)
	}
	return &t23aFixture{t22aFixture: f, repair: p}
}

type t23aGrant struct {
	decision     session.RepairDecision
	hash, secret string
}

func (f *t23aFixture) grant(t *testing.T, a realLoginAccount) t23aGrant {
	t.Helper()
	u, err := db.New(f.pool).GetUserByID(f.ctx, a.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	secret := "fixture repaired password " + uuid.NewString()
	hash, err := password.HashContext(f.ctx, secret)
	if err != nil {
		t.Fatal(err)
	}
	var fence session.RepairFence
	if err := (session.PrimaryDB{Pool: f.repair}).Transaction(f.ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := session.LockSQLAccountTx(ctx, tx, u.ID, false); err != nil {
			return err
		}
		var err error
		fence, err = session.CurrentRepairFenceTx(ctx, tx, u.ID)
		return err
	}); err != nil && !errors.Is(err, session.ErrRepairBarrierActive) {
		t.Fatal("fixture repair fence", err)
	}
	d := session.RepairDecision{Account: u.ID, RepairID: uuid.New(), Version: u.AuthVersion, Epoch: u.AuthEpoch, Fence: fence,
		PolicyRevision: session.SQLPolicyRevision, FamilyGeneration: 1, Factor: session.RepairPassword, Deadline: time.Now().Add(time.Minute)}
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO public.t23a_fixture_grant(id,account,version) VALUES($1,$2,$3)", d.RepairID, d.Account, d.Version); err != nil {
		t.Fatal(err)
	}
	return t23aGrant{decision: d, hash: hash, secret: secret}
}

func (f *t23aFixture) stageRepair(ctx context.Context, tx pgx.Tx, g t23aGrant) error {
	return f.stageFactorRepair(ctx, tx, g, func() error {
		_, err := tx.Exec(ctx, `UPDATE users SET password_hash=$2,auth_version=auth_version+1 WHERE id=$1`, g.decision.Account, g.hash)
		return err
	})
}

func (f *t23aFixture) stageFactorRepair(ctx context.Context, tx pgx.Tx, g t23aGrant, mutate func() error) error {
	if _, err := f.one.deps.SQLSessions.Login.Usernames.GuardAuthority(ctx, tx); err != nil {
		return err
	}
	locked, err := session.LockRepairTx(ctx, tx, g.decision)
	if err != nil {
		return err
	}
	result, err := tx.Exec(ctx, `UPDATE public.t23a_fixture_grant SET consumed=true
		WHERE id=$1 AND account=$2 AND version=$3 AND NOT consumed`, g.decision.RepairID, g.decision.Account, g.decision.Version)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return session.ErrAccountIneligible
	}
	if err := mutate(); err != nil {
		return err
	}
	if f.notices != nil {
		return locked.ActivateWithNoticeTx(ctx, f.notices, notification.Persian)
	}
	return locked.ActivateTx(ctx)
}

func (f *t23aFixture) applyRepair(t *testing.T, g t23aGrant) {
	t.Helper()
	if err := (session.PrimaryDB{Pool: f.repair}).Transaction(f.ctx, func(ctx context.Context, tx pgx.Tx) error {
		return f.stageRepair(ctx, tx, g)
	}); err != nil {
		t.Fatal("repair fixture", err)
	}
}

func (f *t23aFixture) assertBarrier(t *testing.T, g t23aGrant, active, consumed bool, resetSID string) {
	t.Helper()
	var spent bool
	if err := f.pool.QueryRow(f.ctx, `SELECT consumed FROM public.t23a_fixture_grant WHERE id=$1`, g.decision.RepairID).Scan(&spent); err != nil || spent != consumed {
		t.Fatal("grant witness", spent, err)
	}
	var count int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM session_auth.repair_barrier WHERE repair_id=$1 AND account=$2 AND factor=$8
		AND repair_version=$3+1 AND generation=CASE WHEN factor='totp' THEN totp_generation ELSE repair_version END AND repair_epoch>$4 AND policy_revision=$5
		AND (reset_attempt IS NULL)=$6 AND ($7='' OR reset_sid::text=$7)`, g.decision.RepairID, g.decision.Account,
		g.decision.Version, g.decision.Epoch, g.decision.PolicyRevision, active, resetSID, string(g.decision.Factor)).Scan(&count); err != nil || consumed != (count == 1) {
		t.Fatal("barrier witness", count, err)
	}
	var version int64
	if err := f.pool.QueryRow(f.ctx, `SELECT auth_version FROM users WHERE id=$1`, g.decision.Account).Scan(&version); err != nil || version != g.decision.Version+int64(count) {
		t.Fatal("repair version witness", version, err)
	}
	var intents int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM public.event_outbox WHERE payload::jsonb->>'subject_id'=$1 AND payload::jsonb->>'event_type'='security.change.arc'
		AND (payload::jsonb->>'payload')::jsonb->>'revision'=($2::bigint+1)::text`, g.decision.Account.String(), g.decision.Version).Scan(&intents); err != nil || consumed != (intents > 0) {
		t.Fatal("repair intent witness", intents, err)
	}
}

func t23aLogin(t *testing.T, f *t23aFixture, api *Server, a realLoginAccount, secret string) *httptest.ResponseRecorder {
	t.Helper()
	body := loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": a.name, "password": secret})
	return sqlRequest(t, api, f.browser, "POST", "/api/v1/auth/login", []byte(body), nil, "", false)
}

func t23aPending(t *testing.T, r *httptest.ResponseRecorder) string {
	t.Helper()
	var pending struct {
		Handle string `json:"preauthentication"`
	}
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &pending) != nil || pending.Handle == "" || len(r.Result().Cookies()) != 0 {
		t.Fatal("expected preauthentication only", r.Code)
	}
	return pending.Handle
}

func t23aDenied(t *testing.T, r *httptest.ResponseRecorder) {
	t.Helper()
	if r.Code < 400 || r.Code >= 500 || len(r.Result().Cookies()) != 0 || r.Header().Get(portalSessionHeader) != "" || r.Header().Get("X-Portal-Subject") != "" {
		t.Fatal("unexpected authority", r.Code)
	}
}

func TestT23ARepairBarrierIntegration(t *testing.T) {
	f := newT23AFixture(t)
	t.Run("password only reset and alternate routes", func(t *testing.T) {
		a := f.withoutMFA(t, "password_only")
		proof := f.earnProof(t, a, passwordChangeProofPath, "")
		keyProof := f.earnProof(t, a, firstPasskeyProofPath, "")
		creation := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", "/api/v1/auth/webauthn/register/generate-options", `{"name":"Pending key"}`, keyProof))
		var options protocol.CredentialCreation
		if creation.Code != 200 || json.Unmarshal(creation.Body.Bytes(), &options) != nil {
			t.Fatal("pending registration fixture", creation.Code)
		}
		newKey := newSignupAuthenticator(t, &options)
		g := f.grant(t, a.realLoginAccount)
		rollback := errors.New("injected known rollback")
		if err := (session.PrimaryDB{Pool: f.repair}).Transaction(f.ctx, func(ctx context.Context, tx pgx.Tx) error {
			if err := f.stageRepair(ctx, tx, g); err != nil {
				return err
			}
			return rollback
		}); !errors.Is(err, rollback) {
			t.Fatal("rollback", err)
		}
		f.assertBarrier(t, g, false, false, "")
		f.applyRepair(t, g)
		f.assertBarrier(t, g, true, true, "")
		if err := f.accounts.Validate(f.ctx, a.user.ID.String(), g.decision.Version+1); !errors.Is(err, session.ErrAccountIneligible) {
			t.Fatal("Redis/token authority accepted repair-era version", err)
		}
		if err := session.NewOrdinaryAccountState(f.pool).WithActive(f.ctx, a.user.ID.String(), g.decision.Version+1, func() error { t.Fatal("active repair exposed authority"); return nil }); !errors.Is(err, session.ErrAccountIneligible) {
			t.Fatal("legacy deciding admission", err)
		}
		api := f.one.deps.SQLSessions.Login.Admission.Primary.Pool
		for _, statement := range []string{
			"DELETE FROM session_auth.repair_barrier WHERE false",
			"INSERT INTO session_auth.repair_barrier DEFAULT VALUES",
			"UPDATE session_auth.repair_barrier SET repair_version=repair_version WHERE false",
			"UPDATE session_auth.repair_barrier SET reset_attempt=gen_random_uuid(),reset_sid=gen_random_uuid() WHERE account=$1",
		} {
			args := []any{}
			if strings.Contains(statement, "$1") {
				args = append(args, g.decision.Account)
			}
			if _, err := api.Exec(f.ctx, statement, args...); err == nil {
				t.Fatal("login runtime exceeded barrier privileges")
			}
		}
		for _, statement := range []string{
			"UPDATE users SET password_hash=NULL WHERE id=$1",
			"UPDATE users SET privileged_governed=true WHERE id=$1",
			"INSERT INTO public.user_roles(user_id,role_id) VALUES($1,'dpo')",
		} {
			if _, err := f.pool.Exec(f.ctx, statement, g.decision.Account); err == nil {
				t.Fatal("direct downgrade succeeded")
			}
		}
		second := f.grant(t, a.realLoginAccount)
		if err := (session.PrimaryDB{Pool: f.repair}).Transaction(f.ctx, func(ctx context.Context, tx pgx.Tx) error {
			return f.stageRepair(ctx, tx, second)
		}); !errors.Is(err, session.ErrRepairBarrierActive) {
			t.Fatal("second repair", err)
		}
		f.assertBarrier(t, second, false, false, "")
		for _, route := range []struct{ method, path, body string }{
			{"GET", "/api/v1/users/me", ""}, {"GET", "/api/v1/users/me/sessions", ""},
			{"PUT", passwordPath, `{"operation":"change","new_password":"unused password"}`}, {"DELETE", passwordPath, ""},
			{"POST", "/api/v1/auth/webauthn/register/generate-options", `{}`}, {"POST", "/api/v1/auth/webauthn/register/verify", `{}`},
			{"DELETE", "/api/v1/auth/webauthn/keys/unused", ""}, {"POST", "/api/v1/auth/mfa/generate", ""},
			{"POST", "/api/v1/auth/mfa/verify", `{}`}, {"DELETE", "/api/v1/auth/mfa", ""},
			{"POST", stepUpVerifyPath, `{}`}, {"POST", passwordChangeProofPath + "/challenge", `{}`},
		} {
			t23aDenied(t, sqlRequest(t, f.two, f.browser, route.method, route.path, []byte(route.body), a.cookie, a.sid, false))
		}
		for _, route := range []struct{ method, path, body string }{
			{"GET", "/api/v1/users/me/contacts", ""},
			{"POST", "/api/v1/users/me/email/send-code", `{"email":"blocked@fixture.invalid"}`},
			{"DELETE", "/api/v1/users/me/phone", ""},
		} {
			r := sqlRequest(t, f.two, f.browser, route.method, route.path, []byte(route.body), a.cookie, a.sid, false)
			requireLoginHTTPDenial(t, r, 401)
			if got := errorBody(t, r); got != "session_required" {
				t.Fatalf("repair barrier %s %s: got %q, want session_required", route.method, route.path, got)
			}
		}
		// An already issued scoped proof and a pending native enrollment
		// are denied across the new barrier, with no protected mutation.
		t23aDenied(t, t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "PUT", passwordPath, passwordMutationBody(t, "change", uuid.NewString()), proof)))
		t23aDenied(t, t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "POST", "/api/v1/auth/webauthn/register/verify", string(newKey.credential(t, &options, true)), "")))
		digest := sha256.Sum256([]byte(proof))
		var retained bool
		if err := f.pool.QueryRow(f.ctx, "SELECT EXISTS(SELECT FROM public.password_change_action_proofs WHERE proof_digest=$1 AND user_id=$2)", digest[:], a.user.ID).Scan(&retained); err != nil || !retained {
			t.Fatal("denial consumed old scoped proof", err)
		}
		if n, err := db.New(f.pool).CountWebauthnCredentialsByUser(f.ctx, a.user.ID); err != nil || n != 0 {
			t.Fatal("denial inserted pending key", n, err)
		}
		// A forged legacy cookie or old password cannot reset SQL authority.
		t23aDenied(t, t23aLogin(t, f, f.two, a.realLoginAccount, a.secret))
		f.assertBarrier(t, g, true, true, "")
		r := t23aLogin(t, f, f.one, a.realLoginAccount, g.secret)
		if r.Code != 204 || len(r.Result().Cookies()) != 1 {
			t.Fatal("fresh reset", r.Code)
		}
		f.assertBarrier(t, g, false, true, r.Header().Get(portalSessionHeader))
		if err := (session.PrimaryDB{Pool: f.repair}).Transaction(f.ctx, func(ctx context.Context, tx pgx.Tx) error { return f.stageRepair(ctx, tx, second) }); !errors.Is(err, session.ErrAccountIneligible) {
			t.Fatal("grant without exact latest clear fence was admitted", err)
		}
		f.assertBarrier(t, second, false, false, "")
		t23aDenied(t, sqlRequest(t, f.two, f.browser, "GET", "/api/v1/users/me", nil, a.cookie, a.sid, false))
	})
	t.Run("required MFA and stale preauthentication", func(t *testing.T) {
		a := f.account(t, "password_only", true)
		if _, err := f.pool.Exec(f.ctx, "INSERT INTO session_auth.factor_generation VALUES($1,1,true)", a.user.ID); err != nil {
			t.Fatal(err)
		}
		old := t23aPending(t, t23aLogin(t, f, f.one, a, a.secret))
		g := f.grant(t, a)
		hold, err := f.repair.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = hold.Rollback(f.ctx) }()
		if err := f.stageRepair(f.ctx, hold, g); err != nil {
			t.Fatal(err)
		}
		code, err := totp.GenerateCode(a.totpSecret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		complete := func(handle string) *httptest.ResponseRecorder {
			return sqlRequest(t, f.two, f.browser, "POST", loginMFAPath, []byte(loginHTTPBody(t, map[string]string{"preauthentication": handle, "code": code})), nil, "", false)
		}
		oldResult := make(chan *httptest.ResponseRecorder, 1)
		go func() { oldResult <- complete(old) }()
		ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
		defer cancel()
		t23aDenied(t, f.waitForDecision(ctx, t, hold, oldResult, "pg_advisory_xact_lock"))
		fresh := t23aPending(t, t23aLogin(t, f, f.one, a, g.secret))
		f.assertBarrier(t, g, true, true, "")
		if _, err := f.pool.Exec(f.ctx, "UPDATE users SET is_mfa_enabled=false WHERE id=$1", a.user.ID); err == nil {
			t.Fatal("direct MFA downgrade succeeded")
		}
		if _, err := f.pool.Exec(f.ctx, "UPDATE session_auth.factor_generation SET generation=generation+1 WHERE account=$1", a.user.ID); err == nil {
			t.Fatal("factor generation substitution succeeded")
		}
		r := complete(fresh)
		if r.Code != 204 || len(r.Result().Cookies()) != 1 {
			t.Fatal("full MFA reset", r.Code)
		}
		f.assertBarrier(t, g, false, true, r.Header().Get(portalSessionHeader))
		var valid bool
		if err := f.pool.QueryRow(f.ctx, `SELECT reset_factor_generation=1 AND reset_step IS NOT NULL AND reset_factor_at>=reset_verified
			FROM session_auth.repair_barrier WHERE repair_id=$1`, g.decision.RepairID).Scan(&valid); err != nil || !valid {
			t.Fatal("MFA evidence witness", err)
		}
	})
	t.Run("passkey replacement requires actual UV and independent MFA", func(t *testing.T) {
		a := f.account(t, "passkey_only", true)
		if _, err := f.pool.Exec(f.ctx, "INSERT INTO session_auth.factor_generation VALUES($1,1,true)", a.user.ID); err != nil {
			t.Fatal(err)
		}
		keys := &realPasswordFixture{realLoginFixture: f.realLoginFixture}
		old := keys.authenticator(t, a)
		options := &protocol.CredentialCreation{Response: protocol.PublicKeyCredentialCreationOptions{User: protocol.UserEntity{ID: protocol.URLEncodedBase64(old.handle)}}}
		key := newSignupAuthenticator(t, options)
		challenge := func() *protocol.CredentialAssertion {
			r := sqlRequest(t, f.one, f.browser, "POST", "/api/v1/auth/webauthn/login/generate-options", []byte("{}"), nil, "", false)
			var o protocol.CredentialAssertion
			if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &o) != nil {
				t.Fatal("passkey options", r.Code)
			}
			return &o
		}
		stale := challenge()
		g := f.grant(t, a)
		g.decision.Factor = session.RepairPasskey
		g.decision.CredentialID = key.id
		g.decision.PreviousCredentialID = old.id
		if err := (session.PrimaryDB{Pool: f.repair}).Transaction(f.ctx, func(ctx context.Context, tx pgx.Tx) error {
			return f.stageFactorRepair(ctx, tx, g, func() error {
				q := db.New(tx)
				if _, err := q.DeleteWebauthnCredential(ctx, db.DeleteWebauthnCredentialParams{ID: old.id, UserID: a.user.ID}); err != nil {
					return err
				}
				if _, err := q.CreateWebauthnCredential(ctx, db.CreateWebauthnCredentialParams{ID: key.id, UserID: a.user.ID, PublicKey: key.cose, AttestationType: "none", UserPresent: true, UserVerified: true}); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, "UPDATE users SET auth_version=auth_version+1 WHERE id=$1", a.user.ID)
				return err
			})
		}); err != nil {
			t.Fatal("passkey repair fixture", err)
		}
		f.assertBarrier(t, g, true, true, "")
		verify := func(o *protocol.CredentialAssertion, uv bool) *httptest.ResponseRecorder {
			return sqlRequest(t, f.two, f.browser, "POST", "/api/v1/auth/webauthn/login/verify", keys.assertion(t, key, o, uv), nil, "", false)
		}
		t23aDenied(t, verify(stale, true))
		t23aDenied(t, verify(challenge(), false))
		pending := t23aPending(t, verify(challenge(), true))
		f.assertBarrier(t, g, true, true, "")
		code, err := totp.GenerateCode(a.totpSecret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		r := sqlRequest(t, f.two, f.browser, "POST", loginMFAPath, []byte(loginHTTPBody(t, map[string]string{"preauthentication": pending, "code": code})), nil, "", false)
		if r.Code != 204 || len(r.Result().Cookies()) != 1 {
			t.Fatal("passkey full policy reset", r.Code)
		}
		f.assertBarrier(t, g, false, true, r.Header().Get(portalSessionHeader))
	})
	t.Run("TOTP replacement records new generation and requires complete login", func(t *testing.T) {
		a := f.account(t, "password_only", true)
		if _, err := f.pool.Exec(f.ctx, "INSERT INTO session_auth.factor_generation VALUES($1,1,true)", a.user.ID); err != nil {
			t.Fatal(err)
		}
		g := f.grant(t, a)
		g.decision.Factor = session.RepairTOTP
		secret, err := totp.GenerateSecret()
		if err != nil {
			t.Fatal(err)
		}
		blob, err := f.cipher.Encrypt(f.ctx, []byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		if err := (session.PrimaryDB{Pool: f.repair}).Transaction(f.ctx, func(ctx context.Context, tx pgx.Tx) error {
			return f.stageFactorRepair(ctx, tx, g, func() error {
				if _, err := tx.Exec(ctx, "UPDATE users SET mfa_totp_secret_encrypted=$2,auth_version=auth_version+1 WHERE id=$1", a.user.ID, blob); err != nil {
					return err
				}
				return db.New(tx).AdvanceTOTPGeneration(ctx, db.AdvanceTOTPGenerationParams{Account: a.user.ID, Enabled: true})
			})
		}); err != nil {
			t.Fatal("TOTP repair fixture", err)
		}
		f.assertBarrier(t, g, true, true, "")
		pending := t23aPending(t, t23aLogin(t, f, f.one, a, a.secret))
		f.assertBarrier(t, g, true, true, "")
		code, err := totp.GenerateCode(secret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		r := sqlRequest(t, f.two, f.browser, "POST", loginMFAPath, []byte(loginHTTPBody(t, map[string]string{"preauthentication": pending, "code": code})), nil, "", false)
		if r.Code != 204 || len(r.Result().Cookies()) != 1 {
			t.Fatal("TOTP repair reset", r.Code)
		}
		f.assertBarrier(t, g, false, true, r.Header().Get(portalSessionHeader))
	})
	t.Run("blocked final action", func(t *testing.T) {
		a := f.signIn(t, "dual")
		f.earn(t, &a)
		g := f.grant(t, a.realLoginAccount)
		req := a.prepare(t, f.two, f.browser, "DELETE", "/api/v1/auth/mfa", "")
		hold, err := f.repair.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = hold.Rollback(f.ctx) }()
		if err := f.stageRepair(f.ctx, hold, g); err != nil {
			t.Fatal(err)
		}
		r := f.commitWhileWaiting(t, hold, req, "pg_advisory_xact_lock")
		t23aDenied(t, r)
		f.assertBarrier(t, g, true, true, "")
		u, err := db.New(f.pool).GetUserByID(f.ctx, a.user.ID)
		if err != nil || !u.IsMfaEnabled {
			t.Fatal("MFA downgrade", err)
		}
	})
	t.Run("blocked final password removal", func(t *testing.T) {
		a := f.signIn(t, "dual")
		f.earn(t, &a, "password_remove")
		g := f.grant(t, a.realLoginAccount)
		req := a.prepare(t, f.two, f.browser, "DELETE", passwordPath, "")
		hold, err := f.repair.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = hold.Rollback(f.ctx) }()
		if err := f.stageRepair(f.ctx, hold, g); err != nil {
			t.Fatal(err)
		}
		r := f.commitWhileWaiting(t, hold, req, "pg_advisory_xact_lock")
		t23aDenied(t, r)
		f.assertBarrier(t, g, true, true, "")
		u, err := db.New(f.pool).GetUserByID(f.ctx, a.user.ID)
		if err != nil || !u.IsMfaEnabled {
			t.Fatal("MFA downgrade", err)
		}
	})
}

func TestT23AResetUnknownCommitIntegration(t *testing.T) {
	f := newT23AFixture(t)
	dsn, _, id := sessionRoleFixture(t, f.realLoginFixture)
	seed, err := session.OpenSessionPrimary(f.ctx, dsn, id)
	if err != nil {
		t.Fatal(err)
	}
	base := seed.Config()
	seed.Close()
	for _, committed := range []bool{false, true} {
		a := f.account(t, "password_only", false)
		g := f.grant(t, a)
		f.applyRepair(t, g)
		cfg := base.Copy()
		var armed atomic.Bool
		dial := cfg.ConnConfig.DialFunc
		cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &lostCommitConn{Conn: conn, arm: &armed, committed: committed}, nil
		}
		p, err := pgxpool.NewWithConfig(f.ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		api := sqlReplica(t, f.realLoginFixture, p, func(context.Context, pgx.Tx, session.FreshLogin) error { armed.Store(true); return nil })
		r := t23aLogin(t, f, api, a, g.secret)
		p.Close()
		if armed.Load() || r.Code != 503 || len(r.Result().Cookies()) != 0 || r.Header().Get(portalSessionHeader) != "" {
			t.Fatal("uncertain reset released authority", committed, r.Code)
		}
		f.assertBarrier(t, g, !committed, true, "")
		var n int
		if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.browser_session WHERE account=$1", a.user.ID).Scan(&n); err != nil || (n == 1) != committed {
			t.Fatal("uncertain reset witness", n, err)
		}
	}
}

// The fixture uses independent PostgreSQL backends and observes the actual
// advisory-lock wait, before releasing the first repair's transaction.
func TestT23AConcurrentRepairAndResetIntegration(t *testing.T) {
	f := newT23AFixture(t)
	a := f.account(t, "password_only", false)
	winner, loser := f.grant(t, a), f.grant(t, a)
	hold, err := f.repair.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(f.ctx) }()
	if err := f.stageRepair(f.ctx, hold, winner); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	backend := make(chan uint32, 1)
	go func() {
		result <- (session.PrimaryDB{Pool: f.repair}).Transaction(f.ctx, func(ctx context.Context, tx pgx.Tx) error {
			backend <- tx.Conn().PgConn().PID()
			return f.stageRepair(ctx, tx, loser)
		})
	}()
	var pid uint32
	select {
	case pid = <-backend:
	case err := <-result:
		t.Fatal("missing concurrent transaction", err)
	case <-f.ctx.Done():
		t.Fatal("no concurrent transaction")
	}
	for {
		var blocked bool
		if err := f.pool.QueryRow(f.ctx, `SELECT $1::int=ANY(pg_blocking_pids($2::int))`, hold.Conn().PgConn().PID(), pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-result:
			t.Fatal("repair returned before required lock wait", err)
		case <-f.ctx.Done():
			t.Fatal("repair wait absent")
		case <-time.After(time.Millisecond):
		}
	}
	if err := hold.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, session.ErrRepairBarrierActive) {
			t.Fatal("competing repair did not observe new barrier", err)
		}
	case <-f.ctx.Done():
		t.Fatal("repair did not finish")
	}
	f.assertBarrier(t, winner, true, true, "")
	var denied bool
	if err := f.pool.QueryRow(f.ctx, `SELECT NOT consumed AND NOT EXISTS(SELECT FROM session_auth.repair_barrier WHERE repair_id=$1) FROM public.t23a_fixture_grant WHERE id=$1`, loser.decision.RepairID).Scan(&denied); err != nil || !denied {
		t.Fatal("losing grant effects", err)
	}

	// Roll back the exact staged reset and its new session together.
	dsn, _, id := sessionRoleFixture(t, f.realLoginFixture)
	pool, err := session.OpenSessionPrimary(f.ctx, dsn, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	reject := sqlReplica(t, f.realLoginFixture, pool, func(context.Context, pgx.Tx, session.FreshLogin) error { return errors.New("fixture reset rollback") })
	r := t23aLogin(t, f, reject, a, winner.secret)
	if r.Code < 400 || len(r.Result().Cookies()) != 0 || r.Header().Get(portalSessionHeader) != "" {
		t.Fatal("rollback released authority", r.Code)
	}
	f.assertBarrier(t, winner, true, true, "")
	var count int
	if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.browser_session WHERE account=$1", a.user.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal("rollback session witness", count, err)
	}

	// Hold the first fresh normal transaction at its hook, after the SQL
	// reset and session are staged. Observe a second replica actually waiting
	// on that account. Both logins can succeed; the clearing fact is immutable.
	firstBackend := make(chan uint32, 1)
	release := make(chan struct{})
	firstAPI := sqlReplica(t, f.realLoginFixture, pool, func(ctx context.Context, tx pgx.Tx, _ session.FreshLogin) error {
		firstBackend <- tx.Conn().PgConn().PID()
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	firstResult := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstResult <- t23aLogin(t, f, firstAPI, a, winner.secret) }()
	var resetPID uint32
	select {
	case resetPID = <-firstBackend:
	case r := <-firstResult:
		t.Fatal("first reset did not stage", r.Code)
	case <-f.ctx.Done():
		t.Fatal("first hook timeout")
	}
	secondResult := make(chan *httptest.ResponseRecorder, 1)
	go func() { secondResult <- t23aLogin(t, f, f.two, a, winner.secret) }()
	for {
		var waiting bool
		if err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE usename=$1 AND datname=current_database() AND $2::int=ANY(pg_blocking_pids(pid)))`, f.role, resetPID).Scan(&waiting); err != nil {
			close(release)
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case r := <-secondResult:
			close(release)
			t.Fatal("second reset returned before required lock", r.Code)
		case <-f.ctx.Done():
			close(release)
			t.Fatal("second reset wait absent")
		case <-time.After(time.Millisecond):
		}
	}
	close(release)
	var first, second *httptest.ResponseRecorder
	select {
	case first = <-firstResult:
	case <-f.ctx.Done():
		t.Fatal("first reset did not finish")
	}
	select {
	case second = <-secondResult:
	case <-f.ctx.Done():
		t.Fatal("second reset did not finish")
	}
	if first.Code != 204 {
		t.Fatal("first fresh admission", first.Code)
	}
	firstSID := first.Header().Get(portalSessionHeader)
	if second.Code != 204 || second.Header().Get(portalSessionHeader) == firstSID {
		t.Fatal("second fresh admission", second.Code)
	}
	f.assertBarrier(t, winner, false, true, firstSID)
	// Reusing the successful response cannot reset a later repair.
	newer := f.grant(t, a)
	nextRepair, err := f.repair.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nextRepair.Rollback(f.ctx) }()
	if err := f.stageRepair(f.ctx, nextRepair, newer); err != nil {
		t.Fatal(err)
	}
	oldLogin := make(chan *httptest.ResponseRecorder, 1)
	go func() { oldLogin <- t23aLogin(t, f, f.two, a, winner.secret) }()
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	t23aDenied(t, f.waitForDecision(ctx, t, nextRepair, oldLogin, "pg_advisory_xact_lock"))
	f.assertBarrier(t, newer, true, true, "")
	t23aDenied(t, sqlRequest(t, f.two, f.browser, "GET", "/api/v1/users/me", nil, first.Result().Cookies()[0], firstSID, false))
	api := f.one.deps.SQLSessions.Login.Admission.Primary.Pool
	if _, err := api.Exec(f.ctx, `UPDATE session_auth.repair_barrier b SET reset_attempt=s.attempt_id,reset_sid=s.sid
		FROM session_auth.browser_session s WHERE b.repair_id=$1 AND s.sid=$2`, newer.decision.RepairID, firstSID); err == nil {
		t.Fatal("old reset evidence cleared newer barrier")
	}
	f.assertBarrier(t, newer, true, true, "")
}

// The existing T41A combined origin contract is exercised in the owned database
// with a synthetic route and without running any worker or provider.
func TestT23ARepairNoticeAtomicityIntegration(t *testing.T) {
	f := newT23AFixture(t)
	a := f.account(t, "password_only", false)
	g := f.grant(t, a)
	role := pgx.Identifier{f.repair.Config().ConnConfig.User}.Sanitize()
	if _, err := f.pool.Exec(f.ctx, `GRANT USAGE ON TYPE public.security_notice_channel TO `+role+`;
		GRANT EXECUTE ON FUNCTION public.security_notice_policy_v1(integer),public.security_notice_routes_v1(integer),
		public.record_security_notice_v1(uuid,text,text,timestamptz,uuid,integer,text,public.security_notice_channel,uuid,text,bytea,bytea,text) TO `+role); err != nil {
		t.Fatal(err)
	}

	if _, err := f.pool.Exec(f.ctx, `INSERT INTO public.security_notice_routes(id,policy_revision,channel,locale,profile,worker_role,eai_allowed,admit_new)
		VALUES($1,1,'email','fa-IR','fixture_mail',$2,true,true)`, uuid.New(), f.role); err != nil {
		t.Fatal(err)
	}
	f.notices = &securitynotice.Writer{PolicyRevision: 2, AuditSubject: "identity.audit.logs", ContactKey: f.cipher, EmailKey: f.cipher,
		MailSenders: map[string]string{"fixture_mail": "sender@fixture.invalid"}}
	if err := (session.PrimaryDB{Pool: f.repair}).Transaction(f.ctx, func(ctx context.Context, tx pgx.Tx) error { return f.stageRepair(ctx, tx, g) }); err == nil {
		t.Fatal("unadmitted notice policy committed repair")
	}
	f.assertBarrier(t, g, false, false, "")
	f.notices.PolicyRevision = 1
	rollback := errors.New("fixture notice rollback")
	if err := (session.PrimaryDB{Pool: f.repair}).Transaction(f.ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := f.stageRepair(ctx, tx, g); err != nil {
			return err
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatal("notice rollback", err)
	}
	f.assertBarrier(t, g, false, false, "")
	var n int
	if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM public.security_notices WHERE account_id=$1", a.user.ID).Scan(&n); err != nil || n != 0 {
		t.Fatal("notice rollback witness", n, err)
	}
	f.applyRepair(t, g)
	f.assertBarrier(t, g, true, true, "")
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM public.security_notices n JOIN public.event_outbox o ON o.id=n.source_event_id
		WHERE n.account_id=$1 AND n.kind='repair_password' AND n.locale='fa-IR' AND n.state='queued' AND n.payload_encrypted IS NOT NULL
		AND o.payload::jsonb->>'event_type'='security.change.arc'`, a.user.ID).Scan(&n); err != nil || n != 1 {
		t.Fatal("combined durable repair intent witness", n, err)
	}
}

func TestT23APolicyPublicationDuringResetIntegration(t *testing.T) {
	f := newT23AFixture(t)
	a := f.account(t, "password_only", false)
	g := f.grant(t, a)
	f.applyRepair(t, g)
	hold, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(f.ctx) }()
	if _, err := hold.Exec(f.ctx, `UPDATE session_auth.policy SET revision=revision+1,rules_hash=sha256('unadmitted repair fixture policy') WHERE singleton=1`); err != nil {
		t.Fatal(err)
	}
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- t23aLogin(t, f, f.two, a, g.secret) }()
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	r := f.waitForDecision(ctx, t, hold, result, "pg_advisory_xact_lock_shared")
	if r.Code != 503 || len(r.Result().Cookies()) != 0 || r.Header().Get(portalSessionHeader) != "" {
		t.Fatal("unsupported policy issued authority", r.Code)
	}
	f.assertBarrier(t, g, true, true, "")
}

func TestT23ABarrierRetentionIntegration(t *testing.T) {
	f := newT23AFixture(t)
	a := f.account(t, "password_only", false)
	g := f.grant(t, a)
	f.applyRepair(t, g)
	_, cleanup, id := sessionRoleFixture(t, f.realLoginFixture)
	cfg, err := pgxpool.ParseConfig(cleanup)
	if err != nil {
		t.Fatal(err)
	}
	id.Role = cfg.ConnConfig.User
	worker, err := session.OpenCleanupPrimary(f.ctx, cleanup, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(worker.Close)
	var removed int
	if err := worker.QueryRow(f.ctx, "SELECT session_auth.purge_expired(200)").Scan(&removed); err != nil {
		t.Fatal(err)
	}
	f.assertBarrier(t, g, true, true, "")
	if _, err := worker.Exec(f.ctx, "DELETE FROM session_auth.repair_barrier WHERE false"); err == nil {
		t.Fatal("cleanup login can directly erase barrier")
	}
	if _, err := f.pool.Exec(f.ctx, "DELETE FROM public.users WHERE id=$1", a.user.ID); err == nil {
		t.Fatal("active account erased with live repair barrier")
	}
	// Existing physical erasure requires the terminal account lifecycle and
	// retains its grace/hold fences. No login source was created for this user.
	if _, err := f.pool.Exec(f.ctx, "UPDATE users SET status='pending_deletion',deleted_at=clock_timestamp()-interval '40 days' WHERE id=$1", a.user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, "DELETE FROM users WHERE id=$1", a.user.ID); err != nil {
		t.Fatal("terminal fixture erasure", err)
	}
	var exists bool
	if err := f.pool.QueryRow(f.ctx, "SELECT EXISTS(SELECT FROM session_auth.repair_barrier WHERE repair_id=$1)", g.decision.RepairID).Scan(&exists); err != nil || exists {
		t.Fatal("terminal erasure retained repair record", err)
	}
}
