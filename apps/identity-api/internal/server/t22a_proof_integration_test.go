//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/actionproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactadmission"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactcode"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/dbprivilege"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification/securitynotice"
	"github.com/hatefsystems/identity/apps/identity-api/internal/passwordmanager"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// This disposable consumer can lock an existing SID but cannot issue a login,
// alter its evidence or manage any other proof. Keep both API roles unchanged.
func t22aProofPrimary(t *testing.T, f *realLoginFixture) session.PrimaryDB {
	t.Helper()
	role := "proof_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted, secret := pgx.Identifier{role}.Sanitize(), uuid.NewString()
	if _, err := f.pool.Exec(f.ctx, "CREATE ROLE "+quoted+" LOGIN NOINHERIT PASSWORD '"+secret+"'"); err != nil {
		t.Fatal("create disposable proof login")
	}
	t.Cleanup(func() {
		if _, err := f.pool.Exec(f.ctx, "DELETE FROM security_intent_access WHERE role_name=$1", role); err != nil {
			t.Error("retire disposable proof capability", err)
		}
		if _, err := f.pool.Exec(f.ctx, "DROP OWNED BY "+quoted+"; DROP ROLE "+quoted); err != nil {
			t.Error("retire disposable proof login", err)
		}
	})
	contract := dbprivilege.Contract{
		Sequences: []string{"public.account_auth_epoch_seq"},
		Functions: []string{"public.enqueue_security_change(uuid,text,text,timestamptz)", "session_auth.lock_active_repair_v1(uuid)",
			"public.security_notice_policy_v1(integer)", "public.security_notice_routes_v1(integer)",
			"public.record_security_notice_v1(uuid,text,text,timestamptz,uuid,integer,text,public.security_notice_channel,uuid,text,bytea,bytea,text)"},
		Tables: []dbprivilege.Table{
			{Name: "public.users", Select: true, UpdateColumns: []string{"password_hash", "auth_version", "updated_at"}},
			{Name: "public.webauthn_credentials", Select: true},
			{Name: "public.user_roles", Select: true},
			{Name: "public.contact_verification_evidence", Select: true},
			{Name: "public.username_policy_artifacts", Select: true},
			{Name: "public.username_lookup_keys", Select: true},
			{Name: "public.username_active_policy", Select: true, UpdateColumns: []string{"guard"}},
			{Name: "session_auth.policy", Select: true},
			{Name: "session_auth.repair_barrier", Select: true},
			{Name: "session_auth.attempt", Select: true},
			{Name: "session_auth.proof_use", Select: true, InsertColumns: strings.Fields("realm key jti_hash accepted valid_through")},
			{Name: "session_auth.factor_generation", Select: true},
			{Name: "session_auth.primary_evidence", Select: true},
			{Name: "session_auth.completion", Select: true},
			{Name: "session_auth.browser_session", Select: true, UpdateColumns: []string{"revoked"}},
			{Name: "session_auth.admission_charge", Select: true, InsertColumns: strings.Fields("charge_id budget scope_hash charged expires")},
			{Name: "session_auth.contact_code", Select: true, InsertColumns: strings.Fields("domain digest binding verifier lock_tag lockout_ms deadline max_attempts"), UpdateColumns: strings.Fields("state attempts claim")},
			{Name: "public.password_change_action_proofs", Select: true, Delete: true, InsertColumns: strings.Fields("proof_digest user_id session_id jkt auth_version action channel contact_binding expires_at")},
		},
	}
	grants := []string{"USAGE ON SCHEMA public, session_auth", "USAGE ON SEQUENCE " + contract.Sequences[0],
		"USAGE ON TYPE public.security_notice_channel"}
	for _, function := range contract.Functions {
		grants = append(grants, "EXECUTE ON FUNCTION "+function)
	}
	for _, table := range contract.Tables {
		rights := "SELECT"
		if len(table.InsertColumns) != 0 {
			rights += ", INSERT (" + strings.Join(table.InsertColumns, ",") + ")"
		}
		if len(table.UpdateColumns) != 0 {
			rights += ", UPDATE (" + strings.Join(table.UpdateColumns, ",") + ")"
		}
		if table.Delete {
			rights += ", DELETE"
		}
		grants = append(grants, rights+" ON "+table.Name)
	}
	for _, grant := range grants {
		if _, err := f.pool.Exec(f.ctx, "GRANT "+grant+" TO "+quoted); err != nil {
			t.Fatal("install disposable proof contract", err)
		}
	}
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO security_intent_access(role_name,subject,capability) VALUES($1,'identity.audit.logs','enqueue')", role); err != nil {
		t.Fatal("install disposable proof intent capability", err)
	}
	cfg := f.pool.Config().Copy()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = role, secret
	pool, err := pgxpool.NewWithConfig(f.ctx, cfg)
	if err != nil {
		t.Fatal("open disposable proof login")
	}
	t.Cleanup(pool.Close)
	if err := dbprivilege.Check(f.ctx, pool, contract); err != nil {
		t.Fatal("proof writer privileges", err)
	}
	return session.PrimaryDB{Pool: pool}
}

func TestT22ASQLPasswordChangeProofIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	a := f.account(t, "password_only", false)
	dsn, _, id := sessionRoleFixture(t, f)
	login, err := session.OpenSessionPrimary(f.ctx, dsn, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(login.Close)
	replica := sqlReplica(t, f, login, nil)
	body := loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": a.name, "password": a.secret})
	r := sqlRequest(t, replica, f.browser, http.MethodPost, "/api/v1/auth/login", []byte(body), nil, "", false)
	if r.Code != http.StatusNoContent || len(r.Result().Cookies()) != 1 {
		t.Fatal("SQL password login", r.Code)
	}
	cookie := r.Result().Cookies()[0]
	digest, err := session.CapabilityDigest(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	primary := t22aProofPrimary(t, f)
	var parent session.Session
	err = primary.Transaction(f.ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		parent, err = session.ResolveActionTx(ctx, tx, digest)
		return err
	})
	if err != nil || parent.SQLSource() == uuid.Nil || parent.ID != r.Header().Get(portalSessionHeader) ||
		parent.UserID != a.user.ID.String() || parent.DPoPJKT != f.browser.jkt || parent.AuthVersion != a.user.AuthVersion {
		t.Fatal("missing original SQL login authority", err)
	}
	admission, err := contactadmission.New(primary, bytes.Repeat([]byte{0x46}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := contactcode.NewSQLStore(admission)
	if err != nil {
		t.Fatal(err)
	}
	q := db.New(primary.Pool)
	issue := func(ttl time.Duration) (*actionproof.Service, string, time.Time) {
		t.Helper()
		codes, err := contactcode.New(contactcode.Config{
			HashKey: bytes.Repeat([]byte{0x45}, 32), CodeTTL: ttl, PerDestinationPerMinute: 2,
			PasswordChangeEmail: loginEmailCapture{f.delivery}, DeletionEmail: loginEmailCapture{f.delivery},
		}, store, nil)
		if err != nil {
			t.Fatal(err)
		}
		proofs, err := actionproof.New(actionproof.Config{BindingKey: bytes.Repeat([]byte{0x68}, 32)}, actionproof.Deps{
			Primary: &primary, Queries: q, Codes: codes, Cipher: f.cipher, Limiter: admission,
		})
		if err != nil {
			t.Fatal(err)
		}
		proofs.SetAccountPolicy(accountpolicy.Policy{PasswordLoginEnabled: true, Usernames: replica.deps.SQLSessions.Login.Usernames, ContactCipher: f.cipher})
		handle, until, err := proofs.ChallengePasswordChange(f.ctx, parent, a.secret, contactcode.ChannelEmail, "203.0.113.8")
		if err != nil || handle == "" || until.After(session.ActionDeadline(parent)) {
			t.Fatal("password challenge did not preserve parent deadline", err)
		}
		code := f.delivery.last()
		proof, expires, err := proofs.VerifyPasswordChange(f.ctx, parent, handle, code)
		if err != nil || proof == "" || !expires.Equal(until) {
			t.Fatal("SQL verification lost the original deadline", err)
		}
		if replay, _, err := proofs.VerifyPasswordChange(f.ctx, parent, handle, code); !errors.Is(err, contactcode.ErrNoActiveCode) || replay != "" {
			t.Fatal("spent contact claim reused", err)
		}
		return proofs, proof, expires
	}
	policy := accountpolicy.Policy{PasswordLoginEnabled: true, Usernames: replica.deps.SQLSessions.Login.Usernames, ContactCipher: f.cipher}
	spend := func(proofs *actionproof.Service, proof string, expires time.Time, rollback error) error {
		return primary.Transaction(f.ctx, func(ctx context.Context, tx pgx.Tx) error {
			if _, err := policy.ManagementGuard(ctx, tx); err != nil {
				return err
			}
			if _, err := session.LockActionTx(ctx, tx, parent); err != nil {
				return err
			}
			deadline, err := proofs.ConsumePasswordChangeSQLTx(ctx, tx, parent, proof)
			if err != nil {
				return err
			}
			if !deadline.Equal(expires) {
				return errors.New("spend lost the original proof deadline")
			}
			if rollback != nil {
				return rollback
			}
			return session.CheckDecisionDeadlineTx(ctx, tx, session.ActionDeadline(parent, deadline))
		})
	}

	// Observe the DELETE blocked on the proof row itself, after the account and
	// SID locks. Its pre-wait predicate can see a still-valid proof.
	short, expiring, end := issue(2 * time.Second)
	t22aBlockProofUntil(t, f, expiring, end, func() error { return spend(short, expiring, end, nil) })

	proofs, proof, expires := issue(time.Minute)
	stop := errors.New("known rollback after spend")
	if err := spend(proofs, proof, expires, stop); !errors.Is(err, stop) {
		t.Fatal("spend did not reach caller-owned rollback", err)
	}
	if err := proofs.CheckPasswordChange(f.ctx, parent, proof); err != nil {
		t.Fatal("known rollback lost the proof", err)
	}
	check := func(changed bool) {
		t.Helper()
		key := sha256.Sum256([]byte(proof))
		var remaining, original bool
		var spent, intents int
		err := f.pool.QueryRow(f.ctx, `SELECT password_hash=$2,
			EXISTS(SELECT FROM password_change_action_proofs WHERE proof_digest=$3 AND user_id=u.id AND expires_at=$4),
			(SELECT count(*) FROM session_auth.contact_code WHERE domain='contact' AND state='spent'),
			(SELECT count(*) FROM event_outbox WHERE security_change AND payload::jsonb->>'subject_id'=u.id::text
			 AND payload::jsonb->>'event_type'='security.change.password')
			FROM users u WHERE id=$1`, a.user.ID, *a.user.PasswordHash, key[:], expires).Scan(&original, &remaining, &spent, &intents)
		if err != nil || remaining == changed || original == changed || spent != 2 || intents != 0 && !changed || intents != 1 && changed {
			t.Fatalf("proof remaining=%t original verifier=%t spent claims=%d intents=%d: %v", remaining, original, spent, intents, err)
		}
	}
	check(false)
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO public.security_notice_policies(revision,admit_new) VALUES(1,true)"); err != nil {
		t.Fatal(err)
	}
	mutations, err := passwordmanager.New(passwordmanager.Deps{Primary: &primary, Queries: q, Limiter: admission, Policy: policy, Proofs: proofs,
		Notices: &securitynotice.Writer{PolicyRevision: 1, ContactKey: f.cipher}})
	if err != nil {
		t.Fatal(err)
	}
	next := uuid.NewString()
	auth := passwordmanager.Authorization{Proof: proof}
	changed, err := mutations.Mutate(f.ctx, parent, "change", next, auth, "203.0.113.8")
	if err != nil || !changed {
		t.Fatal("first committed password mutation", err)
	}
	if changed, err := mutations.Mutate(f.ctx, parent, "change", a.secret, auth, "203.0.113.8"); err == nil || changed {
		t.Fatal("committed proof reused")
	}
	check(true)
	(&realPasswordFixture{realLoginFixture: f}).assertState(t, a, a.user.AuthVersion+1, &next)
	requireLoginHTTPDenial(t, sqlRequest(t, replica, f.browser, http.MethodHead, "/api/v1/users/me", nil, cookie, parent.ID, false), http.StatusUnauthorized)
	f.requireNoRedisLoginAuthority(t, []realLoginAccount{a})
}

func t22aBlockProofUntil(t *testing.T, f *realLoginFixture, proof string, end time.Time, spend func() error) {
	t.Helper()
	hold, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(f.ctx) }()
	key := sha256.Sum256([]byte(proof))
	var expires time.Time
	err = hold.QueryRow(f.ctx, "SELECT expires_at FROM password_change_action_proofs WHERE proof_digest=$1 FOR UPDATE", key[:]).Scan(&expires)
	if err != nil || !expires.Equal(end) {
		t.Fatal("lock original proof", err)
	}
	// Stay within the normal 200ms writer lock budget. PostgreSQL, not a
	// presumed client clock or a sleep alone, must witness the dependency.
	if _, err := hold.Exec(f.ctx, "SELECT pg_sleep_until($1::timestamptz - interval '100 milliseconds')", end); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- spend() }()
	var waiting, live bool
	for {
		err = hold.QueryRow(f.ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE pg_backend_pid()=ANY(pg_blocking_pids(pid))),
			clock_timestamp() < $1`, end).Scan(&waiting, &live)
		if err != nil || !live || waiting {
			break
		}
	}
	if err == nil && waiting && live {
		_, err = hold.Exec(f.ctx, "SELECT pg_sleep_until($1)", end)
	}
	release := hold.Rollback(f.ctx)
	result := <-done
	if err != nil || !waiting || !live || release != nil || !errors.Is(result, actionproof.ErrUnauthorized) {
		t.Fatalf("expected expired spend after observed wait: waiting=%t live=%t observation=%v release=%v spend=%v", waiting, live, err, release, result)
	}
	var retained bool
	err = f.pool.QueryRow(f.ctx, "SELECT EXISTS(SELECT FROM password_change_action_proofs WHERE proof_digest=$1)", key[:]).Scan(&retained)
	if err != nil || !retained {
		t.Fatal("expired spend committed proof deletion", err)
	}
}
