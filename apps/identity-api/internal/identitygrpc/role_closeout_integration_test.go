//go:build integration

package identitygrpc

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/adminaction"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/envelope"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/kms"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/legalpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification/securitynotice"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/rbac"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	identityv1 "github.com/hatefsystems/identity/libs/schemas/gen/go/hatef/identity/v1"
)

func openCloseoutOperator(t *testing.T, ctx context.Context, owner *pgxpool.Pool) (*pgxpool.Pool, string) {
	t.Helper()
	login, password := "t17_"+uuid.NewString(), rand.Text()
	role := pgx.Identifier{login}.Sanitize()
	if _, err := owner.Exec(ctx, "CREATE ROLE "+role+" LOGIN NOINHERIT PASSWORD '"+password+"'"); err != nil {
		t.Fatal("cannot provision disposable operator login")
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := owner.Exec(cleanup, "DROP OWNED BY "+role+"; DROP ROLE "+role); err != nil {
			t.Errorf("cannot clean up disposable operator login: %v", err)
		}
	})
	for _, grant := range []string{
		"SELECT ON public.legal_governance_policies, public.legal_governance_baseline",
		"SELECT (id,status,deleted_at,email,phone_encrypted) ON public.users",
		"SELECT (user_id,channel,evidence_encrypted) ON public.contact_verification_evidence",
		"INSERT ON public.admin_action_contexts, public.event_outbox",
		`EXECUTE ON FUNCTION public.security_notice_policy_v1(integer), public.security_notice_routes_v1(integer),
		 public.inspect_operator_role_notice_v1(uuid,uuid), public.lock_operator_role_target_v1(text,uuid,text,uuid,text,boolean),
		 public.record_operator_role_notice_v1(uuid,text,text,timestamptz,uuid,integer,text,public.security_notice_channel,uuid,text,bytea,bytea,text,text)`,
	} {
		if _, err := owner.Exec(ctx, "GRANT "+grant+" TO "+role); err != nil {
			t.Fatal(err)
		}
	}
	config := owner.Config()
	config.ConnConfig.User, config.ConnConfig.Password = login, password
	operator, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(operator.Close)
	var restricted bool
	if err := operator.QueryRow(ctx, `SELECT session_user=$1 AND session_user=current_user AND
		EXISTS(SELECT FROM pg_roles WHERE rolname=session_user AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcreaterole)`, login).Scan(&restricted); err != nil || !restricted {
		t.Fatalf("operator did not connect as a restricted login: %v", err)
	}
	return operator, login
}

type roleCommitBarrier struct {
	adminaction.Beginner
	ready   chan uint32
	release chan struct{}
}

func (b roleCommitBarrier) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := b.Beginner.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return delayedRoleCommit{Tx: tx, barrier: b}, nil
}

type delayedRoleCommit struct {
	pgx.Tx
	barrier roleCommitBarrier
}

func (tx delayedRoleCommit) Commit(ctx context.Context) error {
	select {
	case tx.barrier.ready <- tx.Conn().PgConn().PID():
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-tx.barrier.release:
		return tx.Tx.Commit(ctx)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestOperatorRoleAuthorityAcrossHTTPAndGRPCIntegration(t *testing.T) {
	t.Setenv("ADMIN_ENABLED", "false")
	f := newAuthorityFixture(t, 0)
	pool := f.pools[0]
	const lane = "identity.audit.t17-closeout"
	const workload = "spiffe://identity.test/operator/t17-closeout"
	operator := uuid.New()
	provider, err := kms.NewMockProvider(make([]byte, kms.KEKSize), 1)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := envelope.New(provider)
	if err != nil {
		t.Fatal(err)
	}
	actions, err := adminaction.New(pool, cipher, lane, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	op, err := actions.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = op.Rollback(f.ctx) }()
	op.Event = audit.Event{ActorID: operator, ActorSPIFFEID: workload}
	policy := legalpolicy.Policy{ID: uuid.New(), ApprovalReference: "closeout-fixture", Fixture: true,
		ContextRetentionSeconds: 3600, ReleasedHoldRetentionSeconds: 3600,
		ContextClock: legalpolicy.ClockCreatedAt, ReleasedHoldClock: legalpolicy.ClockReleasedAt,
		HoldTombstoneFields: legalpolicy.HoldTombstoneFields(), HoldTombstoneLifetime: legalpolicy.LifetimeNoExpiry,
		LegacyInventoryReference: "closeout-fixture"}
	if err := legalpolicy.Install(f.ctx, op, policy, "test"); err != nil {
		t.Fatal(err)
	}
	if err := op.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	operatorPool, login := openCloseoutOperator(t, f.ctx, pool)
	actions, err = adminaction.New(operatorPool, cipher, lane, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO public.operator_role_notice_binding(login,actor_id,actor_spiffe_id,audit_subject)
			VALUES($1,$2,$3,$4)`, []any{login, operator, workload, lane}},
		{`INSERT INTO public.security_notice_policies(revision,admit_new) VALUES(1,true)`, nil},
		{`INSERT INTO public.webauthn_credentials(id,user_id,public_key,attestation_type,aaguid)
			VALUES($1,$2,$3,'none',$4)`, []any{[]byte(uuid.NewString()), f.userID, []byte{1}, uuid.New()}},
	} {
		if _, err := pool.Exec(f.ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	notices := rbac.OperatorNotices{Primary: operatorPool, Writer: securitynotice.Writer{
		PolicyRevision: 1, AuditSubject: lane, ContactKey: cipher, EmailKey: cipher, SMSKey: cipher,
	}}
	mutate := func(revoke bool) {
		t.Helper()
		if err := notices.ProvisionRole(f.ctx, actions, operator, workload, f.userID, "dpo", revoke, "test", accountpolicy.Policy{}); err != nil {
			t.Fatal(err)
		}
	}
	checkState := func(version, intents int, held bool) {
		t.Helper()
		var gotVersion, noticeCount, auditCount int
		var gotRole bool
		err := pool.QueryRow(f.ctx, `SELECT auth_version,
			(SELECT count(*) FROM security_notices WHERE account_id=users.id),
			(SELECT count(*) FROM event_outbox WHERE security_change AND payload::jsonb->>'subject_id'=users.id::text),
			EXISTS(SELECT FROM user_roles WHERE user_id=users.id AND role_id='dpo')
			FROM users WHERE id=$1`, f.userID).Scan(&gotVersion, &noticeCount, &auditCount, &gotRole)
		if err != nil || gotVersion != version || noticeCount != intents || auditCount != intents || gotRole != held {
			t.Fatalf("committed operator state version=%d notices=%d audit=%d membership=%v: %v", gotVersion, noticeCount, auditCount, gotRole, err)
		}
	}
	store, err := session.NewRedisStore(f.redis[1])
	if err != nil {
		t.Fatal(err)
	}
	codec, err := session.NewCookieCodec(session.CookieConfig{Name: session.DefaultCookieName, Secure: true, TTL: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	httpSessions, err := session.NewManager(store, codec, session.ManagerConfig{
		AccountState: session.NewOrdinaryAccountState(f.pools[1]), AbsoluteTTL: 5 * time.Minute, IdleTTL: 2 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	guard, err := session.NewRequireSession(httpSessions)
	if err != nil {
		t.Fatal(err)
	}
	handler := guard.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	key := proofKey(t)
	proofValidator, err := dpop.NewValidator(dpop.NewMemoryReplayGuard(), nil)
	if err != nil {
		t.Fatal(err)
	}
	issueBrowser := func(version int64) (session.Session, *http.Cookie) {
		t.Helper()
		response := httptest.NewRecorder()
		browser, err := f.sessions[0].IssueContext(f.ctx, response, session.IssueParams{
			UserID: f.userID.String(), DPoPJKT: key.KID, AuthVersion: version, AuthVersionSet: true,
			Evidence: session.Evidence{PrimaryMethod: session.MethodPasskey, UV: session.UVVerified, TOTPSet: true, AuthenticatedAt: time.Now().UTC()},
		})
		if err != nil {
			t.Fatal(err)
		}
		return browser, response.Result().Cookies()[0]
	}
	checkHTTP := func(cookie *http.Cookie, want int) {
		t.Helper()
		proof, err := proofValidator.Validate(f.ctx, signProof(t, key, proofClaims("")), dpop.VerifyParams{
			Realm: "t17-closeout-http", Method: http.MethodGet, URL: testURI, ExpectedJKT: key.KID,
		})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, testURI, nil)
		req.AddCookie(cookie)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req.WithContext(dpop.WithProof(f.ctx, proof)))
		if response.Code != want {
			t.Fatalf("HTTP status %d, want %d", response.Code, want)
		}
	}

	browser, cookie := issueBrowser(0)
	issued := f.exchange(f.ctx, t, 1, f.code(t, 0, browser))
	checkHTTP(cookie, http.StatusNoContent)
	mutate(true)
	checkState(0, 0, false)
	checkHTTP(cookie, http.StatusNoContent)
	f.active(t, 1, issued, identityv1.PrincipalType_PRINCIPAL_TYPE_USER, f.userID.String())

	// Pause a real operator commit after its writes and row lock. The other
	// replica must wait for that transaction before deciding issuance.
	wait, cancel := context.WithTimeout(f.ctx, 8*time.Second)
	defer cancel()
	barrier := roleCommitBarrier{Beginner: operatorPool, ready: make(chan uint32, 1), release: make(chan struct{})}
	heldActions, err := adminaction.New(barrier, cipher, lane, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mutated := make(chan error, 1)
	go func() {
		mutated <- notices.ProvisionRole(wait, heldActions, operator, workload, f.userID, "dpo", false, "test", accountpolicy.Policy{})
	}()
	var pid uint32
	select {
	case pid = <-barrier.ready:
	case err := <-mutated:
		t.Fatalf("operator never reached commit: %v", err)
	case <-wait.Done():
		t.Fatal(wait.Err())
	}
	issuedDuringGrant := make(chan error, 1)
	go func() {
		code, err := f.tokens[1].IssueCodeContext(wait, f.codeData(browser))
		if code != "" {
			err = errors.New("issuance returned a code during promotion")
		}
		issuedDuringGrant <- err
	}()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		err := pool.QueryRow(wait, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1::integer = ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked)
		if err != nil {
			t.Fatalf("no issuance waiting behind the role change: %v", err)
		}
		if blocked {
			break
		}
		select {
		case err := <-issuedDuringGrant:
			t.Fatalf("issuance returned before the lock was released: %v", err)
		case <-wait.Done():
			t.Fatal(wait.Err())
		case <-ticker.C:
		}
	}
	close(barrier.release)
	if err := <-mutated; err != nil {
		t.Fatal(err)
	}
	if err := <-issuedDuringGrant; !errors.Is(err, session.ErrAccountIneligible) {
		t.Fatalf("issuance after contended promotion: %v", err)
	}
	mutate(false)
	checkState(1, 1, true)
	checkHTTP(cookie, http.StatusUnauthorized)
	f.inactive(t, 1, issued.AccessToken)
	if code, err := f.tokens[1].IssueCodeContext(f.ctx, f.codeData(browser)); code != "" || !errors.Is(err, session.ErrAccountIneligible) {
		t.Fatalf("authorization code decision after promotion: %v", err)
	}
	current, currentCookie := issueBrowser(1)
	checkHTTP(currentCookie, http.StatusUnauthorized)
	if code, err := f.tokens[1].IssueCodeContext(f.ctx, f.codeData(current)); code != "" || !errors.Is(err, session.ErrAccountIneligible) {
		t.Fatalf("current revision crossed privileged category boundary: %v", err)
	}
	answer, err := f.tokens[1].Exchange(f.ctx, refreshForm(issued))
	assertInvalidGrant(t, answer, err)

	mutate(true)
	checkState(2, 2, false)
	checkHTTP(cookie, http.StatusUnauthorized)
	f.inactive(t, 0, issued.AccessToken)
	fresh, freshCookie := issueBrowser(2)
	checkHTTP(freshCookie, http.StatusNoContent)
	f.active(t, 1, f.exchange(f.ctx, t, 0, f.code(t, 1, fresh)), identityv1.PrincipalType_PRINCIPAL_TYPE_USER, f.userID.String())
}

func TestCurrentIndependentMFARoleEvidenceIntegration(t *testing.T) {
	f := newAuthorityFixture(t, 0)
	state := session.NewOrdinaryAccountState(f.pools[0])
	now := time.Now().UTC().Truncate(time.Microsecond)
	password := session.PrimaryEvidence(session.MethodPassword, session.UVNotApplicable, "password-slot", now)
	password.Earned.Profile, password.Earned.CompletedAt = session.ProfileNormal, now
	passkey := session.PrimaryEvidence(session.MethodPasskey, session.UVVerified, "passkey-slot", now)
	passkey.Earned.Profile, passkey.Earned.CompletedAt = session.ProfileNormal, now
	withTOTP := func(evidence session.Evidence) session.Evidence {
		evidence.TOTP = true
		evidence.Earned.TOTPVerifiedAt = now
		evidence.Earned.TOTPStep = now.Unix() / 30
		return evidence
	}
	backup := passkey
	backup.Earned.Backup = session.BackupConsumption{Reference: "fixture-backup", Generation: 1, ConsumedAt: now}
	unknownPolicy := passkey
	unknownPolicy.Earned.PolicyVersion++
	preauth := session.PrimaryEvidence(session.MethodPassword, session.UVNotApplicable, "password-slot", now)
	for _, account := range []struct {
		name                 string
		mfa, secret, hasRole bool
	}{
		{"ordinary_optional", false, false, false},
		{"ordinary_required", true, true, false},
		{"ordinary_factor_missing", true, false, false},
		{"privileged_required", true, true, true},
	} {
		t.Run(account.name, func(t *testing.T) {
			var secret []byte
			if account.secret {
				secret = []byte("fixture-factor-present")
			}
			if _, err := f.pools[1].Exec(f.ctx, `UPDATE users SET is_mfa_enabled=$2, mfa_totp_secret_encrypted=$3 WHERE id=$1`, f.userID, account.mfa, secret); err != nil {
				t.Fatal(err)
			}
			if account.hasRole {
				if err := db.New(f.pools[1]).AssignRoleToUser(f.ctx, db.AssignRoleToUserParams{UserID: f.userID, RoleID: "dpo"}); err != nil {
					t.Fatal(err)
				}
			}
			current, err := db.New(f.pools[1]).GetAccountAuthState(f.ctx, f.userID)
			if err != nil {
				t.Fatal(err)
			}
			preauthAdmitted := false
			err = state.WithActivePreauth(f.ctx, f.userID.String(), current.AuthVersion, preauth, func() error {
				preauthAdmitted = true
				return nil
			})
			wantPreauth := account.mfa && account.secret && !account.hasRole
			if preauthAdmitted != wantPreauth || wantPreauth && err != nil || !wantPreauth && !errors.Is(err, session.ErrAccountIneligible) {
				t.Fatalf("current preauthentication admission want=%t: %v", wantPreauth, err)
			}
			for _, fact := range []struct {
				name     string
				evidence session.Evidence
				ordinary bool
			}{
				{"password", password, !account.mfa},
				{"password_totp", withTOTP(password), account.mfa && account.secret},
				{"ordinary_uv", passkey, !account.mfa},
				{"ordinary_uv_totp", withTOTP(passkey), account.mfa && account.secret},
				{"passkey_up", session.Evidence{PrimaryMethod: session.MethodPasskey, UV: session.UVNotVerified, TOTPSet: true, AuthenticatedAt: now}, !account.mfa},
				{"retired_contact", session.Evidence{PrimaryMethod: session.MethodContactCode, UV: session.UVNotApplicable, AuthenticatedAt: now}, false},
				{"backup", backup, false},
				{"unknown_policy", unknownPolicy, false},
				{"preauth", preauth, false},
				{"repair", session.Evidence{Earned: session.Earned{Profile: session.ProfileRepair, PolicyVersion: session.EvidencePolicyVersion}}, false},
			} {
				t.Run(fact.name, func(t *testing.T) {
					want := fact.ordinary && !account.hasRole
					err := state.ValidateEvidence(f.ctx, f.userID.String(), current.AuthVersion, session.KindAuthenticated, fact.evidence)
					if want && err != nil || !want && !errors.Is(err, session.ErrAccountIneligible) {
						t.Fatalf("current admission want=%t: %v", want, err)
					}
				})
			}
		})
	}
}
