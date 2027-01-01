//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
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

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/actionproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactadmission"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactcode"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactmanager"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification/securitynotice"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/passwordmanager"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/smsotp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/testaccount"
)

type t22aFixture struct {
	*realLoginFixture
	one, two        *Server
	openReplica     func() *Server
	role            string
	ttl             time.Duration
	passwordNotices securitynotice.Writer
}

func newT22AFixture(t *testing.T, ttl time.Duration) *t22aFixture {
	t.Helper()
	f := newRealLoginFixture(t, false, false)
	dsn, _, id := sessionRoleFixture(t, f)
	if p, err := session.OpenActionPrimary(f.ctx, dsn, id); err == nil {
		p.Close()
		t.Fatal("login-only role passed action readiness")
	}
	grants, err := os.ReadFile("../../db/roles/session_actions.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, strings.ReplaceAll(string(grants), `:"api_role"`, pgx.Identifier{id.Role}.Sanitize())); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO public.security_notice_policies(revision,admit_new) VALUES(1,true)"); err != nil {
		t.Fatal(err)
	}
	api := &t22aFixture{realLoginFixture: f, role: id.Role, ttl: ttl,
		passwordNotices: securitynotice.Writer{PolicyRevision: 1, ContactKey: f.cipher}}
	api.openReplica = func() *Server {
		pool, err := session.OpenActionPrimary(f.ctx, dsn, id)
		if err != nil {
			t.Fatal("restricted action role", err)
		}
		t.Cleanup(pool.Close)
		return api.replica(t, pool)
	}
	api.one, api.two = api.openReplica(), api.openReplica()
	return api
}

func (f *t22aFixture) replica(t *testing.T, pool *pgxpool.Pool) *Server {
	t.Helper()
	s := sqlReplica(t, f.realLoginFixture, pool, nil)
	b := s.deps.SQLSessions
	b.Login.MFA = &login.SQLMFA{Keys: []session.CodeKey{{Version: 1, Key: bytes.Repeat([]byte{6}, 32)}}, Decrypt: f.cipher.Decrypt}
	b.StepUp = &stepup.SQL{Admission: b.Login.Admission, Authority: b.Login.Authority, Keys: b.Login.MFA.Keys, Decrypt: b.Login.MFA.Decrypt, TTL: f.ttl, Passkeys: s.deps.WebAuthn}
	policy := accountpolicy.Policy{PasswordLoginEnabled: true, Usernames: b.Login.Usernames, ContactCipher: f.cipher}
	s.deps.WebAuthn.SetAccountPolicy(policy)
	s.deps.WebAuthn.SetSQLRegistrationGrants(session.ActionGrantAuthority{Consume: stepup.ConsumeSQLGrantTx, Validate: stepup.ValidateSQLGrantTx}, &f.passwordNotices)
	primary := b.Login.Admission.Primary
	admission, err := contactadmission.New(primary, bytes.Repeat([]byte{0x46}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := contactcode.NewSQLStore(admission)
	if err != nil {
		t.Fatal(err)
	}
	users, err := smsotp.NewUserStore(pool, f.cipher)
	if err != nil {
		t.Fatal(err)
	}
	sink := loginSMSCapture{f.delivery}
	sms, err := smsotp.NewContactDelivery(smsotp.Config{FirstPasskeySender: sink, ContactChangeSender: sink, ContactRemovalSender: sink,
		HashPepper: bytes.Repeat([]byte{9}, 32), GlobalPerDay: 10000}, users, f.cipher, phoneFakeIndexer{}, sink)
	if err != nil {
		t.Fatal(err)
	}
	email := loginEmailCapture{f.delivery}
	codes, err := contactcode.New(contactcode.Config{HashKey: bytes.Repeat([]byte{0x45}, 32), PerDestinationPerMinute: 5,
		PasswordChangeEmail: email, FirstPasskeyEmail: email, MFAEnrollmentEmail: email, DeletionEmail: email,
		ContactChangeEmail: email, ContactRemovalEmail: email, ContactOwnershipEmail: email}, store, sms)
	if err != nil {
		t.Fatal(err)
	}
	proofDeps := actionproof.Deps{Primary: &primary, Queries: db.New(pool), Cipher: f.cipher, Codes: codes, Limiter: admission}
	deletionProof, err := actionproof.New(actionproof.Config{BindingKey: bytes.Repeat([]byte{0x60}, 32)}, proofDeps)
	if err != nil {
		t.Fatal(err)
	}
	deletionProof.SetAccountPolicy(policy)
	s.deps.AccountDeletionProofs = deletionProof
	passwordProof, err := actionproof.NewPasswordChange(actionproof.Config{BindingKey: bytes.Repeat([]byte{0x61}, 32)}, proofDeps)
	if err != nil {
		t.Fatal(err)
	}
	passwordProof.SetAccountPolicy(policy)
	s.deps.PasswordChangeProofs = passwordProofHTTPAdapter{passwordProof}
	firstProof, err := actionproof.NewFirstPasskey(actionproof.Config{BindingKey: bytes.Repeat([]byte{0x62}, 32)}, proofDeps)
	if err != nil {
		t.Fatal(err)
	}
	firstProof.SetAccountPolicy(policy)
	s.deps.FirstPasskeyProofs = firstProof
	s.deps.WebAuthn.SetFirstPasskeyDependencies(firstProof, nil, policy.Usernames)
	mfaProof, err := actionproof.NewMFAEnrollment(actionproof.Config{BindingKey: bytes.Repeat([]byte{0x63}, 32)}, proofDeps)
	if err != nil {
		t.Fatal(err)
	}
	mfaProof.SetAccountPolicy(policy)
	s.deps.MFAEnrollmentProofs = mfaProof
	contactProof, err := actionproof.NewContacts(actionproof.Config{BindingKey: bytes.Repeat([]byte{0x64}, 32), ContactIssuanceEnabled: true}, proofDeps)
	if err != nil {
		t.Fatal(err)
	}
	contactProof.SetAccountPolicy(policy)
	s.deps.ContactManagementProofs = contactProof
	s.deps.Contacts, err = contactmanager.New(contactmanager.Deps{Primary: &primary, Authority: b.Login.Authority, Queries: db.New(pool), Cipher: f.cipher, Codes: codes,
		Indexer: phoneFakeIndexer{}, Proofs: contactProof, Policy: policy, Notices: &f.passwordNotices,
		Grants: session.ActionGrantAuthority{Consume: stepup.ConsumeSQLGrantTx, Validate: stepup.ValidateSQLGrantTx}})
	if err != nil {
		t.Fatal(err)
	}
	passwords, err := passwordmanager.New(passwordmanager.Deps{
		Primary: &primary, DB: pool, Queries: db.New(pool), Limiter: b.Login.Admission, Policy: policy, Proofs: passwordProof,
		Notices: &f.passwordNotices,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.deps.Passwords = passwords
	s.deps.MFA, err = mfa.New(mfa.Config{}, db.New(pool), f.cipher)
	if err != nil {
		t.Fatal(err)
	}
	s.deps.MFA.SetAccountPolicy(policy)
	s.deps.MFA.SetEnrollmentProofs(mfaProof)
	if err := s.deps.MFA.SetSQLMaintenance(mfa.SQLMaintenance{Primary: b.Login.Admission.Primary, Authority: b.Login.Authority, Keys: b.Login.MFA.Keys,
		Grants: session.ActionGrantAuthority{Consume: stepup.ConsumeSQLGrantTx, Validate: stepup.ValidateSQLGrantTx}}); err != nil {
		t.Fatal(err)
	}
	return New(s.cfg, s.logger, s.deps)
}

type t22aActor struct {
	realLoginAccount
	cookie              *http.Cookie
	sid, keyPath, grant string
	loginCode, nextCode string
	key                 *signupAuthenticator
}

// These SQL action actors represent users created under the current birth
// contract. The older internal-writer fixtures use separate accounts.
func (f *t22aFixture) account(t *testing.T, credential string, mfa bool) realLoginAccount {
	t.Helper()
	a := f.realLoginFixture.account(t, credential, mfa)
	for _, channel := range []string{contactproof.Email, contactproof.Phone} {
		testaccount.SeedAssociation(f.ctx, t, f.pool, f.cipher, a.user.ID, channel)
	}
	return a
}

// Earn the parent via both real HTTP ceremonies. A passwordless account uses
// a native UV assertion and key deletion is tested from a password primary.
func (f *t22aFixture) signIn(t *testing.T, credential string) t22aActor {
	t.Helper()
	a := f.account(t, credential, true)
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO session_auth.factor_generation VALUES($1,1,true)", a.user.ID); err != nil {
		t.Fatal(err)
	}
	keys := &realPasswordFixture{realLoginFixture: f.realLoginFixture}
	var key *signupAuthenticator
	if credential != "password_only" {
		key = keys.authenticator(t, a)
	}
	var r *httptest.ResponseRecorder
	if a.user.PasswordHash == nil {
		r = sqlRequest(t, f.one, f.browser, "POST", "/api/v1/auth/webauthn/login/generate-options", []byte("{}"), nil, "", false)
		var options protocol.CredentialAssertion
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &options) != nil {
			t.Fatal("passkey options", r.Code)
		}
		r = sqlRequest(t, f.two, f.browser, "POST", "/api/v1/auth/webauthn/login/verify", keys.assertion(t, key, &options, true), nil, "", false)
	} else {
		body := loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": a.name, "password": a.secret})
		r = sqlRequest(t, f.one, f.browser, "POST", "/api/v1/auth/login", []byte(body), nil, "", false)
	}
	var pending struct {
		Handle string `json:"preauthentication"`
	}
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &pending) != nil || pending.Handle == "" || r.Header().Get("Set-Cookie") != "" {
		t.Fatal("expected MFA pending", r.Code)
	}
	// Adjacent, independently valid steps avoid sleeping until the next
	// period, without clearing the shared login/step-up replay ledger.
	now := time.Now()
	code, err := totp.GenerateCode(a.totpSecret, now)
	if err != nil {
		t.Fatal(err)
	}
	next, err := totp.GenerateCode(a.totpSecret, now.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	body := loginHTTPBody(t, map[string]string{"preauthentication": pending.Handle, "code": code})
	r = sqlRequest(t, f.two, f.browser, "POST", loginMFAPath, []byte(body), nil, "", false)
	sid := r.Header().Get(portalSessionHeader)
	if r.Code != 204 || len(r.Result().Cookies()) != 1 || sid == "" || r.Header().Get("X-Portal-Subject") != a.user.ID.String() {
		t.Fatal("MFA completion", r.Code)
	}
	var keyPath string
	if key != nil {
		keyPath = "/api/v1/auth/webauthn/keys/" + base64.RawURLEncoding.EncodeToString(key.id)
	}
	return t22aActor{realLoginAccount: a, cookie: r.Result().Cookies()[0], sid: sid, loginCode: code, nextCode: next, key: key,
		keyPath: keyPath}
}

func (f *t22aFixture) verify(t *testing.T, s *Server, a t22aActor, code string, purpose ...string) *httptest.ResponseRecorder {
	t.Helper()
	fields := map[string]string{"method": stepup.MethodTOTP, "code": code}
	if len(purpose) == 1 {
		fields["purpose"] = purpose[0]
	}
	body := loginHTTPBody(t, fields)
	return sqlRequest(t, s, f.browser, "POST", stepUpVerifyPath, []byte(body), a.cookie, a.sid, false)
}

func (f *t22aFixture) earn(t *testing.T, a *t22aActor, purpose ...string) {
	t.Helper()
	r := f.verify(t, f.one, *a, a.nextCode, purpose...)
	var grant stepUpVerifyResponse
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &grant) != nil || grant.Token == "" || grant.TokenType != "StepUp" ||
		!strings.Contains(r.Header().Get("Cache-Control"), "no-store") || r.Header().Get("Set-Cookie") != "" {
		t.Fatal("SQL step-up", r.Code)
	}
	a.grant = grant.Token
}

// Pre-issue a real SQL nonce before releasing competing requests. Even the
// foreign-JKT probe has its own valid nonce; no mutation is ever retried.
func (a t22aActor) prepare(t *testing.T, s *Server, browser *portalTestClient, method, path, body string) *http.Request {
	t.Helper()
	nonce, err := s.deps.DPoPValidator.IssueNonce(t.Context(), "browser:"+browser.origin, browser.jkt)
	if err != nil || nonce == "" {
		t.Fatal("missing SQL nonce", err)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	browser.prepare(req)
	req.AddCookie(a.cookie)
	req.Header.Set(portalSessionHeader, a.sid)
	req.Header.Set(stepup.HeaderStepUpAuth, a.grant)
	req.Header.Set(dpop.HeaderProof, browser.proof(t, req, nonce))
	return req
}

func t22aServe(s *Server, req *http.Request) *httptest.ResponseRecorder {
	r := httptest.NewRecorder()
	s.Handler().ServeHTTP(r, req)
	return r
}

func t22aDenied(t *testing.T, r *httptest.ResponseRecorder) {
	t.Helper()
	if r.Code != 401 && r.Code != 403 {
		t.Fatal("expected stale or mismatched authority denial", r.Code)
	}
	requireLoginHTTPDenial(t, r, r.Code)
}

func (f *t22aFixture) check(t *testing.T, a t22aActor, spends int, kind, operation string) {
	t.Helper()
	version, intents := a.user.AuthVersion, 0
	if kind != "" {
		version++
		intents++
	}
	var total, matching, issued, steps, burns int
	var current int64
	err := f.pool.QueryRow(f.ctx, `SELECT u.auth_version,
		(SELECT count(DISTINCT purpose) FROM session_auth.accepted_step WHERE account=u.id AND generation=1 AND purpose IN ('login','stepup')),
		(SELECT count(*) FROM session_auth.code_burn WHERE account=u.id),
		count(o.id),
		count(o.id) FILTER (WHERE o.payload::jsonb->>'event_type'=$2 AND o.payload::jsonb->>'actor_id'=u.id::text
		 AND (o.payload::jsonb->>'payload')::jsonb->>'operation'=$3
		 AND (o.payload::jsonb->>'payload')::jsonb->>'revision'=u.auth_version::text),
		count(o.id) FILTER (WHERE o.payload::jsonb->>'event_type'='security.change.authority'
		 AND o.payload::jsonb->>'actor_id'=u.id::text
		 AND (o.payload::jsonb->>'payload')::jsonb->>'operation'='issued')
		FROM users u LEFT JOIN event_outbox o ON o.security_change AND o.payload::jsonb->>'subject_id'=u.id::text
		WHERE u.id=$1 GROUP BY u.id`, a.user.ID, "security.change."+kind, operation).Scan(&current, &steps, &burns, &total, &matching, &issued)
	// Login commits one authority-issued intent before any management action.
	// A denied or no-op decision must not add another security-change intent.
	if err != nil || current != version || issued != 1 || total != intents+issued || matching != intents || steps != 2 || burns != 2 {
		t.Fatalf("version=%d intents=%d matching=%d issued=%d accepted=%d charged=%d: %v", current, total, matching, issued, steps, burns, err)
	}
	// Resolve the exact step's spend separately from irreversible DPoP
	// admission. A matching count on some other account or key is not enough.
	var uses, bound int
	err = f.pool.QueryRow(f.ctx, `SELECT count(*), count(*) FILTER (WHERE p.key=e.key AND p.accepted>=f.accepted
		AND p.accepted<p.valid_through AND p.valid_through=least(f.accepted+$2::bigint*interval '1 microsecond',
			f.valid_through,s.idle_until,s.absolute_until))
		FROM session_auth.accepted_step f JOIN session_auth.proof_use p ON p.jti_hash=sha256(uuid_send(f.source_id))
		JOIN session_auth.browser_session s ON s.account=f.account AND s.sid=$3
		JOIN session_auth.primary_evidence e ON e.attempt_id=s.attempt_id
		WHERE f.account=$1 AND f.purpose='stepup' AND p.realm='session_auth/stepup/spend/v1'`,
		a.user.ID, f.ttl.Microseconds(), a.sid).Scan(&uses, &bound)
	if err != nil || uses != spends || bound != spends {
		t.Fatalf("committed grant uses=%d bound=%d want %d: %v", uses, bound, spends, err)
	}
}

func (f *t22aFixture) unchanged(t *testing.T, a t22aActor, spends int) {
	t.Helper()
	f.check(t, a, spends, "", "")
	var intact bool
	err := f.pool.QueryRow(f.ctx, `SELECT password_hash IS NOT DISTINCT FROM $2
		AND (SELECT count(*) FROM webauthn_credentials WHERE user_id=users.id AND coalesce(name,'')='')=1
		FROM users WHERE id=$1`, a.user.ID, a.user.PasswordHash).Scan(&intact)
	if err != nil || !intact {
		t.Fatal("verifier or credential changed", err)
	}
}

func TestT22APasswordActionsIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for _, tc := range []struct{ name, credential, operation, event string }{
		{"add", "passkey_only", "add", "added"},
		{"change", "dual", "change", "changed"},
		{"remove", "dual", "remove", "removed"},
		{"equal", "dual", "change", ""},
		{"absent", "passkey_only", "remove", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := f.signIn(t, tc.credential)
			f.earn(t, &a, stepup.PasswordPurpose(tc.operation))
			secret := uuid.NewString()
			if tc.name == "equal" {
				secret = a.secret
			}
			method, body := "PUT", passwordMutationBody(t, tc.operation, secret)
			if tc.operation == "remove" {
				method, body = "DELETE", ""
			}
			r := t22aServe(f.two, a.prepare(t, f.two, f.browser, method, passwordPath, body))
			if r.Code != 204 || (r.Header().Get(session.HeaderAuthInvalidated) == "true") != (tc.event != "") {
				t.Fatal("password action", r.Code)
			}
			head := sqlRequest(t, f.one, f.browser, "HEAD", "/api/v1/users/me", nil, a.cookie, a.sid, false)
			if tc.event == "" {
				if head.Code != 200 {
					t.Fatal("no-op revoked the session", head.Code)
				}
				t22aDenied(t, t22aServe(f.one, a.prepare(t, f.one, f.browser, "DELETE", a.keyPath, "")))
				f.unchanged(t, a, 1)
				return
			}
			requireLoginHTTPDenial(t, head, 401)
			f.check(t, a, 1, "password", tc.event)
			want := &secret
			if tc.operation == "remove" {
				want = nil
			}
			(&realPasswordFixture{realLoginFixture: f.realLoginFixture}).assertState(t, a.realLoginAccount, a.user.AuthVersion+1, want)
			loginSecret, status := secret, 200
			if tc.operation == "remove" {
				loginSecret, status = a.secret, 401
			}
			loginBody := loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": a.name, "password": loginSecret})
			relogin := sqlRequest(t, f.one, f.browser, "POST", "/api/v1/auth/login", []byte(loginBody), nil, "", false)
			if relogin.Code != status {
				t.Fatal("post-mutation password login", relogin.Code)
			}

		})
	}
}

func TestT22AGrantBindingsAndReplicaRaceIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	a, other := f.signIn(t, "dual"), f.signIn(t, "dual")
	t22aDenied(t, f.verify(t, f.two, a, a.loginCode))
	f.earn(t, &a)
	t22aDenied(t, f.verify(t, f.two, a, a.nextCode))
	other.grant = a.grant
	t22aDenied(t, t22aServe(f.two, other.prepare(t, f.two, f.browser, "DELETE", other.keyPath, "")))
	foreign := newPortalTestClient(t, f.browser.origin)
	t22aDenied(t, t22aServe(f.two, a.prepare(t, f.two, foreign, "DELETE", a.keyPath, "")))
	wrongTarget := t22aServe(f.two, a.prepare(t, f.two, f.browser, "DELETE", other.keyPath, ""))
	requireLoginHTTPDenial(t, wrongTarget, 404)
	f.unchanged(t, a, 0)

	// Both renames are admitted concurrently. Start the PostgreSQL lock wait
	// once the first replica has staged its write and is ready to finalize.
	// This exercises one-use consumption within the normal lock budget.
	const accountLock = "SELECT pg_advisory_xact_lock($1::bigint)"
	observer := f.actionWaitObserver(t)
	first, finalizing := f.traceStatement(t, "SET CONSTRAINTS ALL IMMEDIATE")
	second, locking := f.traceStatement(t, accountLock)
	firstRequest := a.prepare(t, first, f.browser, "PATCH", a.keyPath, `{"name":"Office"}`)
	secondRequest := a.prepare(t, second, f.browser, "PATCH", a.keyPath, `{"name":"Home"}`)
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	firstResult := make(chan *httptest.ResponseRecorder, 1)
	secondResult := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstResult <- t22aServe(first, firstRequest.WithContext(ctx)) }()
	go func() { secondResult <- t22aServe(second, secondRequest.WithContext(ctx)) }()
	locking.waitForEntry(ctx, t, secondResult)
	finalizing.waitForEntry(ctx, t, firstResult)
	close(locking.release)
	f.waitForActionLock(ctx, t, observer, finalizing.pid, accountLock, a, secondResult)
	close(finalizing.release)

	var firstResponse, secondResponse *httptest.ResponseRecorder
	select {
	case firstResponse = <-firstResult:
	case <-ctx.Done():
		t.Fatal("first replica did not finish the rename")
	}
	select {
	case secondResponse = <-secondResult:
	case <-ctx.Done():
		t.Fatal("second replica did not finish the rename")
	}
	t22aDenied(t, secondResponse)
	var winner webauthnCredentialResponse
	if firstResponse.Code != 200 || json.Unmarshal(firstResponse.Body.Bytes(), &winner) != nil || winner.ID == "" || winner.Name != "Office" {
		t.Fatal("expected the first replica to commit the sole rename", firstResponse.Code)
	}
	var label string
	err := f.pool.QueryRow(f.ctx, "SELECT name FROM webauthn_credentials WHERE user_id=$1", a.user.ID).Scan(&label)
	if err != nil || label != winner.Name {
		t.Fatal("durable label does not match the sole winner", err)
	}
	f.check(t, a, 1, "", "")
}

// Prepare the observer before starting either contender, so it can witness the
// exact blocker and statement without opening a connection during the wait.
func (f *t22aFixture) actionWaitObserver(t *testing.T) *pgx.Conn {
	t.Helper()
	observer, err := f.pool.Acquire(f.ctx)
	if err != nil {
		t.Fatal("acquiring action wait observer", err)
	}
	t.Cleanup(observer.Release)
	conn := observer.Conn()
	if _, err := conn.Prepare(f.ctx, "t22a_action_wait", `SELECT coalesce((SELECT pid FROM pg_stat_activity
		WHERE datname=current_database() AND usename=$1 AND wait_event_type='Lock'
		AND $2::integer=ANY(pg_blocking_pids(pid)) AND position($3 in query)>0),0),
		(SELECT (extract(epoch FROM (accepted-clock_timestamp()))*1000000)::bigint+$4::bigint
		 FROM session_auth.accepted_step WHERE account=$5 AND purpose='stepup')`); err != nil {
		t.Fatal("preparing action wait observer", err)
	}
	return conn
}

func (f *t22aFixture) waitForActionLock(ctx context.Context, t *testing.T, observer *pgx.Conn, blocker uint32, statement string, a t22aActor, result <-chan *httptest.ResponseRecorder) {
	t.Helper()
	for {
		var pid int
		var remaining int64
		err := observer.QueryRow(ctx, "t22a_action_wait", f.role, blocker, statement, f.ttl.Microseconds(), a.user.ID).Scan(&pid, &remaining)
		if err != nil {
			t.Fatal("observing action wait", err)
		}
		if pid != 0 {
			if remaining <= 0 {
				t.Fatal("did not observe a live grant waiting")
			}
			return
		}
		select {
		case r := <-result:
			t.Fatalf("action returned %d before witnessing required wait on %s", r.Code, statement)
		case <-ctx.Done():
			t.Fatal("action did not block on", statement)
		case <-time.After(time.Millisecond):
		}
	}
}

func (f *t22aFixture) blocked(t *testing.T, hold pgx.Tx, req *http.Request, statement string, a t22aActor) *httptest.ResponseRecorder {
	t.Helper()
	observer := f.actionWaitObserver(t)
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- t22aServe(f.two, req.WithContext(ctx)) }()
	f.waitForActionLock(ctx, t, observer, hold.Conn().PgConn().PID(), statement, a, result)
	if err := hold.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-result:
		return r
	case <-ctx.Done():
		t.Fatal("action did not finish after lock release")
		return nil
	}
}

func TestT22ARevocationAfterAdmissionIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for _, change := range []string{"revoke session during password change", "rotate factor before rename", "remove contact evidence", "replace key registration"} {
		t.Run(change, func(t *testing.T) {
			a := f.signIn(t, "dual")
			if change == "revoke session during password change" {
				f.earn(t, &a, "password_change")
			} else {
				f.earn(t, &a)
			}
			hold, err := f.pool.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hold.Rollback(f.ctx) }()
			var req *http.Request
			var statement string
			switch change {
			case "revoke session during password change":
				req = a.prepare(t, f.two, f.browser, "PUT", passwordPath, passwordMutationBody(t, "change", uuid.NewString()))
				statement = "LockNormalSID"
				_, err = hold.Exec(f.ctx, "UPDATE session_auth.browser_session SET revoked=clock_timestamp() WHERE sid=$1", a.sid)
			case "rotate factor before rename", "remove contact evidence":
				req = a.prepare(t, f.two, f.browser, "PATCH", a.keyPath, `{"name":"Office"}`)
				statement = "pg_advisory_xact_lock"
				if err := pglock.LockAccount(f.ctx, hold, a.user.ID); err != nil {
					t.Fatal(err)
				}
				if change == "remove contact evidence" {
					// The phone remains verified. Eligibility alone cannot
					// substitute for the association used at earning.
					_, err = hold.Exec(f.ctx, "DELETE FROM contact_verification_evidence WHERE user_id=$1 AND channel='email'", a.user.ID)
				} else {
					_, err = hold.Exec(f.ctx, "UPDATE session_auth.factor_generation SET generation=generation+1 WHERE account=$1", a.user.ID)
				}
			case "replace key registration":
				req = a.prepare(t, f.two, f.browser, "DELETE", a.keyPath, "")
				statement = "LockWebauthnCredentialsByUser"
				_, err = hold.Exec(f.ctx, "UPDATE webauthn_credentials SET created_at=created_at+interval '1 microsecond' WHERE user_id=$1", a.user.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			r := f.blocked(t, hold, req, statement, a)
			if change == "replace key registration" {
				requireLoginHTTPDenial(t, r, 404)
			} else {
				t22aDenied(t, r)
			}
			f.unchanged(t, a, 0)
		})
	}
}

func TestT22AExpiryDuringCredentialAndIntentWaitIntegration(t *testing.T) {
	// HTTP requires a full remaining second for delivery. Enter the wait
	// with less than CP02's 200ms lock budget left on the earned grant.
	f := newT22AFixture(t, 2*time.Second)
	for _, action := range []string{"rename", "delete key", "remove password"} {
		t.Run(action, func(t *testing.T) {
			a := f.signIn(t, "dual")
			hold, err := f.pool.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hold.Rollback(f.ctx) }()
			method, path, body, statement := "DELETE", a.keyPath, "", "enqueue_security_change"
			if action == "rename" {
				method, body, statement = "PATCH", `{"name":"Office"}`, "LockWebauthnCredentialsByUser"
				_, err = hold.Exec(f.ctx, "SELECT id FROM webauthn_credentials WHERE user_id=$1 FOR UPDATE", a.user.ID)
			} else {
				if action == "remove password" {
					path = passwordPath
					statement = "record_security_notice_v1"
				}
				// Allow the read side of catalog and authority checks. Only the
				// mandatory outbox INSERT after the business writes must wait.
				_, err = hold.Exec(f.ctx, "LOCK TABLE public.event_outbox IN SHARE MODE")
			}
			if err != nil {
				t.Fatal(err)
			}
			replica, barrier := f.traceStatement(t, statement)
			if path == passwordPath {
				f.earn(t, &a, "password_remove")
			} else {
				f.earn(t, &a)
			}
			req := a.prepare(t, replica, f.browser, method, path, body)
			var accepted time.Time
			if err := f.pool.QueryRow(f.ctx, "SELECT accepted FROM session_auth.accepted_step WHERE account=$1 AND purpose='stepup'", a.user.ID).Scan(&accepted); err != nil {
				t.Fatal(err)
			}
			t22aDenied(t, f.expireAtStatement(t, hold, replica, barrier, req, accepted.Add(f.ttl)))
			f.unchanged(t, a, 0)
		})
	}
}

func TestT22AIntentRollbackIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	a := f.signIn(t, "dual")
	f.earn(t, &a)
	// The nontransactional sequence witnesses that the outbox INSERT
	// actually ran. Fail only when the deferred constraint is drained.
	if _, err := f.pool.Exec(f.ctx, `CREATE SEQUENCE public.t22a_attempt;
		CREATE FUNCTION public.t22a_fail() RETURNS trigger LANGUAGE plpgsql
		SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
		BEGIN
			PERFORM nextval('public.t22a_attempt');
			RAISE EXCEPTION 'fixture intent rejection' USING ERRCODE='23514';
		END $$;
		REVOKE ALL ON FUNCTION public.t22a_fail() FROM PUBLIC;
		CREATE CONSTRAINT TRIGGER t22a_reject AFTER INSERT ON public.event_outbox
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.security_change)
			EXECUTE FUNCTION public.t22a_fail()`); err != nil {
		t.Fatal(err)
	}
	req := a.prepare(t, f.two, f.browser, "DELETE", a.keyPath, "")
	r := t22aServe(f.two, req)
	requireLoginHTTPDenial(t, r, 503)
	var reached bool
	if err := f.pool.QueryRow(f.ctx, "SELECT is_called FROM public.t22a_attempt").Scan(&reached); err != nil || !reached || strings.Contains(r.Body.String(), "unknown") {
		t.Fatal("expected definitive deferred rejection", err)
	}
	f.unchanged(t, a, 0)
	if _, err := f.pool.Exec(f.ctx, "DROP TRIGGER t22a_reject ON public.event_outbox"); err != nil {
		t.Fatal(err)
	}
	// The same HTTP proof cannot be reused; the unspent grant can be
	// presented on a newly signed request after a definitive rollback.
	requireLoginHTTPDenial(t, t22aServe(f.one, req.Clone(f.ctx)), 401)
	r = t22aServe(f.one, a.prepare(t, f.one, f.browser, "DELETE", a.keyPath, ""))
	if r.Code != 204 {
		t.Fatal("key deletion after rollback", r.Code)
	}
	f.check(t, a, 1, "passkey", "removed")
	if n, err := db.New(f.pool).CountWebauthnCredentialsByUser(f.ctx, a.user.ID); err != nil || n != 0 {
		t.Fatal("deleted credential still present", err)
	}
	requireLoginHTTPDenial(t, sqlRequest(t, f.two, f.browser, "HEAD", "/api/v1/users/me", nil, a.cookie, a.sid, false), 401)
}

type t22aCommitFault struct {
	statement string
	armed     atomic.Bool
	attempts  atomic.Int32
}

func (f *t22aCommitFault) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if f.statement != "" && strings.Contains(data.SQL, f.statement) || f.statement == "" && (strings.Contains(data.SQL, "-- name: EnqueueSecurityChange ") || strings.Contains(data.SQL, "-- name: RenameWebauthnCredential ")) {
		f.attempts.Add(1)
		f.armed.Store(true)
	}
	return ctx
}

func (*t22aCommitFault) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestT22AUnknownCommitIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for _, action := range []string{"before commit", "after commit", "rename after commit"} {
		committed := action != "before commit"
		a := f.signIn(t, "dual")
		fault := new(t22aCommitFault)
		if action == "rename after commit" {
			f.earn(t, &a)
		} else {
			f.earn(t, &a, "password_remove")
			fault.statement = "record_security_notice_v1"
		}
		// Arm only the deciding COMMIT, never a prior nonce, DPoP, or
		// password-budget transaction. This pool serves only one request.
		cfg := f.two.deps.SQLSessions.Login.Admission.Primary.Pool.Config()
		cfg.ConnConfig.Tracer = fault
		dial := cfg.ConnConfig.DialFunc
		cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &lostCommitConn{Conn: c, arm: &fault.armed, committed: committed}, nil
		}
		p, err := pgxpool.NewWithConfig(f.ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		if err := p.Ping(f.ctx); err != nil {
			t.Fatal("warm restricted fault-injection connection", err)
		}
		replica := f.replica(t, p)
		method, path, body := "DELETE", passwordPath, ""
		if action == "rename after commit" {
			method, path, body = "PATCH", a.keyPath, `{"name":"Office"}`
		}
		r := t22aServe(replica, a.prepare(t, replica, f.browser, method, path, body))
		requireLoginHTTPDenial(t, r, 503)
		if fault.armed.Load() || fault.attempts.Load() != 1 || !strings.Contains(r.Body.String(), "outcome_unknown") {
			t.Fatalf("unknown decision: committed=%t attempts=%d", committed, fault.attempts.Load())
		}
		if !committed {
			f.unchanged(t, a, 0)
			continue
		}
		if action == "rename after commit" {
			// This parent is still live, so only the committed one-use
			// record can prevent a second mutation after acknowledgement loss.
			t22aDenied(t, t22aServe(f.one, a.prepare(t, f.one, f.browser, "PATCH", path, `{"name":"Home"}`)))
			var label string
			if err := f.pool.QueryRow(f.ctx, "SELECT name FROM webauthn_credentials WHERE user_id=$1", a.user.ID).Scan(&label); err != nil || label != "Office" {
				t.Fatal("uncertain rename lost or replayed", err)
			}
			f.check(t, a, 1, "", "")
			continue
		}
		f.check(t, a, 1, "password", "removed")
		(&realPasswordFixture{realLoginFixture: f.realLoginFixture}).assertState(t, a.realLoginAccount, a.user.AuthVersion+1, nil)
		t22aDenied(t, t22aServe(f.one, a.prepare(t, f.one, f.browser, "DELETE", a.keyPath, "")))
		f.check(t, a, 1, "password", "removed")
	}
}

// A native UV ceremony from one replica earns authority on another. The
// same assertion and then the same action grant must each have one winner.
func TestT22AWebAuthnStepUpIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	a := f.signIn(t, "dual")
	challenge := sqlRequest(t, f.one, f.browser, "POST", "/api/v1/auth/stepup/challenge", []byte("{}"), a.cookie, a.sid, false)
	var options stepUpChallengeResponse
	if challenge.Code != 200 || json.Unmarshal(challenge.Body.Bytes(), &options) != nil || options.WebAuthn == nil ||
		len(options.Methods) != 2 || options.Methods[0] != stepup.MethodWebAuthn || options.Methods[1] != stepup.MethodTOTP {
		t.Fatal("native UV options unavailable", challenge.Code)
	}
	body, err := json.Marshal(map[string]any{"method": stepup.MethodWebAuthn, "assertion": json.RawMessage(a.key.assertionWithCount(t, options.WebAuthn, 2))})
	if err != nil {
		t.Fatal(err)
	}
	// A step-up assertion cannot enter the normal primary login flow.
	var submitted struct {
		Assertion json.RawMessage `json:"assertion"`
	}
	if err := json.Unmarshal(body, &submitted); err != nil {
		t.Fatal(err)
	}
	requireLoginHTTPDenial(t, sqlRequest(t, f.one, f.browser, "POST", "/api/v1/auth/webauthn/login/verify", submitted.Assertion, nil, "", false), 401)
	result := sqlRequest(t, f.two, f.browser, "POST", stepUpVerifyPath, body, a.cookie, a.sid, false)
	var grant stepUpVerifyResponse
	if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &grant) != nil || grant.Token == "" {
		t.Fatal("native assertion failed", result.Code)
	}
	a.grant = grant.Token
	t22aDenied(t, sqlRequest(t, f.one, f.browser, "POST", stepUpVerifyPath, body, a.cookie, a.sid, false))
	one, two := a.prepare(t, f.one, f.browser, "PATCH", a.keyPath, `{"name":"UV office"}`), a.prepare(t, f.two, f.browser, "PATCH", a.keyPath, `{"name":"UV home"}`)
	results := make(chan *httptest.ResponseRecorder, 2)
	go func() { results <- t22aServe(f.one, one) }()
	go func() { results <- t22aServe(f.two, two) }()
	winners := 0
	for range 2 {
		r := <-results
		if r.Code == 200 {
			winners++
		} else {
			t22aDenied(t, r)
		}
	}
	if winners != 1 {
		t.Fatal("UV grant was not single-use", winners)
	}
	var counter int64
	var version int64
	if err := f.pool.QueryRow(f.ctx, `SELECT c.sign_count,u.auth_version FROM webauthn_credentials c JOIN users u ON u.id=c.user_id WHERE c.id=$1`, a.key.id).Scan(&counter, &version); err != nil || counter != 2 || version != a.user.AuthVersion {
		t.Fatal("UV counter or cosmetic mutation version mismatch", err)
	}
}
