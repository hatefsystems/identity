//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/recovery"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/webauthn"
)

const (
	t27aRecoveryStart = "/api/v1/auth/recovery/start"
	t27aOptions       = "/api/v1/auth/enrollment/webauthn/register/generate-options"
	t27aFinish        = "/api/v1/auth/enrollment/webauthn/register/verify"
)

// Only the existing WebAuthn deciding transaction uses this opener. Begin is
// reached after the Redis claim, one-use challenge take and real UV verification,
// but before any SQL policy/account locks, so a competing writer can still win.
type t27aEnrollmentDecision struct {
	webauthn.Transacter
	afterUV func()
	begins  int
}

func (d *t27aEnrollmentDecision) Begin(ctx context.Context) (pgx.Tx, error) {
	d.begins++
	if d.afterUV != nil {
		d.afterUV()
	}
	return d.Transacter.Begin(ctx)
}

func (f *t23aFixture) enrollmentFault(t *testing.T, committed bool) (*pgxpool.Pool, *t22aCommitFault) {
	t.Helper()
	// Use the existing wire fault, on a separate connection from the saved-code
	// decision, session admission and the independent post-request observations.
	fault := &t22aCommitFault{statement: "-- name: EnqueueSecurityChange "}
	cfg := f.pool.Config()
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
	return p, fault
}

type t27aEnrollment struct {
	*t23aFixture
	api            *Server
	events         *phoneAuditRecorder
	cookie         *http.Cookie
	current        session.Session
	contact        db.CurrentRecoveryContactRow
	handle, basis  [sha256.Size]byte
	deadline       time.Time
	transactionKey string
	challengeKey   string
	existing       *db.WebauthnCredential
	key            *signupAuthenticator
	attestation    string
}

func (e *t27aEnrollment) post(t *testing.T, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := loginHTTPRequest(t, e.browser, path, body)
	if e.cookie != nil {
		req.AddCookie(e.cookie)
	}
	return t22aServe(e.api, req.WithContext(e.ctx))
}

func (f *t23aFixture) beginEnrollment(t *testing.T, a t22aActor, tx webauthn.Transacter, uv bool) *t27aEnrollment {
	t.Helper()
	q := db.New(f.pool)
	codes, err := recovery.New(recovery.Config{Count: 1}, q, recovery.WithTransacter(f.pool), recovery.WithRateLimiter(f.server.deps.WebAuthnLimiter))
	if err != nil {
		t.Fatal(err)
	}
	transactions, err := recovery.NewRedisTransactionStore(f.sessionClient)
	if err != nil {
		t.Fatal(err)
	}
	bind := contactproof.BindRecoveryEmail(f.cipher)
	flow, err := recovery.NewFlowService(codes, q, transactions, 0, bind)
	if err != nil {
		t.Fatal(err)
	}
	challenges, err := webauthn.NewRedisChallengeStore(f.client)
	if err != nil {
		t.Fatal(err)
	}
	wa, err := webauthn.New(webauthn.Config{
		RPID: "identity.example", RPDisplayName: "Identity", RPOrigins: []string{f.browser.origin},
		ChallengeTTL: time.Minute, MockChallengeKey: bytes.Repeat([]byte{9}, 32), AccountState: f.accounts,
	}, q, q, challenges, webauthn.WithTransacter(tx))
	if err != nil {
		t.Fatal(err)
	}
	wa.SetAccountPolicy(accountpolicy.Policy{PasswordLoginEnabled: true, Usernames: f.names, ContactCipher: f.cipher})
	e := &t27aEnrollment{t23aFixture: f, events: new(phoneAuditRecorder)}
	// Test-only composition of existing handlers. Neither the SQL maintenance
	// replicas nor the restricted Redis runtime exposes these mutation routes.
	deps := f.server.deps
	deps.Recovery, deps.RecoveryFlow, deps.WebAuthn, deps.AuditRecorder = codes, flow, wa, e.events
	e.api = New(f.server.cfg, f.server.logger, deps)
	e.contact, err = q.CurrentRecoveryContact(f.ctx, db.CurrentRecoveryContactParams{UserID: a.user.ID, Channel: "email"})
	if err != nil {
		t.Fatal(err)
	}
	binding, err := bind(f.ctx, q, a.user)
	if err != nil || binding == "" {
		t.Fatal("missing eligible recovery association", err)
	}
	e.basis = sha256.Sum256([]byte(binding))
	batch, err := codes.Generate(f.ctx, a.user.ID, a.user.AuthVersion, "203.0.113.8")
	if err != nil || len(batch.Codes) != 1 {
		t.Fatal("generate saved code", err)
	}
	r := e.post(t, t27aRecoveryStart, loginHTTPBody(t, map[string]string{"email": *a.user.Email}))
	var start recoveryStartResponse
	if r.Code != 202 || json.Unmarshal(r.Body.Bytes(), &start) != nil || start.TransactionID == "" {
		t.Fatal("recovery admission", r.Code)
	}
	requireLoginNoCookie(t, r)
	digest := sha256.Sum256([]byte(start.TransactionID))
	e.transactionKey = "recovery:transaction:v2:" + base64.RawURLEncoding.EncodeToString(digest[:])
	t.Cleanup(func() { _ = f.sessionClient.Del(f.ctx, e.transactionKey).Err() })
	var reserved bool
	err = f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT FROM contact_recovery_fences WHERE digest=$1 AND association_id=$2
		AND purpose='saved_code' AND binding=$3 AND deadline>clock_timestamp())`, digest[:], e.contact.AssociationID, e.basis[:]).Scan(&reserved)
	if err != nil || !reserved {
		t.Fatal("missing saved-code reservation", err)
	}
	body := loginHTTPBody(t, map[string]string{"transaction_id": start.TransactionID, "code": batch.Codes[0]})
	r = e.post(t, recoveryVerifyPath, body)
	var result recoveryVerifyResponse
	if r.Code != 200 || len(r.Result().Cookies()) != 1 || json.Unmarshal(r.Body.Bytes(), &result) != nil || result.Next != "enroll_factor" ||
		r.Header().Get(portalSessionHeader) != "" || r.Header().Get("X-Portal-Subject") != "" {
		t.Fatal("restricted handoff", r.Code)
	}
	requireLoginHTTPDenial(t, e.post(t, recoveryVerifyPath, body), 401)
	e.cookie = r.Result().Cookies()[0]
	req := httptest.NewRequestWithContext(f.ctx, "GET", recoveryStatusPath, nil)
	req.AddCookie(e.cookie)
	e.current, err = f.manager.Resolve(req)
	s := e.current
	if err != nil || s.Kind != session.KindRecoveryEnrollment || s.Evidence.Earned.Profile != session.ProfileRepair || s.EnrollmentClaimed ||
		s.UserID != a.user.ID.String() || !s.AuthVersionSet || s.AuthVersion != a.user.AuthVersion || s.ID == e.cookie.Value {
		t.Fatal("expected issued version-bound restricted SID", err)
	}
	requireLoginHTTPDenial(t, t22aServe(e.api, req), 401)
	e.handle = sha256.Sum256([]byte(s.ID))
	err = f.pool.QueryRow(f.ctx, `SELECT deadline FROM contact_recovery_fences WHERE digest=$1 AND association_id=$2
		AND purpose='restricted_enrollment' AND binding=$3 AND deadline>clock_timestamp()`, e.handle[:], e.contact.AssociationID, e.basis[:]).Scan(&e.deadline)
	if err != nil || s.AbsoluteExpiry.After(e.deadline) || s.IdleExpiry.After(e.deadline) ||
		result.ExpiresIn <= 0 || result.ExpiresIn > e.cookie.MaxAge || s.CreatedAt.Add(time.Duration(e.cookie.MaxAge)*time.Second).After(e.deadline) ||
		!e.cookie.HttpOnly || !e.cookie.Secure || e.cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("missing or overlong SID fence", err)
	}
	r = e.post(t, t27aOptions, `{}`)
	var options protocol.CredentialCreation
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &options) != nil || options.Response.AuthenticatorSelection.UserVerification != protocol.VerificationRequired {
		t.Fatal("restricted UV admission", r.Code)
	}
	requireLoginNoCookie(t, r)
	e.key = newSignupAuthenticator(t, &options)
	e.attestation = string(e.key.credential(t, &options, uv))
	challenge := sha256.Sum256([]byte(base64.RawURLEncoding.EncodeToString(options.Response.Challenge)))
	e.challengeKey = "webauthn:challenge:v1:" + hex.EncodeToString(challenge[:])
	fields, err := f.client.HGetAll(f.ctx, e.challengeKey).Result()
	if err != nil || fields["session"] != s.ID || fields["user"] != s.UserID || fields["flow"] != webauthn.FlowRecoveryRegistration.String() {
		t.Fatal("pending challenge not bound to issued SID", err)
	}
	return e
}

// Check the actual decision, independently of the response. Even when the
// enrollment transaction rolls back, the saved code, original SQL claim and
// Redis transaction must stay spent, and the verification budget charged.
func (e *t27aEnrollment) checkDecision(t *testing.T, a t22aActor, committed bool, sqlSessions int) {
	t.Helper()
	u := e.stateVersion(t, a, committed)
	if !committed && !reflect.DeepEqual(u, a.user) {
		t.Fatal("denied enrollment changed account state")
	}
	if committed && (!bytes.Equal(u.WebauthnUserHandle, e.key.handle) || u.AuthEpoch <= a.user.AuthEpoch || u.LifecycleRevision != a.user.LifecycleRevision) {
		t.Fatal("wrong enrolled handle, epoch or lifecycle revision")
	}
	rows, err := db.New(e.pool).ListWebauthnCredentialsByUser(e.ctx, u.ID)
	if err != nil || len(rows) != boolCount(a.key != nil)+boolCount(committed) {
		t.Fatal("credential inventory", len(rows), err)
	}
	for _, row := range rows {
		key := a.key
		if committed {
			key = e.key
		}
		if !bytes.Equal(row.ID, key.id) || !bytes.Equal(row.PublicKey, key.cose) || !row.UserPresent || !row.UserVerified {
			t.Fatal("wrong credential persisted")
		}
		if e.existing != nil && !reflect.DeepEqual(row, *e.existing) {
			t.Fatal("enrollment modified the existing maintenance credential")
		}
	}
	var fences, original, codes, sessions, intents, matching int
	err = e.pool.QueryRow(e.ctx, `SELECT count(*),count(*) FILTER (WHERE f.digest=$2 AND f.association_id=$3
		AND f.purpose='restricted_enrollment' AND f.binding=$4 AND f.deadline=$5),
		(SELECT count(*) FROM recovery_codes WHERE user_id=$1),
		(SELECT count(*) FROM session_auth.browser_session WHERE account=$1)
		FROM contact_recovery_fences f JOIN contact_associations a USING(association_id) WHERE a.user_id=$1`,
		u.ID, e.handle[:], e.contact.AssociationID, e.basis[:], e.deadline).Scan(&fences, &original, &codes, &sessions)
	if err != nil || fences != boolCount(!committed) || original != fences || codes != 0 || sessions != sqlSessions {
		t.Fatal("fences, unchanged, saved codes, SQL sessions", fences, original, codes, sessions, err)
	}
	err = e.pool.QueryRow(e.ctx, `SELECT count(*), count(*) FILTER (WHERE payload::jsonb->>'actor_id'=$1
		AND (payload::jsonb->>'payload')::jsonb=jsonb_build_object('operation','added','revision',$2::bigint::text))
		FROM event_outbox WHERE security_change AND payload::jsonb->>'subject_id'=$1
		AND payload::jsonb->>'event_type'='security.change.passkey'`, u.ID.String(), u.AuthVersion).Scan(&intents, &matching)
	if err != nil || intents != boolCount(committed) || matching != intents {
		t.Fatal("passkey audit intents", intents, matching, err)
	}
	if n, err := e.sessionClient.Exists(e.ctx, e.transactionKey).Result(); err != nil || n != 0 {
		t.Fatal("recovery transaction restored", err)
	}
	if n, err := e.client.ZCard(e.ctx, "rate:recovery:verify:account:"+u.ID.String()).Result(); err != nil || n != 1 {
		t.Fatal("wrong independent recovery admission count", n, err)
	}
}

// Legitimate maintenance UV advances the existing credential's counter. Take
// the exact comparison snapshot after that assertion, before enrollment writes.
func (e *t27aEnrollment) rememberCredential(t *testing.T, a t22aActor, counter int64) {
	t.Helper()
	row, err := db.New(e.pool).GetWebauthnCredential(e.ctx, a.key.id)
	if err != nil || row.SignCount != counter || row.UserID != a.user.ID {
		t.Fatal("maintenance credential counter", err)
	}
	e.existing = &row
}

func (e *t27aEnrollment) checkAdmission(t *testing.T, pending, claimed, revoked bool) {
	t.Helper()
	if e.events.count(audit.EventRecoveryCodeConsumed) != 1 {
		t.Fatal("saved-code consumption was not recorded exactly once")
	}
	if n, err := e.client.Exists(e.ctx, e.challengeKey).Result(); err != nil || n != int64(boolCount(pending)) {
		t.Fatal("unexpected challenge state", n, err)
	}
	live, err := e.manager.List(e.ctx, e.current.UserID)
	if err != nil || len(live) != boolCount(!revoked) {
		t.Fatal("unexpected Redis session inventory", len(live), err)
	}
	for _, s := range live {
		if s.Kind != session.KindRecoveryEnrollment || s.ID != e.current.ID || s.Evidence != e.current.Evidence ||
			s.AuthVersion != e.current.AuthVersion || s.EnrollmentClaimed != claimed || !s.AbsoluteExpiry.Equal(e.current.AbsoluteExpiry) {
			t.Fatal("restricted session promoted, replaced, extended or claim lost")
		}
	}
}

func (e *t27aEnrollment) changeEmail(t *testing.T, a *t22aActor, replace bool) {
	t.Helper()
	before, err := db.New(e.pool).GetCurrentPrimaryContacts(e.ctx, a.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	destination, operation, suppression := *a.user.Email, "reverified", ""
	if replace {
		destination, operation, suppression = uuid.NewString()+"@fixture.invalid", "replaced", "no_admitted_route"
	}
	e.earnUV(t, a, 1)
	handle, body := t27ContentionStart(t, e.t22aFixture, *a, "email", destination, "")
	a.grant = ""
	r := t22aServe(e.two, e.maintenanceRequest(t, e.two, *a, "POST", "/api/v1/users/me/email/verify", body, ""))
	if r.Code != 200 || r.Header().Get(session.HeaderAuthInvalidated) != "true" {
		t.Fatal("email maintenance decision", r.Code)
	}
	t27ContentionOwnership(t, e.t22aFixture, *a, handle, "spent", false)
	a.user = e.checkT27Decision(t, *a, before, "email", operation, suppression)
	e.rememberCredential(t, *a, 1)
	current, err := db.New(e.pool).CurrentRecoveryContact(e.ctx, db.CurrentRecoveryContactParams{UserID: a.user.ID, Channel: "email"})
	if err != nil || current.Email == nil || *current.Email != destination || (current.AssociationID != e.contact.AssociationID) != replace ||
		bytes.Equal(current.VerificationSha256, e.contact.VerificationSha256) == replace || current.DecisionTime.Time.Before(current.RecoveryEligibleAt.Time) != replace {
		t.Fatal("wrong email generation or cooldown", err)
	}
}

func (e *t27aEnrollment) changePhone(t *testing.T, a *t22aActor, readd bool) {
	t.Helper()
	q := db.New(e.pool)
	before, err := q.GetCurrentPrimaryContacts(e.ctx, a.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.earnUV(t, a, 1)
	// Only mobile removal is supported. Never simulate email removal by
	// clearing its slot or weakening the T41C refusal.
	r := t22aServe(e.one, e.maintenanceRequest(t, e.one, *a, "DELETE", "/api/v1/users/me/email", "", ""))
	if r.Code != 409 || errorBody(t, r) != "email_removal_unavailable" {
		t.Fatal("present-email removal gate", r.Code)
	}
	r = t22aServe(e.two, e.maintenanceRequest(t, e.two, *a, "DELETE", "/api/v1/users/me/phone", "", ""))
	if r.Code != 204 {
		t.Fatal("mobile removal", r.Code)
	}
	a.user = e.checkT27Decision(t, *a, before, "phone", "removed", "no_admitted_route")
	if !readd {
		e.rememberCredential(t, *a, 1)
		return
	}
	r = t23aLogin(t, e.t23aFixture, e.one, a.realLoginAccount, a.secret)
	if r.Code != 204 || len(r.Result().Cookies()) != 1 {
		t.Fatal("fresh maintenance login", r.Code)
	}
	a.cookie, a.sid = r.Result().Cookies()[0], r.Header().Get(portalSessionHeader)
	e.earnUV(t, a, 2)
	handle, body := t27ContentionStart(t, e.t22aFixture, *a, "phone", a.phone, "")
	a.grant = ""
	r = t22aServe(e.two, e.maintenanceRequest(t, e.two, *a, "POST", "/api/v1/users/me/phone/verify", body, ""))
	if r.Code != 200 {
		t.Fatal("mobile re-addition", r.Code)
	}
	t27ContentionOwnership(t, e.t22aFixture, *a, handle, "spent", false)
	a.user = e.stateVersion(t, *a, true)
	e.rememberCredential(t, *a, 2)
	phone, err := q.CurrentRecoveryContact(e.ctx, db.CurrentRecoveryContactParams{UserID: a.user.ID, Channel: "phone"})
	if err != nil || phone.InitialRegistration || bytes.Equal(phone.EvidenceEncrypted, before.PhoneEvidence) ||
		!phone.DecisionTime.Time.Before(phone.RecoveryEligibleAt.Time) || a.user.PhoneBlindIndex == nil || *a.user.PhoneBlindIndex != (phoneFakeIndexer{}).Compute(a.phone) {
		t.Fatal("same-number re-add did not create a new cooling generation", err)
	}
}

func (e *t27aEnrollment) rejectStagedEnrollment(t *testing.T) {
	t.Helper()
	// Fail the mandatory audit write before COMMIT. The nontransactional
	// sequence witnesses the staged credential, version and consumed fence.
	_, err := e.pool.Exec(e.ctx, `CREATE SEQUENCE t27a_staged;
		CREATE FUNCTION t27a_reject() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
		BEGIN
			IF EXISTS(SELECT FROM users u JOIN webauthn_credentials c ON c.user_id=u.id
				WHERE u.id=(NEW.payload::jsonb->>'subject_id')::uuid AND c.user_verified AND c.user_present
				AND u.auth_version=((NEW.payload::jsonb->>'payload')::jsonb->>'revision')::bigint
				AND NOT EXISTS(SELECT FROM contact_recovery_fences JOIN contact_associations USING(association_id) WHERE user_id=u.id))
			THEN PERFORM nextval('t27a_staged'); END IF;
			RAISE EXCEPTION 'fixture enrollment rejection' USING ERRCODE='23514';
		END $$;
		CREATE TRIGGER t27a_reject AFTER INSERT ON event_outbox
		FOR EACH ROW WHEN (NEW.security_change AND NEW.payload::jsonb->>'event_type'='security.change.passkey')
		EXECUTE FUNCTION t27a_reject()`)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := e.pool.Exec(e.ctx, "DROP TRIGGER t27a_reject ON event_outbox"); err != nil {
			t.Error(err)
		}
	})
}

func t27aEnrollmentDenied(t *testing.T, r *httptest.ResponseRecorder, status int, problem string) {
	t.Helper()
	requireLoginHTTPDenial(t, r, status)
	if r.Header().Get(session.HeaderAuthInvalidated) != "" || problem != "" && errorBody(t, r) != problem ||
		problem == "" && (r.Body.Len() != 0 || r.Header().Get("WWW-Authenticate") != "Cookie") {
		t.Fatal("incorrect restricted enrollment denial", r.Code)
	}
}

func TestT27ARestrictedEnrollmentIntegration(t *testing.T) {
	f := newT23AFixture(t)
	q := db.New(f.pool)
	for _, tc := range []struct {
		name    string
		status  int
		problem string
	}{
		{"control", 200, ""},
		{"email_replacement", 401, ""},
		{"replacement_after_uv", 401, "session_required"},
		{"phone_removal", 401, ""},
		{"phone_readded", 401, ""},
		{"email_generation", 403, "insufficient_user_authentication"},
		{"auth_version", 401, "session_required"},
		{"repair_barrier", 401, ""},
		{"session_revoked", 401, ""},
		{"expired_fence", 403, "insufficient_user_authentication"},
		{"no_uv", 400, "verification_failed"},
		{"rollback", 503, "temporarily_unavailable"},
		{"lost_before_commit", 503, "outcome_unknown"},
		{"lost_after_commit", 503, "outcome_unknown"},
		// Last: publish a different policy in this disposable database only.
		{"policy_revision", 403, "insufficient_user_authentication"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a t22aActor
			switch tc.name {
			case "email_replacement", "replacement_after_uv", "auth_version", "phone_removal", "phone_readded":
				a = f.withoutMFA(t, "dual")
				a.user = f.stateVersion(t, a, false)
			default:
				a.realLoginAccount = f.account(t, "password_only", false)
			}
			sqlSessions := boolCount(a.sid != "")
			decision := &t27aEnrollmentDecision{Transacter: f.pool}
			var fault *t22aCommitFault
			if tc.problem == "outcome_unknown" {
				decision.Transacter, fault = f.enrollmentFault(t, tc.name == "lost_after_commit")
			}
			e := f.beginEnrollment(t, a, decision, tc.name != "no_uv")
			e.checkDecision(t, a, false, sqlSessions)
			e.checkAdmission(t, true, false, false)
			var repair t23aGrant
			switch tc.name {
			case "control":
				for _, closed := range []*Server{f.one, NewRedis(e.api.cfg, e.api.logger, e.api.deps)} {
					for _, path := range []string{t27aRecoveryStart, recoveryVerifyPath, t27aOptions, t27aFinish} {
						requireLoginHTTPDenial(t, t22aServe(closed, loginHTTPRequest(t, f.browser, path, `{}`)), 404)
					}
				}
			case "email_replacement":
				e.changeEmail(t, &a, true)
			case "replacement_after_uv", "auth_version":
				// Same-email reverification changes only the version, not the
				// original association, evidence generation or cooldown.
				decision.afterUV = func() { e.changeEmail(t, &a, tc.name == "replacement_after_uv") }
			case "phone_removal", "phone_readded":
				e.changePhone(t, &a, tc.name == "phone_readded")
				sqlSessions += boolCount(tc.name == "phone_readded")
			case "email_generation":
				// The maintenance API preserves an identical verified value. Use
				// owned history to isolate a different *eligible* generation at
				// the same address and version, without changing the old fence.
				f.maintenanceHistory(t, a, "email", 25*time.Hour)
				current, err := q.CurrentRecoveryContact(f.ctx, db.CurrentRecoveryContactParams{UserID: a.user.ID, Channel: "email"})
				if err != nil || current.AssociationID == e.contact.AssociationID || bytes.Equal(current.VerificationSha256, e.contact.VerificationSha256) ||
					current.Email == nil || *current.Email != *a.user.Email || current.CurrentVersion != e.current.AuthVersion {
					t.Fatal("expected independent email generation change", err)
				}
			case "repair_barrier":
				repair = f.grant(t, a.realLoginAccount)
				f.applyRepair(t, repair)
				a.user = f.stateVersion(t, a, true)
			case "session_revoked":
				if ok, err := f.manager.RevokeByID(f.ctx, e.current.UserID, e.current.ID); err != nil || !ok {
					t.Fatal("restricted SID not revoked", err)
				}
			case "expired_fence":
				if err := f.pool.QueryRow(f.ctx, `UPDATE contact_recovery_fences SET deadline=clock_timestamp()
					WHERE digest=$1 RETURNING deadline`, e.handle[:]).Scan(&e.deadline); err != nil {
					t.Fatal(err)
				}
			case "rollback":
				e.rejectStagedEnrollment(t)
			case "policy_revision":
				tag, err := f.pool.Exec(f.ctx, `UPDATE session_auth.policy SET revision=revision+1,rules_hash=sha256('fixture changed policy') WHERE revision=$1`, e.contact.PolicyRevision)
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatal("policy publication", err)
				}
			}
			if tc.name == "email_generation" || tc.name == "policy_revision" {
				binding, err := contactproof.BindRecoveryEmail(f.cipher)(f.ctx, q, a.user)
				if err != nil || binding == "" || sha256.Sum256([]byte(binding)) == e.basis {
					t.Fatal("new eligible binding did not supersede the original", err)
				}
			}
			if tc.status == 403 {
				t27aEnrollmentDenied(t, e.post(t, t27aOptions, `{}`), tc.status, tc.problem)
			}
			r := e.post(t, t27aFinish, e.attestation)
			success := tc.name == "control"
			if success {
				var result map[string]string
				cookies := r.Result().Cookies()
				if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &result) != nil || len(result) != 1 || result["next"] != "login" ||
					r.Header().Get(session.HeaderAuthInvalidated) != "true" || r.Header().Get(portalSessionHeader) != "" ||
					len(cookies) != 1 || cookies[0].Name != e.cookie.Name || cookies[0].Value != "" || cookies[0].MaxAge >= 0 {
					t.Fatal("expected login return and restricted cookie removal only", r.Code)
				}
			} else {
				t27aEnrollmentDenied(t, r, tc.status, tc.problem)
			}
			if tc.name == "rollback" {
				var staged bool
				if err := f.pool.QueryRow(f.ctx, "SELECT is_called AND last_value=1 FROM t27a_staged").Scan(&staged); err != nil || !staged {
					t.Fatal("did not reject the fully staged enrollment exactly once", err)
				}
			}
			if fault != nil && (fault.armed.Load() || fault.attempts.Load() != 1) {
				t.Fatal("lost acknowledgement did not hit exactly one deciding COMMIT")
			}
			guardDenied := tc.status == 401 && tc.problem == ""
			committed := success || tc.name == "lost_after_commit"
			deciding := !guardDenied && tc.name != "no_uv"
			check := func() {
				t.Helper()
				if decision.begins != boolCount(deciding) || e.events.count(audit.EventWebAuthnCredentialRegistered) != boolCount(success) {
					t.Fatal("unexpected decision count or handler success audit", decision.begins)
				}
				e.checkDecision(t, a, committed, sqlSessions)
				e.checkAdmission(t, guardDenied, deciding, success || tc.name == "session_revoked")
			}
			check()
			// A stale or revoked SID fails at the guard. A still-current SID
			// cannot re-spend its independent claim, even on SQL rollback.
			replay := e.post(t, t27aFinish, e.attestation)
			switch {
			case committed || tc.status == 401:
				t27aEnrollmentDenied(t, replay, 401, "")
			case tc.name == "no_uv":
				t27aEnrollmentDenied(t, replay, 400, "challenge_invalid")
			default:
				t27aEnrollmentDenied(t, replay, 409, "enrollment_already_used")
			}
			check()
			if tc.name == "repair_barrier" {
				f.assertBarrier(t, repair, true, true, "")
			}
			if committed {
				current, err := q.CurrentRecoveryContact(f.ctx, db.CurrentRecoveryContactParams{UserID: a.user.ID, Channel: "email"})
				if err != nil || current.AssociationID != e.contact.AssociationID || !bytes.Equal(current.EvidenceEncrypted, e.contact.EvidenceEncrypted) ||
					!current.RecoveryEligibleAt.Time.Equal(e.contact.RecoveryEligibleAt.Time) || current.DecisionTime.Time.Before(current.RecoveryEligibleAt.Time) {
					t.Fatal("credential commit changed eligible email", err)
				}
			}
		})
	}
}
