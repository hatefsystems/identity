//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
)

func (f *t22aFixture) withoutMFA(t *testing.T, credential string) t22aActor {
	t.Helper()
	a := f.account(t, credential, false)
	var key *signupAuthenticator
	if credential != "password_only" {
		key = (&realPasswordFixture{realLoginFixture: f.realLoginFixture}).authenticator(t, a)
	}
	var r *httptest.ResponseRecorder
	if credential == "passkey_only" {
		keys := &realPasswordFixture{realLoginFixture: f.realLoginFixture}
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
	if r.Code != 204 || len(r.Result().Cookies()) != 1 {
		t.Fatal("expected non-MFA SQL login", r.Code)
	}
	return t22aActor{realLoginAccount: a, cookie: r.Result().Cookies()[0], sid: r.Header().Get(portalSessionHeader), key: key}
}

func (f *t22aFixture) earnUV(t *testing.T, a *t22aActor, count uint32, purpose ...string) {
	t.Helper()
	fields := map[string]string{}
	if len(purpose) == 1 {
		fields["purpose"] = purpose[0]
	}
	r := sqlRequest(t, f.one, f.browser, "POST", "/api/v1/auth/stepup/challenge", []byte(loginHTTPBody(t, fields)), a.cookie, a.sid, false)
	var challenge stepUpChallengeResponse
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &challenge) != nil || challenge.WebAuthn == nil {
		t.Fatal("UV options", r.Code)
	}
	verification := map[string]any{"method": stepup.MethodWebAuthn, "assertion": json.RawMessage(a.key.assertionWithCount(t, challenge.WebAuthn, count))}
	if len(purpose) == 1 {
		// A generic verification cannot redeem a password-scoped native challenge.
		wrong, err := json.Marshal(verification)
		if err != nil {
			t.Fatal(err)
		}
		requireLoginHTTPDenial(t, sqlRequest(t, f.two, f.browser, "POST", stepUpVerifyPath, wrong, a.cookie, a.sid, false), 401)
		verification["purpose"] = purpose[0]
	}
	body, err := json.Marshal(verification)
	if err != nil {
		t.Fatal(err)
	}
	r = sqlRequest(t, f.two, f.browser, "POST", stepUpVerifyPath, body, a.cookie, a.sid, false)
	var grant stepUpVerifyResponse
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &grant) != nil || grant.Token == "" {
		t.Fatal("UV authority", r.Code)
	}
	a.grant = grant.Token
}

func (f *t22aFixture) earnProof(t *testing.T, a t22aActor, path, target string) string {
	return f.earnChannelProof(t, a, path, target, "email")
}

func (f *t22aFixture) earnChannelProof(t *testing.T, a t22aActor, path, target, channel string) string {
	t.Helper()
	fields := map[string]string{"password": a.secret, "channel": channel}
	if target != "" {
		fields["target"] = target
	}
	r := sqlRequest(t, f.one, f.browser, "POST", path+"/challenge", []byte(loginHTTPBody(t, fields)), a.cookie, a.sid, false)
	var challenge struct {
		Challenge string    `json:"challenge"`
		Expires   time.Time `json:"expires_at"`
	}
	if r.Code != 202 || json.Unmarshal(r.Body.Bytes(), &challenge) != nil || challenge.Challenge == "" {
		t.Fatal("SQL action proof challenge", path, r.Code)
	}
	body := loginHTTPBody(t, map[string]string{"challenge": challenge.Challenge, "code": f.delivery.last()})
	r = sqlRequest(t, f.two, f.browser, "POST", path+"/verify", []byte(body), a.cookie, a.sid, false)
	var proof struct {
		Proof   string    `json:"action_proof"`
		Expires time.Time `json:"expires_at"`
	}
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &proof) != nil || proof.Proof == "" || !proof.Expires.Equal(challenge.Expires) {
		t.Fatal("SQL action proof verification", path, r.Code)
	}
	return proof.Proof
}

func (f *t22aFixture) maintenanceRequest(t *testing.T, s *Server, a t22aActor, method, path, body, proof string) *http.Request {
	t.Helper()
	r := a.prepare(t, s, f.browser, method, path, body)
	if a.grant == "" || proof != "" {
		r.Header.Del(stepup.HeaderStepUpAuth)
	}
	if proof != "" {
		r.Header.Set("X-Action-Proof", proof)
	}
	return r
}

func (f *t22aFixture) stateVersion(t *testing.T, a t22aActor, changed bool) db.User {
	t.Helper()
	u, err := db.New(f.pool).GetUserByID(f.ctx, a.user.ID)
	want := a.user.AuthVersion
	if changed {
		want++
	}
	if err != nil || u.AuthVersion != want {
		t.Fatal("unexpected deciding version", err, u.AuthVersion, want)
	}
	return u
}

func TestT22AUVPasswordActionsIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for _, tc := range []struct{ name, credential, operation string }{
		{"add", "passkey_only", "add"}, {"change", "dual", "change"}, {"remove", "dual", "remove"},
		{"equal", "dual", "change"}, {"absent", "passkey_only", "remove"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := f.withoutMFA(t, tc.credential)
			f.earnUV(t, &a, 2, stepup.PasswordPurpose(tc.operation))
			const spends = `SELECT count(*) FROM session_auth.proof_use e JOIN session_auth.proof_use s USING(key,jti_hash)
				WHERE e.realm='session_auth/stepup/webauthn/earned/v1' AND s.realm='session_auth/stepup/spend/v1'
				AND s.valid_through=e.valid_through AND s.accepted>=e.accepted AND s.accepted<s.valid_through`
			var before, after int
			if err := f.pool.QueryRow(f.ctx, spends).Scan(&before); err != nil {
				t.Fatal("read UV spend inventory", err)
			}
			secret := uuid.NewString()
			if tc.name == "equal" {
				secret = a.secret
			}
			method, body := "PUT", passwordMutationBody(t, tc.operation, secret)
			want := &secret
			if tc.operation == "remove" {
				method, body, want = "DELETE", "", nil
			}
			changed := tc.name != "equal" && tc.name != "absent"
			wrongMethod, wrongBody := "DELETE", ""
			if method == "DELETE" {
				wrongOperation := "change"
				if tc.name == "absent" {
					wrongOperation = "add"
				}
				wrongMethod, wrongBody = "PUT", passwordMutationBody(t, wrongOperation, secret)
			}
			maintenanceDenied(t, t22aServe(f.one, f.maintenanceRequest(t, f.one, a, wrongMethod, passwordPath, wrongBody, "")))
			r := t22aServe(f.two, f.maintenanceRequest(t, f.two, a, method, passwordPath, body, ""))
			if r.Code != 204 || (r.Header().Get(session.HeaderAuthInvalidated) == "true") != changed {
				t.Fatal("native UV password mutation", r.Code)
			}
			u := f.stateVersion(t, a, changed)
			(&realPasswordFixture{realLoginFixture: f.realLoginFixture}).assertState(t, a.realLoginAccount, u.AuthVersion, want)
			if err := f.pool.QueryRow(f.ctx, spends).Scan(&after); err != nil || after != before+1 {
				t.Fatal("native UV mutation did not spend its earned grant", err)
			}
			var intents int
			wantIntents := 0
			if changed {
				wantIntents = 1
			}
			if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM event_outbox WHERE security_change
				AND payload::jsonb->>'event_type'='security.change.password' AND payload::jsonb->>'subject_id'=$1::uuid::text
				AND payload::jsonb->>'actor_id'=$1::uuid::text AND (payload::jsonb->>'payload')::jsonb->>'revision'=$2::bigint::text`, u.ID, u.AuthVersion).Scan(&intents); err != nil || intents != wantIntents {
				t.Fatal("native UV password intent mismatch", intents, err)
			}
			if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM public.security_notices n
				JOIN public.event_outbox o ON o.id=n.source_event_id
				WHERE n.account_id=$1 AND n.kind LIKE 'password_%' AND n.state='suppressed'
				AND n.reason='no_admitted_route' AND o.security_change`, u.ID).Scan(&intents); err != nil || intents != wantIntents {
				t.Fatal("paired dormant password notice mismatch", intents, err)
			}
			if !changed {
				maintenanceDenied(t, t22aServe(f.one, f.maintenanceRequest(t, f.one, a, method, passwordPath, body, "")))
			}
		})
	}
}

func TestT22AMaintenanceConsumersIntegration(t *testing.T) {
	f := newT22AFixture(t, 2*time.Minute)
	t.Run("password proof HTTP spend", func(t *testing.T) {
		a := f.withoutMFA(t, "password_only")
		proof := f.earnProof(t, a, passwordChangeProofPath, "")
		body := passwordMutationBody(t, "change", uuid.NewString())
		r := t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "PUT", passwordPath, body, proof))
		if r.Code != 204 {
			t.Fatal("password proof mutation", r.Code)
		}
		f.stateVersion(t, a, true)
	})
	for _, first := range []bool{true, false} {
		name := "additional passkey"
		if first {
			name = "first passkey proof"
		}
		t.Run(name, func(t *testing.T) {
			credential := "dual"
			if first {
				credential = "password_only"
			}
			a := f.withoutMFA(t, credential)
			var proof string
			if first {
				proof = f.earnProof(t, a, firstPasskeyProofPath, "")
				maintenanceDenied(t, t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "POST", "/api/v1/auth/mfa/generate", "", proof)))
			} else {
				f.earnUV(t, &a, 1)
			}
			path := "/api/v1/auth/webauthn/register/generate-options"
			r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", path, `{"name":"New key"}`, proof))
			var options protocol.CredentialCreation
			if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &options) != nil {
				t.Fatal("passkey start", r.Code)
			}
			f.stateVersion(t, a, false)
			// An already-spent grant cannot start a second ceremony.
			repeated := t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "POST", path, `{"name":"Other key"}`, proof))
			if repeated.Code == 200 {
				t.Fatal("spent enrollment authority replayed")
			}
			newKey := newSignupAuthenticator(t, &options)
			a.grant = ""
			f.completeRace(t, a, "/api/v1/auth/webauthn/register/verify", string(newKey.credential(t, &options, true)), 201)
			f.stateVersion(t, a, true)
			want := int64(2)
			if first {
				want = 1
			}
			if n, err := db.New(f.pool).CountWebauthnCredentialsByUser(f.ctx, a.user.ID); err != nil || n != want {
				t.Fatal("credential count", n, err)
			}
		})
	}
	for _, scoped := range []bool{true, false} {
		name := "MFA UV enrollment"
		if scoped {
			name = "MFA proof enrollment"
		}
		t.Run(name, func(t *testing.T) {
			credential := "dual"
			if scoped {
				credential = "password_only"
			}
			a := f.withoutMFA(t, credential)
			var proof string
			if scoped {
				proof = f.earnProof(t, a, mfaEnrollmentProofPath, "")
			} else {
				f.earnUV(t, &a, 1)
			}
			r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", "/api/v1/auth/mfa/generate", "", proof))
			var setup mfa.SetupResponse
			if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &setup) != nil || setup.Secret == "" {
				t.Fatal("MFA start", r.Code)
			}
			f.stateVersion(t, a, false)
			code, err := totp.GenerateCode(setup.Secret, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			a.grant = ""
			body := loginHTTPBody(t, map[string]string{"enrollment_id": setup.EnrollmentID, "code": code})
			f.completeRace(t, a, "/api/v1/auth/mfa/verify", body, 200)
			u := f.stateVersion(t, a, true)
			if !u.IsMfaEnabled || len(u.MfaTotpSecretEncrypted) == 0 {
				t.Fatal("MFA not committed")
			}
			var accepted int
			if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.accepted_step WHERE account=$1 AND purpose='enroll'", u.ID).Scan(&accepted); err != nil || accepted != 1 {
				t.Fatal("enrollment replay evidence", err)
			}
		})
	}
	t.Run("MFA disable", func(t *testing.T) {
		a := f.signIn(t, "dual")
		f.earn(t, &a)
		r := t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "DELETE", "/api/v1/auth/mfa", "", ""))
		if r.Code != 204 {
			t.Fatal("MFA disable", r.Code)
		}
		u := f.stateVersion(t, a, true)
		if u.IsMfaEnabled || len(u.MfaTotpSecretEncrypted) != 0 {
			t.Fatal("MFA not disabled")
		}
	})
	for _, target := range []string{"email", "phone"} {
		t.Run("contact change "+target, func(t *testing.T) {
			a := f.withoutMFA(t, "password_only")
			proof := f.earnProof(t, a, contactChangeProofPath, target)
			destination := uuid.NewString() + "@login.invalid"
			if target == "phone" {
				destination = "+989129998888"
			}
			root := "/api/v1/users/me/" + target
			r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", root+"/send-code", loginHTTPBody(t, map[string]string{target: destination}), proof))
			var pending phoneSendCodeResponse
			if r.Code != 200 && r.Code != 202 || json.Unmarshal(r.Body.Bytes(), &pending) != nil || pending.VerificationID == "" {
				t.Fatal("contact start", r.Code)
			}
			f.stateVersion(t, a, false)
			f.completeRace(t, a, root+"/verify", loginHTTPBody(t, map[string]string{"verification_id": pending.VerificationID, "code": f.delivery.last()}), 200)
			u := f.stateVersion(t, a, true)
			if target == "email" && (u.Email == nil || *u.Email != destination) {
				t.Fatal("email not committed")
			}
		})
	}
	t.Run("contact removal preserves email gate", func(t *testing.T) {
		a := f.withoutMFA(t, "password_only")
		proof := f.earnProof(t, a, contactRemovalProofPath, "phone")
		r := t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "DELETE", "/api/v1/users/me/email", "", proof))
		if r.Code != 409 {
			t.Fatal("T27 email gate", r.Code)
		}
		r = t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "DELETE", "/api/v1/users/me/phone", "", proof))
		if r.Code != 204 {
			t.Fatal("phone removal", r.Code)
		}
		u := f.stateVersion(t, a, true)
		if len(u.PhoneEncrypted) != 0 || u.PhoneBlindIndex != nil || u.Email == nil {
			t.Fatal("contact state changed incorrectly")
		}
	})
}

// A real lock dependency, rather than a timer, determines when revocation wins.
func (f *t22aFixture) revokedWhileWaiting(t *testing.T, a t22aActor, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	hold, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(f.ctx) }()
	if _, err := hold.Exec(f.ctx, "UPDATE session_auth.browser_session SET revoked=clock_timestamp() WHERE sid=$1", a.sid); err != nil {
		t.Fatal(err)
	}
	return f.commitWhileWaiting(t, hold, req, "LockNormalSID")
}

func (f *t22aFixture) commitWhileWaiting(t *testing.T, hold pgx.Tx, req *http.Request, marker string) *httptest.ResponseRecorder {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- t22aServe(f.two, req.WithContext(ctx)) }()
	return f.waitForDecision(ctx, t, hold, result, marker)
}

func (f *t22aFixture) waitForDecision(ctx context.Context, t *testing.T, hold pgx.Tx, result <-chan *httptest.ResponseRecorder, marker string) *httptest.ResponseRecorder {
	t.Helper()
	for {
		var waiting bool
		err := f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND usename=$1 AND $2::int=ANY(pg_blocking_pids(pid)) AND position($3 in query)>0)`, f.role, hold.Conn().PgConn().PID(), marker).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case r := <-result:
			t.Fatal("action ended before observing required lock", marker, r.Code)
		case <-ctx.Done():
			t.Fatal("required wait not observed", marker)
		case <-time.After(time.Millisecond):
		}
	}
	if err := hold.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-result:
		return r
	case <-ctx.Done():
		t.Fatal("request did not finish")
		return nil
	}
}

func TestT22AMaintenanceRevocationIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for _, tc := range []struct{ name, method, path, body string }{
		{"MFA start", "POST", "/api/v1/auth/mfa/generate", ""},
		{"MFA disable", "DELETE", "/api/v1/auth/mfa", ""},
		{"passkey start", "POST", "/api/v1/auth/webauthn/register/generate-options", `{"name":"New key"}`},
		{"contact start", "POST", "/api/v1/users/me/email/send-code", `{"email":"revoked@fixture.invalid"}`},
		{"phone start", "POST", "/api/v1/users/me/phone/send-code", `{"phone":"+989129998887"}`},
		{"contact removal", "DELETE", "/api/v1/users/me/phone", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := f.withoutMFA(t, "dual")
			f.earnUV(t, &a, 1)
			if tc.name == "MFA disable" {
				a = f.signIn(t, "dual")
				f.earn(t, &a)
			}
			r := f.revokedWhileWaiting(t, a, f.maintenanceRequest(t, f.two, a, tc.method, tc.path, tc.body, ""))
			maintenanceDenied(t, r)
			f.stateVersion(t, a, false)
			var count int
			if err := f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mfa_totp_enrollments WHERE user_id=$1)+(SELECT count(*) FROM contact_change_attempts WHERE user_id=$1)+(SELECT count(*) FROM session_auth.attempt WHERE account=$1 AND flow='ordinary_registration')`, a.user.ID).Scan(&count); err != nil || count != 0 {
				t.Fatal("revoked start committed", count, err)
			}
		})
	}
	for _, tc := range []struct{ name, purpose, target, method, path, body string }{
		{"first passkey proof start", firstPasskeyProofPath, "", "POST", "/api/v1/auth/webauthn/register/generate-options", `{"name":"New key"}`},
		{"MFA proof start", mfaEnrollmentProofPath, "", "POST", "/api/v1/auth/mfa/generate", ""},
		{"email proof start", contactChangeProofPath, "email", "POST", "/api/v1/users/me/email/send-code", `{"email":"revoked-proof@fixture.invalid"}`},
		{"phone proof start", contactChangeProofPath, "phone", "POST", "/api/v1/users/me/phone/send-code", `{"phone":"+989129998888"}`},
		{"phone proof removal", contactRemovalProofPath, "phone", "DELETE", "/api/v1/users/me/phone", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := f.withoutMFA(t, "password_only")
			proof := f.earnProof(t, a, tc.purpose, tc.target)
			f.delivery.mu.Lock()
			count := f.delivery.calls
			f.delivery.mu.Unlock()
			r := f.revokedWhileWaiting(t, a, f.maintenanceRequest(t, f.two, a, tc.method, tc.path, tc.body, proof))
			maintenanceDenied(t, r)
			f.stateVersion(t, a, false)
			var remaining, pending int
			err := f.pool.QueryRow(f.ctx, `SELECT
				(SELECT count(*) FROM first_passkey_enrollment_action_proofs WHERE user_id=$1)+
				(SELECT count(*) FROM mfa_enrollment_action_proofs WHERE user_id=$1)+
				(SELECT count(*) FROM contact_management_action_proofs WHERE user_id=$1),
				(SELECT count(*) FROM mfa_totp_enrollments WHERE user_id=$1)+
				(SELECT count(*) FROM contact_change_attempts WHERE user_id=$1)+
				(SELECT count(*) FROM session_auth.attempt WHERE account=$1 AND flow='ordinary_registration')`, a.user.ID).Scan(&remaining, &pending)
			f.delivery.mu.Lock()
			dispatched := count != f.delivery.calls
			f.delivery.mu.Unlock()
			if err != nil || remaining != 1 || pending != 0 || dispatched {
				t.Fatal("revoked scoped start consumed proof, dispatched or committed pending state", remaining, pending, err)
			}
		})
	}
	t.Run("password proof mutation", func(t *testing.T) {
		a := f.withoutMFA(t, "password_only")
		proof := f.earnProof(t, a, passwordChangeProofPath, "")
		req := f.maintenanceRequest(t, f.two, a, "PUT", passwordPath, passwordMutationBody(t, "change", uuid.NewString()), proof)
		maintenanceDenied(t, f.revokedWhileWaiting(t, a, req))
		u := f.stateVersion(t, a, false)
		var remaining int
		if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM password_change_action_proofs WHERE user_id=$1", u.ID).Scan(&remaining); err != nil || remaining != 1 || u.PasswordHash == nil || *u.PasswordHash != *a.user.PasswordHash {
			t.Fatal("revoked password change spent proof or changed verifier", err)
		}
	})

}

// Stage revocation only after the submitted TOTP code has been durably burned.
// The real deciding request must wait on the original parent after matching.
func TestT22ATOTPEarningLockIntegration(t *testing.T) {
	for _, change := range []string{"session revocation", "policy revision"} {
		t.Run(change, func(t *testing.T) {
			t22aTOTPAfterBurn(t, change == "policy revision")
		})
	}
}

func t22aTOTPAfterBurn(t *testing.T, policyChange bool) {
	t.Helper()
	f := newT22AFixture(t, time.Minute)
	a := f.signIn(t, "dual")
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	hold, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(f.ctx) }()
	staged := make(chan error, 1)
	f.two.deps.SQLSessions.StepUp.Decrypt = func(ctx context.Context, encrypted []byte) ([]byte, error) {
		var err error
		if policyChange {
			_, err = hold.Exec(ctx, "UPDATE session_auth.policy SET revision=revision+1,rules_hash=sha256(convert_to('disposable changed policy','UTF8'))")
		} else {
			_, err = hold.Exec(ctx, "UPDATE session_auth.browser_session SET revoked=clock_timestamp() WHERE sid=$1", a.sid)
		}
		staged <- err
		if err != nil {
			return nil, err
		}
		return f.cipher.Decrypt(ctx, encrypted)
	}
	body := loginHTTPBody(t, map[string]string{"method": stepup.MethodTOTP, "code": a.nextCode})
	req := a.prepare(t, f.two, f.browser, "POST", stepUpVerifyPath, body)
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- t22aServe(f.two, req.WithContext(ctx)) }()
	select {
	case err := <-staged:
		if err != nil {
			t.Fatal("stage TOTP revocation", err)
		}
	case r := <-result:
		t.Fatal("TOTP verification ended before the durable burn", r.Code)
	case <-ctx.Done():
		t.Fatal("TOTP verification did not reach decryption")
	}
	if policyChange {
		requireLoginHTTPDenial(t, f.waitForDecision(ctx, t, hold, result, "pg_advisory_xact_lock_shared"), 503)
	} else {
		maintenanceDenied(t, f.waitForDecision(ctx, t, hold, result, "LockNormalSID"))
	}
	var burns, accepted int
	if err := f.pool.QueryRow(f.ctx, `SELECT
		(SELECT count(*) FROM session_auth.code_burn WHERE account=$1),
		(SELECT count(*) FROM session_auth.accepted_step WHERE account=$1 AND purpose='stepup')`, a.user.ID).Scan(&burns, &accepted); err != nil || burns != 2 || accepted != 0 {
		t.Fatal("revoked TOTP earning refunded the burn or committed authority", burns, accepted, err)
	}
	f.stateVersion(t, a, false)
}

func maintenanceDenied(t *testing.T, r *httptest.ResponseRecorder) {
	t.Helper()
	var envelope map[string]string
	if (r.Code != 401 && r.Code != 403) || json.Unmarshal(r.Body.Bytes(), &envelope) != nil || envelope["error"] == "" {
		t.Fatal("expected denied maintenance authority", r.Code)
	}
	for key, value := range envelope {
		if key != "error" && (key != "acr_values" || value != stepup.ACRStepUp) {
			t.Fatal("unexpected denial response field", key)
		}
	}
}

// Start a genuine operation and let the exact original session be revoked
// during the completing HTTP request's lock wait. Pending state cannot be
// exchanged for new authority on another replica.
func TestT22AMaintenanceCompletionRevocationIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for _, tc := range []struct{ name, operation, credential, purpose, target string }{
		{"first passkey proof", "passkey", "password_only", firstPasskeyProofPath, ""},
		{"additional passkey UV", "passkey", "dual", "", ""},
		{"MFA UV", "MFA", "dual", "", ""},
		{"MFA proof", "MFA", "password_only", mfaEnrollmentProofPath, ""},
		{"email UV", "contact", "dual", "", "email"},
		{"email proof", "contact", "password_only", contactChangeProofPath, "email"},
		{"phone UV", "contact", "dual", "", "phone"},
		{"phone proof", "contact", "password_only", contactChangeProofPath, "phone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := f.withoutMFA(t, tc.credential)
			var proof string
			if tc.purpose != "" {
				proof = f.earnProof(t, a, tc.purpose, tc.target)
			} else {
				f.earnUV(t, &a, 1)
			}
			var path, body string
			switch tc.operation {
			case "passkey":
				r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", "/api/v1/auth/webauthn/register/generate-options", `{"name":"New key"}`, proof))
				var options protocol.CredentialCreation
				if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &options) != nil {
					t.Fatal("registration start", r.Code)
				}
				path = "/api/v1/auth/webauthn/register/verify"
				body = string(newSignupAuthenticator(t, &options).credential(t, &options, true))
			case "MFA":
				r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", "/api/v1/auth/mfa/generate", "", proof))
				var setup mfa.SetupResponse
				if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &setup) != nil {
					t.Fatal("MFA start", r.Code)
				}
				code, err := totp.GenerateCode(setup.Secret, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				path = "/api/v1/auth/mfa/verify"
				body = loginHTTPBody(t, map[string]string{"enrollment_id": setup.EnrollmentID, "code": code})
			case "contact":
				destination := uuid.NewString() + "@fixture.invalid"
				if tc.target == "phone" {
					destination = "+989129998888"
					if tc.purpose != "" {
						destination = "+989129998889"
					}
				}
				root := "/api/v1/users/me/" + tc.target
				r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", root+"/send-code", loginHTTPBody(t, map[string]string{tc.target: destination}), proof))
				var pending phoneSendCodeResponse
				if r.Code != 200 && r.Code != 202 || json.Unmarshal(r.Body.Bytes(), &pending) != nil {
					t.Fatal("contact start", r.Code)
				}
				path = root + "/verify"
				body = loginHTTPBody(t, map[string]string{"verification_id": pending.VerificationID, "code": f.delivery.last()})
			}
			a.grant = ""
			r := f.revokedWhileWaiting(t, a, f.maintenanceRequest(t, f.two, a, "POST", path, body, ""))
			maintenanceDenied(t, r)
			u := f.stateVersion(t, a, false)
			if u.IsMfaEnabled || u.Email == nil || *u.Email != *a.user.Email || !bytes.Equal(u.PhoneEncrypted, a.user.PhoneEncrypted) {
				t.Fatal("revoked completion altered security state")
			}
			count, err := db.New(f.pool).CountWebauthnCredentialsByUser(f.ctx, u.ID)
			want := int64(1)
			if tc.credential == "password_only" {
				want = 0
			}
			if err != nil || count != want {
				t.Fatal("revoked completion inserted credential", err)
			}
		})
	}
}

func (f *t22aFixture) faultReplica(t *testing.T, marker string, committed bool) (*Server, *t22aCommitFault) {
	t.Helper()
	cfg := f.two.deps.SQLSessions.Login.Admission.Primary.Pool.Config()
	fault := &t22aCommitFault{statement: marker}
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
		t.Fatal(err)
	}
	return f.replica(t, p), fault
}

func TestT22AMaintenanceUnknownCommitIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for _, operation := range []string{"passkey start", "passkey completion", "MFA start", "MFA completion", "MFA disable", "contact start", "contact completion", "contact remove"} {
		for _, committed := range []bool{false, true} {
			label := "before acknowledgement"
			if committed {
				label = "after durable commit"
			}
			t.Run(operation+"/"+label, func(t *testing.T) {
				var a t22aActor
				if operation == "MFA disable" {
					a = f.signIn(t, "dual")
					f.earn(t, &a)
				} else {
					a = f.withoutMFA(t, "dual")
					f.earnUV(t, &a, 1)
				}
				method, path, body, marker := "POST", "", "", ""
				pendingTable := ""
				mutation := false
				switch operation {
				case "passkey start", "passkey completion":
					path = "/api/v1/auth/webauthn/register/generate-options"
					body = `{"name":"New key"}`
					marker = "-- name: BeginSessionAttempt "
					pendingTable = "session_auth.attempt"
					if operation == "passkey completion" {
						r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, method, path, body, ""))
						var options protocol.CredentialCreation
						if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &options) != nil {
							t.Fatal("registration start", r.Code)
						}
						path = "/api/v1/auth/webauthn/register/verify"
						body = string(newSignupAuthenticator(t, &options).credential(t, &options, true))
						marker = "-- name: CreateWebauthnCredential "
						mutation = true
						a.grant = ""
					}
				case "MFA start", "MFA completion":
					path = "/api/v1/auth/mfa/generate"
					marker = "-- name: CreateMfaTotpEnrollment "
					pendingTable = "mfa_totp_enrollments"
					if operation == "MFA completion" {
						r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, method, path, "", ""))
						var setup mfa.SetupResponse
						if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &setup) != nil {
							t.Fatal("MFA start", r.Code)
						}
						code, err := totp.GenerateCode(setup.Secret, time.Now())
						if err != nil {
							t.Fatal(err)
						}
						path = "/api/v1/auth/mfa/verify"
						body = loginHTTPBody(t, map[string]string{"enrollment_id": setup.EnrollmentID, "code": code})
						marker = "-- name: CompleteMfaTotpEnrollment "
						mutation = true
						a.grant = ""
					}
				case "MFA disable":
					method = "DELETE"
					path = "/api/v1/auth/mfa"
					marker = "-- name: DisableMfa "
					mutation = true
				case "contact start", "contact completion":
					path = "/api/v1/users/me/email/send-code"
					body = loginHTTPBody(t, map[string]string{"email": uuid.NewString() + "@login.invalid"})
					marker = "-- name: CreateContactChangeAttempt "
					pendingTable = "contact_change_attempts"
					if operation == "contact completion" {
						r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, method, path, body, ""))
						var pending phoneSendCodeResponse
						if r.Code != 200 && r.Code != 202 || json.Unmarshal(r.Body.Bytes(), &pending) != nil {
							t.Fatal("contact start", r.Code)
						}
						path = "/api/v1/users/me/email/verify"
						body = loginHTTPBody(t, map[string]string{"verification_id": pending.VerificationID, "code": f.delivery.last()})
						marker = "-- name: SetUserEmailIfAuthorized "
						mutation = true
						a.grant = ""
					}
				case "contact remove":
					method = "DELETE"
					path = "/api/v1/users/me/phone"
					marker = "-- name: RemoveManagedUserPhone "
					mutation = true
				}
				replica, fault := f.faultReplica(t, marker, committed)
				r := t22aServe(replica, f.maintenanceRequest(t, replica, a, method, path, body, ""))
				if r.Code != 503 || fault.armed.Load() || fault.attempts.Load() != 1 || !strings.Contains(r.Body.String(), "outcome_unknown") {
					t.Fatal("unknown commit released a response or missed the deciding commit", r.Code, fault.attempts.Load())
				}
				var envelope map[string]string
				if json.Unmarshal(r.Body.Bytes(), &envelope) != nil || len(envelope) != 1 || envelope["error"] != "outcome_unknown" {
					t.Fatal("unknown commit disclosed tentative state")
				}
				u := f.stateVersion(t, a, mutation && committed)
				if strings.HasPrefix(operation, "contact ") {
					channel, change := "email", ""
					if mutation && committed {
						change = "replaced"
						if operation == "contact remove" {
							channel, change = "mobile", "removed"
						}
					}
					f.checkT27Intents(t, u, channel, change, "no_admitted_route")
					requireLoginNoCookie(t, r)
				}
				if !mutation {
					var count int
					var query string
					switch pendingTable {
					case "session_auth.attempt":
						query = "SELECT count(*) FROM session_auth.attempt WHERE account=$1 AND flow='ordinary_registration'"
					case "mfa_totp_enrollments":
						query = "SELECT count(*) FROM mfa_totp_enrollments WHERE user_id=$1"
					case "contact_change_attempts":
						query = "SELECT count(*) FROM contact_change_attempts WHERE user_id=$1"
					}
					want := 0
					if committed {
						want = 1
					}
					if err := f.pool.QueryRow(f.ctx, query, a.user.ID).Scan(&count); err != nil || count != want {
						t.Fatal("unexpected pending commit", count, err)
					}
				}
			})
		}
	}
}

func TestT22APendingStartReplicaRaceIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for _, route := range []struct{ name, path, body, count string }{
		{"passkey", "/api/v1/auth/webauthn/register/generate-options", `{"name":"Concurrent key"}`, "SELECT count(*) FROM session_auth.attempt WHERE account=$1 AND flow='ordinary_registration'"},
		{"MFA", "/api/v1/auth/mfa/generate", "", "SELECT count(*) FROM mfa_totp_enrollments WHERE user_id=$1"},
		{"contact", "/api/v1/users/me/email/send-code", `{"email":"concurrent@fixture.invalid"}`, "SELECT count(*) FROM contact_change_attempts WHERE user_id=$1"},
	} {
		t.Run(route.name, func(t *testing.T) {
			a := f.withoutMFA(t, "dual")
			f.earnUV(t, &a, 1)
			one := f.maintenanceRequest(t, f.one, a, "POST", route.path, route.body, "")
			two := f.maintenanceRequest(t, f.two, a, "POST", route.path, route.body, "")
			start, results := make(chan struct{}), make(chan *httptest.ResponseRecorder, 2)
			go func() { <-start; results <- t22aServe(f.one, one) }()
			go func() { <-start; results <- t22aServe(f.two, two) }()
			close(start)
			winners := 0
			for range 2 {
				r := <-results
				if r.Code == 200 || r.Code == 202 {
					winners++
				} else if r.Code != 403 && r.Code != 409 {
					t.Fatal("unexpected start race denial", r.Code)
				}
			}
			var count int
			if err := f.pool.QueryRow(f.ctx, route.count, a.user.ID).Scan(&count); err != nil || count != 1 || winners != 1 {
				t.Fatal("pending start race not single-winner", count, winners, err)
			}
			f.stateVersion(t, a, false)
		})
	}
}

// Pause immediately before a deciding statement requests the held lock.
type statementWaitBarrier struct {
	marker           string
	entered, release chan struct{}
	once             sync.Once
	pid              uint32
}

func (b *statementWaitBarrier) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, b.marker) {
		b.once.Do(func() {
			b.pid = conn.PgConn().PID()
			close(b.entered)
			select {
			case <-b.release:
			case <-ctx.Done():
			}
		})
	}
	return ctx
}
func (*statementWaitBarrier) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (b *statementWaitBarrier) waitForEntry(ctx context.Context, t *testing.T, result <-chan *httptest.ResponseRecorder) {
	t.Helper()
	select {
	case <-b.entered:
	case r := <-result:
		t.Fatal("action returned before target statement", b.marker, r.Code)
	case <-ctx.Done():
		t.Fatal("target statement missing", b.marker)
	}
}

func (f *t22aFixture) traceStatement(t *testing.T, marker string) (*Server, *statementWaitBarrier) {
	t.Helper()
	barrier := &statementWaitBarrier{marker: marker, entered: make(chan struct{}), release: make(chan struct{})}
	cfg := f.two.deps.SQLSessions.Login.Admission.Primary.Pool.Config()
	cfg.ConnConfig.Tracer = barrier
	pool, err := pgxpool.NewWithConfig(f.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(f.ctx); err != nil {
		t.Fatal(err)
	}
	return f.replica(t, pool), barrier
}

func (f *t22aFixture) expireAtOutbox(t *testing.T, req *http.Request, deadline time.Time, marker string) *httptest.ResponseRecorder {
	t.Helper()
	replica, barrier := f.traceStatement(t, marker)
	hold, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(f.ctx) }()
	if _, err := hold.Exec(f.ctx, "LOCK TABLE public.event_outbox IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	return f.expireAtStatement(t, hold, replica, barrier, req, deadline)
}

func (f *t22aFixture) expireAtStatement(t *testing.T, hold pgx.Tx, replica *Server, barrier *statementWaitBarrier, req *http.Request, deadline time.Time) *httptest.ResponseRecorder {
	t.Helper()
	// Allow the earlier authentication work to finish, then admit the target
	// statement to its actual PostgreSQL lock wait just before the original
	// deadline. The request and lock retain their production time budgets.
	if _, err := hold.Exec(f.ctx, "SELECT pg_sleep_until($1::timestamptz-interval '600 milliseconds')", deadline); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- t22aServe(replica, req.WithContext(ctx)) }()
	barrier.waitForEntry(ctx, t, result)
	if _, err := hold.Exec(ctx, "SELECT pg_sleep_until($1::timestamptz-interval '90 milliseconds')", deadline); err != nil {
		t.Fatal(err)
	}
	close(barrier.release)
	var waiter int
	for {
		var pid int
		var live bool
		err := f.pool.QueryRow(ctx, `SELECT coalesce((SELECT pid FROM pg_stat_activity
			WHERE datname=current_database() AND usename=$1 AND wait_event_type='Lock'
			AND $2::integer=ANY(pg_blocking_pids(pid)) AND position($3 in query)>0),0),
			clock_timestamp()<$4`,
			f.role, hold.Conn().PgConn().PID(), barrier.marker, deadline).Scan(&pid, &live)
		if err != nil {
			t.Fatal("observing target lock", barrier.marker, err)
		}
		if pid != 0 && live {
			if waiter != 0 && pid != waiter {
				t.Fatal("deciding backend changed during target lock wait", barrier.marker)
			}
			waiter = pid
		}
		if !live {
			if waiter == 0 || pid != waiter {
				t.Fatal("same live action did not wait through its deadline", barrier.marker)
			}
			break
		}
		select {
		case r := <-result:
			t.Fatal("action returned before target lock wait", barrier.marker, r.Code)
		case <-ctx.Done():
			t.Fatal("target lock wait missing", barrier.marker)
		case <-time.After(time.Millisecond):
		}
	}
	if err := hold.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-result:
		return r
	case <-ctx.Done():
		t.Fatal("completion did not return")
		return nil
	}
}

func TestT22AMaintenanceCompletionExpiryIntegration(t *testing.T) {
	f := newT22AFixture(t, 4*time.Second)
	for _, operation := range []string{"passkey", "MFA", "contact"} {
		t.Run(operation, func(t *testing.T) {
			a := f.withoutMFA(t, "dual")
			f.earnUV(t, &a, 1)
			var path, body string
			var deadline time.Time
			marker := "enqueue_security_change"
			switch operation {
			case "passkey":
				marker = "record_security_notice_v1"
				r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", "/api/v1/auth/webauthn/register/generate-options", `{"name":"Expired key"}`, ""))
				var options struct {
					protocol.CredentialCreation
					ExpiresAt time.Time `json:"expires_at"`
				}
				if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &options) != nil {
					t.Fatal("registration start", r.Code)
				}
				deadline = options.ExpiresAt
				path = "/api/v1/auth/webauthn/register/verify"
				body = string(newSignupAuthenticator(t, &options.CredentialCreation).credential(t, &options.CredentialCreation, true))
			case "MFA":
				r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", "/api/v1/auth/mfa/generate", "", ""))
				var setup mfa.SetupResponse
				if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &setup) != nil {
					t.Fatal("MFA start", r.Code)
				}
				code, err := totp.GenerateCode(setup.Secret, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				deadline = setup.ExpiresAt
				path = "/api/v1/auth/mfa/verify"
				body = loginHTTPBody(t, map[string]string{"enrollment_id": setup.EnrollmentID, "code": code})
			case "contact":
				r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", "/api/v1/users/me/email/send-code", `{"email":"expired-contact@fixture.invalid"}`, ""))
				var pending phoneSendCodeResponse
				if r.Code != 200 && r.Code != 202 || json.Unmarshal(r.Body.Bytes(), &pending) != nil {
					t.Fatal("contact start", r.Code)
				}
				deadline = pending.ExpiresAt
				path = "/api/v1/users/me/email/verify"
				body = loginHTTPBody(t, map[string]string{"verification_id": pending.VerificationID, "code": f.delivery.last()})
				marker = "InsertLifecycleEvent"
			}
			if deadline.IsZero() {
				t.Fatal("missing original pending deadline")
			}
			a.grant = ""
			r := f.expireAtOutbox(t, f.maintenanceRequest(t, f.two, a, "POST", path, body, ""), deadline, marker)
			maintenanceDenied(t, r)
			u := f.stateVersion(t, a, false)
			if u.IsMfaEnabled || u.Email == nil || *u.Email != *a.user.Email {
				t.Fatal("expired completion committed security state")
			}
			if n, err := db.New(f.pool).CountWebauthnCredentialsByUser(f.ctx, u.ID); err != nil || n != 1 {
				t.Fatal("expired completion changed credentials", err)
			}
		})
	}
}

func TestT22AEarningUnknownCommitIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for _, committed := range []bool{false, true} {
		a := f.withoutMFA(t, "dual")
		r := sqlRequest(t, f.one, f.browser, "POST", "/api/v1/auth/stepup/challenge", []byte("{}"), a.cookie, a.sid, false)
		var offered stepUpChallengeResponse
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &offered) != nil || offered.WebAuthn == nil {
			t.Fatal("UV options", r.Code)
		}
		body, err := json.Marshal(map[string]any{"method": stepup.MethodWebAuthn, "assertion": json.RawMessage(a.key.assertionWithCount(t, offered.WebAuthn, 1))})
		if err != nil {
			t.Fatal(err)
		}
		replica, fault := f.faultReplica(t, "-- name: UpdateWebauthnSignCount ", committed)
		r = sqlRequest(t, replica, f.browser, "POST", stepUpVerifyPath, body, a.cookie, a.sid, false)
		requireLoginHTTPDenial(t, r, 503)
		if fault.attempts.Load() != 1 || fault.armed.Load() || !strings.Contains(r.Body.String(), "outcome_unknown") {
			t.Fatal("UV earning commit fault not observed")
		}
		maintenanceDenied(t, sqlRequest(t, f.one, f.browser, "POST", stepUpVerifyPath, body, a.cookie, a.sid, false))
		var count int64
		want := int64(0)
		if committed {
			want = 1
		}
		if err := f.pool.QueryRow(f.ctx, "SELECT sign_count FROM webauthn_credentials WHERE id=$1", a.key.id).Scan(&count); err != nil || count != want {
			t.Fatal("unexpected UV counter outcome", err)
		}

		p := f.withoutMFA(t, "password_only")
		r = sqlRequest(t, f.one, f.browser, "POST", passwordChangeProofPath+"/challenge", []byte(loginHTTPBody(t, map[string]string{"password": p.secret, "channel": "email"})), p.cookie, p.sid, false)
		var challenge struct {
			Challenge string `json:"challenge"`
		}
		if r.Code != 202 || json.Unmarshal(r.Body.Bytes(), &challenge) != nil {
			t.Fatal("proof challenge", r.Code)
		}
		verify := []byte(loginHTTPBody(t, map[string]string{"challenge": challenge.Challenge, "code": f.delivery.last()}))
		replica, fault = f.faultReplica(t, "-- name: CreatePasswordChangeActionProof ", committed)
		r = sqlRequest(t, replica, f.browser, "POST", passwordChangeProofPath+"/verify", verify, p.cookie, p.sid, false)
		requireLoginHTTPDenial(t, r, 503)
		if fault.attempts.Load() != 1 || fault.armed.Load() || !strings.Contains(r.Body.String(), "outcome_unknown") {
			t.Fatal("proof earning commit fault not observed")
		}
		if r := sqlRequest(t, f.one, f.browser, "POST", passwordChangeProofPath+"/verify", verify, p.cookie, p.sid, false); r.Code == 200 {
			t.Fatal("ambiguous contact-code claim replayed")
		}
		if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM password_change_action_proofs WHERE user_id=$1", p.user.ID).Scan(&count); err != nil || count != want {
			t.Fatal("unexpected proof commit", err)
		}
	}
}

func TestT22AWebAuthnEarningLockIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	a := f.withoutMFA(t, "dual")
	r := sqlRequest(t, f.one, f.browser, "POST", "/api/v1/auth/stepup/challenge", []byte("{}"), a.cookie, a.sid, false)
	var offered stepUpChallengeResponse
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &offered) != nil || offered.WebAuthn == nil {
		t.Fatal("UV options", r.Code)
	}
	body, err := json.Marshal(map[string]any{"method": stepup.MethodWebAuthn, "assertion": json.RawMessage(a.key.assertionWithCount(t, offered.WebAuthn, 1))})
	if err != nil {
		t.Fatal(err)
	}
	var before, after int
	const earns = "SELECT count(*) FROM session_auth.proof_use WHERE realm='session_auth/stepup/webauthn/earned/v1'"
	if err := f.pool.QueryRow(f.ctx, earns).Scan(&before); err != nil {
		t.Fatal(err)
	}
	hold, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(f.ctx) }()
	// An independently committed assertion advances the ordinary key's counter
	// while the native verifier still sees the previously committed generation.
	if _, err = hold.Exec(f.ctx, "UPDATE webauthn_credentials SET sign_count=1 WHERE id=$1", a.key.id); err != nil {
		t.Fatal(err)
	}
	r = f.commitWhileWaiting(t, hold, f.maintenanceRequest(t, f.two, a, "POST", stepUpVerifyPath, string(body), ""), "LockWebauthnCredentialsByUser")
	maintenanceDenied(t, r)
	maintenanceDenied(t, sqlRequest(t, f.one, f.browser, "POST", stepUpVerifyPath, body, a.cookie, a.sid, false))
	if err := f.pool.QueryRow(f.ctx, earns).Scan(&after); err != nil || after != before {
		t.Fatal("stale native assertion committed an earning grant", err)
	}
	f.stateVersion(t, a, false)
}

func TestT22AScopedProofRevocationIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for _, tc := range []struct{ path, target string }{
		{accountDeletionProofPath, ""}, {passwordChangeProofPath, ""}, {firstPasskeyProofPath, ""},
		{mfaEnrollmentProofPath, ""}, {contactChangeProofPath, "email"}, {contactRemovalProofPath, "phone"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			a := f.withoutMFA(t, "password_only")
			fields := map[string]string{"password": a.secret, "channel": "email"}
			if tc.target != "" {
				fields["target"] = tc.target
			}
			r := sqlRequest(t, f.one, f.browser, "POST", tc.path+"/challenge", []byte(loginHTTPBody(t, fields)), a.cookie, a.sid, false)
			var challenge struct {
				Challenge string `json:"challenge"`
			}
			if r.Code != 202 || json.Unmarshal(r.Body.Bytes(), &challenge) != nil || challenge.Challenge == "" {
				t.Fatal("scoped proof challenge", r.Code)
			}
			body := loginHTTPBody(t, map[string]string{"challenge": challenge.Challenge, "code": f.delivery.last()})
			r = f.revokedWhileWaiting(t, a, f.maintenanceRequest(t, f.two, a, "POST", tc.path+"/verify", body, ""))
			maintenanceDenied(t, r)
			var issued int
			err := f.pool.QueryRow(f.ctx, `SELECT
				(SELECT count(*) FROM account_deletion_action_proofs WHERE user_id=$1)+
				(SELECT count(*) FROM password_change_action_proofs WHERE user_id=$1)+
				(SELECT count(*) FROM first_passkey_enrollment_action_proofs WHERE user_id=$1)+
				(SELECT count(*) FROM mfa_enrollment_action_proofs WHERE user_id=$1)+
				(SELECT count(*) FROM contact_management_action_proofs WHERE user_id=$1)`, a.user.ID).Scan(&issued)
			if err != nil || issued != 0 {
				t.Fatal("revoked proof issuance committed authority", err)
			}
			f.stateVersion(t, a, false)
		})
	}
}

func (f *t22aFixture) completeRace(t *testing.T, a t22aActor, path, body string, success int) {
	t.Helper()
	one := f.maintenanceRequest(t, f.one, a, "POST", path, body, "")
	two := f.maintenanceRequest(t, f.two, a, "POST", path, body, "")
	start, results := make(chan struct{}), make(chan *httptest.ResponseRecorder, 2)
	go func() { <-start; results <- t22aServe(f.one, one) }()
	go func() { <-start; results <- t22aServe(f.two, two) }()
	close(start)
	winners := 0
	for range 2 {
		r := <-results
		if r.Code == success {
			winners++
		} else if r.Code != 400 && r.Code != 401 && r.Code != 403 && r.Code != 409 {
			t.Fatal("unexpected completion race result", r.Code)
		}
	}
	if winners != 1 {
		t.Fatal("pending completion was not a single-winner decision", winners)
	}
}

func TestT24ConcurrentPrimaryRemovalIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	a := f.signIn(t, "dual")
	f.earnUV(t, &a, 2, "password_remove")
	removePassword := a.prepare(t, f.one, f.browser, "DELETE", passwordPath, "")
	f.earn(t, &a)
	removePasskey := a.prepare(t, f.two, f.browser, "DELETE", a.keyPath, "")
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, 2)
	go func() { <-start; results <- t22aServe(f.one, removePassword) }()
	go func() { <-start; results <- t22aServe(f.two, removePasskey) }()
	close(start)

	var winners int
	for range 2 {
		select {
		case r := <-results:
			if r.Code == http.StatusNoContent {
				winners++
			} else {
				t22aDenied(t, r)
			}
		case <-f.ctx.Done():
			t.Fatal("competing removals did not finish")
		}
	}
	u := f.stateVersion(t, a, true)
	keys, err := db.New(f.pool).CountWebauthnCredentialsByUser(f.ctx, u.ID)
	if err != nil || winners != 1 || (u.PasswordHash == nil && keys != 1) ||
		(u.PasswordHash != nil && keys != 0) || !u.IsMfaEnabled {
		t.Fatal("competing removals did not preserve exactly one primary and required MFA", winners, keys, err)
	}
}

func TestT24PairedPasswordNoticeIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	a := f.signIn(t, "dual")
	f.earn(t, &a, "password_change")
	f.passwordNotices.EmailKey = f.cipher
	f.passwordNotices.MailSenders = map[string]string{"fixture_mail": "sender@fixture.invalid"}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO public.security_notice_routes
		(id,policy_revision,channel,locale,profile,worker_role,eai_allowed,admit_new)
		VALUES($1,1,'email','fa-IR','fixture_mail',$2,true,true)`, uuid.New(), f.role); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, "UPDATE public.security_notice_policies SET admit_new=false WHERE revision=1"); err != nil {
		t.Fatal(err)
	}
	secret := "  aa\u200c e\u0301 " + uuid.NewString() + "  "
	request := func() *http.Request {
		r := a.prepare(t, f.two, f.browser, "PUT", passwordPath, passwordMutationBody(t, "change", secret))
		r.Header.Set("X-Hatef-Notification-Locale", "fa-IR")
		return r
	}
	requireLoginHTTPDenial(t, t22aServe(f.two, request()), 503)
	f.unchanged(t, a, 0)
	if _, err := f.pool.Exec(f.ctx, "UPDATE public.security_notice_policies SET admit_new=true WHERE revision=1"); err != nil {
		t.Fatal(err)
	}
	if r := t22aServe(f.two, request()); r.Code != 204 || r.Body.Len() != 0 {
		t.Fatal("password change with admitted notice route failed", r.Code)
	}
	f.check(t, a, 1, "password", "changed")
	(&realPasswordFixture{realLoginFixture: f.realLoginFixture}).assertState(t, a.realLoginAccount, a.user.AuthVersion+1, &secret)
	var count int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM public.security_notices n
		JOIN public.event_outbox o ON o.id=n.source_event_id
		WHERE n.account_id=$1 AND n.kind='password_changed' AND n.state='queued'
		AND n.locale='fa-IR' AND n.channel='email' AND n.payload_encrypted IS NOT NULL
		AND o.security_change AND o.payload::jsonb->>'subject_id'=$1::uuid::text
		AND (o.payload::jsonb->>'payload')::jsonb - 'operation' - 'revision' = '{}'::jsonb`,
		a.user.ID).Scan(&count); err != nil || count != 1 {
		t.Fatal("password, version and paired queued intent did not commit together", count, err)
	}
}
