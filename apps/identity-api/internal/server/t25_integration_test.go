//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

const (
	t25Start  = "/api/v1/auth/webauthn/register/generate-options"
	t25Finish = "/api/v1/auth/webauthn/register/verify"
)

func (f *t22aFixture) firstOptions(t *testing.T, a t22aActor, proof string) *protocol.CredentialCreation {
	t.Helper()
	r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", t25Start, `{"name":"  Travel key  "}`, proof))
	var options protocol.CredentialCreation
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &options) != nil {
		t.Fatal("first start", r.Code)
	}
	if options.Response.User.Name != a.name || options.Response.User.DisplayName != a.name || options.Response.AuthenticatorSelection.UserVerification != protocol.VerificationRequired {
		t.Fatal("native identity or UV policy")
	}
	f.checkFirst(t, a, nil, "")
	return &options
}

func (f *t22aFixture) checkFirst(t *testing.T, a t22aActor, key *signupAuthenticator, notice string) {
	t.Helper()
	u := f.stateVersion(t, a, key != nil)
	handle := a.user.WebauthnUserHandle
	want := 0
	if key != nil {
		handle = key.handle
		want = 1
	}
	if !bytes.Equal(u.WebauthnUserHandle, handle) || u.LifecycleRevision != a.user.LifecycleRevision || u.IsMfaEnabled != a.user.IsMfaEnabled ||
		!bytes.Equal(u.MfaTotpSecretEncrypted, a.user.MfaTotpSecretEncrypted) || !bytes.Equal(u.UsernameKey, a.user.UsernameKey) || u.PasswordHash == nil || *u.PasswordHash != *a.user.PasswordHash {
		t.Fatal("unexpected account mutation")
	}
	var keys, valid, events, outcomes int
	err := f.pool.QueryRow(f.ctx, `SELECT count(*),count(*) FILTER(WHERE name='Travel key' AND user_verified AND user_present),
 (SELECT count(*) FROM public.event_outbox WHERE security_change AND payload::jsonb->>'subject_id'=$1::uuid::text AND payload::jsonb->>'event_type'='security.change.passkey'),
 (SELECT count(*) FROM public.security_notices n JOIN public.event_outbox o ON o.id=n.source_event_id
 WHERE n.account_id=$1 AND n.kind='passkey_added' AND n.state::text=$2 AND (n.state='suppressed' OR (n.locale='fa-IR' AND n.payload_encrypted IS NOT NULL))
 AND o.payload::jsonb->>'actor_id'=$1::uuid::text AND o.payload::jsonb->>'subject_id'=$1::uuid::text
 AND (o.payload::jsonb->>'payload')::jsonb->>'operation'='added'
 AND (o.payload::jsonb->>'payload')::jsonb->>'revision'=$3)
 FROM webauthn_credentials WHERE user_id=$1`, u.ID, notice, fmt.Sprint(u.AuthVersion)).Scan(&keys, &valid, &events, &outcomes)
	if err != nil || keys != want || valid != want || events != want || outcomes != want {
		t.Fatal("credential, audit or notice", keys, valid, events, outcomes, err)
	}
}

func TestT25FirstEnrollmentIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for _, method := range []string{"sms", "totp", "email"} {
		t.Run(method, func(t *testing.T) {
			var a t22aActor
			var proof string
			notice := "suppressed"
			if method == "totp" {
				a = f.signIn(t, "password_only")
				denial := sqlRequest(t, f.one, f.browser, "POST", firstPasskeyProofPath+"/challenge", []byte(loginHTTPBody(t, map[string]string{"channel": "email", "password": a.secret})), a.cookie, a.sid, false)
				maintenanceDenied(t, denial)
				f.earn(t, &a)
			} else {
				a = f.withoutMFA(t, "password_only")
				if method == "email" {
					notice = "queued"
					f.passwordNotices.EmailKey = f.cipher
					f.passwordNotices.MailSenders = map[string]string{"fixture_mail": "sender@fixture.invalid"}
					if _, err := f.pool.Exec(f.ctx, `INSERT INTO public.security_notice_routes(id,policy_revision,channel,locale,profile,worker_role,eai_allowed,admit_new)
     VALUES($1,1,'email','fa-IR','fixture_mail',$2,true,true)`, uuid.New(), f.role); err != nil {
						t.Fatal(err)
					}
					a.user.WebauthnUserHandle = []byte("existing")
					if _, err := f.pool.Exec(f.ctx, "UPDATE users SET webauthn_user_handle=$2 WHERE id=$1", a.user.ID, a.user.WebauthnUserHandle); err != nil {
						t.Fatal(err)
					}
				}
				proof = f.earnChannelProof(t, a, firstPasskeyProofPath, "", method)
			}
			options := f.firstOptions(t, a, proof)
			key := newSignupAuthenticator(t, options)
			if len(a.user.WebauthnUserHandle) > 0 && !bytes.Equal(a.user.WebauthnUserHandle, key.handle) {
				t.Fatal("handle replaced")
			}
			a.grant = ""
			body := key.credential(t, options, true)
			req := f.maintenanceRequest(t, f.two, a, "POST", t25Finish, string(body), "")
			req.Header.Set("X-Hatef-Notification-Locale", "fa-IR")
			r := t22aServe(f.two, req)
			if r.Code != 201 || r.Header().Get(session.HeaderAuthInvalidated) != "true" {
				t.Fatal("enrollment", r.Code)
			}
			f.checkFirst(t, a, key, notice)
			if r := sqlRequest(t, f.one, f.browser, "POST", t25Finish, body, a.cookie, a.sid, false); r.Code != 401 {
				t.Fatal("old authority survived", r.Code)
			}
			r = sqlRequest(t, f.one, f.browser, "POST", "/api/v1/auth/webauthn/login/generate-options", []byte("{}"), nil, "", false)
			var assertion protocol.CredentialAssertion
			if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &assertion) != nil {
				t.Fatal("login options", r.Code)
			}
			check := func(r *httptest.ResponseRecorder) {
				t.Helper()
				if method == "totp" {
					if r.Code != 200 || !bytes.Contains(r.Body.Bytes(), []byte("mfa_required")) || r.Header().Get("Set-Cookie") != "" {
						t.Fatal("MFA downgrade", r.Code)
					}
				} else if r.Code != 204 || r.Header().Get(portalSessionHeader) == "" {
					t.Fatal("subsequent login", r.Code)
				}
			}
			check(sqlRequest(t, f.two, f.browser, "POST", "/api/v1/auth/webauthn/login/verify", key.assertion(t, &assertion), nil, "", false))
			check(sqlRequest(t, f.two, f.browser, "POST", "/api/v1/auth/login", []byte(loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": a.name, "password": a.secret})), nil, "", false))
		})
	}
}

func TestT25FirstDecisionIntegration(t *testing.T) {
	f := newT23AFixture(t)
	for _, mode := range []string{"up_only", "rp", "origin", "rollback", "lost_commit", "notice", "revoked", "version", "repair", "role", "contact", "duplicate"} {
		if mode == "revoked" || mode == "duplicate" {
			// Separate the concurrency cohort from the failure cohort's admission budget.
			f = newT23AFixture(t)
		}
		t.Run(mode, func(t *testing.T) {
			a := f.withoutMFA(t, "password_only")
			options := f.firstOptions(t, a, f.earnProof(t, a, firstPasskeyProofPath, ""))
			key := newSignupAuthenticator(t, options)
			if mode == "rp" {
				key.rp = "other.invalid"
			}
			if mode == "origin" {
				key.origin += "/"
			}
			if mode == "duplicate" {
				other := f.withoutMFA(t, "dual")
				key.id = other.key.id
			}
			body := string(key.credential(t, options, mode != "up_only"))
			req := f.maintenanceRequest(t, f.two, a, "POST", t25Finish, body, "")
			switch mode {
			case "rollback", "lost_commit":
				replica, fault := f.faultReplica(t, "record_security_notice_v1", mode == "lost_commit")
				r := t22aServe(replica, req)
				if r.Code != 503 || fault.attempts.Load() != 1 || !bytes.Contains(r.Body.Bytes(), []byte("outcome_unknown")) || r.Header().Get(session.HeaderAuthInvalidated) != "" {
					t.Fatal("commit ambiguity", r.Code)
				}
			case "revoked", "version", "repair", "role", "contact":
				// Pause after reservation at the unlocked native credential read.
				replica, barrier := f.traceStatement(t, "-- name: ListWebauthnCredentialsByUser ")
				ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
				defer cancel()
				result := make(chan *httptest.ResponseRecorder, 1)
				go func() { result <- t22aServe(replica, req.WithContext(ctx)) }()
				barrier.waitForEntry(ctx, t, result)
				var reserved bool
				if err := f.pool.QueryRow(ctx, `SELECT state='verifying' AND reserved IS NOT NULL FROM session_auth.attempt WHERE account=$1 AND flow='ordinary_registration'`, a.user.ID).Scan(&reserved); err != nil || !reserved {
					t.Fatal("reservation not committed", err)
				}
				var err error
				var hold pgx.Tx
				if mode == "role" || mode == "contact" {
					hold, err = f.pool.Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = hold.Rollback(ctx) }()
					if _, err = hold.Exec(ctx, "SELECT id FROM users WHERE id=$1 FOR UPDATE", a.user.ID); err != nil {
						t.Fatal(err)
					}
				}
				switch mode {
				case "revoked":
					_, err = f.pool.Exec(ctx, "UPDATE session_auth.browser_session SET revoked=clock_timestamp() WHERE sid=$1", a.sid)
				case "version":
					_, err = f.pool.Exec(ctx, "UPDATE users SET auth_version=auth_version+1 WHERE id=$1", a.user.ID)
				case "repair":
					f.applyRepair(t, f.grant(t, a.realLoginAccount))
				case "role":
					if _, err = hold.Exec(ctx, "INSERT INTO roles(id,description) VALUES('t25_operator','fixture')"); err == nil {
						_, err = hold.Exec(ctx, "INSERT INTO user_roles(user_id,role_id) VALUES($1,'t25_operator')", a.user.ID)
					}
				case "contact":
					_, err = hold.Exec(ctx, "DELETE FROM contact_verification_evidence WHERE user_id=$1 AND channel='email'", a.user.ID)
				}
				close(barrier.release)
				if err != nil {
					t.Fatal(err)
				}
				var r *httptest.ResponseRecorder
				if hold != nil {
					r = f.waitForDecision(ctx, t, hold, result, "GetUserByIDForUpdate")
				} else {
					r = <-result
				}
				if r.Code != 401 && r.Code != 403 && r.Code != 400 {
					t.Fatal("stale authority", r.Code)
				}
			case "duplicate":
				if r := t22aServe(f.two, req); r.Code != 503 {
					t.Fatal("duplicate credential", r.Code)
				}
			case "notice":
				if _, err := f.pool.Exec(f.ctx, "UPDATE security_notice_policies SET admit_new=false WHERE revision=1"); err != nil {
					t.Fatal(err)
				}
				if r := t22aServe(f.two, req); r.Code != 503 {
					t.Fatal("notice failure", r.Code)
				}
			default:
				if r := t22aServe(f.two, req); r.Code != 400 {
					t.Fatal("invalid registration", r.Code)
				}
			}
			if r := sqlRequest(t, f.one, f.browser, "POST", t25Finish, []byte(body), a.cookie, a.sid, false); r.Code != 400 && r.Code != 401 && r.Code != 403 {
				t.Fatal("replayed", r.Code)
			}
			switch mode {
			case "lost_commit":
				f.checkFirst(t, a, key, "suppressed")
			case "repair", "version", "role":
				var clean bool
				if err := f.pool.QueryRow(f.ctx, `SELECT webauthn_user_handle IS NULL AND NOT EXISTS(SELECT FROM webauthn_credentials WHERE user_id=$1)
       AND NOT EXISTS(SELECT FROM security_notices WHERE account_id=$1 AND kind='passkey_added') FROM users WHERE id=$1`, a.user.ID).Scan(&clean); err != nil || !clean {
					t.Fatal("unexpected registration", err)
				}
			default:
				f.checkFirst(t, a, nil, "")
			}
		})
	}
}

func TestT25FirstSlotIntegration(t *testing.T) {
	t.Run("two earned proofs", func(t *testing.T) {
		f := newT22AFixture(t, time.Minute)
		a := f.withoutMFA(t, "password_only")
		email := f.earnProof(t, a, firstPasskeyProofPath, "")
		sms := f.earnChannelProof(t, a, firstPasskeyProofPath, "", "sms")
		one := f.maintenanceRequest(t, f.one, a, "POST", t25Start, `{"name":"Travel key"}`, email)
		two := f.maintenanceRequest(t, f.two, a, "POST", t25Start, `{"name":"Travel key"}`, sms)
		start, results := make(chan struct{}), make(chan *httptest.ResponseRecorder, 2)
		go func() { <-start; results <- t22aServe(f.one, one) }()
		go func() { <-start; results <- t22aServe(f.two, two) }()
		close(start)
		winner, other := <-results, <-results
		if other.Code == 200 {
			winner, other = other, winner
		}
		var options protocol.CredentialCreation
		if winner.Code != 200 || other.Code != 409 || !bytes.Contains(other.Body.Bytes(), []byte("enrollment_in_progress")) || json.Unmarshal(winner.Body.Bytes(), &options) != nil {
			t.Fatal("concurrent starts", winner.Code, other.Code)
		}
		var atomic bool
		if err := f.pool.QueryRow(f.ctx, `SELECT
   (SELECT count(*) FROM session_auth.attempt WHERE account=$1 AND flow='ordinary_registration' AND state='open')=1 AND
   (SELECT count(*) FROM first_passkey_enrollment_action_proofs WHERE user_id=$1)=1 AND
   (SELECT count(*) FROM session_auth.proof_use WHERE realm='session_auth/actionproof/spend/v1')=1`, a.user.ID).Scan(&atomic); err != nil || !atomic {
			t.Fatal("first slot and proof spend", err)
		}
		f.checkFirst(t, a, nil, "")
		key := newSignupAuthenticator(t, &options)
		body := key.credential(t, &options, true)
		if r := sqlRequest(t, f.two, newPortalTestClient(t, f.browser.origin), "POST", t25Finish, body, a.cookie, a.sid, false); r.Code != 401 {
			t.Fatal("foreign browser", r.Code)
		}
		options.Response.Challenge[0] ^= 1
		if r := sqlRequest(t, f.two, f.browser, "POST", t25Finish, key.credential(t, &options, true), a.cookie, a.sid, false); r.Code != 400 {
			t.Fatal("foreign challenge", r.Code)
		}
		foreign := f.withoutMFA(t, "password_only")
		if r := sqlRequest(t, f.two, f.browser, "POST", t25Finish, body, foreign.cookie, foreign.sid, false); r.Code != 400 {
			t.Fatal("foreign account", r.Code)
		}
		login := loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": a.name, "password": a.secret})
		otherSession := sqlRequest(t, f.two, f.browser, "POST", "/api/v1/auth/login", []byte(login), nil, "", false)
		if otherSession.Code != 204 || len(otherSession.Result().Cookies()) != 1 {
			t.Fatal("second session", otherSession.Code)
		}
		if r := sqlRequest(t, f.two, f.browser, "POST", t25Finish, body, otherSession.Result().Cookies()[0], otherSession.Header().Get(portalSessionHeader), false); r.Code != 403 {
			t.Fatal("foreign SID", r.Code)
		}
		f.completeRace(t, a, t25Finish, string(body), 201)
		f.checkFirst(t, a, key, "suppressed")
		fresh := sqlRequest(t, f.two, f.browser, "POST", "/api/v1/auth/login", []byte(login), nil, "", false)
		if fresh.Code != 204 || len(fresh.Result().Cookies()) != 1 {
			t.Fatal("reconciliation login", fresh.Code)
		}
		read := sqlRequest(t, f.one, f.browser, "GET", "/api/v1/auth/webauthn/keys", nil, fresh.Result().Cookies()[0], fresh.Header().Get(portalSessionHeader), false)
		var keys []webauthnCredentialPolicyResponse
		if read.Code != 200 || json.Unmarshal(read.Body.Bytes(), &keys) != nil || len(keys) != 1 || keys[0].Name != "Travel key" || !keys[0].UserVerified || !keys[0].CanRemove {
			t.Fatal("reconciliation inventory", read.Code)
		}
	})
	t.Run("expiry under notice lock", func(t *testing.T) {
		f := newT22AFixture(t, 4*time.Second)
		a := f.signIn(t, "password_only")
		f.earn(t, &a)
		options := f.firstOptions(t, a, "")
		var deadline time.Time
		if err := f.pool.QueryRow(f.ctx, "SELECT deadline FROM session_auth.attempt WHERE account=$1 AND flow='ordinary_registration'", a.user.ID).Scan(&deadline); err != nil {
			t.Fatal(err)
		}
		a.grant = ""
		body := newSignupAuthenticator(t, options).credential(t, options, true)
		req := f.maintenanceRequest(t, f.two, a, "POST", t25Finish, string(body), "")
		maintenanceDenied(t, f.expireAtOutbox(t, req, deadline, "record_security_notice_v1"))
		f.checkFirst(t, a, nil, "")
	})
}
