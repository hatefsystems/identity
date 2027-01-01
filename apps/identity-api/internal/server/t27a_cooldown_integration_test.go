//go:build integration

package server

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/testaccount"
)

// Anchor the synthetic history to the real ceremony's SQL deadline before UV
// earns its contact binding. Neither the grant nor the pending row is edited.
func (f *t22aFixture) earnCooldownUV(t *testing.T, a *t22aActor, offset time.Duration) (time.Time, time.Time) {
	t.Helper()
	r := sqlRequest(t, f.one, f.browser, "POST", "/api/v1/auth/stepup/challenge", []byte("{}"), a.cookie, a.sid, false)
	var challenge stepUpChallengeResponse
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &challenge) != nil || challenge.WebAuthn == nil {
		t.Fatal("UV challenge", r.Code)
	}
	var deadline time.Time
	if err := f.pool.QueryRow(f.ctx, `SELECT deadline FROM session_auth.attempt
		WHERE account=$1 AND flow='ordinary_stepup' AND state='open'`, a.user.ID).Scan(&deadline); err != nil {
		t.Fatal(err)
	}
	eligible := deadline.Add(offset)
	blob, err := contactproof.Seal(f.ctx, f.cipher, a.user.ID, "email", *a.user.Email, contactproof.EmailOTP,
		eligible.Add(-24*time.Hour), contactproof.OriginMaintenance)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.New(f.pool).PutContactVerificationEvidence(f.ctx, db.PutContactVerificationEvidenceParams{UserID: a.user.ID, Channel: "email", EvidenceEncrypted: blob}); err != nil {
		t.Fatal(err)
	}
	testaccount.SeedAssociation(f.ctx, t, f.pool, f.cipher, a.user.ID, "email")
	body, err := json.Marshal(map[string]any{"method": stepup.MethodWebAuthn, "assertion": json.RawMessage(a.key.assertion(t, challenge.WebAuthn))})
	if err != nil {
		t.Fatal(err)
	}
	r = sqlRequest(t, f.two, f.browser, "POST", stepUpVerifyPath, body, a.cookie, a.sid, false)
	var grant stepUpVerifyResponse
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &grant) != nil || grant.Token == "" {
		t.Fatal("UV authority", r.Code)
	}
	a.grant = grant.Token
	return eligible, deadline
}

type t27ACooldownState struct {
	history, pending, credentials, sessions, grants, charges string
	proofs, nonces                                           int
}

// Compare entire rows, including retired generations and expired pending
// authority. Only the browser admission and the independent code claim advance
// on rollback. This fixture has no other request in flight.
func (f *t22aFixture) cooldownState(t *testing.T, a t22aActor) t27ACooldownState {
	t.Helper()
	var s t27ACooldownState
	err := f.pool.QueryRow(f.ctx, `SELECT
		(SELECT jsonb_agg(h ORDER BY association_id)::text FROM contact_associations h WHERE user_id=$1),
		(SELECT coalesce(jsonb_agg(p ORDER BY digest),'[]')::text FROM contact_change_attempts p WHERE user_id=$1),
		(SELECT jsonb_agg(k ORDER BY id)::text FROM webauthn_credentials k WHERE user_id=$1),
		(SELECT jsonb_agg(s ORDER BY sid)::text FROM session_auth.browser_session s WHERE account=$1),
		(SELECT jsonb_agg(g ORDER BY realm,key,jti_hash)::text FROM session_auth.proof_use g WHERE realm<>$2),
		(SELECT jsonb_agg(c ORDER BY charge_id)::text FROM session_auth.admission_charge c),
		(SELECT count(*) FROM session_auth.proof_use WHERE realm=$2),
		(SELECT count(*) FROM session_auth.nonce WHERE realm=$2 AND spent IS NOT NULL)`, a.user.ID, "browser:"+f.browser.origin).
		Scan(&s.history, &s.pending, &s.credentials, &s.sessions, &s.grants, &s.charges, &s.proofs, &s.nonces)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestT27ACooldownDecisionIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	pool := f.one.deps.SQLSessions.Login.Admission.Primary.Pool
	f.one.deps.SQLSessions.StepUp.Passkeys = sqlReplicaWithChallengeTTL(t, f.realLoginFixture, pool, nil, 4*time.Second).deps.WebAuthn
	q := db.New(f.pool)
	for _, tc := range []struct {
		name   string
		offset time.Duration // target maturity relative to the original UV expiry
		status int
	}{
		{"sole_target", -2 * time.Second, 409},
		{"survivor", -2 * time.Second, 200},
		{"expired", time.Hour, 403},
		{"coincident", 0, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := f.withoutMFA(t, "dual")
			replica, barrier := f.traceStatement(t, "record_security_notice_v1")
			phoneStatus := "eligible"
			if tc.name != "survivor" {
				f.maintenanceHistory(t, a, "phone", time.Hour)
				phoneStatus = "cooling"
			}
			spends := t27ContentionSpends(t, f)
			var charges int
			if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM session_auth.admission_charge WHERE budget LIKE 'contact-%'`).Scan(&charges); err != nil {
				t.Fatal(err)
			}
			eligible, deadline := f.earnCooldownUV(t, &a, tc.offset)
			a.user = f.stateVersion(t, a, false)
			before, err := q.GetCurrentPrimaryContacts(f.ctx, a.user.ID)
			if err != nil {
				t.Fatal(err)
			}
			if contact := f.t27Contact(t, a, "phone"); contact == nil || contact.RecoveryStatus != phoneStatus {
				t.Fatal("unexpected survivor before replacement")
			}
			if contact := f.t27Contact(t, a, "email"); contact == nil || contact.RecoveryStatus != "cooling" || contact.RecoveryEligibleAt == nil || !contact.RecoveryEligibleAt.Equal(eligible) {
				t.Fatal("expected original cooling email")
			}
			destination := tc.name + "@fixture.invalid"
			handle, body := t27ContentionStart(t, f, a, "email", destination, "")
			a.grant = ""
			t27ContentionOwnership(t, f, a, handle, "active", true)
			var authorized bool
			// The three UV and five email ownership debits are independently durable.
			err = f.pool.QueryRow(f.ctx, `SELECT p.authorization_method='webauthn_uv' AND p.authorization_expires_at=$2
				AND p.expires_at=date_trunc('milliseconds',$2::timestamptz) AND clock_timestamp()<p.expires_at
				AND s.revoked IS NULL AND least(s.idle_until,s.absolute_until)>$2
				AND EXISTS(SELECT FROM session_auth.proof_use g JOIN session_auth.proof_use e USING(key,jti_hash,valid_through)
					WHERE g.realm='session_auth/stepup/spend/v1' AND e.realm='session_auth/stepup/webauthn/earned/v1'
					AND g.key=b.key AND g.valid_through=$2 AND g.accepted>=e.accepted)
				AND (SELECT count(*) FROM session_auth.admission_charge WHERE budget LIKE 'contact-%')=$3
				FROM contact_change_attempts p JOIN session_auth.browser_session s ON s.account=p.user_id AND s.sid::text=p.session_id
				JOIN session_auth.primary_evidence b ON b.attempt_id=s.attempt_id
				WHERE p.user_id=$1 AND p.target='email'`, a.user.ID, deadline, charges+8).Scan(&authorized)
			if err != nil || !authorized || t27ContentionSpends(t, f) != spends+1 {
				t.Fatal("missing original UV, session, spend or admission charges", err)
			}
			req := f.maintenanceRequest(t, replica, a, "POST", "/api/v1/users/me/email/verify", body, "")
			original := f.cooldownState(t, a)
			hold, err := f.pool.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hold.Rollback(f.ctx) }()
			if _, err := hold.Exec(f.ctx, "LOCK TABLE security_notices IN SHARE ROW EXCLUSIVE MODE"); err != nil {
				t.Fatal(err)
			}
			// This write follows the transition check, replacement, evidence, version
			// and lifecycle writes. Observe the same SQL waiter across the boundary.
			boundary := eligible
			if deadline.Before(boundary) {
				boundary = deadline
			}
			r := f.expireAtStatement(t, hold, replica, barrier, req, boundary)
			now, err := q.SessionDecisionTime(f.ctx)
			if err != nil || now.Time.Before(boundary) || now.Time.Before(deadline.Truncate(time.Millisecond)) != (tc.status != 403) {
				t.Fatal("unexpected final authority window", err)
			}
			after := f.cooldownState(t, a)
			if after.proofs != original.proofs+1 || after.nonces != original.nonces+1 || after.charges != original.charges || after.grants != original.grants ||
				after.credentials != original.credentials || after.sessions != original.sessions || t27ContentionSpends(t, f) != spends+1 {
				t.Fatal("unexpected proof, charge, credential or session mutation")
			}
			if tc.status == 200 {
				if r.Code != 200 || r.Header().Get(session.HeaderAuthInvalidated) != "true" || after.pending != "[]" {
					t.Fatal("eligible alternate did not allow replacement", r.Code)
				}
				t27ContentionOwnership(t, f, a, handle, "spent", false)
				u := f.checkT27Decision(t, a, before, "email", "replaced", "no_admitted_route")
				var replaced bool
				err := f.pool.QueryRow(f.ctx, `SELECT count(*)=3 AND count(*) FILTER (WHERE end_reason='replaced' AND recovery_eligible_at=$2)=1
					AND count(*) FILTER (WHERE ended_at IS NULL AND recovery_eligible_at>clock_timestamp())=1
					FROM contact_associations WHERE user_id=$1 AND channel='email'`, u.ID, eligible).Scan(&replaced)
				if err != nil || !replaced || u.Email == nil || *u.Email != destination {
					t.Fatal("incorrect replacement history or destination", err)
				}
				current, err := q.CurrentRecoveryContact(f.ctx, db.CurrentRecoveryContactParams{UserID: u.ID, Channel: "email"})
				if err != nil || bytes.Equal(current.EvidenceEncrypted, before.EmailEvidence) || current.InitialRegistration || current.AuthVersion != u.AuthVersion {
					t.Fatal("replacement did not establish fresh maintenance evidence", err)
				}
				requireLoginHTTPDenial(t, sqlRequest(t, f.one, f.browser, "HEAD", "/api/v1/users/me", nil, a.cookie, a.sid, false), 401)
				return
			}
			want, status := "last_recovery_contact", "eligible"
			if tc.status == 403 {
				want = "insufficient_user_authentication"
				t27ContentionDenied(t, r)
			} else {
				requireLoginHTTPDenial(t, r, 409)
			}
			if tc.offset > 0 {
				status = "cooling"
			}
			if r.Code != tc.status || errorBody(t, r) != want || r.Header().Get(session.HeaderAuthInvalidated) != "" {
				t.Fatal("incorrect final decision", r.Code, errorBody(t, r))
			}
			if after.history != original.history || after.pending != original.pending {
				t.Fatal("rollback changed history or frozen pending authority")
			}
			f.checkT27Decision(t, a, before, "email", "", "")
			t27ContentionOwnership(t, f, a, handle, "claimed", true)
			if c := f.t27Contact(t, a, "email"); c == nil || c.Value != *a.user.Email || c.RecoveryStatus != status || c.RecoveryEligibleAt == nil || !c.RecoveryEligibleAt.Equal(eligible) {
				t.Fatal("original email eligibility not preserved")
			}
			if c := f.t27Contact(t, a, "phone"); c == nil || c.RecoveryStatus != phoneStatus {
				t.Fatal("alternate eligibility changed")
			}
		})
	}
}

func TestT27ACooldownDenialsIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for _, reason := range []string{"revoked_session", "stale_version", "last_verified_contact", "email_removal_unavailable"} {
		t.Run(reason, func(t *testing.T) {
			a := f.withoutMFA(t, "dual")
			if reason == "last_verified_contact" {
				if _, err := f.pool.Exec(f.ctx, "DELETE FROM contact_verification_evidence WHERE user_id=$1 AND channel='email'", a.user.ID); err != nil {
					t.Fatal(err)
				}
			} else if reason != "email_removal_unavailable" {
				f.maintenanceHistory(t, a, "phone", time.Hour)
			}
			f.earnUV(t, &a, 1)
			a.user = f.stateVersion(t, a, false)
			before, err := db.New(f.pool).GetCurrentPrimaryContacts(f.ctx, a.user.ID)
			if err != nil {
				t.Fatal(err)
			}
			spends := t27ContentionSpends(t, f)
			var r *httptest.ResponseRecorder
			target, want := "email", reason
			if reason == "revoked_session" || reason == "stale_version" {
				handle, body := t27ContentionStart(t, f, a, target, reason+"@fixture.invalid", "")
				a.grant = ""
				spends++
				req := f.maintenanceRequest(t, f.two, a, "POST", "/api/v1/users/me/email/verify", body, "")
				if reason == "revoked_session" {
					r = f.revokedWhileWaiting(t, a, req)
				} else {
					hold, err := f.pool.Begin(f.ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = hold.Rollback(f.ctx) }()
					if _, err := hold.Exec(f.ctx, "UPDATE users SET auth_version=auth_version+1 WHERE id=$1", a.user.ID); err != nil {
						t.Fatal(err)
					}
					r = f.commitWhileWaiting(t, hold, req, "GetUserByIDForUpdate")
				}
				t27ContentionOwnership(t, f, a, handle, "claimed", true)
				if reason == "stale_version" {
					a.user = f.stateVersion(t, a, true)
					before.AuthVersion++
				}
				t27ContentionDenied(t, r)
				want = "insufficient_user_authentication"
				if r.Code != 403 {
					t.Fatal("wrong locked parent denial", r.Code)
				}
			} else {
				if reason == "last_verified_contact" {
					target = "phone"
				}
				r = t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "DELETE", "/api/v1/users/me/"+target, "", ""))
				requireLoginHTTPDenial(t, r, 409)
			}
			if errorBody(t, r) != want || r.Header().Get(session.HeaderAuthInvalidated) != "" || t27ContentionSpends(t, f) != spends {
				t.Fatal("contact denial disclosed state or consumed authority", r.Code, errorBody(t, r))
			}
			f.checkT27Decision(t, a, before, target, "", "")
		})
	}
}
