//go:build integration

package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func TestT27OwnershipDecisionRollbackIntegration(t *testing.T) {
	for _, mode := range []string{"policy", "alternate evidence", "notice insert", "companion audit", "cooldown audit", "notice lock expiry"} {
		t.Run(mode, func(t *testing.T) {
			f := newT22AFixture(t, 4*time.Second)
			a := f.withoutMFA(t, "dual")
			if mode == "alternate evidence" {
				// Corruption predates earning: no substitution or version mismatch
				// can mask a failure to authenticate the prospective recipient.
				if _, err := f.pool.Exec(f.ctx, `UPDATE contact_verification_evidence SET evidence_encrypted=$2
					WHERE user_id=$1 AND channel='phone'`, a.user.ID, bytes.Repeat([]byte{6}, 100)); err != nil {
					t.Fatal(err)
				}
			}
			f.earnUV(t, &a, 1)
			a.user = f.stateVersion(t, a, false)
			q := db.New(f.pool)
			before, err := q.GetCurrentPrimaryContacts(f.ctx, a.user.ID)
			if err != nil {
				t.Fatal(err)
			}
			const root = "/api/v1/users/me/email"
			r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", root+"/send-code", `{"email":"replacement@fixture.invalid"}`, ""))
			var start phoneSendCodeResponse
			if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &start) != nil || start.VerificationID == "" {
				t.Fatal("ownership was not admitted", r.Code)
			}
			a.grant = ""
			body := loginHTTPBody(t, map[string]string{"verification_id": start.VerificationID, "code": f.delivery.last()})
			req := f.maintenanceRequest(t, f.two, a, "POST", root+"/verify", body, "")
			// Only this subtest's disposable database rejects the specified write.
			switch mode {
			case "policy":
				_, err = f.pool.Exec(f.ctx, "UPDATE security_notice_policies SET admit_new=false WHERE revision=1")
			case "notice insert":
				_, err = f.pool.Exec(f.ctx, `ALTER TABLE security_notices ADD CONSTRAINT reject_notice CHECK (kind <> 'email_replaced')`)
			case "cooldown audit":
				_, err = f.pool.Exec(f.ctx, `ALTER TABLE event_outbox ADD CONSTRAINT reject_cooldown CHECK (
                    CASE WHEN security_change AND payload::jsonb->>'event_type'='security.change.contact'
                    THEN (payload::jsonb->>'payload')::jsonb->>'operation' <> 'cooldown_started' ELSE true END) NOT VALID`)
			case "companion audit":
				_, err = f.pool.Exec(f.ctx, `ALTER TABLE event_outbox ADD CONSTRAINT reject_companion CHECK (
					CASE WHEN security_change AND payload::jsonb->>'event_type'='security.change.contact'
					THEN (payload::jsonb->>'payload')::jsonb->>'operation' <> 'verified' ELSE true END) NOT VALID`)
			}
			if err != nil {
				t.Fatal(err)
			}
			if mode == "notice lock expiry" {
				hold, err := f.pool.Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = hold.Rollback(f.ctx) }()
				if _, err := hold.Exec(f.ctx, "LOCK TABLE security_notices IN SHARE ROW EXCLUSIVE MODE"); err != nil {
					t.Fatal(err)
				}
				replica, barrier := f.traceStatement(t, "record_security_notice_v1")
				maintenanceDenied(t, f.expireAtStatement(t, hold, replica, barrier, req, start.ExpiresAt))
			} else {
				r = t22aServe(f.two, req)
				requireLoginHTTPDenial(t, r, 503)
				if errorBody(t, r) != "temporarily_unavailable" || r.Header().Get(session.HeaderAuthInvalidated) != "" {
					t.Fatal("known rollback signalled a security change")
				}
			}
			f.checkT27Decision(t, a, before, "email", "", "")
			var intact bool
			if err := f.pool.QueryRow(f.ctx, `SELECT count(*)=2 AND bool_and(initial_registration AND (ended_at IS NULL)=(channel='email' OR NOT $2)) FROM contact_associations WHERE user_id=$1`, a.user.ID, mode == "alternate evidence").Scan(&intact); err != nil || !intact {
				t.Fatal("rollback did not preserve birth associations", err)
			}
			t27ContentionOwnership(t, f, a, start.VerificationID, "claimed", true)
			maintenanceDenied(t, t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", root+"/verify", body, "")))
		})
	}
}

func TestT27RemovalNoticeRollbackIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	a := f.withoutMFA(t, "password_only")
	proof := f.earnChannelProof(t, a, contactRemovalProofPath, "phone", "sms")
	if _, err := f.pool.Exec(f.ctx, "UPDATE security_notice_policies SET admit_new=false WHERE revision=1"); err != nil {
		t.Fatal(err)
	}
	r := t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "DELETE", "/api/v1/users/me/phone", "", proof))
	requireLoginHTTPDenial(t, r, 503)
	u := f.stateVersion(t, a, false)
	f.checkT27Intents(t, u, "mobile", "", "")
	var intact bool
	digest := sha256.Sum256([]byte(proof))
	if err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT FROM contact_management_action_proofs WHERE user_id=$1 AND digest=$2)
		AND EXISTS(SELECT FROM contact_verification_evidence WHERE user_id=$1 AND channel='phone')`, a.user.ID, digest[:]).Scan(&intact); err != nil || !intact || !bytes.Equal(u.PhoneEncrypted, a.user.PhoneEncrypted) {
		t.Fatal("removal did not roll back proof, association and verification", err)
	}
}

func TestT27ScopedAuthorityAndAmbiguousSubmissionIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	a := f.withoutMFA(t, "password_only")
	proof := f.earnProof(t, a, contactChangeProofPath, "phone")
	const root = "/api/v1/users/me/phone"
	const destination = `{"phone":"+989129998888"}`
	maintenanceDenied(t, t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "DELETE", root, "", proof)))
	maintenanceDenied(t, t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", "/api/v1/users/me/email/send-code", `{"email":"other@fixture.invalid"}`, proof)))
	if f.delivery.calls != 1 {
		t.Fatal("wrong purpose or target reached delivery")
	}
	f.delivery.err = errors.New("synthetic uncertain submission")
	r := t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "POST", root+"/send-code", destination, proof))
	requireLoginHTTPDenial(t, r, 503)
	if errorBody(t, r) != "outcome_unknown" || f.delivery.calls != 2 {
		t.Fatal("ambiguous send retried or reported a definitive result")
	}
	maintenanceDenied(t, t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", root+"/send-code", destination, proof)))
	var intact bool
	if err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT FROM contact_change_attempts WHERE user_id=$1 AND target='phone')
		AND NOT EXISTS(SELECT FROM contact_management_action_proofs WHERE user_id=$1)`, a.user.ID).Scan(&intact); err != nil || !intact || f.delivery.calls != 2 {
		t.Fatal("unknown send refunded authority or replayed", err)
	}
	f.checkT27Intents(t, f.stateVersion(t, a, false), "mobile", "", "")
}

func TestT27SupersessionIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	a := f.withoutMFA(t, "password_only")
	if _, err := f.pool.Exec(f.ctx, "UPDATE users SET email=NULL WHERE id=$1", a.user.ID); err != nil {
		t.Fatal(err)
	}
	a.user = f.stateVersion(t, a, false)
	before, err := db.New(f.pool).GetCurrentPrimaryContacts(f.ctx, a.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	const root = "/api/v1/users/me/email"
	proof := f.earnChannelProof(t, a, contactRemovalProofPath, "email", "sms")
	r := t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "DELETE", root, "", proof))
	if r.Code != 204 || r.Body.Len() != 0 || r.Header().Get(session.HeaderAuthInvalidated) != "" {
		t.Fatal("scoped absent-email removal", r.Code)
	}
	maintenanceDenied(t, t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "DELETE", root, "", proof)))
	f.checkT27Decision(t, a, before, "email", "", "")

	a = f.signIn(t, "dual")
	f.earnUV(t, &a, 2)
	old, oldBody := t27ContentionStart(t, f, a, "email", "old-attempt@fixture.invalid", "")
	f.earn(t, &a)
	current, body := t27ContentionStart(t, f, a, "email", "current-attempt@fixture.invalid", "")
	a.grant = ""
	// Rebuild the service and restricted pool without either replica's state.
	f.one.deps.SQLSessions.Login.Admission.Primary.Pool.Close()
	f.two.deps.SQLSessions.Login.Admission.Primary.Pool.Close()
	restarted := f.openReplica()
	maintenanceDenied(t, t22aServe(restarted, f.maintenanceRequest(t, restarted, a, "POST", root+"/verify", oldBody, "")))
	maintenanceDenied(t, t22aServe(restarted, f.maintenanceRequest(t, restarted, a, "POST", root+"/send-code", `{"email":"unearned@fixture.invalid"}`, current)))
	t27ContentionOwnership(t, f, a, old, "active", false)
	t27ContentionOwnership(t, f, a, current, "active", true)
	r = t22aServe(restarted, f.maintenanceRequest(t, restarted, a, "POST", root+"/verify", body, ""))
	if r.Code != 200 || r.Header().Get(session.HeaderAuthInvalidated) != "true" || f.delivery.calls != 3 {
		t.Fatal("restart lost the current attempt or repeated delivery", r.Code)
	}
	t27ContentionOwnership(t, f, a, current, "spent", false)
	u := f.stateVersion(t, a, true)
	if u.Email == nil || *u.Email != "current-attempt@fixture.invalid" {
		t.Fatal("superseded destination won")
	}
	f.checkT27Intents(t, u, "email", "replaced", "no_admitted_route")
}
