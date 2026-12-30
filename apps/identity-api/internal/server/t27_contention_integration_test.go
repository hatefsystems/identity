//go:build integration

package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

const t27ContentionAccountLock = "SELECT pg_advisory_xact_lock($1::bigint)"

func t27ContentionStart(t *testing.T, f *t22aFixture, a t22aActor, target, destination, proof string) (string, string) {
	t.Helper()
	body := loginHTTPBody(t, map[string]string{target: destination})
	r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", "/api/v1/users/me/"+target+"/send-code", body, proof))
	var pending phoneSendCodeResponse
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &pending) != nil || pending.VerificationID == "" {
		t.Fatal("contact start", target, r.Code)
	}
	return pending.VerificationID, loginHTTPBody(t, map[string]string{"verification_id": pending.VerificationID, "code": f.delivery.last()})
}

// Claim is irreversible before the account lock. Only the committing finish
// spends it; a competing removal can cancel the pending row but not refund it.
func t27ContentionOwnership(t *testing.T, f *t22aFixture, a t22aActor, handle, state string, pending bool) {
	t.Helper()
	code := sha256.Sum256([]byte("contact\x00" + handle))
	attempt := sha256.Sum256([]byte(handle))
	var got string
	var retained bool
	err := f.pool.QueryRow(f.ctx, `SELECT c.state, EXISTS(SELECT FROM contact_change_attempts p
		WHERE p.user_id=$1 AND p.digest=$2 AND p.session_id=$3 AND p.auth_version=$4 AND p.expires_at=c.deadline)
		FROM session_auth.contact_code c WHERE c.domain='contact' AND c.digest=$5`,
		a.user.ID, attempt[:], a.sid, a.user.AuthVersion, code[:]).Scan(&got, &retained)
	if err != nil || got != state || retained != pending {
		t.Fatalf("ownership state=%s pending=%t, want %s/%t: %v", got, retained, state, pending, err)
	}
}

// Count both spend ledgers across the isolated fixture, excluding DPoP and
// code admissions. The subtests are sequential and measure only their delta.
func t27ContentionSpends(t *testing.T, f *t22aFixture) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM session_auth.proof_use
		WHERE realm IN ('session_auth/stepup/spend/v1','session_auth/actionproof/spend/v1')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func t27ContentionDenied(t *testing.T, r *httptest.ResponseRecorder) {
	t.Helper()
	maintenanceDenied(t, r)
	requireLoginNoCookie(t, r)
	if r.Header().Get(session.HeaderAuthInvalidated) != "" {
		t.Fatal("denied contact action reported a committed change")
	}
}

func TestT27ContentionWritersIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for i, tc := range []struct{ winner, waiter string }{
		{"replace phone", "remove phone"},
		{"remove phone", "replace phone"},
		{"remove phone", "remove phone"},
		// Distinct slots permit two live attempts, not two copies of one code.
		{"replace phone", "replace email"},
	} {
		t.Run(tc.winner+" before "+tc.waiter, func(t *testing.T) {
			a := f.signIn(t, "dual")
			before, err := db.New(f.pool).GetCurrentPrimaryContacts(f.ctx, a.user.ID)
			if err != nil {
				t.Fatal(err)
			}
			phone := fmt.Sprintf("+98912997%04d", i)
			prepare := func(s *Server, actor t22aActor, operation string) (*http.Request, string) {
				t.Helper()
				if operation == "remove phone" {
					return f.maintenanceRequest(t, s, actor, "DELETE", "/api/v1/users/me/phone", "", ""), ""
				}
				target, destination := "phone", phone
				if operation == "replace email" {
					target, destination = "email", uuid.NewString()+"@fixture.invalid"
				}
				handle, body := t27ContentionStart(t, f, actor, target, destination, "")
				actor.grant = ""
				return f.maintenanceRequest(t, s, actor, "POST", "/api/v1/users/me/"+target+"/verify", body, ""), handle
			}
			observer := f.actionWaitObserver(t)
			first, finalizing := f.traceStatement(t, "SET CONSTRAINTS ALL IMMEDIATE")
			second, locking := f.traceStatement(t, t27ContentionAccountLock)
			spends := t27ContentionSpends(t, f)
			f.earnUV(t, &a, 2)
			one, winnerID := prepare(first, a, tc.winner)
			f.earn(t, &a)
			two, waiterID := prepare(second, a, tc.waiter)

			// Both replicas have independent grants and DPoP admissions. Release
			// the winner only after PostgreSQL identifies it as the blocker.
			ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
			defer cancel()
			won, lost := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
			go func() { lost <- t22aServe(second, two.WithContext(ctx)) }()
			locking.waitForEntry(ctx, t, lost)
			go func() { won <- t22aServe(first, one.WithContext(ctx)) }()
			finalizing.waitForEntry(ctx, t, won)
			close(locking.release)
			f.waitForActionLock(ctx, t, observer, finalizing.pid, t27ContentionAccountLock, a, lost)
			close(finalizing.release)
			await := func(result <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
				t.Helper()
				select {
				case r := <-result:
					return r
				case <-ctx.Done():
					t.Fatal("contact writer did not finish after lock release")
					return nil
				}
			}
			winner := await(won)
			t27ContentionDenied(t, await(lost))
			status, operation := 204, "removed"
			if winnerID != "" {
				status, operation = 200, "replaced"
				t27ContentionOwnership(t, f, a, winnerID, "spent", false)
			}
			if waiterID != "" {
				t27ContentionOwnership(t, f, a, waiterID, "claimed", tc.waiter == "replace email")
			}
			if winner.Code != status || winner.Header().Get(session.HeaderAuthInvalidated) != "true" {
				t.Fatal("expected only the first replica to commit", winner.Code)
			}
			// The winner always spends UV. The waiter's TOTP is spent only
			// when it authorized an earlier, already committed start.
			var totpSpent bool
			err = f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT FROM session_auth.accepted_step s
				JOIN session_auth.proof_use p ON p.jti_hash=sha256(uuid_send(s.source_id))
				WHERE s.account=$1 AND s.purpose='stepup' AND p.realm='session_auth/stepup/spend/v1')`, a.user.ID).Scan(&totpSpent)
			if err != nil || totpSpent != (waiterID != "") || t27ContentionSpends(t, f) != spends+1+boolCount(totpSpent) {
				t.Fatal("unexpected contact grant spend", err)
			}
			u := f.checkT27Decision(t, a, before, "phone", operation, "no_admitted_route")
			if operation == "replaced" {
				ev, err := contactproof.Read(f.ctx, db.New(f.pool), f.cipher, u.ID, contactproof.Phone)
				if err != nil || ev == nil || ev.Destination != phone || ev.Method != contactproof.SMSOTP || ev.Origin != contactproof.OriginMaintenance ||
					u.PhoneBlindIndex == nil || *u.PhoneBlindIndex != (phoneFakeIndexer{}).Compute(phone) {
					t.Fatal("replacement did not persist the exact new phone and evidence", err)
				}
			}
		})
	}
}

func TestT27ContentionDependenciesIntegration(t *testing.T) {
	f := newT23AFixture(t)
	for i, tc := range []struct{ action, change string }{
		{"replace", "target evidence"}, {"replace", "authorizing evidence"},
		{"replace", "role"}, {"replace", "repair"},
		{"remove", "suspension"}, {"remove", "version"}, {"remove", "proof taken"},
	} {
		t.Run(tc.action+" after "+tc.change, func(t *testing.T) {
			a := f.withoutMFA(t, "password_only")
			proof := f.earnProof(t, a, contactChangeProofPath, "phone")
			handle, body := t27ContentionStart(t, f.t22aFixture, a, "phone", fmt.Sprintf("+98912998%04d", i), proof)
			var req *http.Request
			var removal string
			if tc.action == "remove" {
				// A denied DELETE must not cancel the existing replacement.
				removal = f.earnProof(t, a, contactRemovalProofPath, "phone")
				req = f.maintenanceRequest(t, f.two, a, "DELETE", "/api/v1/users/me/phone", "", removal)
			} else {
				req = f.maintenanceRequest(t, f.two, a, "POST", "/api/v1/users/me/phone/verify", body, "")
			}
			spends := t27ContentionSpends(t, f.t22aFixture)
			want, err := db.New(f.pool).GetCurrentPrimaryContacts(f.ctx, a.user.ID)
			if err != nil {
				t.Fatal(err)
			}
			pool := f.pool
			var repair t23aGrant
			if tc.change == "repair" {
				repair = f.grant(t, a.realLoginAccount)
				pool = f.repair
			}
			hold, err := pool.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hold.Rollback(f.ctx) }()
			marker := "GetUserByIDForUpdate"
			digest := sha256.Sum256([]byte(removal))
			switch tc.change {
			case "target evidence", "authorizing evidence":
				// Keep both destinations verified and the version unchanged. Only
				// the original association or the old authorizing evidence differs.
				marker = "SELECT channel FROM public.contact_verification_evidence"
				channel, destination, method, evidence := "phone", a.phone, contactproof.SMSOTP, &want.PhoneEvidence
				if tc.change == "authorizing evidence" {
					channel, destination, method, evidence = "email", *a.user.Email, contactproof.EmailOTP, &want.EmailEvidence
				}
				*evidence, err = contactproof.Seal(f.ctx, f.cipher, a.user.ID, channel, destination, method, time.Now(), contactproof.OriginMaintenance)
				if err == nil {
					_, err = hold.Exec(f.ctx, `UPDATE contact_verification_evidence SET evidence_encrypted=$3 WHERE user_id=$1 AND channel=$2`, a.user.ID, channel, *evidence)
				}
			case "role":
				if _, err = db.New(hold).GetUserByIDForUpdate(f.ctx, a.user.ID); err == nil {
					_, err = hold.Exec(f.ctx, `INSERT INTO user_roles(user_id,role_id) VALUES($1,'support')`, a.user.ID)
				}
			case "repair":
				marker = t27ContentionAccountLock
				want.AuthVersion++
				err = f.stageRepair(f.ctx, hold, repair)
			case "suspension":
				want.Status = "suspended"
				want.AuthVersion++ // The status trigger advances the version.
				_, err = hold.Exec(f.ctx, `UPDATE users SET status='suspended' WHERE id=$1`, a.user.ID)
			case "version":
				want.AuthVersion++
				_, err = hold.Exec(f.ctx, `UPDATE users SET auth_version=auth_version+1 WHERE id=$1`, a.user.ID)
			case "proof taken":
				marker = "DELETE FROM public.contact_management_action_proofs"
				_, err = hold.Exec(f.ctx, `DELETE FROM contact_management_action_proofs WHERE user_id=$1 AND digest=$2`, a.user.ID, digest[:])
			}
			if err != nil {
				t.Fatal("staging independent contact dependency", err)
			}
			t27ContentionDenied(t, f.commitWhileWaiting(t, hold, req, marker))
			if tc.change == "repair" {
				f.assertBarrier(t, repair, true, true, "")
			}
			q := db.New(f.pool)
			role, err := q.UserHasPrivilegedRole(f.ctx, a.user.ID)
			if err != nil || role != (tc.change == "role") {
				t.Fatal("unexpected role outcome", err)
			}
			got, err := q.GetCurrentPrimaryContacts(f.ctx, a.user.ID)
			if err != nil || !reflect.DeepEqual(got, want) || t27ContentionSpends(t, f.t22aFixture) != spends {
				t.Fatal("denial changed contact state or spent additional authority", err)
			}
			state := "claimed"
			if tc.action == "remove" {
				state = "active"
				var retained bool
				err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT FROM contact_management_action_proofs WHERE user_id=$1 AND digest=$2)`, a.user.ID, digest[:]).Scan(&retained)
				if err != nil || retained != (tc.change != "proof taken") {
					t.Fatal("unexpected removal proof outcome", err)
				}
			}
			t27ContentionOwnership(t, f.t22aFixture, a, handle, state, true)
			u := f.stateVersion(t, a, want.AuthVersion != a.user.AuthVersion)
			if u.LifecycleRevision != a.user.LifecycleRevision {
				t.Fatal("denial advanced lifecycle revision")
			}
			f.checkT27Intents(t, u, "mobile", "", "")
		})
	}
}
