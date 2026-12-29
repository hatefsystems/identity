//go:build integration

package server

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
)

func TestT24SQLHashTimeAuthorityIntegration(t *testing.T) {
	f := newT23AFixture(t)
	for _, mode := range []string{"control", "session_revocation", "security_version", "proof_expiry", "repair_barrier", "policy_epoch"} {
		t.Run(mode, func(t *testing.T) {
			a := f.signIn(t, "dual")
			var repair t23aGrant
			if mode == "repair_barrier" {
				repair = f.grant(t, a.realLoginAccount)
			}
			issuer := f.one.deps.SQLSessions.StepUp
			if mode == "proof_expiry" {
				// Allow a full second for HTTP delivery, but expire inside the
				// normal two-second action budget. Never rewrite earned evidence.
				issuer.TTL = 1500 * time.Millisecond
				t.Cleanup(func() { issuer.TTL = f.ttl })
			}
			f.earn(t, &a, stepup.PasswordPurpose("change"))
			var source uuid.UUID
			var deadline time.Time
			err := f.pool.QueryRow(f.ctx, `SELECT f.source_id, least(f.accepted+$3::bigint*interval '1 microsecond',
				f.valid_through,s.idle_until,s.absolute_until)
				FROM session_auth.accepted_step f JOIN session_auth.browser_session s ON s.account=f.account
				WHERE f.account=$1 AND s.sid=$2 AND f.purpose='stepup'`, a.user.ID, a.sid, issuer.TTL.Microseconds()).Scan(&source, &deadline)
			if err != nil || source == uuid.Nil {
				t.Fatal("missing earned password-change step", err)
			}

			// The HTTP call cannot advance until each independent transaction
			// commits. Probe both native operations, not a later SQL lock wait.
			var epoch int64
			var probes int
			checkLocks := func(ctx context.Context) {
				t.Helper()
				parent, ok := session.FromContext(ctx)
				if !ok || parent.SQLSource() == uuid.Nil || parent.ID != a.sid || parent.DPoPJKT != f.browser.jkt {
					t.Fatal("missing admitted SQL parent")
				}
				err := (session.PrimaryDB{Pool: f.pool}).Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
					if err := tx.QueryRow(ctx, `SELECT epoch FROM username_active_policy WHERE singleton FOR UPDATE NOWAIT`).Scan(&epoch); err != nil {
						return err
					}
					// Includes the account advisory lock, user row and exact SID.
					_, err := session.LockActionTx(ctx, tx, parent)
					return err
				})
				if err != nil {
					t.Fatal("independent policy/account/session lock probe failed", err)
				}
				probes++
			}
			beforeHash := func(ctx context.Context) {
				if probes != 1 {
					t.Fatal("expected exactly one verification before hashing")
				}
				checkLocks(ctx)
				var live bool
				if err := f.pool.QueryRow(ctx, `SELECT clock_timestamp() < $1`, deadline).Scan(&live); err != nil || !live {
					t.Fatal("proof not live at hash entry", err)
				}
				var err error
				switch mode {
				case "session_revocation":
					_, err = f.pool.Exec(ctx, `UPDATE session_auth.browser_session SET revoked=clock_timestamp() WHERE sid=$1 AND account=$2`, a.sid, a.user.ID)
				case "security_version":
					_, err = f.pool.Exec(ctx, `UPDATE users SET auth_version=auth_version+1 WHERE id=$1`, a.user.ID)
				case "policy_epoch":
					_, err = f.pool.Exec(ctx, `UPDATE username_active_policy SET epoch=epoch+1 WHERE singleton`)
					epoch++
				case "repair_barrier":
					f.applyRepair(t, repair)
				}
				if err != nil {
					t.Fatal("concurrent authority transition", err)
				}
			}
			derived := false
			afterHash := func(ctx context.Context) {
				if mode == "proof_expiry" {
					// Hold only the derived result, never a deciding transaction.
					if _, err := f.pool.Exec(ctx, `SELECT pg_sleep_until($1)`, deadline); err != nil {
						t.Fatal("waiting for original proof deadline", err)
					}
				}
				derived = true
			}
			deps := f.two.deps
			deps.Passwords = deps.Passwords.WithDerivationChecksForTest(t, checkLocks, beforeHash, afterHash)
			replica := New(f.two.cfg, f.two.logger, deps)
			candidate := uuid.NewString()
			req := a.prepare(t, replica, f.browser, http.MethodPut, passwordPath, passwordMutationBody(t, "change", candidate))
			r := t22aServe(replica, req)
			if !derived || probes != 2 {
				t.Fatal("expected one verification and one completed hash", r.Code, probes)
			}

			var revoked, expired bool
			var currentEpoch int64
			var notices int
			err = f.pool.QueryRow(f.ctx, `SELECT s.revoked IS NOT NULL,clock_timestamp()>=$4,
				(SELECT epoch FROM username_active_policy WHERE singleton),
				(SELECT count(*) FROM security_notices WHERE account_id=s.account AND kind='password_changed')
				FROM session_auth.browser_session s JOIN session_auth.accepted_step f ON f.account=s.account
				WHERE s.account=$1 AND s.sid=$2 AND f.source_id=$3 AND f.purpose='stepup'`,
				a.user.ID, a.sid, source, deadline).Scan(&revoked, &expired, &currentEpoch, &notices)
			if err != nil || revoked != (mode == "session_revocation") || expired != (mode == "proof_expiry") || currentEpoch != epoch {
				t.Fatalf("authority witness: revoked=%t expired=%t epoch=%d: %v", revoked, expired, currentEpoch, err)
			}
			if mode == "control" {
				if r.Code != http.StatusNoContent || r.Header().Get(session.HeaderAuthInvalidated) != "true" || notices != 1 {
					t.Fatal("live authority did not commit one password change", r.Code, notices)
				}
				f.check(t, a, 1, "password", "changed")
				(&realPasswordFixture{realLoginFixture: f.realLoginFixture}).assertState(t, a.realLoginAccount, a.user.AuthVersion+1, &candidate)
				return
			}
			requireLoginHTTPDenial(t, r, http.StatusForbidden)
			if notices != 0 || r.Header().Get(session.HeaderAuthInvalidated) != "" {
				t.Fatal("rejected password change reported a committed mutation", notices)
			}
			// check counts the exact Step-up spend and all security intents,
			// including the login issuance and the separate repair winner.
			if mode == "repair_barrier" {
				f.assertBarrier(t, repair, true, true, "")
				f.check(t, a, 0, "arc", "repaired")
				current, err := db.New(f.pool).GetUserByID(f.ctx, a.user.ID)
				if err != nil || current.PasswordHash == nil || *current.PasswordHash != repair.hash {
					t.Fatal("concurrent repair verifier was not preserved", err)
				}
				return
			}
			expected := a
			if mode == "security_version" {
				expected.user.AuthVersion++ // Only the independent writer advanced it.
			}
			f.unchanged(t, expected, 0)
		})
	}
}
