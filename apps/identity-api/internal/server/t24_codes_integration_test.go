//go:build integration

package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/recovery"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
)

func TestT24PasswordSavedCodeLifecycleIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	q := db.New(f.pool)
	codes, err := recovery.New(recovery.Config{Count: 3}, q, recovery.WithTransacter(f.pool))
	if err != nil {
		t.Fatal(err)
	}
	// The current untyped codes earn restricted enrollment, not SQL login.
	// Both compositions consult the same primary account version.
	transactions, err := recovery.NewRedisTransactionStore(f.sessionClient)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := recovery.NewFlowService(codes, q, transactions, 0, contactproof.BindPrimaryEmail(f.cipher))
	if err != nil {
		t.Fatal(err)
	}
	recoveryServer := New(f.server.cfg, f.server.logger, Deps{RecoveryFlow: flow, SessionManager: f.manager})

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
			batch, err := codes.Generate(f.ctx, a.user.ID, a.user.AuthVersion, "203.0.113.8")
			if err != nil || len(batch.Codes) != 3 {
				t.Fatal("generate saved codes", err)
			}
			redeem := func(code string, version int64) (*http.Request, session.Session) {
				t.Helper()
				start, err := flow.Start(f.ctx, *a.user.Email)
				if err != nil {
					t.Fatal("start recovery", err)
				}
				body := loginHTTPBody(t, map[string]string{"transaction_id": start.TransactionID, "code": code})
				r := t22aServe(recoveryServer, loginHTTPRequest(t, f.browser, recoveryVerifyPath, body))
				if r.Code != 200 || len(r.Result().Cookies()) != 1 {
					t.Fatal("redeem saved code", r.Code)
				}
				req := httptest.NewRequestWithContext(f.ctx, "GET", "/", nil)
				req.AddCookie(r.Result().Cookies()[0])
				current, err := f.manager.Resolve(req)
				if err != nil || current.Kind != session.KindRecoveryEnrollment || current.Evidence.Earned.Profile != session.ProfileRepair ||
					current.UserID != a.user.ID.String() || !current.AuthVersionSet || current.AuthVersion != version {
					t.Fatal("expected version-bound restricted enrollment", err)
				}
				return req, current
			}
			inventory := func(want int) string {
				t.Helper()
				var total, active int
				var rows string
				err := f.pool.QueryRow(f.ctx, `SELECT count(*), count(*) FILTER (WHERE used_at IS NULL),
					COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.id),'[]')::text FROM recovery_codes r WHERE user_id=$1`,
					a.user.ID).Scan(&total, &active, &rows)
				if err != nil || total != want || active != want {
					t.Fatalf("saved codes: total=%d active=%d want=%d: %v", total, active, want, err)
				}
				return rows
			}
			priorRequest, prior := redeem(batch.Codes[0], a.user.AuthVersion)
			before := inventory(2)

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
				t.Fatal("password decision", r.Code)
			}
			if inventory(2) != before {
				t.Fatal("password decision altered the unspent saved codes")
			}
			version := a.user.AuthVersion
			resolved, err := f.manager.Resolve(priorRequest)
			if tc.event == "" {
				f.unchanged(t, a, 1)
				if err != nil || resolved != prior {
					t.Fatal("no-op changed prior restricted authority", err)
				}
			} else {
				f.check(t, a, 1, "password", tc.event)
				version++
				if !errors.Is(err, session.ErrAccountIneligible) {
					t.Fatal("password mutation did not fence prior restricted authority", err)
				}
			}

			// Probe replay at the code store, independent of the consumed transaction.
			for i, code := range batch.Codes {
				if i > 0 {
					redeem(code, version)
				}
				if err := codes.Verify(f.ctx, a.user.ID, code, "203.0.113.8"); !errors.Is(err, recovery.ErrInvalidCode) {
					t.Fatal("expected spent saved code rejection", err)
				}
				inventory(len(batch.Codes) - i - 1)
			}
		})
	}
}
