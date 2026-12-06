//go:build integration

package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func TestT23HTTPPasswordRemovalRequiresEligiblePrimaryAndVerifiedContactIntegration(t *testing.T) {
	f := newRealPasswordFixture(t, true)
	reader, err := pgxpool.NewWithConfig(f.ctx, f.pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.Close)
	for _, tc := range []struct {
		name         string
		key          bool
		unknownKeyUV bool
		contact      bool
		denial       string
	}{
		{name: "only-password", contact: true, denial: "last_credential"},
		{name: "key-without-uv-evidence", key: true, unknownKeyUV: true, contact: true, denial: "last_credential"},
		{name: "both-primaries-without-verification", key: true, denial: "last_verified_contact"},
		{name: "retained-passkey-and-contact", key: true, contact: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := f.account(t, "password_only", true)
			if tc.key {
				f.authenticator(t, a)
				if tc.unknownKeyUV {
					if _, err := f.pool.Exec(f.ctx, "UPDATE webauthn_credentials SET user_verified=false WHERE user_id=$1", a.user.ID); err != nil {
						t.Fatal(err)
					}
				}
			}
			if !tc.contact {
				if _, err := f.pool.Exec(f.ctx, "DELETE FROM contact_verification_evidence WHERE user_id=$1", a.user.ID); err != nil {
					t.Fatal(err)
				}
			}
			current, cookies := f.issue(t, a, session.MethodPassword)
			grant := f.stepup(t, current, cookies, nil, a)
			want := http.StatusNoContent
			if tc.denial != "" {
				want = http.StatusConflict
			}
			response := f.mutate(t, current, cookies, "remove", "", grant, "", want)
			if tc.denial != "" && !strings.Contains(response.Body.String(), tc.denial) {
				t.Fatalf("expected %s", tc.denial)
			}
			q := db.New(reader)
			after, err := q.GetUserByID(f.ctx, a.user.ID)
			if err != nil {
				t.Fatal(err)
			}
			version := a.user.AuthVersion
			if tc.denial == "" {
				version++
			}
			if after.AuthVersion != version || (after.PasswordHash == nil) != (tc.denial == "") ||
				after.LifecycleRevision != a.user.LifecycleRevision || !after.IsMfaEnabled {
				t.Fatal("mutation, version and independent MFA did not commit together")
			}
			proof, err := contactproof.Read(f.ctx, q, f.cipher, a.user.ID, contactproof.Email)
			if err != nil || (proof != nil) != tc.contact {
				t.Fatal("mutation changed verification evidence", err)
			}
		})
	}
}
