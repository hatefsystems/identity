package webauthn

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
)

func TestNamedLoginCanonicalEmailMatchesRealAndDecoyIdentities(t *testing.T) {
	for _, real := range []bool{false, true} {
		t.Run(map[bool]string{false: "decoy", true: "real"}[real], func(t *testing.T) {
			f := newFixture(t)
			canonical := "\u00fcser@example.test"
			if real {
				f.users.mu.Lock()
				delete(f.users.byEmail, *f.user.Email)
				f.user.Email = &canonical
				f.users.byID[f.user.ID] = f.user
				f.users.byEmail[canonical] = f.user.ID
				f.users.mu.Unlock()
				f.register(t, f.auth)
			}
			var first []byte
			for _, input := range []string{canonical, " U\u0308SER@EXAMPLE.TEST "} {
				options, err := f.svc.BeginLogin(f.ctx(), input)
				if err != nil || len(options.Response.AllowedCredentials) != 1 {
					t.Fatalf("canonical named login failed: %v", err)
				}
				id := options.Response.AllowedCredentials[0].CredentialID
				if first != nil && !bytes.Equal(first, id) {
					t.Fatal("canonical equivalents selected different credentials")
				}
				if real && !bytes.Equal(id, f.auth.credID) {
					t.Fatal("canonical real identity was replaced with a decoy")
				}
				first = append([]byte(nil), id...)
			}
		})
	}
}

func TestNamedLoginInvalidEmailDoesNotAllocateADecoy(t *testing.T) {
	f := newFixture(t)
	for _, email := range []string{"a\u200cb@example.test", "a\ufffdb@example.test", "a..b@example.test", "\xff@example.test"} {
		if _, err := f.svc.BeginLogin(f.ctx(), email); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("invalid identity accepted: %v", err)
		}
	}
}

func TestNamedLoginRequiresCurrentBoundEvidence(t *testing.T) {
	f := newFixture(t)
	f.register(t, f.auth)
	var binding string
	f.svc.bindEmail = func(context.Context, contactproof.EvidenceReader, db.User) (string, error) {
		return binding, nil
	}
	options, err := f.svc.BeginLogin(f.ctx(), *f.user.Email)
	if err != nil || len(options.Response.AllowedCredentials) != 1 ||
		bytes.Equal(options.Response.AllowedCredentials[0].CredentialID, f.auth.credID) {
		t.Fatal("unverified email selected a real credential", err)
	}

	binding = "original protected association"
	options, err = f.svc.BeginLogin(f.ctx(), *f.user.Email)
	if err != nil {
		t.Fatal(err)
	}
	body := f.auth.assertion(challengeOf(options.Response.Challenge), f.handle(t))
	binding = "replacement protected association"
	if _, err := f.svc.FinishLogin(f.ctx(), body); !errors.Is(err, ErrVerification) {
		t.Fatal("changed evidence retained named login authority", err)
	}
}
