package webauthn

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/identification"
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
			for _, input := range []string{canonical, " U\u0308SER@EXAMPLE.TEST "} {
				options, err := f.svc.BeginLogin(f.ctx(), input)
				if err != nil || len(options.Response.AllowedCredentials) != 0 {
					t.Fatalf("canonical named login failed: %v", err)
				}
				pending, err := f.challenges.Take(f.ctx(), challengeOf(options.Response.Challenge), ChallengeBinding{Flows: []Flow{FlowLoginMock, FlowLoginNamed}, DPoPJKT: testBrowserJKT})
				if err != nil {
					t.Fatal(err)
				}
				if real && (pending.Flow != FlowLoginNamed || pending.UserRef != f.user.ID) || !real && pending.Flow != FlowLoginMock {
					t.Fatal("canonical equivalent selected wrong association")
				}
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
	if err != nil || len(options.Response.AllowedCredentials) != 0 {
		t.Fatal("unverified email returned nonuniform options", err)
	}
	if _, err := f.challenges.Take(f.ctx(), challengeOf(options.Response.Challenge), ChallengeBinding{Flows: []Flow{FlowLoginMock}, DPoPJKT: testBrowserJKT}); err != nil {
		t.Fatal("unverified email selected account", err)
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

func TestNonSQLChallengeCannotUseSQLIdentifierBinding(t *testing.T) {
	f := newFixture(t)
	f.register(t, f.auth)
	options, err := f.svc.BeginLogin(f.ctx(), *f.user.Email)
	if err != nil {
		t.Fatal(err)
	}
	challenge := challengeOf(options.Response.Challenge)
	pending, err := f.challenges.Take(f.ctx(), challenge, ChallengeBinding{Flows: []Flow{FlowLoginNamed}, DPoPJKT: testBrowserJKT})
	if err != nil {
		t.Fatal(err)
	}
	pending.EmailBinding = ""
	pending.IdentifierBinding = &identification.Binding{Kind: identification.Email, Digest: bytes.Repeat([]byte{7}, 32)}
	if err := f.challenges.Save(f.ctx(), challenge, pending); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.FinishLogin(f.ctx(), f.auth.assertion(challenge, f.handle(t))); !errors.Is(err, ErrVerification) {
		t.Fatal("SQL source accepted by non-SQL verifier", err)
	}
}
