package webauthn

import (
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	gowebauthn "github.com/go-webauthn/webauthn/webauthn"
)

func TestSQLChallengeDigestRejectsNoncanonicalEncoding(t *testing.T) {
	canonical := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if _, err := challengeDigest(canonical); err != nil {
		t.Fatal(err)
	}
	if _, err := challengeDigest(canonical[:8] + "\n" + canonical[8:]); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("noncanonical challenge returned %v", err)
	}
}

// newFixedChallengeStore builds a MemoryChallengeStore whose clock is pinned to
// *now, so expiry can be triggered by advancing the variable rather than
// sleeping (mirrors the session package's fixed-clock test pattern).
func newFixedChallengeStore(now *time.Time) *MemoryChallengeStore {
	s := NewMemoryChallengeStore()
	s.now = func() time.Time { return *now }
	return s
}

// newPendingChallenge builds a minimal PendingChallenge for store-level tests.
func newPendingChallenge(challenge string, userRef uuid.UUID, expires time.Time) PendingChallenge {
	return PendingChallenge{
		Session: gowebauthn.SessionData{
			Challenge:      challenge,
			RelyingPartyID: "localhost",
			UserID:         []byte{1, 2, 3, 4, 5, 6, 7, 8},
		},
		UserRef:   userRef,
		SessionID: "test-session",
		Expires:   expires,
	}
}

func bindingFor(pc PendingChallenge) ChallengeBinding {
	binding := ChallengeBinding{Flows: []Flow{pc.Flow}, UserRef: pc.UserRef, SessionID: pc.SessionID, DPoPJKT: pc.DPoPJKT}
	if isLoginFlow(pc.Flow) {
		binding.UserRef = uuid.Nil
	}
	return binding
}

func TestMemoryChallengeStoreSaveTakeRoundTrip(t *testing.T) {
	now := time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC)
	store := newFixedChallengeStore(&now)

	userRef := uuid.New()
	want := newPendingChallenge("chal-round-trip", userRef, now.Add(5*time.Minute))
	if err := store.Save(t.Context(), want.Session.Challenge, want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := store.Take(t.Context(), "chal-round-trip", bindingFor(want))
	if err != nil {
		t.Fatalf("Take: %v", err)
	}
	if got.UserRef != userRef {
		t.Errorf("UserRef = %v, want %v", got.UserRef, userRef)
	}
	if got.Session.Challenge != want.Session.Challenge {
		t.Errorf("Session.Challenge = %q, want %q", got.Session.Challenge, want.Session.Challenge)
	}
	if got.Session.RelyingPartyID != "localhost" {
		t.Errorf("Session.RelyingPartyID = %q, want %q", got.Session.RelyingPartyID, "localhost")
	}
	if string(got.Session.UserID) != string(want.Session.UserID) {
		t.Errorf("Session.UserID = %x, want %x", got.Session.UserID, want.Session.UserID)
	}
	if !got.Expires.Equal(want.Expires) {
		t.Errorf("Expires = %v, want %v", got.Expires, want.Expires)
	}
}

// TestMemoryChallengeStoreTakeIsSingleUse is the replay guard: a challenge is
// consumed on read, so a captured authenticator response can never be replayed.
func TestMemoryChallengeStoreTakeIsSingleUse(t *testing.T) {
	now := time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC)
	store := newFixedChallengeStore(&now)

	pc := newPendingChallenge("chal-once", uuid.New(), now.Add(time.Minute))
	if err := store.Save(t.Context(), pc.Session.Challenge, pc); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if _, err := store.Take(t.Context(), "chal-once", bindingFor(pc)); err != nil {
		t.Fatalf("first Take: %v", err)
	}
	if _, err := store.Take(t.Context(), "chal-once", bindingFor(pc)); !errors.Is(err, ErrChallengeNotFound) {
		t.Fatalf("second Take error = %v, want %v", err, ErrChallengeNotFound)
	}
}

func TestMemoryChallengeStoreTakeUnknown(t *testing.T) {
	store := NewMemoryChallengeStore()

	binding := ChallengeBinding{Flows: []Flow{FlowRegistration}, UserRef: uuid.New(), SessionID: "test-session"}
	if _, err := store.Take(t.Context(), "never-issued", binding); !errors.Is(err, ErrChallengeNotFound) {
		t.Fatalf("Take error = %v, want %v", err, ErrChallengeNotFound)
	}
}

func TestMemoryChallengeStoreTakeExpired(t *testing.T) {
	now := time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC)
	store := newFixedChallengeStore(&now)

	pc := newPendingChallenge("chal-expired", uuid.New(), now.Add(5*time.Minute))
	if err := store.Save(t.Context(), pc.Session.Challenge, pc); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Native TTL semantics: validity ends at, not after, the expiry instant.
	now = pc.Expires
	if _, err := store.Take(t.Context(), "chal-expired", bindingFor(pc)); !errors.Is(err, ErrChallengeExpired) {
		t.Fatalf("Take after expiry error = %v, want %v", err, ErrChallengeExpired)
	}

	// The lapsed entry is reclaimed, so a retry reports it as unknown.
	if _, err := store.Take(t.Context(), "chal-expired", bindingFor(pc)); !errors.Is(err, ErrChallengeNotFound) {
		t.Fatalf("Take after expiry sweep error = %v, want %v", err, ErrChallengeNotFound)
	}
	if err := store.Save(t.Context(), pc.Session.Challenge, pc); !errors.Is(err, ErrChallengeExpired) {
		t.Fatalf("Save of already-expired state: %v", err)
	}
}

// TestMemoryChallengeStoreTakeIsAtomic hammers a single saved challenge from
// many goroutines and asserts exactly one of them wins, which is the property
// the replay guard depends on under concurrency.
func TestMemoryChallengeStoreTakeIsAtomic(t *testing.T) {
	store := NewMemoryChallengeStore()
	pc := newPendingChallenge("chal-race", uuid.New(), time.Now().Add(time.Minute))
	if err := store.Save(t.Context(), pc.Session.Challenge, pc); err != nil {
		t.Fatalf("Save: %v", err)
	}

	const goroutines = 32
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		winners int
	)
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			if _, err := store.Take(t.Context(), "chal-race", bindingFor(pc)); err == nil {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if winners != 1 {
		t.Fatalf("successful Take count = %d, want 1", winners)
	}
}

// TestMemoryChallengeStoreIsolatesChallenges proves entries do not interfere:
// consuming one leaves the others intact.
func TestMemoryChallengeStoreIsolatesChallenges(t *testing.T) {
	now := time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC)
	store := newFixedChallengeStore(&now)

	user := uuid.New()
	binding := ChallengeBinding{Flows: []Flow{FlowRegistration}, UserRef: user, SessionID: "test-session"}
	for _, c := range []string{"a", "b", "c"} {
		if err := store.Save(t.Context(), c, newPendingChallenge(c, user, now.Add(time.Minute))); err != nil {
			t.Fatalf("Save(%q): %v", c, err)
		}
	}

	if _, err := store.Take(t.Context(), "b", binding); err != nil {
		t.Fatalf("Take(b): %v", err)
	}
	for _, c := range []string{"a", "c"} {
		if _, err := store.Take(t.Context(), c, binding); err != nil {
			t.Errorf("Take(%q) after unrelated Take: %v", c, err)
		}
	}
}

// TestMemoryChallengeStoreImplementsInterface is a compile-time assertion that
// the in-memory store stays substitutable for a future Redis-backed one.
func TestMemoryChallengeStoreImplementsInterface(_ *testing.T) {
	var _ ChallengeStore = (*MemoryChallengeStore)(nil)
}
