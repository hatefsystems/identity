package actionproof

import (
	"strings"
	"testing"
	"time"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactcode"
)

func TestT22FixedPurposeInventory(t *testing.T) {
	for _, purpose := range []string{"", "login", "registration", "signup", "contact_ownership", "contact_change", "contact_remove", "arc", "mfa_backup", "recovery", "stepup", "admin", "legal", "saved_code_issuance"} {
		f := newProofFixture(t)
		if fixedPurpose(purpose) {
			t.Fatal("foreign purpose admitted to fixed-action inventory")
		}
		if handle, _, err := f.service.challenge(t.Context(), f.sess, testSecret, "email", "203.0.113.8", purpose); handle != "" || err != ErrInvalid {
			t.Fatal("foreign challenge purpose reached an admitted action")
		}
		if proof, _, err := f.service.verify(t.Context(), f.sess, testCapability(3), "123456", purpose); proof != "" || err != ErrInvalid {
			t.Fatal("foreign verify purpose defaulted to deletion")
		}
		if err := f.service.consumeTx(t.Context(), f.database, f.sess, testCapability(3), purpose); err != ErrInvalid {
			t.Fatal("foreign consumption purpose defaulted to deletion")
		}
		if f.database.beginCalls != 0 || f.delivery.calls != 0 || len(f.limiter.keys) != 0 {
			t.Fatal("foreign purpose performed admission, mutation or delivery")
		}
	}
}

func TestT22ZeroBindingKeyRejected(t *testing.T) {
	f := newProofFixture(t)
	if service, err := New(Config{BindingKey: make([]byte, 32)}, f.service.deps); service != nil || err != ErrInvalid {
		t.Fatal("zero contact-evidence binding key admitted")
	}
}

func TestT22RedisOnlyCodeCannotIssueActionAuthority(t *testing.T) {
	f := newProofFixture(t)
	handle, _ := f.challenge(t)
	// Remove the explicitly injected unit verifier and exercise the real SQL
	// claim boundary. Redis even holds the correct code and complete binding.
	f.service.verifyCode = nil
	if proof, expiry, err := f.service.Verify(t.Context(), f.sess, handle, f.delivery.lastCode()); proof != "" || !expiry.IsZero() || err != contactcode.ErrUnavailable || f.database.createCalls != 0 {
		t.Fatal("Redis-only state manufactured positive action authority", err)
	}
}

func TestT22DeadlineFrozenBeforePasswordAndLockWork(t *testing.T) {
	for _, purpose := range []string{contactcode.PurposeAccountDeletion, contactcode.PurposePasswordChange, contactcode.PurposeFirstPasskey} {
		t.Run(purpose, func(t *testing.T) {
			f := newProofFixture(t)
			f.service.deps.Codes = purposeCodes(t, f.client, f.delivery, true, true, purpose)
			// The live session's shorter original idle deadline wins. Simulate a
			// successful activity touch during the account-lock wait; it cannot
			// extend the already established ceremony.
			original := time.Now().UTC().Add(time.Minute).Truncate(time.Millisecond)
			f.sessions.sess.IdleExpiry = original
			f.database.onLock = func() { f.sessions.sess.IdleExpiry = original.Add(time.Hour) }
			handle, expires, err := f.service.challenge(t.Context(), f.sess, testSecret, "email", "203.0.113.8", purpose)
			if err != nil || !capability(handle) || !expires.Equal(original) {
				t.Fatal("password/lock work or session touch renewed the original minimum deadline", err)
			}
			proof, deadline, err := f.service.verify(t.Context(), f.sess, handle, f.delivery.lastCode(), purpose)
			if err != nil || !capability(proof) || !deadline.Equal(original) {
				t.Fatal("proof issuance extended original session/contact deadline", err)
			}
		})
	}
}

func TestT22ConfiguredMFAAndMalformedPasswordsCannotEarnAuthority(t *testing.T) {
	for _, secret := range []string{"", strings.Repeat("a", 1025), string([]byte{0xff})} {
		f := newProofFixture(t)
		if handle, _, err := f.service.Challenge(t.Context(), f.sess, secret, "email", "203.0.113.8"); handle != "" || err != ErrInvalid || f.database.beginCalls != 0 || len(f.limiter.keys) != 0 {
			t.Fatal("malformed password performed authority work")
		}
	}
	for _, stage := range []string{"challenge", "verify", "consume"} {
		t.Run(stage, func(t *testing.T) {
			f := newProofFixture(t)
			var handle, proof string
			if stage == "verify" {
				handle, _ = f.challenge(t)
			}
			if stage == "consume" {
				proof = f.issue(t)
			}
			f.database.user.MfaTotpSecretEncrypted = []byte("configured-factor")
			var err error
			switch stage {
			case "challenge":
				_, _, err = f.service.Challenge(t.Context(), f.sess, testSecret, "email", "203.0.113.8")
			case "verify":
				_, _, err = f.service.Verify(t.Context(), f.sess, handle, f.delivery.lastCode())
			case "consume":
				err = f.service.ConsumeTx(t.Context(), f.database, f.sess, proof)
			}
			if err != ErrUnauthorized || f.database.deleteCalls != 0 {
				t.Fatal("configured independent factor bypassed password-only eligibility", err)
			}
		})
	}
}
