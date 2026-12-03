package contactproof

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/envelope"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/kms"
)

func proofCipher(t *testing.T) Cipher {
	t.Helper()
	provider, err := kms.NewMockProvider(bytes.Repeat([]byte{7}, 32), 1)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := envelope.New(provider)
	if err != nil {
		t.Fatal(err)
	}
	return cipher
}

func TestEvidenceExactBindingAndOriginalTime(t *testing.T) {
	cipher, id := proofCipher(t), uuid.New()
	at := time.Date(2021, time.March, 21, 0, 0, 0, 123456789, time.FixedZone("test", 12600))
	for _, tc := range []struct {
		channel, destination, method string
		origin                       Origin
	}{
		{Email, "person@example.test", EmailLink, OriginRegistration},
		{Email, "person@example.test", EmailOTP, OriginMaintenance},
		{Phone, "+989123456789", SMSOTP, OriginRegistration},
		{Phone, "+989123456789", SMSOTP, OriginMaintenance},
	} {
		blob, err := Seal(t.Context(), cipher, id, tc.channel, tc.destination, tc.method, at, tc.origin)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(blob, []byte(tc.destination)) {
			t.Fatal("destination persisted unprotected")
		}
		evidence, err := Open(t.Context(), cipher, blob, id, tc.channel, tc.destination)
		if err != nil || evidence == nil || evidence.Method != tc.method || evidence.Origin != tc.origin || evidence.VerifiedAt.Format(time.RFC3339Nano) != "2021-03-20T20:30:00.123456Z" {
			t.Fatal("original proof time/method lost", err)
		}
		for _, mismatch := range []struct {
			id                   uuid.UUID
			channel, destination string
		}{
			{uuid.New(), tc.channel, tc.destination}, {id, "other", tc.destination}, {id, tc.channel, "other@example.test"},
		} {
			if e, err := Open(t.Context(), cipher, blob, mismatch.id, mismatch.channel, mismatch.destination); e != nil || !errors.Is(err, ErrInvalid) {
				t.Fatal("substituted proof accepted")
			}
		}
		blob[len(blob)-1] ^= 1
		if e, err := Open(t.Context(), cipher, blob, id, tc.channel, tc.destination); e != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("tampered envelope accepted")
		}
	}
}

func TestEvidenceAbsentUnreadableAndCrossPurpose(t *testing.T) {
	cipher, id := proofCipher(t), uuid.New()
	if e, err := Open(t.Context(), cipher, nil, id, Email, "person@example.test"); e != nil || err != nil {
		t.Fatal("absence is not a normal unverified state")
	}
	if e, err := Open(t.Context(), cipher, make([]byte, 90), id, Email, "person@example.test"); e != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("unreadable evidence confused with absence")
	}
	plain, err := json.Marshal(Evidence{"private_profile", id, Email, "person@example.test", EmailLink, time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond), OriginRegistration})
	if err != nil {
		t.Fatal(err)
	}
	blob, err := cipher.Encrypt(t.Context(), plain)
	clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	if e, err := Open(t.Context(), cipher, blob, id, Email, "person@example.test"); e != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("cross-purpose evidence accepted")
	}
}

func TestEvidenceRejectsInvalidOriginMethodAndDestination(t *testing.T) {
	cipher, id := proofCipher(t), uuid.New()
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	for _, tc := range []struct {
		channel, destination, method string
		origin                       Origin
	}{
		{Phone, "+989123456789", EmailOTP, OriginMaintenance},
		{Email, "owner@example.test", SMSOTP, OriginMaintenance},
		{Email, "owner@example.test", "otp", OriginMaintenance},
		{Email, "owner@example.test", EmailOTP, OriginRegistration},
		{Email, "owner@example.test", EmailLink, OriginMaintenance},
		{Phone, "+989123456789", SMSOTP, OriginUnknown},
		{Phone, "+989123456789", SMSOTP, "unrecognized"},
		{Email, "owner@EXAMPLE.test", EmailLink, OriginRegistration},
		{Phone, "+98 9123456789", SMSOTP, OriginRegistration},
	} {
		if _, err := Seal(t.Context(), cipher, id, tc.channel, tc.destination, tc.method, at, tc.origin); err != ErrInvalid {
			t.Fatal("invalid origin, method, channel or canonical destination admitted", err)
		}
	}
}

func TestReadExistingEvidenceWithoutInferringRegistration(t *testing.T) {
	cipher, id := proofCipher(t), uuid.MustParse("776f706c-c4e9-40a3-b026-7bb991b41c54")
	at := time.Date(2021, time.March, 21, 0, 0, 0, 123456000, time.UTC)
	for _, tc := range []struct{ channel, destination, method string }{
		{Email, "person@example.test", EmailLink}, {Email, "person@example.test", EmailOTP}, {Phone, "+989123456789", SMSOTP},
	} {
		for _, version := range []string{purposeV1, purposeV2} {
			// Freeze the historical envelope independently of Evidence's current JSON shape.
			plain := []byte(`{"purpose":"` + version + `","account_id":"776f706c-c4e9-40a3-b026-7bb991b41c54","channel":"` + tc.channel + `","destination":"` + tc.destination + `","method":"` + tc.method + `","verified_at":"2021-03-21T00:00:00.123456Z"}`)
			blob, err := cipher.Encrypt(t.Context(), plain)
			clear(plain)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Open(t.Context(), cipher, blob, id, tc.channel, tc.destination)
			if version == purposeV1 {
				if err != nil || got == nil || got.Method != tc.method || got.Origin != OriginUnknown || got.VerifiedAt != at {
					t.Fatal("existing method/time lost or registration origin inferred", err)
				}
			} else if got != nil || !errors.Is(err, ErrInvalid) {
				t.Fatal("v2 proof without origin acquired authority")
			}
		}
	}
}
