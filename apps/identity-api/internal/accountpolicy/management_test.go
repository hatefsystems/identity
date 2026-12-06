package accountpolicy

import (
	"errors"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

func TestManagementResultingState(t *testing.T) {
	for _, primary := range []struct {
		name     string
		password bool
		passkeys int64
	}{
		{name: "none"},
		{name: "password", password: true},
		{name: "passkey", passkeys: 1},
		{name: "password-passkey", password: true, passkeys: 1},
		{name: "two-passkeys", passkeys: 2},
	} {
		for _, contact := range []struct {
			name         string
			email, phone *contactproof.Evidence
		}{
			{name: "absent-or-unproven"},
			{name: "email", email: &contactproof.Evidence{Channel: contactproof.Email}},
			{name: "phone", phone: &contactproof.Evidence{Channel: contactproof.Phone}},
			{name: "both", email: &contactproof.Evidence{Channel: contactproof.Email}, phone: &contactproof.Evidence{Channel: contactproof.Phone}},
		} {
			for _, protection := range []struct {
				name                string
				activeMFA, required bool
				privileged          bool
			}{
				{name: "ordinary"},
				{name: "ordinary-enrolled", activeMFA: true, required: true},
				{name: "ordinary-missing-required-mfa", required: true},
				{name: "privileged-no-evidence", privileged: true},
				{name: "privileged-totp-is-insufficient", privileged: true, activeMFA: true, required: true},
			} {
				t.Run(primary.name+"/"+contact.name+"/"+protection.name, func(t *testing.T) {
					state := ManagementState{
						State: State{
							Password: primary.password, Passkeys: primary.passkeys,
							TOTP: protection.activeMFA, Privileged: protection.privileged,
						},
						Username: "username", Email: contact.email, Phone: contact.phone,
						MFARequired: protection.required,
					}
					var want error
					switch {
					case protection.privileged:
						want = ErrLastFactor
					case !primary.password && primary.passkeys == 0:
						want = ErrLastCredential
					case protection.required && !protection.activeMFA:
						want = ErrLastFactor
					case contact.email == nil && contact.phone == nil:
						want = ErrLastVerifiedContact
					}
					if err := state.CheckResulting(); !errors.Is(err, want) {
						t.Fatalf("check = %v, want %v", err, want)
					}
				})
			}
		}
	}
}

func TestMissingUsernameDeniesEvenWithCredentialAndEvidence(t *testing.T) {
	state := ManagementState{State: State{Passkeys: 1}, Email: &contactproof.Evidence{}}
	if err := state.CheckResulting(); !errors.Is(err, username.ErrUnavailable) {
		t.Fatalf("missing protected username: %v", err)
	}
}

func TestPasskeyEligibilityRequiresUsableMaterial(t *testing.T) {
	// A valid public Ed25519 key encoding. Eligibility never attributes hardware
	// provenance, historic UV, or possession to a stored verification key.
	key, err := webauthncbor.Marshal(map[int]any{
		1: 1, 3: -8, -1: 6, -2: [32]byte{0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a},
	})
	if err != nil {
		t.Fatal(err)
	}
	handle := make([]byte, PasskeyHandleSize)
	id := []byte{1}
	for _, tc := range []struct {
		name            string
		handle, id, key []byte
		want            bool
	}{
		{"usable", handle, id, key, true},
		{"missing-handle", nil, id, key, false},
		{"missing-id", handle, nil, key, false},
		{"missing-public-key", handle, id, nil, false},
		{"unsupported-public-key", handle, id, []byte{1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := EligiblePasskey(tc.handle, tc.id, tc.key); got != tc.want {
				t.Fatalf("eligible = %v, want %v", got, tc.want)
			}
		})
	}
}
