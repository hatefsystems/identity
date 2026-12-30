package webauthn

import (
	"testing"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func TestRegistrationGrantCategory(t *testing.T) {
	var state accountpolicy.ManagementState
	for _, method := range []string{session.ActionGrantUV, session.ActionGrantTOTP, "password", "recovery", ""} {
		if registrationGrantAllowed(true, method, state) {
			t.Fatal("grant replaced first-key proof", method)
		}
	}
	state.TOTP = true
	if registrationGrantAllowed(true, session.ActionGrantTOTP, state) {
		t.Fatal("disabled TOTP accepted")
	}
	state.MFARequired = true
	if !registrationGrantAllowed(true, session.ActionGrantTOTP, state) {
		t.Fatal("enabled TOTP rejected")
	}
	state.Passkeys = 1
	if registrationGrantAllowed(true, session.ActionGrantUV, state) || !registrationGrantAllowed(false, session.ActionGrantUV, state) {
		t.Fatal("UV category confusion")
	}
}

func TestRegistrationAttestationBindings(t *testing.T) {
	a := newSoftAuthenticator(t)
	for _, flags := range []byte{flagUserPresent, flagUserVerified, 0, flagUserPresent | flagUserVerified} {
		parsed, err := protocol.ParseCredentialCreationResponseBytes(a.attestationWithFlags("AQID", flags, false))
		if err != nil {
			t.Fatal(err)
		}
		valid := func() bool { return validRegistrationResponse(parsed, a.rpID, []string{a.origin}) }
		if valid() != (flags == flagUserPresent|flagUserVerified) {
			t.Fatal("actual UP/UV", flags)
		}
		if !valid() {
			continue
		}
		if validRegistrationResponse(parsed, "example.invalid", []string{a.origin}) || validRegistrationResponse(parsed, a.rpID, []string{a.origin + "/"}) {
			t.Fatal("wrong RP or origin")
		}
		client := &parsed.Response.CollectedClientData
		client.TopOrigin = a.origin
		if valid() {
			t.Fatal("top origin")
		}
		client.TopOrigin = ""
		client.CrossOrigin = true
		if valid() {
			t.Fatal("cross origin")
		}
		client.CrossOrigin = false
		client.Type = protocol.AssertCeremony
		if valid() {
			t.Fatal("wrong ceremony")
		}
		client.Type = protocol.CreateCeremony
		parsed.Response.AttestationObject.AuthData.AttData.CredentialID[0] ^= 1
		if valid() {
			t.Fatal("mismatched credential")
		}
	}
}
