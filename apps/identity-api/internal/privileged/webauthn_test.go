package privileged

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math"
	"math/big"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/metadata"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type certificateFixture struct {
	root  *x509.Certificate
	leaf  *x509.Certificate
	key   *ecdsa.PrivateKey
	issue func(*testing.T, int64, bool) *x509.RevocationList
}

func keyForTest(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newCertificateFixture(t *testing.T, now time.Time) certificateFixture {
	t.Helper()
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true,
	}
	rootKey := keyForTest(t)
	root := signCertificate(t, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{
			Country: []string{"US"}, Organization: []string{"Synthetic Fixture"},
			OrganizationalUnit: []string{"Authenticator Attestation"}, CommonName: "synthetic signer",
		},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
	}
	leafKey := keyForTest(t)
	leaf := signCertificate(t, leafTemplate, root, &leafKey.PublicKey, rootKey)
	return certificateFixture{root: root, leaf: leaf, key: leafKey, issue: func(t *testing.T, number int64, revoked bool) *x509.RevocationList {
		t.Helper()
		template := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(3 * 24 * time.Hour)}
		if revoked {
			template.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: now}}
		}
		wire, err := x509.CreateRevocationList(rand.Reader, template, root, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		list, err := x509.ParseRevocationList(wire)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}}
}

func signCertificate(t *testing.T, template, issuer *x509.Certificate, public *ecdsa.PublicKey, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	wire, err := x509.CreateCertificate(rand.Reader, template, issuer, public, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(wire)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func signMetadata(t *testing.T, fixture certificateFixture, now time.Time, entry metadata.EntryJSON) []byte {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"no": 1, "nextUpdate": now.Add(72 * time.Hour).Format(time.DateOnly), "entries": []metadata.EntryJSON{entry},
	})
	token.Header["x5c"] = []string{base64.StdEncoding.EncodeToString(fixture.leaf.Raw)}
	wire, err := token.SignedString(fixture.key)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(wire)
}

func metadataEntry(id uuid.UUID, root *x509.Certificate) metadata.EntryJSON {
	return metadata.EntryJSON{AaGUID: id.String(), MetadataStatement: metadata.StatementJSON{
		AaGUID: id.String(), AuthenticatorVersion: 1, KeyProtection: []string{"hardware"},
		AttestationRootCertificates: []string{base64.StdEncoding.EncodeToString(root.Raw)},
	}, StatusReports: []metadata.StatusReportJSON{{Status: metadata.FidoCertifiedL2}}}
}

func TestSignedMetadataVerification(t *testing.T) {
	now := time.Date(2026, 12, 12, 1, 0, 0, 0, time.UTC)
	fixture := newCertificateFixture(t, now)
	other := newCertificateFixture(t, now)
	id := uuid.New()
	wire := signMetadata(t, fixture, now, metadataEntry(id, other.root))
	good := fixture.issue(t, 1, false)
	revoked := fixture.issue(t, 2, true)
	snapshot, err := verifyMetadata(wire, fixture.root, []*x509.RevocationList{good}, now)
	if err != nil || snapshot.number != 1 || snapshot.validUntil != now.Add(48*time.Hour) || snapshot.current(snapshot.validUntil) {
		t.Fatalf("trusted snapshot or deadline: %v", err)
	}
	if _, err := VerifyMetadata(wire, []*x509.RevocationList{good}, now); err == nil {
		t.Fatal("the real MDS entry point accepted the synthetic signing root")
	}
	bundle, err := json.Marshal(map[string]any{
		"metadata": string(wire), "revocation_lists": [][]byte{good.Raw},
		"profiles": map[uuid.UUID]Profile{uuid.New(): {
			AAGUID: id, Format: "packed", Firmware: 1, Root: sha256.Sum256(other.root.Raw),
			PackedBatch: sha256.Sum256(other.leaf.Raw), CertificateAlgorithms: []x509.SignatureAlgorithm{x509.ECDSAWithSHA256},
			StatementAlgorithm: webauthncose.AlgES256, RequiredStatus: string(metadata.FidoCertifiedL2),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeEnrollmentTrust(bundle, now); err == nil {
		t.Fatal("the runtime enrollment trust bundle accepted the synthetic signing root")
	}
	for _, test := range []struct {
		name  string
		root  *x509.Certificate
		lists []*x509.RevocationList
		at    time.Time
	}{
		{"untrusted signer", other.root, []*x509.RevocationList{good}, now},
		{"missing revocation material", fixture.root, nil, now},
		{"revoked signer despite earlier CRL", fixture.root, []*x509.RevocationList{revoked, good}, now},
		{"expired CRL and BLOB", fixture.root, []*x509.RevocationList{good}, now.Add(96 * time.Hour)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := verifyMetadata(wire, test.root, test.lists, test.at); err == nil {
				t.Fatal("inadmissible snapshot")
			}
		})
	}
	wire[len(wire)-6] ^= 1
	if _, err := verifyMetadata(wire, fixture.root, []*x509.RevocationList{good}, now); err == nil {
		t.Fatal("modified signed BLOB accepted")
	}
}

type webauthnFixture struct {
	ceremony      Ceremony
	credential    []byte
	id            uuid.UUID
	handle        []byte
	credentialKey *ecdsa.PrivateKey
	counter       uint32
	coseKey       []byte
}

func newWebAuthnFixture(t *testing.T, now time.Time) webauthnFixture {
	t.Helper()
	key := keyForTest(t)
	cose, err := webauthncbor.Marshal(map[int]any{
		1: 2, 3: -7, -1: 1,
		-2: key.X.FillBytes(make([]byte, 32)), -3: key.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return webauthnFixture{ceremony: Ceremony{
		Challenge: base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		RPID:      "identity.fixture.invalid", Origin: "https://identity.fixture.invalid", Opened: now.Add(-time.Minute),
		Deadline: now.Add(time.Minute),
	}, id: uuid.New(), credential: []byte("fixture-credential"), handle: []byte("account1"), credentialKey: key, coseKey: cose, counter: 1}
}

func (f webauthnFixture) makeResponse(t *testing.T, attester *certificateFixture, format, origin string, flags protocol.AuthenticatorFlags) []byte {
	t.Helper()
	create := attester != nil
	clientType := "webauthn.get"
	if create {
		clientType = "webauthn.create"
		flags |= protocol.FlagAttestedCredentialData
	}
	client := jsonBytes(t, map[string]any{"type": clientType, "challenge": f.ceremony.Challenge, "origin": origin})
	rp := sha256.Sum256([]byte(f.ceremony.RPID))
	auth := binary.BigEndian.AppendUint32(append(rp[:], byte(flags)), f.counter)
	if create {
		auth = append(auth, f.id[:]...)
		length := len(f.credential)
		if length == 0 || length > math.MaxUint16 {
			t.Fatal("invalid fixture credential length")
			return nil
		}
		auth = binary.BigEndian.AppendUint16(auth, uint16(length))
		auth = append(auth, f.credential...)
		auth = append(auth, f.coseKey...)
	}
	clientHash := sha256.Sum256(client)
	signatureInput := sha256.New()
	signatureInput.Write(auth)
	signatureInput.Write(clientHash[:])
	signingKey := f.credentialKey
	if create {
		signingKey = attester.key
	}
	sig, err := ecdsa.SignASN1(rand.Reader, signingKey, signatureInput.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	encoder := base64.RawURLEncoding.EncodeToString
	id := encoder(f.credential)
	response := map[string]any{"clientDataJSON": encoder(client)}
	if create {
		statement := map[string]any{"alg": -7, "sig": sig, "x5c": [][]byte{attester.leaf.Raw}}
		if format == "none" {
			statement = map[string]any{}
		}
		object, err := webauthncbor.Marshal(map[string]any{"fmt": format, "authData": auth, "attStmt": statement})
		if err != nil {
			t.Fatal(err)
		}
		response["attestationObject"] = encoder(object)
	} else {
		response["authenticatorData"] = encoder(auth)
		response["signature"] = encoder(sig)
		response["userHandle"] = encoder(f.handle)
	}
	return jsonBytes(t, map[string]any{"id": id, "rawId": id, "type": "public-key", "response": response})
}

func jsonBytes(t *testing.T, data any) []byte {
	t.Helper()
	wire, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestWebAuthnAdmissionAndSignedUV(t *testing.T) {
	// The upstream packed attestation verifier checks certificate validity against the wall clock.
	now := time.Now().UTC().Truncate(time.Second)
	metadataSigner := newCertificateFixture(t, now)
	attestationSigner := newCertificateFixture(t, now)
	f := newWebAuthnFixture(t, now)
	entry := metadataEntry(f.id, attestationSigner.root)
	blob := signMetadata(t, metadataSigner, now, entry)
	snapshot, err := verifyMetadata(blob, metadataSigner.root, []*x509.RevocationList{metadataSigner.issue(t, 1, false)}, now)
	if err != nil {
		t.Fatal(err)
	}
	profile := Profile{
		AAGUID: f.id, Format: "packed", Root: sha256.Sum256(attestationSigner.root.Raw), PackedBatch: sha256.Sum256(attestationSigner.leaf.Raw),
		Firmware: 1, RequiredStatus: "FIDO_CERTIFIED_L2", StatementAlgorithm: webauthncose.AlgES256,
		CertificateAlgorithms: []x509.SignatureAlgorithm{x509.ECDSAWithSHA256},
	}
	flags := protocol.FlagUserPresent | protocol.FlagUserVerified
	lists := []*x509.RevocationList{attestationSigner.issue(t, 1, false)}
	registered, err := VerifyRegistration(f.makeResponse(t, &attestationSigner, "packed", f.ceremony.Origin, flags), f.ceremony, snapshot, profile, lists, now)
	publicKey, keyErr := x509.MarshalPKIXPublicKey(&f.credentialKey.PublicKey)
	if err != nil || keyErr != nil || registered.keyDigest != sha256.Sum256(publicKey) || registered.metadataNumber != snapshot.number {
		t.Fatalf("approved credential binding: %v", err)
	}
	for _, test := range []struct {
		name   string
		flags  protocol.AuthenticatorFlags
		format string
	}{
		{"touch without local verification", protocol.FlagUserPresent, "packed"},
		{"synced", flags | protocol.FlagBackupEligible | protocol.FlagBackupState, "packed"},
		{"inconsistent flags", flags | protocol.FlagBackupState, "packed"},
		{"no attestation", flags, "none"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := VerifyRegistration(f.makeResponse(t, &attestationSigner, test.format, f.ceremony.Origin, test.flags), f.ceremony, snapshot, profile, lists, now); err == nil {
				t.Fatal("rejected authenticator class was admitted")
			}
		})
	}
	packed := f.makeResponse(t, &attestationSigner, "packed", f.ceremony.Origin, flags)
	revoked := entry
	revoked.StatusReports = []metadata.StatusReportJSON{{Status: metadata.FidoCertifiedL2}, {Status: "REVOKED"}}
	snapshot.entries[f.id] = revoked
	if _, err := VerifyRegistration(packed, f.ceremony, snapshot, profile, lists, now); err == nil {
		t.Fatal("status revocation did not deny enrollment")
	}
	entry.MetadataStatement.KeyProtection = []string{"software"}
	snapshot.entries[f.id] = entry
	if _, err := VerifyRegistration(packed, f.ceremony, snapshot, profile, lists, now); err == nil {
		t.Fatal("software-only metadata admitted")
	}
	signed := f.makeResponse(t, nil, "", f.ceremony.Origin, flags)
	if proof, err := VerifyAssertion(signed, f.ceremony, f.credential, f.coseKey, f.handle, now); err != nil || proof.counter != 1 {
		t.Fatalf("actual signed UV assertion: %v", err)
	}
	fresh := f
	fresh.ceremony.Challenge = base64.RawURLEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...))
	fresh.counter = 2
	possession, err := VerifyAssertion(fresh.makeResponse(t, nil, "", f.ceremony.Origin, flags), fresh.ceremony, f.credential, f.coseKey, f.handle, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if bound, err := registered.BindPossession(possession); err != nil || bound.Credential != sha256.Sum256(f.credential) {
		t.Fatalf("separately challenged possession did not bind to attestation: %v", err)
	}
	possession.challengeDigest = registered.challengeDigest
	if _, err := registered.BindPossession(possession); err == nil {
		t.Fatal("registration challenge was reused for possession")
	}
	upOnly := f.makeResponse(t, nil, "", f.ceremony.Origin, protocol.FlagUserPresent)
	if _, err := VerifyAssertion(upOnly, f.ceremony, f.credential, f.coseKey, f.handle, now); err == nil {
		t.Fatal("UP-only assertion admitted")
	}
	crossOrigin := f.makeResponse(t, nil, "", "https://other.fixture.invalid", flags)
	if _, err := VerifyAssertion(crossOrigin, f.ceremony, f.credential, f.coseKey, f.handle, now); err == nil {
		t.Fatal("incorrect origin admitted")
	}
	if _, err := VerifyAssertion(signed, f.ceremony, f.credential, f.coseKey, f.handle, f.ceremony.Deadline); err == nil {
		t.Fatal("expired assertion admitted")
	}
	if _, err := VerifyAssertion(signed, f.ceremony, f.credential, f.coseKey, []byte("account2"), now); err == nil {
		t.Fatal("wrong account handle admitted")
	}
}

func TestCredentialKeyDigestUsesPublicKeyIdentity(t *testing.T) {
	fixture := newWebAuthnFixture(t, time.Now())
	// COSE_Key permits optional fields that do not change the actual key.
	withKeyID, err := webauthncbor.Marshal(map[int]any{
		1: 2, 2: []byte("fixture-key-id"), 3: -7, -1: 1,
		-2: fixture.credentialKey.X.FillBytes(make([]byte, 32)),
		-3: fixture.credentialKey.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	first, firstOK := credentialKeyDigest(fixture.coseKey)
	same, sameOK := credentialKeyDigest(withKeyID)
	other, otherOK := credentialKeyDigest(newWebAuthnFixture(t, time.Now()).coseKey)
	if !firstOK || !sameOK || !otherOK || first != same || first == other {
		t.Fatal("key identity must be invariant across COSE metadata and distinct for different public keys")
	}
}

func TestSecurityReviewHardening(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	metadataSigner := newCertificateFixture(t, now)
	attestationSigner := newCertificateFixture(t, now)
	f := newWebAuthnFixture(t, now)
	entry := metadataEntry(f.id, attestationSigner.root)
	blob := signMetadata(t, metadataSigner, now, entry)
	snapshot, err := verifyMetadata(blob, metadataSigner.root, []*x509.RevocationList{metadataSigner.issue(t, 1, false)}, now)
	if err != nil {
		t.Fatal(err)
	}
	profile := Profile{
		AAGUID: f.id, Format: "packed", Root: sha256.Sum256(attestationSigner.root.Raw), PackedBatch: sha256.Sum256(attestationSigner.leaf.Raw),
		Firmware: 1, RequiredStatus: "FIDO_CERTIFIED_L2", StatementAlgorithm: webauthncose.AlgES256,
		CertificateAlgorithms: []x509.SignatureAlgorithm{x509.ECDSAWithSHA256},
	}
	flags := protocol.FlagUserPresent | protocol.FlagUserVerified
	lists := []*x509.RevocationList{attestationSigner.issue(t, 1, false)}
	if _, err := VerifyRegistration(f.makeResponse(t, &attestationSigner, "packed", f.ceremony.Origin, flags), f.ceremony, snapshot, profile, lists, now); err != nil {
		t.Fatalf("valid registration fixture: %v", err)
	}

	// Cross-origin and topOrigin clientDataJSON must be rejected on both registration and assertion.
	for _, tc := range []struct {
		name       string
		clientData string
	}{
		{"crossOrigin true", `{"type":"webauthn.get","challenge":"` + f.ceremony.Challenge + `","origin":"` + f.ceremony.Origin + `","crossOrigin":true}`},
		{"topOrigin set", `{"type":"webauthn.get","challenge":"` + f.ceremony.Challenge + `","origin":"` + f.ceremony.Origin + `","topOrigin":"https://top.fixture.invalid"}`},
		{"duplicate clientData key", `{"type":"webauthn.get","challenge":"` + f.ceremony.Challenge + `","origin":"https://evil.fixture.invalid","origin":"` + f.ceremony.Origin + `"}`},
	} {
		t.Run("assertion_"+tc.name, func(t *testing.T) {
			client := []byte(tc.clientData)
			rpHash := sha256.Sum256([]byte(f.ceremony.RPID))
			var auth []byte
			auth = append(auth, rpHash[:]...)
			auth = append(auth, byte(flags), 0, 0, 0, 1)
			clientHash := sha256.Sum256(client)
			digest := sha256.Sum256(append(append([]byte(nil), auth...), clientHash[:]...))
			sig, err := ecdsa.SignASN1(rand.Reader, f.credentialKey, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			enc := base64.RawURLEncoding.EncodeToString
			id := enc(f.credential)
			body := jsonBytes(t, map[string]any{
				"id": id, "rawId": id, "type": "public-key",
				"response": map[string]any{
					"clientDataJSON": enc(client), "authenticatorData": enc(auth),
					"signature": enc(sig), "userHandle": enc(f.handle),
				},
			})
			if _, err := VerifyAssertion(body, f.ceremony, f.credential, f.coseKey, f.handle, now); err == nil {
				t.Fatalf("expected %s assertion to be denied", tc.name)
			}
		})
	}

	for _, tc := range []struct {
		name       string
		clientData string
	}{
		{"crossOrigin true", `{"type":"webauthn.create","challenge":"` + f.ceremony.Challenge + `","origin":"` + f.ceremony.Origin + `","crossOrigin":true}`},
		{"duplicate clientData key", `{"type":"webauthn.create","challenge":"` + f.ceremony.Challenge + `","origin":"https://evil.fixture.invalid","origin":"` + f.ceremony.Origin + `"}`},
	} {
		t.Run("registration_"+tc.name, func(t *testing.T) {
			raw := f.makeResponse(t, &attestationSigner, "packed", f.ceremony.Origin, flags)
			var parsed map[string]any
			if err := json.Unmarshal(raw, &parsed); err != nil {
				t.Fatal(err)
			}
			resp := parsed["response"].(map[string]any)
			resp["clientDataJSON"] = base64.RawURLEncoding.EncodeToString([]byte(tc.clientData))
			if _, err := VerifyRegistration(jsonBytes(t, parsed), f.ceremony, snapshot, profile, lists, now); err == nil {
				t.Fatalf("expected %s registration to be denied", tc.name)
			}
		})
	}

	// Weak RSA (<2048-bit) MDS leaf signing certificates must be rejected.
	weakRootKey := keyForTest(t)
	weakRootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(98), Subject: pkix.Name{CommonName: "weak-rsa-root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true,
	}
	weakRoot := signCertificate(t, weakRootTmpl, weakRootTmpl, &weakRootKey.PublicKey, weakRootKey)
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- rejected signer fixture
	if err != nil {
		t.Fatal(err)
	}
	weakLeafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "weak-rsa-mds"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
	}
	weakDER, err := x509.CreateCertificate(rand.Reader, weakLeafTemplate, weakRoot, &weakRSA.PublicKey, weakRootKey)
	if err != nil {
		t.Fatal(err)
	}
	weakCRLRaw, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(24 * time.Hour),
	}, weakRoot, weakRootKey)
	if err != nil {
		t.Fatal(err)
	}
	weakCRL, err := x509.ParseRevocationList(weakCRLRaw)
	if err != nil {
		t.Fatal(err)
	}
	header := jsonBytes(t, map[string]any{
		"alg": "RS256", "typ": "JWT",
		"x5c": []string{base64.StdEncoding.EncodeToString(weakDER), base64.StdEncoding.EncodeToString(weakRoot.Raw)},
	})
	payload := jsonBytes(t, map[string]any{"no": 1, "nextUpdate": now.Add(24 * time.Hour).Format(time.DateOnly), "entries": []metadata.EntryJSON{entry}})
	enc := base64.RawURLEncoding.EncodeToString
	signingInput := enc(header) + "." + enc(payload)
	sigHash := sha256.Sum256([]byte(signingInput))
	rsaSig, err := rsa.SignPKCS1v15(rand.Reader, weakRSA, crypto.SHA256, sigHash[:])
	if err != nil {
		t.Fatal(err)
	}
	weakBlob := []byte(signingInput + "." + enc(rsaSig))
	if _, err := verifyMetadata(weakBlob, weakRoot, []*x509.RevocationList{weakCRL}, now); err == nil {
		t.Fatal("weak 1024-bit RSA MDS signer was accepted")
	}

	// LookupTarget must be deterministic, non-nil, and purpose-isolated.
	a := LookupTarget(ActionUserLookupPII, "alice@example.com")
	b := LookupTarget(ActionUserLookupPII, "alice@example.com")
	c := LookupTarget(ActionLegalInquiryLookup, "alice@example.com")
	d := LookupTarget(ActionUserLookupPII, "bob@example.com")
	if a == uuid.Nil || a != b || a == c || a == d {
		t.Fatalf("unexpected lookup target derivation: %s %s %s %s", a, b, c, d)
	}
}
