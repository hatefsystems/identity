package privileged

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"slices"
	"time"

	"github.com/go-webauthn/webauthn/metadata"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/uuid"
)

const ceremonyLifetime = 5 * time.Minute
const maxResponseBytes = 64 << 10

var approvedCredentialAlgorithms = []protocol.CredentialParameter{
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256},
}

// Ceremony is loaded from the server-owned attempt. Its deadline is inherited
// from the approving operation and may be shorter than the protocol ceiling.
type Ceremony struct {
	Challenge, RPID, Origin string
	Opened, Deadline        time.Time
}

func (c Ceremony) live(now time.Time) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(c.Challenge)
	return err == nil && len(raw) == 32 && c.RPID != "" && c.Origin != "" && !c.Opened.IsZero() &&
		!now.Before(c.Opened) && now.Before(c.Deadline) && c.Deadline.Sub(c.Opened) <= ceremonyLifetime
}

// Profile describes the credential and chain attributes of an approved device.
// The verifier does not treat a request-supplied profile as policy authorization.
type Profile struct {
	AAGUID                uuid.UUID
	Format                string
	Root                  [32]byte
	Firmware              uint64
	RequiredStatus        string
	StatementAlgorithm    webauthncose.COSEAlgorithmIdentifier
	CertificateAlgorithms []x509.SignatureAlgorithm
	// For packed attestation a reviewed batch must attest exactly the approved
	// hardware configuration. Packed has no generic signed firmware field.
	PackedBatch [32]byte
}

// Registration contains credential-bound facts. It cannot issue browser or
// action authority without the separate SQL admission and witnessed pairing.
type Registration struct {
	credential, key []byte
	challengeDigest [32]byte
	verified        time.Time
	keyDigest       [32]byte
	batch           [32]byte
	root            [32]byte
	aaguid          uuid.UUID
	metadataDigest  [32]byte
	metadataNumber  int64
	chainUntil      time.Time
	counter         uint32
}

// VerifyRegistration verifies attested creation in the exact RP and origin,
// using independently pinned MDS roots and the approved profile.
func VerifyRegistration(body []byte, ceremony Ceremony, snapshot Snapshot, profile Profile, lists []*x509.RevocationList, now time.Time) (Registration, error) {
	if !ceremony.live(now) || len(body) > maxResponseBytes || !uniqueJSON(body) || !snapshot.current(now) {
		return Registration{}, ErrDenied
	}
	response, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil || response.Response.CollectedClientData.Origin != ceremony.Origin ||
		response.Response.CollectedClientData.CrossOrigin ||
		response.Response.CollectedClientData.TopOrigin != "" ||
		!uniqueJSON(response.Raw.AttestationResponse.ClientDataJSON) {
		return Registration{}, ErrDenied
	}
	object := response.Response.AttestationObject
	auth := object.AuthData
	aaguid, err := uuid.FromBytes(auth.AttData.AAGUID)
	keyDigest, validKey := credentialKeyDigest(auth.AttData.CredentialPublicKey)
	if err != nil || aaguid == uuid.Nil || aaguid != profile.AAGUID || object.Format != profile.Format ||
		!deviceFlags(auth.Flags) || !matchesID(response.ID, response.RawID, auth.AttData.CredentialID) ||
		!validKey || !matchesStatement(object, profile) {
		return Registration{}, ErrDenied
	}
	certs, err := statementCertificates(object.AttStatement["x5c"])
	if err != nil || certs[0].IsCA {
		return Registration{}, ErrDenied
	}
	root, err := snapshot.approvedRoot(profile, now)
	if err != nil || len(profile.CertificateAlgorithms) == 0 {
		return Registration{}, ErrDenied
	}
	until := verifyChain(certs, []*x509.Certificate{root}, lists, now, profile.CertificateAlgorithms)
	if until.IsZero() {
		return Registration{}, ErrDenied
	}
	if _, err := response.Verify(ceremony.Challenge, ceremony.RPID, []string{ceremony.Origin}, nil,
		protocol.TopOriginExplicitVerificationMode, false, true, true, nil, approvedCredentialAlgorithms); err != nil {
		return Registration{}, ErrDenied
	}
	batch := sha256.Sum256(certs[0].Raw)
	if object.Format == "packed" && (profile.PackedBatch == [32]byte{} || batch != profile.PackedBatch) {
		return Registration{}, ErrDenied
	}
	return Registration{
		credential: auth.AttData.CredentialID, key: auth.AttData.CredentialPublicKey,
		challengeDigest: sha256.Sum256([]byte(ceremony.Challenge)), verified: now,
		keyDigest: keyDigest, batch: batch, root: profile.Root,
		aaguid: aaguid, metadataDigest: snapshot.digest, metadataNumber: snapshot.number,
		chainUntil: until, counter: auth.Counter,
	}, nil
}

func matchesStatement(object protocol.AttestationObject, profile Profile) bool {
	alg, ok := object.AttStatement["alg"].(int64)
	if !ok || alg != int64(profile.StatementAlgorithm) || (profile.StatementAlgorithm != webauthncose.AlgES256 && profile.StatementAlgorithm != webauthncose.AlgRS256) {
		return false
	}
	switch object.Format {
	case "packed":
		return profile.Firmware > 0 // The profile and the exact reviewed batch supply the firmware bound.
	case "tpm":
		raw, ok := object.AttStatement["pubArea"].([]byte)
		if !ok {
			return false
		}
		public, err := tpm2.Unmarshal[tpm2.TPMTPublic](raw)
		if err != nil || !bytes.Equal(tpm2.Marshal(*public), raw) {
			return false
		}
		attributes := public.ObjectAttributes
		if !attributes.FixedTPM || !attributes.FixedParent || !attributes.SensitiveDataOrigin ||
			attributes.EncryptedDuplication || !attributes.SignEncrypt {
			return false
		}
		wire, ok := object.AttStatement["certInfo"].([]byte)
		if !ok {
			return false
		}
		certified, err := tpm2.Unmarshal[tpm2.TPMSAttest](wire)
		return err == nil && bytes.Equal(tpm2.Marshal(*certified), wire) &&
			profile.Firmware != 0 && profile.Firmware == certified.FirmwareVersion
	default:
		return false
	}
}

func statementCertificates(raw any) ([]*x509.Certificate, error) {
	wire, ok := raw.([]any)
	if !ok || len(wire) == 0 || len(wire) > 5 {
		return nil, ErrDenied
	}
	out := make([]*x509.Certificate, len(wire))
	for i, certificate := range wire {
		der, ok := certificate.([]byte)
		if !ok || len(der) > 12288 {
			return nil, ErrDenied
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, ErrDenied
		}
		out[i] = cert
	}
	return out, nil
}

func (s Snapshot) current(now time.Time) bool {
	return s.number > 0 && !now.Before(s.validated) && now.Before(s.validUntil)
}

func (s Snapshot) approvedRoot(profile Profile, now time.Time) (*x509.Certificate, error) {
	entry, found := s.entries[profile.AAGUID]
	statement := entry.MetadataStatement
	if !found || statement.AaGUID != entry.AaGUID || statement.AuthenticatorVersion == 0 ||
		entry.RogueListURL != "" || entry.RogueListHash != "" ||
		slices.Contains(statement.KeyProtection, "software") ||
		(!slices.Contains(statement.KeyProtection, "hardware") && !slices.Contains(statement.KeyProtection, "secure_element")) ||
		!acceptableStatus(entry.StatusReports, profile.RequiredStatus, now) {
		return nil, ErrDenied
	}
	for _, wire := range statement.AttestationRootCertificates {
		root, err := parseCertificate(wire)
		if err != nil {
			return nil, ErrDenied
		}
		if root.IsCA && sha256.Sum256(root.Raw) == profile.Root {
			return root, nil
		}
	}
	return nil, ErrDenied
}

func acceptableStatus(reports []metadata.StatusReportJSON, required string, now time.Time) bool {
	approved := false
	for _, report := range reports {
		if report.EffectiveDate != "" {
			effective, err := time.Parse(time.DateOnly, report.EffectiveDate)
			if err != nil {
				return false
			}
			if effective.After(now) {
				continue
			}
		}
		switch report.Status {
		case "FIDO_CERTIFIED", "FIDO_CERTIFIED_L1", "FIDO_CERTIFIED_L1plus", "FIDO_CERTIFIED_L2", "FIDO_CERTIFIED_L2plus", "FIDO_CERTIFIED_L3", "FIDO_CERTIFIED_L3plus":
			approved = approved || string(report.Status) == required
		case "NOT_FIDO_CERTIFIED", "SELF_ASSERTION_SUBMITTED":
			// These reports cannot satisfy the required assurance status.
		default:
			// An effective compromise, firmware/security update or unknown status
			// quarantines the whole entry until a reviewed narrower policy exists.
			return false
		}
	}
	return approved
}

// Assertion is an actual signed UP/UV assertion for the expected credential.
type Assertion struct {
	credentialDigest [32]byte
	keyDigest        [32]byte
	challengeDigest  [32]byte
	counter          uint32
	verified         time.Time
}

// VerifyAssertion accepts only a current, signed assertion for the expected
// credential. The deciding SQL transaction must still consume the attempt.
func VerifyAssertion(body []byte, ceremony Ceremony, credential, key, handle []byte, now time.Time) (Assertion, error) {
	if !ceremony.live(now) || len(body) > maxResponseBytes || !uniqueJSON(body) || len(handle) == 0 {
		return Assertion{}, ErrDenied
	}
	keyDigest, validKey := credentialKeyDigest(key)
	if !validKey {
		return Assertion{}, ErrDenied
	}
	response, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil || response.Response.CollectedClientData.Origin != ceremony.Origin ||
		response.Response.CollectedClientData.CrossOrigin ||
		response.Response.CollectedClientData.TopOrigin != "" ||
		!uniqueJSON(response.Raw.AssertionResponse.ClientDataJSON) ||
		!deviceFlags(response.Response.AuthenticatorData.Flags) ||
		!matchesID(response.ID, response.RawID, credential) ||
		(len(response.Response.UserHandle) != 0 && !bytes.Equal(response.Response.UserHandle, handle)) {
		return Assertion{}, ErrDenied
	}
	if err := response.Verify(ceremony.Challenge, ceremony.RPID, "", []string{ceremony.Origin}, nil,
		protocol.TopOriginExplicitVerificationMode, false, true, true, key); err != nil {
		return Assertion{}, ErrDenied
	}
	return Assertion{credentialDigest: sha256.Sum256(credential), keyDigest: keyDigest,
		challengeDigest: sha256.Sum256([]byte(ceremony.Challenge)), counter: response.Response.AuthenticatorData.Counter, verified: now}, nil
}

func deviceFlags(flags protocol.AuthenticatorFlags) bool {
	return flags.HasUserPresent() && flags.HasUserVerified() && !flags.HasBackupEligible() && !flags.HasBackupState()
}

func matchesID(id string, raw, credential []byte) bool {
	return len(raw) > 0 && len(raw) <= 1024 && bytes.Equal(raw, credential) && base64.RawURLEncoding.EncodeToString(raw) == id
}

// Hash the public key's canonical representation so the independence check
// identifies the same key across equivalent COSE encodings.
func credentialKeyDigest(wire []byte) ([32]byte, bool) {
	if len(wire) > 2048 {
		return [32]byte{}, false
	}
	key, err := webauthncose.ParsePublicKey(wire)
	if err != nil {
		return [32]byte{}, false
	}
	var public any
	switch key := key.(type) {
	case webauthncose.EC2PublicKeyData:
		if key.Algorithm != int64(webauthncose.AlgES256) || key.Curve != 1 ||
			len(key.XCoord) != 32 || len(key.YCoord) != 32 {
			return [32]byte{}, false
		}
		var point [65]byte
		point[0] = 4
		copy(point[1:33], key.XCoord)
		copy(point[33:], key.YCoord)
		public, err = ecdh.P256().NewPublicKey(point[:])
		if err != nil {
			return [32]byte{}, false
		}
	case webauthncose.RSAPublicKeyData:
		if key.Algorithm != int64(webauthncose.AlgRS256) || !bytes.Equal(key.Exponent, []byte{1, 0, 1}) || len(key.Modulus) > 512 {
			return [32]byte{}, false
		}
		modulus := new(big.Int).SetBytes(key.Modulus)
		if modulus.BitLen() < 2048 {
			return [32]byte{}, false
		}
		public = &rsa.PublicKey{N: modulus, E: 65537}
	default:
		return [32]byte{}, false
	}
	canonical, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return [32]byte{}, false
	}
	return sha256.Sum256(canonical), true
}
