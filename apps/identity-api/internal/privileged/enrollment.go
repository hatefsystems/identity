package privileged

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// EnrollmentScope identifies the subject and one governed operation.
type EnrollmentScope struct {
	Operation uuid.UUID
	Account   uuid.UUID
}

// EnrollmentPurpose separates creation, possession and final grant assertions.
type EnrollmentPurpose string

// EnrollmentRegister, EnrollmentPossess, and EnrollmentGrant are distinct SQL challenge purposes.
const (
	EnrollmentRegister EnrollmentPurpose = "register"
	EnrollmentPossess  EnrollmentPurpose = "possess"
	EnrollmentGrant    EnrollmentPurpose = "grant"
)

// EnrollmentSlot identifies the primary or independent backup position.
type EnrollmentSlot int16

// EnrollmentPrimary and EnrollmentBackup identify the two independent device positions.
const (
	EnrollmentPrimary EnrollmentSlot = 1
	EnrollmentBackup  EnrollmentSlot = 2
)

// EnrollmentTrust is controlled by the installation's admitted profile
// inventory and pinned metadata verification. It is never supplied by a
// client finish request.
type EnrollmentTrust struct {
	Snapshot Snapshot
	Profiles map[uuid.UUID]Profile
	CRLs     []*x509.RevocationList
}

// EnrollmentCeremonies runs browser-bound hardware ceremonies on the scoped primary.
type EnrollmentCeremonies struct {
	Primary       session.PrimaryDB
	RPID, Origin  string
	RPDisplayName string
	Trust         func(context.Context) (EnrollmentTrust, error)
}

// EnrollmentOptions carries one creation or assertion challenge and its original deadline.
type EnrollmentOptions struct {
	Creation  *protocol.PublicKeyCredentialCreationOptions `json:"creation,omitempty"`
	Assertion *protocol.PublicKeyCredentialRequestOptions  `json:"assertion,omitempty"`
	Deadline  time.Time                                    `json:"deadline"`
}

type enrollmentAttempt struct {
	Ceremony
	credential, key []byte
	reservation     uuid.UUID
}

func (e EnrollmentCeremonies) browserKey(ctx context.Context, scope EnrollmentScope) ([]byte, error) {
	proof := dpop.ProofFromContext(ctx)
	if scope.Operation == uuid.Nil || scope.Account == uuid.Nil || proof == nil || e.RPID == "" || e.Origin == "" {
		return nil, ErrDenied
	}
	key, err := session.DecodeThumbprint(proof.JKT)
	if err != nil {
		return nil, ErrDenied
	}
	return key, nil
}

func enrollmentDecision(ctx context.Context, tx pgx.Tx, stmt string, args ...any) error {
	var ok bool
	if err := tx.QueryRow(ctx, stmt, args...).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrDenied
	}
	return nil
}

// Redeem spends the invitation. Subsequent requests use the bound browser
// proof, never the invitation secret. The operation ID is not a capability.
func (e EnrollmentCeremonies) Redeem(ctx context.Context, scope EnrollmentScope, authorization string) error {
	key, err := e.browserKey(ctx, scope)
	if err != nil {
		return err
	}
	token, err := base64.RawURLEncoding.Strict().DecodeString(authorization)
	if err != nil || len(token) != 32 {
		return ErrDenied
	}
	defer clear(token)
	digest := sha256.Sum256(token)
	return e.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return enrollmentDecision(ctx, tx, `SELECT privileged_auth.redeem_enrollment_v1($1,$2,$3,$4)`,
			scope.Operation, scope.Account, digest[:], key)
	})
}

// Begin records the exact slot and purpose before returning WebAuthn options.
func (e EnrollmentCeremonies) Begin(ctx context.Context, scope EnrollmentScope, slot EnrollmentSlot, purpose EnrollmentPurpose) (EnrollmentOptions, error) {
	key, err := e.browserKey(ctx, scope)
	if err != nil {
		return EnrollmentOptions{}, err
	}
	if (slot != EnrollmentPrimary && slot != EnrollmentBackup) ||
		(purpose != EnrollmentRegister && purpose != EnrollmentPossess && purpose != EnrollmentGrant) {
		return EnrollmentOptions{}, ErrDenied
	}
	var rawChallenge [32]byte
	if _, err := rand.Read(rawChallenge[:]); err != nil {
		return EnrollmentOptions{}, err
	}
	digest := sha256.Sum256(rawChallenge[:])
	var opened, deadline time.Time
	var credential []byte
	err = e.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT * FROM privileged_auth.begin_enrollment_attempt_v1($1,$2,$3,$4,$5,$6)`,
			scope.Operation, scope.Account, key, int16(slot), string(purpose), digest[:]).Scan(&opened, &deadline, &credential)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return EnrollmentOptions{}, ErrDenied
	}
	if err != nil {
		return EnrollmentOptions{}, err
	}
	remaining := min(deadline.Sub(opened), time.Until(deadline))
	if remaining < time.Millisecond || remaining > ceremonyLifetime {
		return EnrollmentOptions{}, ErrDenied
	}
	timeout := int(remaining / time.Millisecond)
	options := EnrollmentOptions{Deadline: deadline}
	if purpose == EnrollmentRegister {
		options.Creation = &protocol.PublicKeyCredentialCreationOptions{
			Challenge: rawChallenge[:], Timeout: timeout,
			RelyingParty: protocol.RelyingPartyEntity{ID: e.RPID, CredentialEntity: protocol.CredentialEntity{Name: e.RPDisplayName}},
			User: protocol.UserEntity{ID: protocol.URLEncodedBase64(scope.Account[:]), DisplayName: e.RPDisplayName,
				CredentialEntity: protocol.CredentialEntity{Name: scope.Account.String()}},
			Parameters: approvedCredentialAlgorithms,
			AuthenticatorSelection: protocol.AuthenticatorSelection{
				UserVerification: protocol.VerificationRequired,
				ResidentKey:      protocol.ResidentKeyRequirementDiscouraged,
			},
			Attestation: protocol.PreferDirectAttestation,
		}
		if slot == EnrollmentBackup {
			options.Creation.AuthenticatorSelection.AuthenticatorAttachment = protocol.CrossPlatform
		}
	} else {
		options.Assertion = &protocol.PublicKeyCredentialRequestOptions{
			Challenge: rawChallenge[:], Timeout: timeout, RelyingPartyID: e.RPID,
			UserVerification:   protocol.VerificationRequired,
			AllowedCredentials: []protocol.CredentialDescriptor{{Type: protocol.PublicKeyCredentialType, CredentialID: credential}},
		}
	}
	return options, nil
}

func (e EnrollmentCeremonies) reserve(ctx context.Context, scope EnrollmentScope, key []byte, challenge string, purpose EnrollmentPurpose) (enrollmentAttempt, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	if err != nil || len(raw) != 32 {
		return enrollmentAttempt{}, ErrDenied
	}
	digest := sha256.Sum256(raw)
	attempt := enrollmentAttempt{Ceremony: Ceremony{Challenge: challenge, RPID: e.RPID, Origin: e.Origin}, reservation: uuid.New()}
	err = e.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT * FROM privileged_auth.reserve_enrollment_attempt_v1($1,$2,$3,$4,$5,$6)`,
			scope.Operation, scope.Account, key, digest[:], string(purpose), attempt.reservation).
			Scan(&attempt.Opened, &attempt.Deadline, &attempt.credential, &attempt.key)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrDenied
	}
	return attempt, err
}

// FinishRegistration returns the restricted opaque device reference for the
// witness. The subject still has to prove possession under another challenge.
func (e EnrollmentCeremonies) FinishRegistration(ctx context.Context, scope EnrollmentScope, profileID uuid.UUID, body []byte) (uuid.UUID, error) {
	key, err := e.browserKey(ctx, scope)
	if err != nil || len(body) > maxResponseBytes || !uniqueJSON(body) || e.Trust == nil {
		return uuid.Nil, ErrDenied
	}
	response, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return uuid.Nil, ErrDenied
	}
	attempt, err := e.reserve(ctx, scope, key, response.Response.CollectedClientData.Challenge, EnrollmentRegister)
	if err != nil {
		return uuid.Nil, err
	}
	trust, err := e.Trust(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	profile, ok := trust.Profiles[profileID]
	if !ok {
		return uuid.Nil, ErrDenied
	}
	reg, err := VerifyRegistration(body, attempt.Ceremony, trust.Snapshot, profile, trust.CRLs, time.Now().UTC())
	if err != nil {
		return uuid.Nil, err
	}
	device := uuid.New()
	err = e.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return enrollmentDecision(ctx, tx, `SELECT privileged_auth.stage_enrollment_device_v1(
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::text::numeric,$16,$17,$18,$19)`,
			scope.Operation, scope.Account, key, attempt.reservation, reg.verified, device,
			reg.credential, reg.key, reg.keyDigest[:], profileID, reg.aaguid, profile.Format, reg.root[:], reg.batch[:],
			strconv.FormatUint(profile.Firmware, 10), reg.metadataNumber, reg.metadataDigest[:], reg.chainUntil, int64(reg.counter))
	})
	if err != nil {
		return uuid.Nil, err
	}
	return device, nil
}

// FinishAssertion consumes the reserved challenge for the expected device and purpose.
func (e EnrollmentCeremonies) FinishAssertion(ctx context.Context, scope EnrollmentScope, purpose EnrollmentPurpose, body []byte) error {
	key, err := e.browserKey(ctx, scope)
	if err != nil || len(body) > maxResponseBytes || !uniqueJSON(body) || (purpose != EnrollmentPossess && purpose != EnrollmentGrant && purpose != ReplacementSurvivor) {
		return ErrDenied
	}
	response, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return ErrDenied
	}
	attempt, err := e.reserve(ctx, scope, key, response.Response.CollectedClientData.Challenge, purpose)
	if err != nil {
		return err
	}
	assertion, err := VerifyAssertion(body, attempt.Ceremony, attempt.credential, attempt.key, scope.Account[:], time.Now().UTC())
	if err != nil {
		return err
	}
	return e.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return enrollmentDecision(ctx, tx, `SELECT privileged_auth.stage_enrollment_assertion_v1($1,$2,$3,$4,$5,$6,$7,$8)`,
			scope.Operation, scope.Account, key, attempt.reservation, assertion.verified, assertion.credentialDigest[:],
			assertion.keyDigest[:], int64(assertion.counter))
	})
}

// WitnessedDevice binds physical asset and custody observations to a staged device.
type WitnessedDevice struct {
	Device, Asset, Custody uuid.UUID
	Dependencies           []uuid.UUID
}

// ApproveEnrollment is invoked using the independent verifier's checked
// connection. A browser credential cannot invoke it.
func ApproveEnrollment(ctx context.Context, primary session.PrimaryDB, scope EnrollmentScope, first, second WitnessedDevice) error {
	return primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return enrollmentDecision(ctx, tx, `SELECT privileged_auth.approve_enrollment_v1($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			scope.Operation, scope.Account, first.Device, first.Asset, first.Custody, first.Dependencies,
			second.Device, second.Asset, second.Custody, second.Dependencies)
	})
}

// AuthorizeEnrollment creates one invitation for the exact designated subject,
// requested role and account version. Deliver the returned secret only via
// the supervised enrollment process after a known commit.
func AuthorizeEnrollment(ctx context.Context, primary session.PrimaryDB, cipher contactproof.Cipher, scope EnrollmentScope, role string, version int64) (string, error) {
	if scope.Account == uuid.Nil || scope.Operation == uuid.Nil || cipher == nil || version < 0 {
		return "", ErrDenied
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", err
	}
	defer clear(secret[:])
	digest := sha256.Sum256(secret[:])
	err := primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		channel, contact, err := enrollmentContact(ctx, tx, cipher, scope.Account, role, version)
		if err != nil {
			return err
		}
		return enrollmentDecision(ctx, tx, `SELECT privileged_auth.authorize_enrollment_v1($1,$2,$3,$4,$5,$6,$7)`,
			scope.Operation, scope.Account, role, version, channel, contact[:], digest[:])
	})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(secret[:]), nil
}

func enrollmentContact(ctx context.Context, tx pgx.Tx, cipher contactproof.Cipher, account uuid.UUID, role string, version int64) (string, [32]byte, error) {
	rows, err := tx.Query(ctx, `SELECT * FROM privileged_auth.lock_enrollment_contact_v1($1,$2,$3)`, account, role, version)
	if err != nil {
		return "", [32]byte{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var channel string
		var email *string
		var phone, blob []byte
		if err := rows.Scan(&channel, &email, &phone, &blob); err != nil {
			return "", [32]byte{}, err
		}
		var evidence *contactproof.Evidence
		switch {
		case channel == contactproof.Email && email != nil:
			evidence, err = contactproof.Open(ctx, cipher, blob, account, channel, *email)
		case channel == contactproof.Phone:
			evidence, err = contactproof.OpenPhone(ctx, cipher, phone, blob, account)
		}
		if err != nil {
			return "", [32]byte{}, err
		}
		if evidence != nil {
			return channel, sha256.Sum256(blob), nil
		}
	}
	if err := rows.Err(); err != nil {
		return "", [32]byte{}, err
	}
	return "", [32]byte{}, ErrDenied
}
