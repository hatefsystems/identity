package privileged

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// ReplacementSurvivor requires signed UV from the retained admitted device.
const ReplacementSurvivor EnrollmentPurpose = "survivor"

// ReplacementOptions identifies the target slot and the surviving-device challenge.
type ReplacementOptions struct {
	Slot      EnrollmentSlot                             `json:"slot"`
	Assertion protocol.PublicKeyCredentialRequestOptions `json:"assertion"`
	Deadline  time.Time                                  `json:"deadline"`
}

// BeginReplacement issues only the surviving-device challenge. The operation
// cannot start replacement registration until that signed UV is verified.
func (e EnrollmentCeremonies) BeginReplacement(ctx context.Context, scope EnrollmentScope, retained uuid.UUID) (ReplacementOptions, error) {
	key, err := e.browserKey(ctx, scope)
	if err != nil || retained == uuid.Nil {
		return ReplacementOptions{}, ErrDenied
	}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return ReplacementOptions{}, err
	}
	digest := sha256.Sum256(challenge[:])
	var credential []byte
	var opened, deadline time.Time
	var slot int16
	err = e.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT * FROM privileged_auth.begin_replacement_v1($1,$2,$3,$4,$5)`,
			scope.Operation, scope.Account, retained, key, digest[:]).Scan(&opened, &deadline, &credential, &slot)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ReplacementOptions{}, ErrDenied
	}
	if err != nil {
		return ReplacementOptions{}, err
	}
	remaining := min(deadline.Sub(opened), time.Until(deadline))
	if remaining < time.Millisecond || remaining > ceremonyLifetime {
		return ReplacementOptions{}, ErrDenied
	}
	return ReplacementOptions{
		Slot: EnrollmentSlot(slot), Deadline: deadline,
		Assertion: protocol.PublicKeyCredentialRequestOptions{
			Challenge: challenge[:], Timeout: int(remaining / time.Millisecond), RelyingPartyID: e.RPID,
			UserVerification:   protocol.VerificationRequired,
			AllowedCredentials: []protocol.CredentialDescriptor{{Type: protocol.PublicKeyCredentialType, CredentialID: credential}},
		},
	}, nil
}

// ApproveReplacement is available only to the independent witness login.
func ApproveReplacement(ctx context.Context, primary session.PrimaryDB, scope EnrollmentScope, device WitnessedDevice) error {
	return primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return enrollmentDecision(ctx, tx, `SELECT privileged_auth.approve_replacement_v1($1,$2,$3,$4,$5,$6)`,
			scope.Operation, scope.Account, device.Device, device.Asset, device.Custody, device.Dependencies)
	})
}

// CommitReplacement swaps the witnessed pair and advances the authority fence.
func (e EnrollmentCeremonies) CommitReplacement(ctx context.Context, scope EnrollmentScope) error {
	key, err := e.browserKey(ctx, scope)
	if err != nil {
		return err
	}
	return e.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return enrollmentDecision(ctx, tx, `SELECT privileged_auth.commit_replacement_v1($1,$2,$3)`, scope.Operation, scope.Account, key)
	})
}

// ConfirmReplacement checks only the original receipt. It neither retries
// nor returns fresh authority, even after the original proof expires.
func (e EnrollmentCeremonies) ConfirmReplacement(ctx context.Context, scope EnrollmentScope) (bool, error) {
	key, err := e.browserKey(ctx, scope)
	if err != nil {
		return false, err
	}
	var committed bool
	err = e.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT privileged_auth.confirm_replacement_v1($1,$2,$3)`,
			scope.Operation, scope.Account, key).Scan(&committed)
	})
	if err != nil {
		return false, err
	}
	return committed, nil
}
