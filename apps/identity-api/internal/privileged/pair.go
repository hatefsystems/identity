package privileged

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
)

// HardwareEvidence contains only digests and references for the restricted
// evidence store. It cannot serve as the independent custody record.
type HardwareEvidence struct {
	Credential, Key, Root, Leaf, MetadataDigest [32]byte
	AAGUID                                      uuid.UUID
	MetadataNumber                              int64
	ChainUntil                                  time.Time
}

// BindPossession requires a fresh assertion for the exact newly attested key.
// Enrollment and possession have separate challenges. A counter of zero on
// both responses is a supported authenticator behavior, not a provenance fact.
func (r Registration) BindPossession(a Assertion) (HardwareEvidence, error) {
	digest := sha256.Sum256(r.credential)
	if len(r.credential) == 0 || len(r.key) == 0 || digest != a.credentialDigest ||
		r.keyDigest != a.keyDigest || r.challengeDigest == a.challengeDigest ||
		a.verified.Before(r.verified) || !a.verified.Before(r.verified.Add(ceremonyLifetime)) ||
		!a.verified.Before(r.chainUntil) ||
		(a.counter <= r.counter && (r.counter != 0 || a.counter != 0)) {
		return HardwareEvidence{}, ErrDenied
	}
	return HardwareEvidence{Credential: digest, Key: r.keyDigest, Root: r.root, Leaf: r.batch,
		AAGUID: r.aaguid, MetadataDigest: r.metadataDigest, MetadataNumber: r.metadataNumber, ChainUntil: r.chainUntil}, nil
}

// CheckLivePairTx checks the hardware portion of the privileged decision in
// the caller's primary transaction. Writers must hold the CP02 policy and
// account guards, and still consume the bound assertion and enforce session,
// contact, membership, intended purpose and operation policy before use.
func CheckLivePairTx(ctx context.Context, tx pgx.Tx, account uuid.UUID, authVersion, generation int64, assertion Assertion, deadline time.Time) error {
	if tx == nil || account == uuid.Nil || authVersion < 0 || generation <= 0 ||
		assertion.verified.IsZero() || deadline.IsZero() {
		return ErrDenied
	}
	valid, err := db.New(tx).CheckPrivilegedPair(ctx, db.CheckPrivilegedPairParams{
		Account: account, AuthVersion: authVersion, Generation: generation,
		VerifiedAt: asTimestamp(assertion.verified), Deadline: asTimestamp(deadline),
		CredentialDigest: assertion.credentialDigest[:], KeyDigest: assertion.keyDigest[:],
	})
	if err != nil {
		return err
	}
	if !valid {
		return ErrDenied
	}
	return nil
}
