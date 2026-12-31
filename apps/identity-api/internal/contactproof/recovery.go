package contactproof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
)

// Recovery is a point-in-time contact decision. Only a fresh deciding read
// under the account lock can authorize use of a previously captured binding.
type Recovery struct {
	EligibleAt time.Time
	Eligible   bool
	binding    string
}

// State is safe to project to an authenticated account owner.
func (r Recovery) State() string {
	switch {
	case r.Eligible:
		return "eligible"
	case !r.EligibleAt.IsZero():
		return "cooling"
	default:
		return "unknown"
	}
}

// Binding is an opaque comparison value for the current generation, account
// version and policy. It is never a bearer token or a public response field.
func (r Recovery) Binding() string {
	if !r.Eligible {
		return ""
	}
	return r.binding
}

// RecoveryTx requires the caller's primary account and user locks. Keep them
// until the grant or dependent mutation and final deadline check commit.
func RecoveryTx(ctx context.Context, tx pgx.Tx, cipher Cipher, user db.User, channel string) (Recovery, error) {
	if tx == nil {
		return Recovery{}, errRead
	}
	return readRecovery(ctx, db.New(tx), cipher, user, channel)
}

func readRecovery(ctx context.Context, q *db.Queries, cipher Cipher, user db.User, channel string) (Recovery, error) {
	if q == nil || cipher == nil || user.ID == uuid.Nil || user.DeletedAt.Valid || user.Status != "active" ||
		user.PrivilegedGoverned || channel != Email && channel != Phone {
		return Recovery{}, errRead
	}
	row, err := q.CurrentRecoveryContact(ctx, db.CurrentRecoveryContactParams{UserID: user.ID, Channel: channel})
	if errors.Is(err, pgx.ErrNoRows) {
		return Recovery{}, nil
	}
	if err != nil {
		return Recovery{}, errRead
	}
	if row.UserID != user.ID || row.Channel != channel || row.CurrentVersion != user.AuthVersion {
		return Recovery{}, ErrInvalid
	}
	var destination string
	if channel == Email {
		if row.Email == nil || user.Email == nil || *row.Email != *user.Email {
			return Recovery{}, ErrInvalid
		}
		destination = *row.Email
	} else {
		if len(row.PhoneEncrypted) == 0 || !bytes.Equal(user.PhoneEncrypted, row.PhoneEncrypted) {
			return Recovery{}, ErrInvalid
		}
		plain, err := cipher.Decrypt(ctx, row.PhoneEncrypted)
		defer clear(plain)
		if err != nil {
			return Recovery{}, ErrInvalid
		}
		destination = string(plain)
	}
	proof, err := openAt(ctx, cipher, row.EvidenceEncrypted, user.ID, channel, destination, row.DecisionTime.Time)
	if err != nil || proof == nil {
		return Recovery{}, ErrInvalid
	}
	return decideRecovery(row, *proof)
}

func decideRecovery(row db.CurrentRecoveryContactRow, proof Evidence) (Recovery, error) {
	for _, instant := range []pgtype.Timestamptz{row.VerifiedAt, row.AssociatedAt, row.RecoveryEligibleAt, row.DecisionTime} {
		if !instant.Valid || instant.InfinityModifier != pgtype.Finite || instant.Time.IsZero() {
			return Recovery{}, ErrInvalid
		}
	}
	digest := sha256.Sum256(row.EvidenceEncrypted)
	if row.AssociationID == uuid.Nil || row.EndedAt.Valid || row.EndReason != nil || row.AuthVersion < 0 ||
		row.AuthVersion > row.CurrentVersion || row.PolicyRevision < 1 || !bytes.Equal(digest[:], row.VerificationSha256) ||
		proof.AccountID != row.UserID || proof.Channel != row.Channel || proof.Method != row.Method || !proof.VerifiedAt.Equal(row.VerifiedAt.Time) ||
		row.AssociatedAt.Time.Before(proof.VerifiedAt) || row.AssociatedAt.Time.After(row.DecisionTime.Time) {
		return Recovery{}, ErrInvalid
	}
	at := proof.VerifiedAt
	switch {
	case row.InitialRegistration && proof.Origin == OriginRegistration && row.AuthVersion == 0:
	case !row.InitialRegistration && proof.Origin == OriginMaintenance:
		at = at.Add(24 * time.Hour)
	default:
		return Recovery{}, ErrInvalid
	}
	if !at.Equal(row.RecoveryEligibleAt.Time) {
		return Recovery{}, ErrInvalid
	}
	key := sha256.Sum256(fmt.Appendf(nil, "recovery-contact/v1/%s/%s/%s/%x/%d/%d/%d", row.UserID, row.Channel, row.AssociationID, digest, row.CurrentVersion, row.PolicyRevision, at.UnixMicro()))
	return Recovery{EligibleAt: at.UTC(), Eligible: !row.DecisionTime.Time.Before(at), binding: hex.EncodeToString(key[:])}, nil
}

// BindRecoveryEmail is exclusively for the existing anonymous saved-code
// flow. Identification continues to use BindPrimaryEmail.
func BindRecoveryEmail(cipher Cipher) EmailBinder {
	return func(ctx context.Context, reader EvidenceReader, user db.User) (string, error) {
		q, ok := reader.(*db.Queries)
		if !ok {
			return "", errRead
		}
		decision, err := readRecovery(ctx, q, cipher, user, Email)
		if errors.Is(err, ErrInvalid) {
			return "", nil
		}
		return decision.Binding(), err
	}
}
