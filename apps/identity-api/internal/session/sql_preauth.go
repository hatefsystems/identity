package session

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
)

// CodeKey identifies one independently provisioned replay key. Every enabled
// factor consumer must use the same versions during the whole rotation overlap.
type CodeKey struct {
	Version int64
	Key     []byte
}

// PreauthClaim identifies one reserved matcher invocation.
type PreauthClaim struct{ Subject, Source, Owner uuid.UUID }

// BurnCodeTx applies the shared account-wide 90s floor in the caller's short
// reservation transaction under the account advisory/user locks. A true result
// becomes usable only after the caller observes a known successful commit.
func BurnCodeTx(ctx context.Context, tx pgx.Tx, subject uuid.UUID, code string, keys []CodeKey) (bool, error) {
	canonical, err := totp.CanonicalizeCode(code)
	if err != nil || tx == nil || subject == uuid.Nil || len(keys) < 1 || len(keys) > 2 {
		return false, ErrAccountIneligible
	}
	if len(keys) == 2 && (keys[0].Version == keys[1].Version || bytes.Equal(keys[0].Key, keys[1].Key)) {
		return false, ErrStoreUnavailable
	}
	q := db.New(tx)
	at, err := q.SessionDecisionTime(ctx)
	if err != nil {
		return false, err
	}
	charges := make([]db.ChargeCodeTagParams, 0, len(keys))
	for _, k := range keys {
		if k.Version < 1 || len(k.Key) != 32 || bytes.Equal(k.Key, make([]byte, 32)) {
			return false, ErrStoreUnavailable
		}
		tag := framedDigest(hmac.New(sha256.New, k.Key), []byte("session_auth/code/v1"), subject[:], []byte(canonical))
		used, err := q.ProtectedCodeTag(ctx, db.ProtectedCodeTagParams{Account: subject, KeyVersion: k.Version, CodeTag: tag, At: at})
		if err != nil {
			return false, err
		}
		if used {
			return false, nil
		}
		charges = append(charges, db.ChargeCodeTagParams{Account: subject, KeyVersion: k.Version, CodeTag: tag, At: at})
	}
	for _, charge := range charges {
		n, e := q.ChargeCodeTag(ctx, charge)
		if e = oneRow(n, e); e != nil {
			return false, e
		}
	}
	return true, nil
}

// ReservePreauth charges the exact pending source and burns the canonical
// submitted code before an external matcher can run. Replay consumes an attempt.
func (a *SQLAuthority) ReservePreauth(ctx context.Context, primary PrimaryDB, handle string, key []byte, code string, keys []CodeKey) (PreauthClaim, error) {
	hash, err := CapabilityDigest(handle)
	if err != nil || len(key) != 32 {
		return PreauthClaim{}, ErrAccountIneligible
	}
	if _, err := totp.CanonicalizeCode(code); err != nil {
		return PreauthClaim{}, ErrAccountIneligible
	}
	var claim PreauthClaim
	var fresh bool
	err = primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		q := db.New(tx)
		identity, err := q.FindSessionPreauth(ctx, hash)
		if err != nil {
			return err
		}
		if err := a.GuardIdentifierSourceTx(ctx, tx, identity.AttemptID); err != nil {
			return err
		}
		u, err := LockSQLAccountTx(ctx, tx, identity.Account, false)
		if err != nil {
			return err
		}
		src, err := q.LockSessionAttempt(ctx, identity.AttemptID)
		if err != nil {
			return err
		}
		if src.State != "pending" || src.Version == nil || src.PolicyRevision != SQLPolicyRevision || !bytes.Equal(src.Key, key) || !u.IsMfaEnabled {
			return ErrAccountIneligible
		}
		evidence, err := q.GetSessionPrimary(ctx, src.AttemptID)
		if err != nil {
			return err
		}
		if evidence.Version != *src.Version {
			return ErrAccountIneligible
		}
		if err := a.eligibleEvidence(ctx, tx, u, evidence); err != nil {
			return err
		}
		if err := a.verifyIdentifierTx(ctx, tx, u, src); err != nil {
			return err
		}
		h, err := q.LockSessionPreauth(ctx, src.AttemptID)
		if err != nil {
			return err
		}
		claim = PreauthClaim{Subject: u.ID, Source: src.AttemptID, Owner: uuid.New()}
		n, err := q.ClaimSessionPreauth(ctx, db.ClaimSessionPreauthParams{AttemptID: claim.Source, Claim: optionalID(claim.Owner)})
		if err = oneRow(n, err); err != nil {
			return err
		}
		fresh, err = BurnCodeTx(ctx, tx, claim.Subject, code, keys)
		if err != nil {
			return err
		}
		if !fresh {
			if err := rejectClaimTx(ctx, q, claim); err != nil {
				return err
			}
		}
		return CheckDecisionDeadlineTx(ctx, tx, h.Expires.Time)
	})
	if err != nil {
		return PreauthClaim{}, err
	}
	if !fresh {
		return PreauthClaim{}, ErrAccountIneligible
	}
	return claim, nil
}

func rejectClaimTx(ctx context.Context, q *db.Queries, claim PreauthClaim) error {
	n, err := q.RejectSessionClaim(ctx, db.RejectSessionClaimParams{AttemptID: claim.Source, Claim: optionalID(claim.Owner)})
	return oneRow(n, err)
}

// RejectPreauth is only for a conclusive matcher rejection. A crash or uncertain
// matcher outcome leaves the committed reservation unusable until its deadline.
func RejectPreauth(ctx context.Context, primary PrimaryDB, claim PreauthClaim) error {
	return primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := LockSQLAccountTx(ctx, tx, claim.Subject, false); err != nil {
			return err
		}
		q := db.New(tx)
		source, err := q.LockSessionAttempt(ctx, claim.Source)
		if err != nil {
			return err
		}
		if source.Account != optionalID(claim.Subject) || source.State != "pending" {
			return ErrAccountIneligible
		}
		return rejectClaimTx(ctx, q, claim)
	})
}
