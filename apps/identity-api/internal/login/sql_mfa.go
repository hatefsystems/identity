package login

import (
	"bytes"
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// SQLMFA is installed only with shared, versioned burn keys and the enrolled
// secret decryptor. Unintegrated consumers cannot use this adapter as authority.
type SQLMFA struct {
	Keys    []session.CodeKey
	Decrypt func(context.Context, []byte) ([]byte, error)
}

// CompleteMFA never returns delivery material before a confirmed final commit.
// Crypto runs between short transactions; a reserved invocation is never retried.
func (s *SQLLogin) CompleteMFA(ctx context.Context, handle, jkt, code string, meta session.Metadata) (session.SQLDelivery, error) {
	if s == nil || s.MFA == nil || s.MFA.Decrypt == nil || s.Admission == nil || s.Authority == nil {
		return session.SQLDelivery{}, ErrUnavailable
	}
	key, err := session.DecodeThumbprint(jkt)
	if err != nil {
		return session.SQLDelivery{}, ErrInvalidCredentials
	}
	claim, err := s.Authority.ReservePreauth(ctx, s.Admission.Primary, handle, key, code, s.MFA.Keys)
	if err != nil {
		return session.SQLDelivery{}, sqlLoginError(err)
	}
	var encrypted []byte
	var generation int64
	var primaryMethod string
	err = s.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		u, err := session.LockSQLAccountTx(ctx, tx, claim.Subject, false)
		if err != nil {
			return err
		}
		q := db.New(tx)
		if _, err = q.LockSessionAttempt(ctx, claim.Source); err != nil {
			return err
		}
		h, err := q.LockSessionPreauth(ctx, claim.Source)
		if err != nil {
			return err
		}
		if h.State != "claimed" || !h.Claim.Valid || h.Claim.UUID != claim.Owner || !u.IsMfaEnabled {
			return session.ErrAccountIneligible
		}
		generation, err = q.CurrentTOTPGeneration(ctx, claim.Subject)
		if err != nil {
			return err
		}
		primary, err := q.GetSessionPrimary(ctx, claim.Source)
		if err != nil {
			return err
		}
		primaryMethod = primary.Method
		encrypted = bytes.Clone(u.MfaTotpSecretEncrypted)
		return session.CheckDecisionDeadlineTx(ctx, tx, h.Expires.Time)
	})
	if err != nil {
		return session.SQLDelivery{}, ErrOutcomeUnknown
	}
	secret, err := s.MFA.Decrypt(ctx, encrypted)
	if err != nil {
		return session.SQLDelivery{}, ErrOutcomeUnknown
	}
	defer clear(secret)
	at := time.Now().UTC().Truncate(time.Microsecond)
	step, matched := totp.MatchCode(string(secret), code, at, 1)
	if !matched {
		if err := session.RejectPreauth(ctx, s.Admission.Primary, claim); err != nil {
			return session.SQLDelivery{}, ErrOutcomeUnknown
		}
		return session.SQLDelivery{}, ErrInvalidCredentials
	}
	var delivery session.SQLDelivery
	err = s.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.Authority.GuardIdentifierSourceTx(ctx, tx, claim.Source); err != nil {
			return err
		}
		u, err := session.LockSQLAccountTx(ctx, tx, claim.Subject, false)
		if err != nil {
			return err
		}
		q := db.New(tx)
		if _, err = q.LockSessionAttempt(ctx, claim.Source); err != nil {
			return err
		}
		if _, err = q.LockSessionPreauth(ctx, claim.Source); err != nil {
			return err
		}
		var current int64
		current, err = q.CurrentTOTPGeneration(ctx, claim.Subject)
		if err != nil {
			return err
		}
		if current != generation || !u.IsMfaEnabled {
			return session.ErrAccountIneligible
		}
		err = q.RecordAcceptedStep(ctx, db.RecordAcceptedStepParams{Account: claim.Subject, Generation: generation, Step: step,
			Accepted: pgtype.Timestamptz{Time: at, Valid: true}, ValidThrough: pgtype.Timestamptz{Time: totp.StepExpiry(step, 1), Valid: true}, Purpose: "login", SourceID: claim.Source})
		if err != nil {
			return err
		}
		delivery, err = s.Authority.CompleteNormalTx(ctx, tx, claim.Subject, claim.Source, claim.Owner, key, meta)
		if err != nil {
			return err
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, delivery.DecisionUntil)
	})
	if err != nil {
		return session.SQLDelivery{}, ErrOutcomeUnknown
	}
	delivery.PrimaryMethod = primaryMethod
	return delivery, nil
}
