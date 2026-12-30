package stepup

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/webauthn"
)

// SQL earns ordinary TOTP and native UV Step-up. The caller's mutation transaction
// spends the resulting opaque capability; it is never a detached Grant.
type SQL struct {
	Admission *session.SQLAdmission
	Authority *session.SQLAuthority
	Keys      []session.CodeKey
	Decrypt   func(context.Context, []byte) ([]byte, error)
	TTL       time.Duration
	Passkeys  *webauthn.Service
}

func (s *SQL) ready() bool {
	if s == nil || s.Admission == nil || s.Admission.Primary.Pool == nil || s.Authority == nil ||
		s.Authority.VerifyContact == nil || s.Decrypt == nil || s.TTL <= 0 || s.TTL > maxTokenTTL ||
		len(s.Keys) < 1 || len(s.Keys) > 2 {
		return false
	}
	for _, k := range s.Keys {
		if k.Version < 1 || len(k.Key) != 32 || [32]byte(k.Key) == [32]byte{} {
			return false
		}
	}
	return len(s.Keys) == 1 || s.Keys[0].Version != s.Keys[1].Version && !bytes.Equal(s.Keys[0].Key, s.Keys[1].Key)
}

type sqlFactor struct {
	generation int64
	encrypted  []byte
	contact    [32]byte
}

// lockFactor is repeated after verification. The original session admission,
// rather than any refreshed activity, bounds both transactions.
func (s *SQL) lockFactor(ctx context.Context, tx pgx.Tx, sess session.Session) (sqlFactor, error) {
	if sess.SQLSource() == uuid.Nil {
		return sqlFactor{}, session.ErrNoSession
	}
	if err := s.Authority.GuardIdentifierSourceTx(ctx, tx, sess.SQLSource()); err != nil {
		return sqlFactor{}, err
	}
	u, err := session.LockActionTx(ctx, tx, sess)
	if err != nil {
		return sqlFactor{}, err
	}
	q := db.New(tx)
	if err := s.Authority.CheckOrdinaryEligibility(ctx, q, u, sess.AuthVersion); err != nil {
		return sqlFactor{}, err
	}
	if !u.IsMfaEnabled || len(u.MfaTotpSecretEncrypted) == 0 {
		return sqlFactor{}, ErrNoFactorAvailable
	}
	contact, err := contactBinding(ctx, q, u.ID)
	if err != nil {
		return sqlFactor{}, err
	}
	generation, err := q.CurrentTOTPGeneration(ctx, u.ID)
	if err != nil {
		return sqlFactor{}, err
	}
	return sqlFactor{generation: generation, encrypted: u.MfaTotpSecretEncrypted, contact: contact}, nil
}

// Challenge advertises current strong factors for the selected action.
func (s *SQL) Challenge(ctx context.Context, sess session.Session, purpose string) (*ChallengeResult, error) {
	if !s.ready() {
		return nil, session.ErrStoreUnavailable
	}
	if purpose != "" && !ValidPasswordPurpose(purpose) {
		return nil, ErrUnsupportedMethod
	}
	var totpEnabled bool
	err := s.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.Authority.GuardIdentifierSourceTx(ctx, tx, sess.SQLSource()); err != nil {
			return err
		}
		u, err := session.LockActionTx(ctx, tx, sess)
		if err != nil {
			return err
		}
		q := db.New(tx)
		if err := s.Authority.CheckOrdinaryEligibility(ctx, q, u, sess.AuthVersion); err != nil {
			return err
		}
		if u.IsMfaEnabled && len(u.MfaTotpSecretEncrypted) > 0 {
			if _, err := q.CurrentTOTPGeneration(ctx, u.ID); err != nil {
				return err
			}
			totpEnabled = true
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, session.ActionDeadline(sess))
	})
	if err != nil {
		return nil, err
	}
	result := &ChallengeResult{}
	if s.Passkeys != nil {
		userID, err := uuid.Parse(sess.UserID)
		if err != nil {
			return nil, session.ErrNoSession
		}
		options, err := s.Passkeys.BeginSQLStepUp(ctx, userID, sess.ID, purpose)
		if err != nil && !errors.Is(err, webauthn.ErrNoCredentials) {
			return nil, err
		}
		if options != nil {
			result.Methods = append(result.Methods, MethodWebAuthn)
			result.WebAuthn = options
		}
	}
	if totpEnabled {
		result.Methods = append(result.Methods, MethodTOTP)
	}
	if len(result.Methods) == 0 {
		return nil, ErrNoFactorAvailable
	}
	return result, nil
}

// reserve burns the submitted code across all TOTP purposes. A failed match,
// later rollback, or uncertain outcome cannot refund this acknowledged charge.
func (s *SQL) reserve(ctx context.Context, sess session.Session, p VerifyParams) (sqlFactor, error) {
	var factor sqlFactor
	err := s.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		factor, err = s.lockFactor(ctx, tx, sess)
		if err != nil {
			return err
		}
		fresh, err := session.BurnCodeTx(ctx, tx, p.UserID, p.Code, s.Keys)
		if err != nil {
			return err
		}
		if !fresh {
			return ErrCodeReplayed
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, session.ActionDeadline(sess))
	})
	return factor, err
}

// Verify captures the actual matcher time and step outside account locks.
// Release neither token nor expiry before a confirmed, timely earning commit.
func (s *SQL) Verify(ctx context.Context, sess session.Session, p VerifyParams) (string, time.Time, error) {
	if !s.ready() {
		return "", time.Time{}, session.ErrStoreUnavailable
	}
	if p.Purpose != "" && !ValidPasswordPurpose(p.Purpose) {
		return "", time.Time{}, ErrUnsupportedMethod
	}
	if p.Method != MethodTOTP && (p.Method != MethodWebAuthn || s.Passkeys == nil) || p.Method == MethodTOTP && len(p.Assertion) != 0 {
		return "", time.Time{}, ErrUnsupportedMethod
	}
	if sess.SQLSource() == uuid.Nil || p.UserID == uuid.Nil || p.UserID.String() != sess.UserID ||
		p.SessionID != sess.ID || p.DPoPJKT != sess.DPoPJKT {
		return "", time.Time{}, session.ErrNoSession
	}
	if p.Method == MethodWebAuthn {
		return s.verifyUV(ctx, sess, p)
	}
	if _, err := totp.CanonicalizeCode(p.Code); err != nil {
		return "", time.Time{}, ErrInvalidCredentials
	}
	if err := s.charge(ctx, p.UserID, p.ClientIP); err != nil {
		return "", time.Time{}, err
	}
	factor, err := s.reserve(ctx, sess, p)
	if err != nil {
		return "", time.Time{}, err
	}
	secret, err := s.Decrypt(ctx, bytes.Clone(factor.encrypted))
	if err != nil {
		clear(secret)
		return "", time.Time{}, session.ErrStoreUnavailable
	}
	accepted := time.Now().UTC().Truncate(time.Microsecond)
	step, matched := totp.MatchCode(string(secret), p.Code, accepted, 1)
	clear(secret)
	if !matched {
		return "", time.Time{}, ErrInvalidCredentials
	}
	until := totp.StepExpiry(step, 1)
	expiry := session.ActionDeadline(sess, accepted.Add(s.TTL), until).Truncate(time.Microsecond)
	if !accepted.Before(expiry) {
		return "", time.Time{}, ErrInvalidCredentials
	}
	token, err := newSQLToken(expiry)
	if err != nil {
		return "", time.Time{}, err
	}
	source := sqlSourceID(token, sess, sess.SQLSource(), factor.generation, factor.contact, p.Purpose)
	err = s.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		live, err := s.lockFactor(ctx, tx, sess)
		if err != nil {
			return err
		}
		if live.generation != factor.generation || live.contact != factor.contact || !bytes.Equal(live.encrypted, factor.encrypted) {
			return ErrInvalidCredentials
		}
		q := db.New(tx)
		now, err := q.SessionDecisionTime(ctx)
		if err != nil {
			return err
		}
		if !validSQLStep(sess.CreatedAt, accepted, step, until, expiry, now.Time) {
			return ErrInvalidCredentials
		}
		// valid_through is the full shared replay window required by T21A.
		// The (possibly earlier) exclusive grant expiry is bound by source_id.
		err = q.RecordAcceptedStep(ctx, db.RecordAcceptedStepParams{
			Account: p.UserID, Generation: factor.generation, Step: step, Purpose: "stepup", SourceID: source,
			Accepted: pgtype.Timestamptz{Time: accepted, Valid: true}, ValidThrough: pgtype.Timestamptz{Time: until, Valid: true},
		})
		if err != nil {
			var conflict *pgconn.PgError
			if errors.As(err, &conflict) && conflict.Code == "23505" {
				return ErrCodeReplayed
			}
			return err
		}
		if err := session.RecheckActionTx(ctx, tx, sess); err != nil {
			return err
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, expiry)
	})
	if err != nil {
		return "", time.Time{}, err
	}
	if !time.Now().Before(expiry) {
		return "", time.Time{}, ErrInvalidCredentials
	}
	return token, expiry, nil
}
