package mfa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/actionproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

// SQLMaintenance is enabled only on the disposable ordinary action primary.
// Enrollment and disable share its exact parent, Step-up and replay authority.
type SQLMaintenance struct {
	Primary   session.PrimaryDB
	Authority *session.SQLAuthority
	Grants    session.ActionGrantAuthority
	Keys      []session.CodeKey
}

// SetSQLMaintenance installs the fenced ordinary-action authority before routing.
func (s *Service) SetSQLMaintenance(cfg SQLMaintenance) error {
	if cfg.Primary.Pool == nil || cfg.Authority == nil || cfg.Authority.VerifyContact == nil ||
		cfg.Grants.Consume == nil || cfg.Grants.Validate == nil || len(cfg.Keys) == 0 || s.policy.Usernames == nil {
		return ErrUnauthorized
	}
	s.sql = &cfg
	return nil
}

type sqlEnrollmentAuthority struct {
	Parent uuid.UUID
	Grant  *session.ActionGrant
	Proof  *actionproof.MFAEnrollmentAuthorization
}

func (s *Service) lockSQL(ctx context.Context, tx pgx.Tx, sess session.Session) (db.User, username.GuardAuthority, error) {
	guard, err := s.policy.ManagementGuard(ctx, tx)
	if err != nil {
		return db.User{}, guard, err
	}
	if err := s.sql.Authority.GuardIdentifierSourceTx(ctx, tx, sess.SQLSource()); err != nil {
		return db.User{}, guard, err
	}
	u, err := session.LockActionTx(ctx, tx, sess)
	if err != nil {
		return db.User{}, guard, err
	}
	if err := session.LockActionContactEvidenceTx(ctx, tx, u.ID); err != nil {
		return db.User{}, guard, err
	}
	return u, guard, s.sql.Authority.CheckOrdinaryEligibility(ctx, db.New(tx), u, sess.AuthVersion)
}

func sqlMaintenanceError(err error) error {
	switch {
	case errors.Is(err, session.ErrSQLCommitUnknown):
		return ErrOutcomeUnknown
	case errors.Is(err, session.ErrNoSession), errors.Is(err, session.ErrAccountIneligible):
		return ErrUnauthorized
	default:
		return err
	}
}

func (s *Service) generateSQL(ctx context.Context, sess session.Session, auth Authorization) (*SetupResponse, error) {
	if sess.SQLSource() == uuid.Nil || (auth.SQLToken == "") == (auth.Proof == "") || auth.Proof != "" && s.proofs == nil {
		return nil, ErrUnauthorized
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		return nil, err
	}
	enc, err := s.encryptor.Encrypt(ctx, []byte(secret))
	if err != nil {
		return nil, ErrEncryptFailed
	}
	defer clear(enc)
	deadline := session.ActionDeadline(sess, s.now().Add(s.enrollmentTTL)).Truncate(time.Microsecond)
	var created db.MfaTotpEnrollment
	var user db.User
	err = s.sql.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var guard username.GuardAuthority
		var err error
		user, guard, err = s.lockSQL(ctx, tx, sess)
		if err != nil {
			return err
		}
		if user.IsMfaEnabled {
			return ErrMfaAlreadyEnabled
		}
		if len(user.MfaTotpSecretEncrypted) != 0 {
			return ErrUnauthorized
		}
		q := db.New(tx)
		state, err := s.policy.ReadManagement(ctx, tx, user, guard)
		if err != nil {
			return err
		}
		if err := state.CheckResulting(); err != nil {
			return err
		}
		// Serialize replacement of the pending row before any factor locks.
		if _, err := q.DeleteMfaTotpEnrollmentsForUser(ctx, user.ID); err != nil {
			return err
		}
		binding := sqlEnrollmentAuthority{Parent: sess.SQLSource()}
		params := db.CreateMfaTotpEnrollmentParams{UserID: user.ID, SessionID: uuid.MustParse(sess.ID), Purpose: "maintenance", SecretEncrypted: enc,
			AuthVersion: &sess.AuthVersion, Jkt: &sess.DPoPJKT}
		method := AuthorizationWebAuthnUV
		if auth.SQLToken != "" {
			grant, err := s.sql.Grants.Consume(ctx, tx, sess, auth.SQLToken)
			if err != nil {
				return err
			}
			if grant.Method != session.ActionGrantUV || state.Passkeys == 0 {
				return ErrUnauthorized
			}
			binding.Grant = &grant
			deadline = session.ActionDeadline(sess, deadline, grant.Deadline)
		} else {
			if !state.Password || state.StoredKeys != 0 || state.Privileged {
				return ErrUnauthorized
			}
			proof, err := s.proofs.ConsumeMFAEnrollmentStartTx(ctx, tx, sess, auth.Proof, guard)
			if err != nil {
				return err
			}
			binding.Proof = &proof
			method = AuthorizationPasswordContact
			params.Channel, params.ContactBinding = &proof.Channel, proof.ContactBinding
			deadline = session.ActionDeadline(sess, deadline, proof.ExpiresAt)
		}
		params.AuthorizationMethod = &method
		params.ExpiresAt = pgtype.Timestamptz{Time: deadline, Valid: true}
		params.SqlAuthority, err = json.Marshal(binding)
		if err != nil {
			return err
		}
		created, err = q.CreateMfaTotpEnrollment(ctx, params)
		if err != nil {
			return err
		}
		if err := session.RecheckActionTx(ctx, tx, sess); err != nil {
			return err
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, deadline)
	})
	if err != nil {
		return nil, sqlMaintenanceError(err)
	}
	if !s.now().Before(created.ExpiresAt.Time) {
		return nil, ErrEnrollmentExpired
	}
	name := user.ID.String()
	if user.Email != nil {
		name = *user.Email
	}
	session.OutcomeCommitted(ctx)
	return &SetupResponse{EnrollmentID: created.ID.String(), Secret: secret, OtpauthURL: totp.GenerateURI(secret, name, s.issuer), Issuer: s.issuer, AccountName: name, ExpiresAt: created.ExpiresAt.Time}, nil
}

func (s *Service) checkSQLPending(ctx context.Context, tx pgx.Tx, sess session.Session, row db.MfaTotpEnrollment, guard username.GuardAuthority) error {
	var binding sqlEnrollmentAuthority
	if row.AuthVersion == nil || *row.AuthVersion != sess.AuthVersion || row.Jkt == nil || *row.Jkt != sess.DPoPJKT ||
		row.AuthorizationMethod == nil || !row.ExpiresAt.Valid || !s.now().Before(row.ExpiresAt.Time) ||
		json.Unmarshal(row.SqlAuthority, &binding) != nil || binding.Parent != sess.SQLSource() || (binding.Grant == nil) == (binding.Proof == nil) {
		return ErrUnauthorized
	}
	if *row.AuthorizationMethod == AuthorizationWebAuthnUV && binding.Grant != nil && binding.Grant.Method == session.ActionGrantUV &&
		!row.ExpiresAt.Time.After(binding.Grant.Deadline) && row.Channel == nil && len(row.ContactBinding) == 0 {
		return s.sql.Grants.Validate(ctx, tx, sess, *binding.Grant)
	}
	if *row.AuthorizationMethod == AuthorizationPasswordContact && binding.Proof != nil && s.proofs != nil && row.Channel != nil &&
		*row.Channel == binding.Proof.Channel && bytes.Equal(row.ContactBinding, binding.Proof.ContactBinding) && !row.ExpiresAt.Time.After(binding.Proof.ExpiresAt) {
		return s.proofs.ValidateMFAEnrollmentTx(ctx, tx, sess, *binding.Proof, guard)
	}
	return ErrUnauthorized
}

// Charge a submission before decrypting the pending secret. The charge is
// irreversible even if native matching or the deciding commit fails.
func (s *Service) verifySQL(ctx context.Context, sess session.Session, enrollmentID, code string) error {
	if _, err := totp.CanonicalizeCode(code); err != nil {
		return ErrInvalidCode
	}
	id, err := uuid.Parse(enrollmentID)
	if err != nil || id == uuid.Nil || sess.SQLSource() == uuid.Nil {
		return ErrMfaNotSetup
	}
	var row db.MfaTotpEnrollment
	var rejected, expired bool
	err = s.sql.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		u, guard, err := s.lockSQL(ctx, tx, sess)
		if err != nil {
			return err
		}
		if u.IsMfaEnabled || len(u.MfaTotpSecretEncrypted) != 0 {
			return ErrMfaAlreadyEnabled
		}
		q := db.New(tx)
		row, err = q.GetMfaTotpEnrollmentForUpdate(ctx, db.GetMfaTotpEnrollmentForUpdateParams{ID: id, UserID: u.ID, SessionID: uuid.MustParse(sess.ID), Purpose: "maintenance"})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrMfaNotSetup
		}
		if err != nil {
			return err
		}
		if !row.ExpiresAt.Valid || !s.now().Before(row.ExpiresAt.Time) || int(row.FailedAttempts) >= s.maxEnrollmentAttempts {
			if n, err := q.DeleteMfaTotpEnrollment(ctx, id); err != nil || n != 1 {
				return ErrUnauthorized
			}
			expired = true
			return session.CheckDecisionDeadlineTx(ctx, tx, session.ActionDeadline(sess))
		}
		if err := s.checkSQLPending(ctx, tx, sess, row, guard); err != nil {
			return err
		}
		fresh, err := session.BurnCodeTx(ctx, tx, u.ID, code, s.sql.Keys)
		if err != nil {
			return err
		}
		rejected = !fresh
		if n, err := q.IncrementMfaTotpEnrollmentAttempts(ctx, id); err != nil || n != 1 {
			return ErrUnauthorized
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, session.ActionDeadline(sess, row.ExpiresAt.Time))
	})
	if err != nil {
		return sqlMaintenanceError(err)
	}
	if expired {
		return ErrEnrollmentExpired
	}
	if rejected {
		return s.rejectSQLCode(ctx, sess, row)
	}
	secret, err := s.encryptor.Decrypt(ctx, row.SecretEncrypted)
	if err != nil {
		return ErrDecryptFailed
	}
	defer clear(secret)
	verified := s.now().UTC().Truncate(time.Microsecond)
	step, valid := totp.MatchCode(string(secret), code, verified, 1)
	if !valid {
		return s.rejectSQLCode(ctx, sess, row)
	}
	until := totp.StepExpiry(step, 1)
	deadline := session.ActionDeadline(sess, row.ExpiresAt.Time, until)
	err = s.sql.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		u, guard, err := s.lockSQL(ctx, tx, sess)
		if err != nil {
			return err
		}
		if u.IsMfaEnabled || len(u.MfaTotpSecretEncrypted) != 0 {
			return ErrMfaAlreadyEnabled
		}
		q := db.New(tx)
		current, err := q.GetMfaTotpEnrollmentForUpdate(ctx, db.GetMfaTotpEnrollmentForUpdateParams{ID: id, UserID: u.ID, SessionID: uuid.MustParse(sess.ID), Purpose: "maintenance"})
		if err != nil {
			return ErrMfaNotSetup
		}
		if !bytes.Equal(current.SecretEncrypted, row.SecretEncrypted) || !bytes.Equal(current.SqlAuthority, row.SqlAuthority) || !current.ExpiresAt.Time.Equal(row.ExpiresAt.Time) || int(current.FailedAttempts) > s.maxEnrollmentAttempts {
			return ErrUnauthorized
		}
		if err := s.checkSQLPending(ctx, tx, sess, current, guard); err != nil {
			return err
		}
		state, err := s.policy.ReadManagement(ctx, tx, u, guard)
		if err != nil {
			return err
		}
		state.TOTP = true
		if err := state.CheckResulting(); err != nil {
			return err
		}
		if err := session.RecheckActionTx(ctx, tx, sess); err != nil {
			return err
		}
		if n, err := q.CompleteMfaTotpEnrollment(ctx, db.CompleteMfaTotpEnrollmentParams{ID: u.ID, MfaTotpSecretEncrypted: current.SecretEncrypted, ExpiresAt: pgtype.Timestamptz{Time: deadline, Valid: true}}); err != nil || n != 1 {
			return ErrEnrollmentExpired
		}
		if err := q.AdvanceTOTPGeneration(ctx, db.AdvanceTOTPGenerationParams{Account: u.ID, Enabled: true}); err != nil {
			return err
		}
		generation, err := q.CurrentTOTPGeneration(ctx, u.ID)
		if err != nil {
			return err
		}
		if err := q.RecordAcceptedStep(ctx, db.RecordAcceptedStepParams{Account: u.ID, Generation: generation, Step: step, Purpose: "enroll", SourceID: id, Accepted: pgtype.Timestamptz{Time: verified, Valid: true}, ValidThrough: pgtype.Timestamptz{Time: until, Valid: true}}); err != nil {
			return err
		}
		if n, err := q.DeleteMfaTotpEnrollment(ctx, id); err != nil || n != 1 {
			return ErrUnauthorized
		}
		if err := s.revokeSQL(ctx, tx, u, "enabled"); err != nil {
			return err
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, deadline)
	})
	if err != nil {
		return sqlMaintenanceError(err)
	}
	session.SecurityChangeCommitted(ctx)
	return nil
}

// The final unsuccessful submission cancels the same exhausted pending row.
// A replacement with a different identity is never deleted by this request.
func (s *Service) rejectSQLCode(ctx context.Context, sess session.Session, row db.MfaTotpEnrollment) error {
	if int(row.FailedAttempts)+1 < s.maxEnrollmentAttempts {
		return ErrInvalidCode
	}
	err := s.sql.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		u, _, err := s.lockSQL(ctx, tx, sess)
		if err != nil {
			return err
		}
		q := db.New(tx)
		current, err := q.GetMfaTotpEnrollmentForUpdate(ctx, db.GetMfaTotpEnrollmentForUpdateParams{ID: row.ID, UserID: u.ID, SessionID: uuid.MustParse(sess.ID), Purpose: "maintenance"})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if int(current.FailedAttempts) >= s.maxEnrollmentAttempts && bytes.Equal(current.SqlAuthority, row.SqlAuthority) && bytes.Equal(current.SecretEncrypted, row.SecretEncrypted) {
			if _, err := q.DeleteMfaTotpEnrollment(ctx, row.ID); err != nil {
				return err
			}
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, session.ActionDeadline(sess))
	})
	if err != nil {
		return sqlMaintenanceError(err)
	}
	return ErrInvalidCode
}

func (s *Service) disableSQL(ctx context.Context, sess session.Session, auth Authorization) (bool, error) {
	if sess.SQLSource() == uuid.Nil || auth.SQLToken == "" || auth.Proof != "" {
		return false, ErrUnauthorized
	}
	changed := false
	err := s.sql.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		u, guard, err := s.lockSQL(ctx, tx, sess)
		if err != nil {
			return err
		}
		q := db.New(tx)
		state, err := s.policy.ReadManagement(ctx, tx, u, guard)
		if err != nil {
			return err
		}
		if _, err := q.DeleteMfaTotpEnrollmentsForUser(ctx, u.ID); err != nil {
			return err
		}
		grant, err := s.sql.Grants.Consume(ctx, tx, sess, auth.SQLToken)
		if err != nil {
			return err
		}
		if grant.Method != session.ActionGrantUV && grant.Method != session.ActionGrantTOTP {
			return ErrUnauthorized
		}
		changed = u.IsMfaEnabled || len(u.MfaTotpSecretEncrypted) > 0
		if changed {
			if grant.Method == session.ActionGrantUV && state.Passkeys == 0 || grant.Method == session.ActionGrantTOTP && !state.TOTP {
				return ErrUnauthorized
			}
			state.TOTP, state.MFARequired = false, false
			if err := state.CheckResulting(); err != nil {
				return err
			}
			if n, err := q.DisableMfa(ctx, u.ID); err != nil || n != 1 {
				return ErrUnauthorized
			}
			if err := q.AdvanceTOTPGeneration(ctx, db.AdvanceTOTPGenerationParams{Account: u.ID, Enabled: false}); err != nil {
				return err
			}
			if err := s.revokeSQL(ctx, tx, u, "disabled"); err != nil {
				return err
			}
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, session.ActionDeadline(sess, grant.Deadline))
	})
	if err != nil {
		return false, sqlMaintenanceError(err)
	}
	if changed {
		session.SecurityChangeCommitted(ctx)
	} else {
		session.OutcomeCommitted(ctx)
	}
	return changed, nil
}

func (s *Service) revokeSQL(ctx context.Context, tx pgx.Tx, u db.User, operation string) error {
	q := db.New(tx)
	if err := q.RevokeUserCredentials(ctx, u.ID); err != nil {
		return err
	}
	after, err := q.GetUserByID(ctx, u.ID)
	if err != nil {
		return err
	}
	if after.AuthVersion != u.AuthVersion+1 || after.LifecycleRevision != u.LifecycleRevision {
		return audit.ErrSecurityIntent
	}
	return audit.EnqueueSecurityChangeTx(ctx, tx, audit.SecurityIntentSubject(ctx), u.ID, u.ID, "totp", after.AuthVersion, map[string]string{"operation": operation})
}
