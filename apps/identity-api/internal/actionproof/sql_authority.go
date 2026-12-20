package actionproof

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactcode"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/password"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func (d Deps) authorityConfigured() bool {
	if d.Primary != nil {
		return d.Primary.Pool != nil
	}
	return !missing(d.DB) && !missing(d.Sessions)
}

func authorityError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, session.ErrSQLCommitUnknown):
		return ErrOutcomeUnknown
	case errors.Is(err, session.ErrNoSession), errors.Is(err, session.ErrAccountIneligible), errors.Is(err, session.ErrSessionNotFound):
		return ErrUnauthorized
	default:
		return ErrUnavailable
	}
}

// decision owns only challenge admission and proof issuance. A spend always
// uses the mutation's transaction, never a second pool checkout.
func (s *Service) decision(ctx context.Context, sess session.Session, deadline time.Time, afterClaim bool, run func(context.Context, pgx.Tx) error) error {
	if s.deps.Primary != nil {
		if sess.SQLSource() == uuid.Nil {
			return ErrUnauthorized
		}
		var rejected error
		err := s.deps.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
			rejected = run(ctx, tx)
			if rejected != nil {
				return rejected
			}
			return checkDeadline(ctx, tx, sess, deadline)
		})
		if rejected != nil {
			return rejected
		}
		return authorityError(err)
	}
	if sess.SQLSource() != uuid.Nil {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.deps.DB.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		if afterClaim {
			return ErrOutcomeUnknown
		}
		return ErrUnavailable
	}
	defer rollback(ctx, tx)
	if err := run(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrOutcomeUnknown
	}
	return nil
}

func checkDeadline(ctx context.Context, tx pgx.Tx, sess session.Session, deadline time.Time) error {
	if sess.SQLSource() == uuid.Nil {
		return nil
	}
	return session.CheckDecisionDeadlineTx(ctx, tx, session.ActionDeadline(sess, deadline))
}

// held reads the exact original parent under the caller's existing locks.
// Reacquiring the policy/account after the SID or a child would invert order.
func (s *Service) held(ctx context.Context, tx pgx.Tx, sess session.Session) (contactcode.DeletionBinding, error) {
	binding, err := s.live(ctx, sess)
	if err == nil && sess.SQLSource() != uuid.Nil {
		err = authorityError(session.RecheckActionTx(ctx, tx, sess))
	}
	return binding, err
}

// Bind the existing purpose/channel/evidence MAC to the immutable SQL parent,
// exact verifier, original exclusive deadline and (for contact actions) the
// target slot even when a different verified channel authorized the change.
// Neither the verifier nor raw destination is persisted in the proof.
func (s *Service) bindParent(ctx context.Context, q *db.Queries, sess session.Session, id uuid.UUID, target string, deadline time.Time, evidence []byte) ([]byte, error) {
	source := sess.SQLSource()
	if source == uuid.Nil {
		if s.deps.Primary != nil {
			return nil, ErrUnauthorized
		}
		return evidence, nil
	}
	if s.deps.Primary == nil || deadline.IsZero() {
		return nil, ErrUnavailable
	}
	user, err := q.GetUserByID(ctx, id)
	if err != nil {
		return nil, ErrUnavailable
	}
	if user.AuthVersion != sess.AuthVersion || user.PasswordHash == nil || !password.SupportedHash(*user.PasswordHash) {
		return nil, ErrUnauthorized
	}
	var slot []byte
	if target != "" {
		row, err := q.GetCurrentContactEvidence(ctx, db.GetCurrentContactEvidenceParams{UserID: id, Channel: target})
		if err != nil || row.ID != id {
			return nil, ErrUnavailable
		}
		slot = row.EvidenceEncrypted
	}
	return s.parentMAC(source, user, target, slot, deadline, evidence)
}

func (s *Service) parentMAC(source uuid.UUID, user db.User, target string, slot []byte, deadline time.Time, evidence []byte) ([]byte, error) {
	input := struct {
		Source         uuid.UUID
		Verifier       *string
		Deadline       time.Time
		Evidence, Slot []byte
		Email          *string
		Phone          []byte
	}{Source: source, Verifier: user.PasswordHash, Deadline: deadline.UTC(), Evidence: evidence, Slot: slot}
	switch target {
	case "email":
		input.Email = user.Email
	case "phone":
		input.Phone = user.PhoneEncrypted
	case "":
	default:
		return nil, ErrInvalid
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, ErrUnauthorized
	}
	defer clear(raw)
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte("actionproof:sql-parent:v1\x00"))
	mac.Write(raw)
	return mac.Sum(nil), nil
}

// ConsumePasswordChangeSQLTx requires the caller's username, policy, account,
// user and exact SID locks. Roll back on any error; include the returned bound
// in the final post-intent CheckDecisionDeadlineTx before committing.
func (s *Service) ConsumePasswordChangeSQLTx(ctx context.Context, tx pgx.Tx, sess session.Session, proof string) (time.Time, error) {
	return s.consumeSQLTx(ctx, tx, sess, proof, contactcode.PurposePasswordChange)
}

// ConsumeDeletionSQLTx shares the same caller-owned contract, for deletion only.
func (s *Service) ConsumeDeletionSQLTx(ctx context.Context, tx pgx.Tx, sess session.Session, proof string) (time.Time, error) {
	return s.consumeSQLTx(ctx, tx, sess, proof, contactcode.PurposeAccountDeletion)
}

// The generated execrows deletes do not return the original deadline. Use
// fixed, purpose-specific statements and authenticate the returned row itself.
const deletePasswordChangeProof = `DELETE FROM public.password_change_action_proofs
	WHERE proof_digest=$1 AND user_id=$2 AND session_id=$3 AND jkt=$4 AND auth_version=$5
	AND action='password_change' AND expires_at > clock_timestamp()
	RETURNING expires_at,channel,contact_binding`

const deleteDeletionProof = `DELETE FROM public.account_deletion_action_proofs
	WHERE proof_digest=$1 AND user_id=$2 AND session_id=$3 AND jkt=$4 AND auth_version=$5
	AND action='account_deletion' AND expires_at > clock_timestamp()
	RETURNING expires_at,channel,contact_binding`

const readPasswordChangeProof = `SELECT expires_at,channel,contact_binding FROM public.password_change_action_proofs
	WHERE proof_digest=$1 AND user_id=$2 AND session_id=$3 AND jkt=$4 AND auth_version=$5
	AND action='password_change' AND expires_at > clock_timestamp()`

func (s *Service) consumeSQLTx(ctx context.Context, tx pgx.Tx, sess session.Session, proof, purpose string) (time.Time, error) {
	if s == nil || s.deps.Primary == nil {
		return time.Time{}, ErrUnavailable
	}
	if sess.SQLSource() == uuid.Nil || !capability(proof) {
		return time.Time{}, ErrInvalid
	}
	if err := firstPasskeyTransaction(ctx, tx); err != nil {
		return time.Time{}, err
	}
	binding, err := s.held(ctx, tx, sess)
	if err != nil {
		return time.Time{}, err
	}
	var statement string
	switch purpose {
	case contactcode.PurposeAccountDeletion:
		statement = deleteDeletionProof
	case contactcode.PurposePasswordChange:
		statement = deletePasswordChangeProof
	default:
		return time.Time{}, ErrInvalid
	}
	expiry, err := s.sqlProof(ctx, tx, sess, binding, proof, purpose, statement)
	if err != nil {
		return time.Time{}, err
	}
	if err := checkDeadline(ctx, tx, sess, expiry); err != nil {
		return time.Time{}, authorityError(err)
	}
	return expiry, nil
}

func (s *Service) sqlProof(ctx context.Context, tx pgx.Tx, sess session.Session, binding contactcode.DeletionBinding, proof, purpose, statement string) (time.Time, error) {
	q := db.New(tx)
	u, err := q.GetUserByID(ctx, binding.AccountID)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	if err := s.eligible(ctx, q, u, binding.AccountID, binding.AuthVersion); err != nil {
		return time.Time{}, err
	}
	digest := sha256.Sum256([]byte(proof))
	var expiry pgtype.Timestamptz
	var channel string
	var mac []byte
	err = tx.QueryRow(ctx, statement, digest[:], binding.AccountID, binding.SessionID, binding.JKT, binding.AuthVersion).Scan(&expiry, &channel, &mac)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, ErrInvalid
	}
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	if !expiry.Valid || expiry.InfinityModifier != 0 || expiry.Time.IsZero() {
		return time.Time{}, ErrInvalid
	}
	e, err := s.contact(ctx, q, binding, channel)
	if err != nil {
		return time.Time{}, err
	}
	expected, err := s.bindParent(ctx, q, sess, binding.AccountID, "", expiry.Time, s.contactBindingFor(binding, purpose, channel, *e))
	if err != nil {
		return time.Time{}, err
	}
	if !hmac.Equal(mac, expected) {
		return time.Time{}, ErrUnauthorized
	}
	return expiry.Time, nil
}
