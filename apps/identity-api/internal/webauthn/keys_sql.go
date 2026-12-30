package webauthn

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/profile"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// SQLKeyAction carries the unspent grant, not a detached authorization. The
// consumer must lock, verify and spend the original evidence in the supplied
// transaction and return its exclusive upper bound.
type SQLKeyAction struct {
	Primary         session.PrimaryDB
	Authority       *session.SQLAuthority
	ConsumeStepUpTx func(context.Context, pgx.Tx, session.Session, string) (time.Time, error)
	Token           string
}

// RenameSQLCredential spends Step-up even for an unchanged cosmetic label.
func (s *Service) RenameSQLCredential(ctx context.Context, action SQLKeyAction, id []byte, name string) (db.WebauthnCredential, error) {
	name, err := profile.NormalizeName(name)
	if err != nil {
		return db.WebauthnCredential{}, err
	}
	return s.mutateSQLKey(ctx, action, id, &name)
}

// DeleteSQLCredential revokes existing authority only for a real removal.
func (s *Service) DeleteSQLCredential(ctx context.Context, action SQLKeyAction, id []byte) error {
	_, err := s.mutateSQLKey(ctx, action, id, nil)
	return err
}

// A nil label means removal. An empty label is a rename that clears the name.
func (s *Service) mutateSQLKey(ctx context.Context, action SQLKeyAction, id []byte, label *string) (db.WebauthnCredential, error) {
	if len(id) == 0 || len(id) > 1024 {
		return db.WebauthnCredential{}, ErrCredentialNotFound
	}
	sess, ok := session.FromContext(ctx)
	owner, err := uuid.Parse(sess.UserID)
	if !ok || err != nil || owner == uuid.Nil || sess.SQLSource() == uuid.Nil ||
		sess.DPoPJKT == "" || challengeDPoPJKT(ctx) != sess.DPoPJKT || action.Token == "" {
		return db.WebauthnCredential{}, session.ErrNoSession
	}
	if s == nil || s.policy.Usernames == nil || s.policy.ContactCipher == nil || action.Authority == nil ||
		action.Authority.VerifyContact == nil || action.ConsumeStepUpTx == nil {
		return db.WebauthnCredential{}, session.ErrStoreUnavailable
	}

	var renamed db.WebauthnCredential
	err = action.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		q := db.New(tx)
		// Pin the requested registration before any guard wait. This read
		// supplies no authority; even absence is reported only after Step-up.
		target := db.WebauthnCredential{ID: id, UserID: owner}
		err := tx.QueryRow(ctx, `SELECT public_key, created_at FROM public.webauthn_credentials
			WHERE id = $1 AND user_id = $2`, id, owner).Scan(&target.PublicKey, &target.CreatedAt)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		guard, err := s.policy.ManagementGuard(ctx, tx)
		if err != nil {
			return err
		}
		if err := action.Authority.GuardIdentifierSourceTx(ctx, tx, sess.SQLSource()); err != nil {
			return err
		}
		user, err := session.LockActionTx(ctx, tx, sess)
		if err != nil {
			return err
		}
		if user.ID != owner {
			return session.ErrAccountIneligible
		}
		until, err := action.ConsumeStepUpTx(ctx, tx, sess, action.Token)
		if err != nil {
			return err
		}
		if until.IsZero() {
			return session.ErrAccountIneligible
		}
		count, err := lockSQLKey(ctx, q, target)
		if err != nil {
			return err
		}
		if err := action.Authority.CheckOrdinaryEligibility(ctx, q, user, sess.AuthVersion); err != nil {
			return err
		}
		if label == nil {
			state, err := s.policy.ReadManagement(ctx, tx, user, guard)
			if err != nil {
				return err
			}
			if state.StoredKeys != count {
				return session.ErrAccountIneligible
			}
			if err := state.WithoutPasskey(id).CheckResulting(); err != nil {
				return err
			}
		} else {
			name, err := s.policy.Usernames.GetInTx(ctx, tx, owner, user.AuthVersion, guard)
			if err != nil {
				return err
			}
			if name == nil {
				return session.ErrAccountIneligible
			}
		}
		if err := session.RecheckActionTx(ctx, tx, sess); err != nil {
			return err
		}
		if label == nil {
			if err := removeSQLKeyTx(ctx, tx, user, id); err != nil {
				return err
			}
		} else {
			renamed, err = q.RenameWebauthnCredential(ctx, db.RenameWebauthnCredentialParams{ID: id, UserID: owner, Name: *label})
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrCredentialNotFound
			}
			if err != nil {
				return err
			}
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, session.ActionDeadline(sess, until))
	})
	if err != nil {
		// In particular, do not release a staged response on lost COMMIT ack.
		return db.WebauthnCredential{}, err
	}
	return renamed, nil
}

// Lock in bytewise ID order, never taking a foreign credential lock. Use a
// fresh statement for the generation after any wait on the inventory.
func lockSQLKey(ctx context.Context, q *db.Queries, target db.WebauthnCredential) (int, error) {
	ids, err := q.LockWebauthnCredentialsByUser(ctx, target.UserID)
	if err != nil {
		return 0, err
	}
	if !containsCredentialID(ids, target.ID) {
		return 0, ErrCredentialNotFound
	}
	current, err := q.GetWebauthnCredentialForUpdate(ctx, target.ID)
	if err != nil {
		return 0, err
	}
	if !sameKeyGeneration(target, current) {
		return 0, ErrCredentialNotFound
	}
	return len(ids), nil
}

// Sign count, last use and the cosmetic label can change independently of
// registration. The immutable key and creation time must still match.
func sameKeyGeneration(target, current db.WebauthnCredential) bool {
	return target.UserID == current.UserID && bytes.Equal(target.ID, current.ID) &&
		target.CreatedAt.Valid && current.CreatedAt.Valid && target.CreatedAt.Time.Equal(current.CreatedAt.Time) &&
		bytes.Equal(target.PublicKey, current.PublicKey)
}

func removeSQLKeyTx(ctx context.Context, tx pgx.Tx, user db.User, id []byte) error {
	q := db.New(tx)
	n, err := q.DeleteWebauthnCredential(ctx, db.DeleteWebauthnCredentialParams{ID: id, UserID: user.ID})
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrCredentialNotFound
	}
	if err := q.RevokeUserCredentials(ctx, user.ID); err != nil {
		return err
	}
	updated, err := q.GetUserByID(ctx, user.ID)
	if err != nil {
		return err
	}
	if updated.AuthVersion != user.AuthVersion+1 || updated.LifecycleRevision != user.LifecycleRevision {
		return audit.ErrSecurityIntent
	}
	return audit.EnqueueSecurityChangeTx(ctx, tx, audit.SecurityIntentSubject(ctx), user.ID, user.ID,
		"passkey", updated.AuthVersion, map[string]string{"operation": "removed"})
}

// Reconciliation reads current inventory only. It neither touches the session
// nor reconstructs authority or proves which request created a credential.
func (s *Service) listSQLCredentials(ctx context.Context, store *SQLChallenges, owner uuid.UUID) ([]CredentialPolicy, error) {
	sess, ok := session.FromContext(ctx)
	if !ok || store.Admission == nil || sess.SQLSource() == uuid.Nil || sess.UserID != owner.String() ||
		sess.DPoPJKT == "" || challengeDPoPJKT(ctx) != sess.DPoPJKT {
		return nil, session.ErrNoSession
	}
	var out []CredentialPolicy
	err := store.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		guard, err := s.policy.ManagementGuard(ctx, tx)
		if err != nil {
			return err
		}
		user, err := store.lockAction(ctx, tx, sess)
		if err != nil {
			return err
		}
		state, err := s.policy.ReadManagement(ctx, tx, user, guard)
		if err != nil {
			return err
		}
		rows, err := db.New(tx).ListWebauthnCredentialsByUser(ctx, owner)
		if err != nil {
			return err
		}
		out = make([]CredentialPolicy, 0, len(rows))
		for _, row := range rows {
			out = append(out, CredentialPolicy{WebauthnCredential: row, CanRemove: state.WithoutPasskey(row.ID).CheckResulting() == nil})
		}
		return session.RecheckActionTx(ctx, tx, sess)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
