package smsotp

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

// Database provides queries and transactions required for locked account mutations.
type Database interface {
	db.DBTX
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}

type phoneAccountPolicy interface {
	ManagementGuard(context.Context, pgx.Tx) (username.GuardAuthority, error)
	ReadManagement(context.Context, pgx.Tx, db.User, username.GuardAuthority) (accountpolicy.ManagementState, error)
}

// PostgresUserStore fences phone writes under account advisory and row locks.
type PostgresUserStore struct {
	database Database
	queries  *db.Queries
	cipher   contactproof.Cipher
	policy   phoneAccountPolicy
}

// NewUserStore constructs the transactional user store without querying the database.
func NewUserStore(database Database, ciphers ...contactproof.Cipher) (*PostgresUserStore, error) {
	if database == nil || (reflect.ValueOf(database).Kind() == reflect.Pointer && reflect.ValueOf(database).IsNil()) {
		return nil, ErrUnavailable
	}
	if len(ciphers) > 1 || len(ciphers) == 1 && missingDependency(ciphers[0]) {
		return nil, ErrUnavailable
	}
	s := &PostgresUserStore{database: database, queries: db.New(database)}
	if len(ciphers) == 1 {
		s.cipher = ciphers[0]
	}
	return s, nil
}

// SetAccountPolicy configures the internal phone writer before use.
func (s *PostgresUserStore) SetAccountPolicy(policy accountpolicy.Policy) {
	policy.ContactCipher = s.cipher
	s.policy = policy
}

// GetUserByID loads a nondeleted account with a bounded database deadline.
func (s *PostgresUserStore) GetUserByID(ctx context.Context, id uuid.UUID) (db.User, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	u, err := s.queries.GetUserByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return db.User{}, pgx.ErrNoRows
	}
	if err != nil {
		return db.User{}, ErrUnavailable
	}
	return u, nil
}

// SetPhoneIfCurrent writes encrypted phone data only under current account authority.
func (s *PostgresUserStore) SetPhoneIfCurrent(ctx context.Context, id uuid.UUID, version int64, encrypted []byte, index string, evidence []byte) error {
	_, err := s.mutate(ctx, id, version, encrypted, index, evidence, false)
	return err
}

// RemovePhoneIfCurrent conditionally removes the phone and reports a committed change.
func (s *PostgresUserStore) RemovePhoneIfCurrent(ctx context.Context, id uuid.UUID, version int64) (bool, error) {
	return s.mutate(ctx, id, version, nil, "", nil, true)
}
func (s *PostgresUserStore) mutate(ctx context.Context, id uuid.UUID, version int64, encrypted []byte, index string, evidence []byte, remove bool) (bool, error) {
	if s.policy == nil {
		return false, ErrUnavailable
	}
	if id == uuid.Nil || version < 0 {
		return false, ErrStaleSession
	}
	if !remove && (len(encrypted) == 0 || index == "" || len(evidence) < 90 || len(evidence) > 4096) {
		return false, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.database.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, ErrUnavailable
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	authority, err := s.policy.ManagementGuard(ctx, tx)
	if err != nil {
		return false, ErrUnavailable
	}
	if err := pglock.LockAccount(ctx, tx, id); err != nil {
		return false, ErrUnavailable
	}
	q := db.New(tx)
	u, err := q.GetUserByIDForUpdate(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrUserNotFound
	}
	if err != nil {
		return false, ErrUnavailable
	}
	if u.DeletedAt.Valid || u.Status != "active" {
		return false, ErrAccountNotActive
	}
	if u.AuthVersion != version {
		return false, ErrStaleSession
	}
	// This unmounted adapter cannot own association history, T27 notices
	// or cooldown facts. Refuse to touch an account managed by T27A.
	var managed bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM public.contact_associations WHERE user_id=$1)", id).Scan(&managed); err != nil || managed {
		return false, ErrUnavailable
	}
	protection, err := s.policy.ReadManagement(ctx, tx, u, authority)
	if err != nil {
		return false, ErrUnavailable
	}
	result := protection
	var count int64
	preserveEvidence := false
	if remove {
		if len(u.PhoneEncrypted) != 0 {
			result.Phone = nil
			if err := result.CheckResulting(); err != nil {
				return false, err
			}
		}
		count, err = q.RemoveUserPhoneIfAuthorized(ctx, db.RemoveUserPhoneIfAuthorizedParams{ID: id, AuthVersion: version})
	} else {
		if s.cipher == nil {
			return false, ErrUnavailable
		}
		plain, proofErr := s.cipher.Decrypt(ctx, encrypted)
		if proofErr != nil {
			clear(plain)
			return false, ErrUnavailable
		}
		proof, proofErr := contactproof.Open(ctx, s.cipher, evidence, id, contactproof.Phone, string(plain))
		clear(plain)
		if proofErr != nil || proof == nil || proof.Origin != contactproof.OriginMaintenance {
			return false, ErrUnavailable
		}
		result.Phone = proof
		if err := result.CheckResulting(); err != nil {
			return false, err
		}
		row, readErr := q.GetCurrentContactEvidence(ctx, db.GetCurrentContactEvidenceParams{UserID: id, Channel: contactproof.Phone})
		if readErr != nil || row.ID != id {
			return false, ErrUnavailable
		}
		if u.PhoneBlindIndex != nil && *u.PhoneBlindIndex == index {
			preserveEvidence = protection.Phone != nil && protection.Phone.Destination == proof.Destination
			if preserveEvidence && bytes.Equal(u.PhoneEncrypted, encrypted) && bytes.Equal(row.EvidenceEncrypted, evidence) {
				if err := tx.Commit(ctx); err != nil {
					return false, ErrUnavailable
				}
				return false, nil
			}
		}
		if !preserveEvidence {
			count, err = q.SetUserPhoneIfAuthorized(ctx, db.SetUserPhoneIfAuthorizedParams{ID: id, AuthVersion: version, PhoneEncrypted: encrypted, PhoneBlindIndex: &index})
		}
	}
	if err != nil || count < 0 || count > 1 || !remove && !preserveEvidence && count != 1 {
		return false, ErrUnavailable
	}
	if !remove && !preserveEvidence {
		if err := q.PutContactVerificationEvidence(ctx, db.PutContactVerificationEvidenceParams{UserID: id, Channel: "phone", EvidenceEncrypted: evidence}); err != nil {
			return false, ErrUnavailable
		}
	}
	changed := count == 1 || preserveEvidence
	if changed {
		if err := q.RevokeUserCredentials(ctx, id); err != nil {
			return false, ErrUnavailable
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, ErrUnavailable
	}
	if changed {
		session.SecurityChangeCommitted(ctx)
	}
	return changed, nil
}
