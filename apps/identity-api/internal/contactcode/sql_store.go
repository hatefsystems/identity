package contactcode

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactadmission"
)

const contactDomain = "contact"

// SQLStore adapts all configured code issuers to one primary admission domain.
type SQLStore struct{ store *contactadmission.Store }

// NewSQLStore requires the shared primary admission authority.
func NewSQLStore(store *contactadmission.Store) (*SQLStore, error) {
	if store == nil {
		return nil, ErrUnavailable
	}
	return &SQLStore{store: store}, nil
}

// Reserve joins the shared admission budgets to a pending code.
func (s *SQLStore) Reserve(ctx context.Context, rec Record, budgets []Budget, lockKey string, capacity int) error {
	if !validRecord(rec) || len(budgets) < 1 || len(budgets) > 9 || capacity < 1 || capacity > 10000 || !validKey(lockKey) {
		return ErrInvalid
	}
	keys := map[string]bool{challengePrefix + rec.Operation: true, capacityKey: true, lockKey: true}
	charges := make([]contactadmission.Budget, len(budgets))
	for i, b := range budgets {
		if !validKey(b.Key) || keys[b.Key] || b.Limit < 1 || b.Limit > 100000 || b.Window < time.Second || b.Window > 24*time.Hour {
			return ErrInvalid
		}
		keys[b.Key] = true
		charges[i] = contactadmission.Budget(b)
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return ErrInvalid
	}
	defer clear(payload)
	verifier, _ := hex.DecodeString(rec.CodeHash) // validRecord checked the canonical HMAC.
	defer clear(verifier)
	return admissionError(s.store.Reserve(ctx, contactadmission.Code{
		Domain: contactDomain, Handle: rec.Operation, LockKey: lockKey, Payload: payload,
		Verifier: verifier, Deadline: rec.ExpiresAt, MaxAttempts: rec.MaxAttempts, Lockout: rec.LockoutTTL,
	}, charges, capacity, false))
}

// Activate opens a pending code only after known delivery acceptance.
func (s *SQLStore) Activate(ctx context.Context, rec Record) error {
	if !validRecord(rec) {
		return ErrNoActiveCode
	}
	return admissionError(s.store.Activate(ctx, contactDomain, rec.Operation))
}

// Get reads the immutable binding used for a subsequent SQL verification.
func (s *SQLStore) Get(ctx context.Context, handle string) (Record, error) {
	if !validCapability(handle) {
		return Record{}, ErrNoActiveCode
	}
	payload, err := s.store.Get(ctx, contactDomain, handle)
	if err != nil {
		return Record{}, admissionError(err)
	}
	defer clear(payload)
	var rec Record
	if len(payload) > 2048 || json.Unmarshal(payload, &rec) != nil || rec.Operation != handle || !validRecord(rec) {
		return Record{}, ErrNoActiveCode
	}
	canonical, err := json.Marshal(rec)
	defer clear(canonical)
	if err != nil || !bytes.Equal(payload, canonical) {
		return Record{}, ErrNoActiveCode
	}
	return rec, nil
}

// Consume preserves the proof interface for existing non-maintenance consumers.
// SQL verification has already irreversibly claimed the code on success.
func (s *SQLStore) Consume(ctx context.Context, rec Record, candidate, lockKey string) error {
	_, err := s.verify(ctx, rec, candidate, lockKey)
	return err
}

// Claim acknowledges a correct code but requires SpendTx for maintenance authority.
func (s *SQLStore) Claim(ctx context.Context, rec Record, candidate, lockKey string) (VerifiedContact, error) {
	claim, err := s.verify(ctx, rec, candidate, lockKey)
	if err != nil {
		return VerifiedContact{}, err
	}
	return VerifiedContact{Record: rec, verifiedAt: claim.VerifiedAt, spend: func(ctx context.Context, tx pgx.Tx) error {
		return admissionError(s.store.SpendTx(ctx, tx, claim))
	}}, nil
}

func (s *SQLStore) verify(ctx context.Context, rec Record, candidate, lockKey string) (contactadmission.Claim, error) {
	raw, err := hex.DecodeString(candidate)
	defer clear(raw)
	if !validRecord(rec) || !validKey(lockKey) || err != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != candidate {
		return contactadmission.Claim{}, ErrNoActiveCode
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return contactadmission.Claim{}, ErrNoActiveCode
	}
	defer clear(payload)
	claim, err := s.store.Verify(ctx, contactDomain, rec.Operation, payload, raw)
	if err != nil {
		return contactadmission.Claim{}, admissionError(err)
	}
	if !claim.Deadline.Equal(rec.ExpiresAt) || claim.VerifiedAt.IsZero() || !claim.VerifiedAt.Before(claim.Deadline) {
		return contactadmission.Claim{}, ErrUnavailable
	}
	return claim, nil
}

func admissionError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, contactadmission.ErrUnavailable):
		return ErrUnavailable
	case errors.Is(err, contactadmission.ErrLimited):
		return ErrRateLimited
	case errors.Is(err, contactadmission.ErrLocked):
		return ErrLockedOut
	case errors.Is(err, contactadmission.ErrInactive):
		return ErrNoActiveCode
	case errors.Is(err, contactadmission.ErrIncorrect):
		return ErrInvalidCode
	default:
		return ErrOutcomeUnknown
	}
}
