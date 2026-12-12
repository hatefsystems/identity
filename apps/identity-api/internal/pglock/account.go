package pglock

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// LockSessionPolicy serializes authority decisions with CP02 and CP03 policy
// publication. Acquire it after any username guard and before account locks.
func LockSessionPolicy(ctx context.Context, tx pgx.Tx) error {
	if tx == nil {
		return errors.New("pglock: policy transaction required")
	}
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(5400001::bigint)")
	return err
}

// LockAccount serializes preservation and erasure even after users is deleted.
// Acquire subject locks in UUID order BEFORE user/hold/child row locks. A path
// needing LedgerCoordinationKey must acquire it first, never after this lock. The next
// deciding read must be a separate READ COMMITTED statement, not a CTE sharing
// the lock statement's pre-wait snapshot. Future ledger maintenance must follow
// this same protocol. Hash collisions only serialize unrelated accounts.
func LockAccount(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	if tx == nil || id == uuid.Nil {
		return errors.New("pglock: account transaction and ID required")
	}
	sum := sha256.Sum256(append([]byte("identity:account-lock:v1:"), id[:]...))
	// Reserve the negative keyspace, separate from the positive worker keys.
	key := int64(binary.BigEndian.Uint64(sum[:8]) & 0x7fffffffffffffff)
	key = -key - 1
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1::bigint)", key)
	return err
}

// LockLedger coordinates ledger appends and retention without stopping the signer.
// It must precede account advisory locks and all subject/ledger/proof row locks.
// Read the durable head in a separate READ COMMITTED statement after this returns.
func LockLedger(ctx context.Context, tx pgx.Tx) error {
	if tx == nil {
		return errors.New("pglock: ledger transaction required")
	}
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1::bigint)", LedgerCoordinationKey)
	return err
}
