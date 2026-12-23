package session

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
)

// PrimaryDB is a pool of checked connections to one externally fenced primary.
// Every deciding unit borrows once and passes its transaction to consumers.
type PrimaryDB struct {
	Pool *pgxpool.Pool
}

// ErrSQLCommitUnknown prevents releasing or recreating a decision whose acknowledgement was lost.
var ErrSQLCommitUnknown = errors.New("session: SQL commit outcome unknown")

// Transaction bounds acquisition, lock waits and the lifetime of a single decision.
func (p PrimaryDB) Transaction(ctx context.Context, run func(context.Context, pgx.Tx) error) error {
	if p.Pool == nil {
		return ErrStoreUnavailable
	}
	acquire, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	conn, err := p.Pool.Acquire(acquire)
	cancel()
	if err != nil {
		return ErrStoreUnavailable
	}
	defer conn.Release()
	decision, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	tx, err := conn.BeginTx(decision, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return ErrStoreUnavailable
	}
	defer func() { _ = tx.Rollback(decision) }()
	if _, err = tx.Exec(decision, "SET LOCAL lock_timeout='200ms'; SET LOCAL statement_timeout='400ms'; SET LOCAL synchronous_commit=on"); err != nil {
		return ErrStoreUnavailable
	}
	if err = run(decision, tx); err != nil {
		return err
	}
	return classifySQLCommit(tx.Commit(decision))
}

func classifySQLCommit(err error) error {
	if err == nil || errors.Is(err, pgx.ErrTxCommitRollback) {
		return err
	}
	// A server rejection of COMMIT is definitive unless it reports an
	// unknown statement outcome. Treat transport signals conservatively:
	// retryability does not acknowledge a rollback.
	var rejection *pgconn.PgError
	if errors.As(err, &rejection) && rejection.Severity == "ERROR" && rejection.Code != "40003" {
		return err
	}
	return ErrSQLCommitUnknown
}

func framedDigest(h hash.Hash, parts ...[]byte) []byte {
	var length [4]byte
	for _, field := range parts {
		if uint64(len(field)) > math.MaxUint32 {
			return nil
		}
		binary.BigEndian.PutUint32(length[:], uint32(len(field))) // #nosec G115 -- checked against MaxUint32 above
		h.Write(length[:])
		h.Write(field)
	}
	return h.Sum(nil)
}

// RequestDigest identifies an already-admitted proof on one operation.
func RequestDigest(realm, route string, key []byte, jti string) []byte {
	return framedDigest(sha256.New(), []byte("session_auth/request/v1"), []byte(realm), []byte(route), key, []byte(jti))
}

// SQLAdmission shares the same budget across API replicas. During rotation
// each submitted scope is checked and charged under both active keys.
type SQLAdmission struct {
	Primary PrimaryDB
	Realm   string
	keys    [][]byte
}

// NewSQLAdmission installs the shared current and optional overlapping admission keys.
func NewSQLAdmission(primary PrimaryDB, realm string, keys ...[]byte) (*SQLAdmission, error) {
	if primary.Pool == nil || realm == "" || len(realm) > 512 || len(keys) < 1 || len(keys) > 2 {
		return nil, ErrStoreUnavailable
	}
	s := &SQLAdmission{Primary: primary, Realm: realm}
	for _, k := range keys {
		if len(k) != 32 || (len(s.keys) > 0 && bytes.Equal(s.keys[0], k)) {
			return nil, ErrStoreUnavailable
		}
		s.keys = append(s.keys, bytes.Clone(k))
	}
	return s, nil
}

// Issue returns a new nonce only after committing its digest.
func (s *SQLAdmission) Issue(ctx context.Context, realm, jkt string) (string, error) {
	key, err := DecodeThumbprint(jkt)
	if err != nil || realm != s.Realm {
		return "", dpop.ErrInvalidParams
	}
	raw, digest, err := newCapability()
	if err != nil {
		return "", dpop.ErrStoreUnavailable
	}
	err = s.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockPolicy(ctx, tx); err != nil {
			return err
		}
		return db.New(tx).IssueBrowserNonce(ctx, db.IssueBrowserNonceParams{NonceHash: digest, Realm: realm, Key: key})
	})
	if err != nil {
		return "", dpop.ErrStoreUnavailable
	}
	return raw, nil
}

// Consume spends a live nonce and binds the proof identity in the same commit.
func (s *SQLAdmission) Consume(ctx context.Context, realm string, proof *dpop.Proof, age, skew time.Duration) error {
	if realm != s.Realm || proof == nil || age != time.Minute || skew != 5*time.Second {
		return dpop.ErrInvalidParams
	}
	if proof.JTI == "" || len(proof.JTI) > dpop.MaxAtomicJTIBytes {
		return dpop.ErrMalformedProof
	}
	key, err := DecodeThumbprint(proof.JKT)
	if err != nil {
		return dpop.ErrKeyMismatch
	}
	digest, err := CapabilityDigest(proof.Nonce)
	if err != nil {
		return &dpop.NonceChallenge{Realm: realm, JKT: proof.JKT}
	}
	validThrough := proof.IssuedAt.Add(age + skew)
	err = s.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockPolicy(ctx, tx); err != nil {
			return err
		}
		q := db.New(tx)
		expiry, err := q.SpendBrowserNonce(ctx, db.SpendBrowserNonceParams{NonceHash: digest, Realm: realm, Key: key})
		if errors.Is(err, pgx.ErrNoRows) {
			return &dpop.NonceChallenge{Realm: realm, JKT: proof.JKT}
		}
		if err != nil {
			return err
		}
		at, err := q.SessionDecisionTime(ctx)
		if err != nil {
			return err
		}
		if at.Time.After(validThrough) || at.Time.Before(proof.IssuedAt.Add(-skew)) {
			return dpop.ErrStaleProof
		}
		tag := framedDigest(sha256.New(), []byte("session_auth/jti/v1"), []byte(realm), key, []byte(proof.JTI))
		n, err := q.InsertBrowserProof(ctx, db.InsertBrowserProofParams{Realm: realm, Key: key, JtiHash: tag, Accepted: at, ValidThrough: sqlTime(validThrough)})
		if err != nil {
			return err
		}
		if n != 1 {
			return dpop.ErrReplay
		}
		now, err := q.SessionDecisionTime(ctx)
		if err != nil {
			return err
		}
		if !now.Time.Before(expiry.Time) || now.Time.After(validThrough) || now.Time.Before(proof.IssuedAt.Add(-skew)) {
			return dpop.ErrStaleProof
		}
		return nil
	})
	if err == nil || errors.Is(err, dpop.ErrNonceRequired) || errors.Is(err, dpop.ErrReplay) || errors.Is(err, dpop.ErrStaleProof) {
		return err
	}
	return dpop.ErrStoreUnavailable
}

var budgetLimits = map[string]int64{"login-subnet": 60, "login-identifier": 10, "login-nonce": 120, "webauthn-subnet": 30}

// BudgetScope identifies one normalized input within a server-defined floor.
type BudgetScope struct{ Budget, Value string }

// Charge locks in digest order and evaluates in admission order. Earlier
// qualifying debits commit even if a later budget in this request denies.
func (s *SQLAdmission) Charge(ctx context.Context, scopes ...BudgetScope) (bool, error) {
	return s.charge(ctx, budgetLimits, scopes...)
}

// Allow implements the password mutation limiter. The existing minute-window
// ledger has separate identifier and subnet classes. Domain separation keeps
// these charges independent of login and of each other under key rotation.
func (s *SQLAdmission) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, error) {
	const prefix = "rate:actionproof:password:mutation:"
	var budget string
	switch {
	case strings.HasPrefix(key, prefix+"account:") && limit == 5:
		budget = "login-identifier"
	case strings.HasPrefix(key, prefix+"source:") && limit == 20:
		budget = "login-subnet"
	default:
		return false, ErrAccountIneligible
	}
	if window != time.Minute || s == nil {
		return false, ErrStoreUnavailable
	}
	return s.charge(ctx, map[string]int64{budget: int64(limit)}, BudgetScope{Budget: budget, Value: "\x00password-mutation/v1\x00" + key})
}

func (s *SQLAdmission) charge(ctx context.Context, limits map[string]int64, scopes ...BudgetScope) (bool, error) {
	if len(scopes) == 0 {
		return false, ErrAccountIneligible
	}
	type debit struct {
		budget string
		tags   [][]byte
	}
	var locks []int64
	var debits []debit
	for _, scope := range scopes {
		if limits[scope.Budget] == 0 || scope.Value == "" || len(scope.Value) > 8192 {
			return false, ErrAccountIneligible
		}
		d := debit{budget: scope.Budget}
		for _, k := range s.keys {
			tag := framedDigest(hmac.New(sha256.New, k), []byte("session_auth/budget/v1"), []byte(scope.Budget), []byte(scope.Value))
			d.tags = append(d.tags, tag)
			// Two-int advisory locks occupy a separate PostgreSQL lock space.
			locks = append(locks, int64(binary.BigEndian.Uint32(tag)))
		}
		debits = append(debits, d)
	}
	slices.Sort(locks)
	allowed := true
	err := s.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockPolicy(ctx, tx); err != nil {
			return err
		}
		for _, l := range slices.Compact(locks) {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(5400003,$1::integer)", int32(l)); err != nil {
				return err
			} // #nosec G115 -- low 32 bits of an opaque lock key
		}
		q := db.New(tx)
		at, err := q.SessionDecisionTime(ctx)
		if err != nil {
			return err
		}
		for _, d := range debits {
			for _, tag := range d.tags {
				n, err := q.CountAdmissionCharges(ctx, db.CountAdmissionChargesParams{Budget: d.budget, ScopeHash: tag, At: at})
				if err != nil {
					return err
				}
				if n >= limits[d.budget] {
					allowed = false
					return nil
				}
			}
			for _, tag := range d.tags {
				if err := q.AddAdmissionCharge(ctx, db.AddAdmissionChargeParams{ChargeID: uuid.New(), Budget: d.budget, ScopeHash: tag, At: at}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return err == nil && allowed, err
}
