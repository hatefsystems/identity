// Package contactadmission persists contact-code admission and one-use claims on
// the same primary as the operations that spend them.
package contactadmission

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// Admission errors distinguish known denial from infrastructure uncertainty.
var (
	ErrUnavailable    = errors.New("contact admission: unavailable")
	ErrOutcomeUnknown = errors.New("contact admission: outcome unknown")
	ErrLimited        = errors.New("contact admission: limited")
	ErrLocked         = errors.New("contact admission: destination locked")
	ErrInactive       = errors.New("contact admission: proof inactive")
	ErrIncorrect      = errors.New("contact admission: code rejected")
)

// Budget identifies one existing policy scope and its finite sliding window.
type Budget struct {
	Key    string
	Limit  int
	Window time.Duration
}

// Code holds the immutable inputs for an inactive proof reservation.
type Code struct {
	Domain, Handle, LockKey string
	Payload, Verifier       []byte
	Deadline                time.Time
	MaxAttempts             int
	Lockout                 time.Duration
}

// Claim is the result of an acknowledged one-use reservation, never a capability
// transmitted to clients. A rolling back final writer cannot make it active again.
type Claim struct {
	VerifiedAt, Deadline time.Time
	domain               string
	digest               [sha256.Size]byte
	lockTag              []byte
	id                   uuid.UUID
}

// Store shares a primary ledger and domain-separated keys across replicas.
type Store struct {
	primary session.PrimaryDB
	key     []byte
	sealed  cipher.AEAD
}

// New requires a dedicated key shared with the other admission writers.
func New(primary session.PrimaryDB, key []byte) (*Store, error) {
	if primary.Pool == nil || len(key) != 32 {
		return nil, ErrUnavailable
	}
	s := &Store{primary: primary, key: bytes.Clone(key)}
	dedicated := s.tag("seal", "v1")
	block, err := aes.NewCipher(dedicated)
	clear(dedicated)
	if err != nil {
		return nil, ErrUnavailable
	}
	s.sealed, err = cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, ErrUnavailable
	}
	return s, nil
}

// Transaction starts a bounded writable primary transaction and never retries.
func (s *Store) Transaction(ctx context.Context, fn func(context.Context, pgx.Tx) error) error {
	if s == nil {
		return ErrUnavailable
	}
	var decisionErr error
	err := s.primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		writable, err := db.New(tx).WritableContactPrimary(ctx)
		if err != nil || writable == nil || !*writable {
			return ErrUnavailable
		}
		decisionErr = fn(ctx, tx)
		return decisionErr
	})
	if decisionErr != nil {
		return decisionErr
	}
	if errors.Is(err, session.ErrSQLCommitUnknown) {
		return ErrOutcomeUnknown
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Store) tag(domain, value string) []byte {
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write([]byte("identity:contact-admission:v1:" + domain + "\x00" + value))
	return mac.Sum(nil)
}

func identity(domain, handle string) ([sha256.Size]byte, error) {
	if domain != "contact" && domain != "signup-sms" || len(handle) != 43 {
		return [sha256.Size]byte{}, ErrInactive
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(handle)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != handle {
		return [sha256.Size]byte{}, ErrInactive
	}
	defer clear(raw)
	return sha256.Sum256([]byte(domain + "\x00" + handle)), nil
}

func stamp(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t.UTC(), Valid: true} }

func validKey(key string) bool {
	return len(key) > 0 && len(key) <= 512 && strings.IndexFunc(key, func(r rune) bool { return r < 33 || r > 126 }) < 0
}

type debit struct {
	name   string
	tag    []byte
	window time.Duration
	limit  int32
}

func budgetName(b Budget) string {
	switch b.Window {
	case time.Minute:
		if strings.HasPrefix(b.Key, "rate:actionproof:password:") ||
			strings.HasSuffix(b.Key, ":1m") && (strings.HasPrefix(b.Key, "rate:otp:phone:") || strings.HasPrefix(b.Key, "contact:login:destination:")) {
			return "contact-minute"
		}
	case time.Hour:
		if strings.HasPrefix(b.Key, "rate:registration:subnet:") || strings.HasPrefix(b.Key, "rate:registration:phone:") ||
			strings.HasPrefix(b.Key, "rate:registration:email:") || strings.HasPrefix(b.Key, "rate:otp:subnet:") ||
			strings.HasPrefix(b.Key, "contact:login:source:") || strings.HasSuffix(b.Key, ":1h") &&
			(strings.HasPrefix(b.Key, "rate:otp:phone:") || strings.HasPrefix(b.Key, "contact:login:destination:") || strings.HasPrefix(b.Key, "contact:login:account:")) {
			return "contact-hour"
		}
	case 24 * time.Hour:
		if b.Key == "rate:registration:global:1d" || b.Key == "rate:otp:global:1d" || b.Key == "contact:login:global:1d" {
			return "contact-day"
		}
	}
	return ""
}

func (s *Store) prepare(budgets []Budget) ([]debit, []int32, error) {
	if s == nil || len(budgets) < 1 || len(budgets) > 9 {
		return nil, nil, ErrUnavailable
	}
	debits := make([]debit, 0, len(budgets))
	locks := make([]int32, 0, len(budgets)+2)
	seen := make(map[string]bool, len(budgets))
	for _, b := range budgets {
		name := budgetName(b)
		if name == "" || !validKey(b.Key) || seen[b.Key] || b.Limit < 1 || b.Limit > 100000 {
			return nil, nil, ErrUnavailable
		}
		seen[b.Key] = true
		tag := s.tag("budget", b.Key)
		debits = append(debits, debit{name, tag, b.Window, int32(b.Limit)}) // #nosec G115 -- checked above.
		locks = append(locks, lockID(tag))
	}
	return debits, locks, nil
}

func lockID(tag []byte) int32 {
	return int32(binary.BigEndian.Uint32(tag)) // #nosec G115 -- opaque 32-bit advisory key.
}

func lock(ctx context.Context, tx pgx.Tx, keys ...int32) error {
	slices.Sort(keys)
	for _, key := range slices.Compact(keys) {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(5400016,$1::integer)", key); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

func count(ctx context.Context, q *db.Queries, d debit, at pgtype.Timestamptz) (int32, error) {
	n, err := q.CountContactAdmission(ctx, db.CountContactAdmissionParams{Budget: d.name, ScopeHash: d.tag, Since: stamp(at.Time.Add(-d.window)), At: at, MaxRows: d.limit})
	if err != nil {
		return 0, ErrUnavailable
	}
	return n, nil
}

func appendCharge(ctx context.Context, q *db.Queries, d debit, at pgtype.Timestamptz) error {
	if err := q.AppendContactAdmission(ctx, db.AppendContactAdmissionParams{ChargeID: uuid.New(), Budget: d.name, ScopeHash: d.tag, Charged: at, Expires: stamp(at.Time.Add(d.window))}); err != nil {
		return ErrUnavailable
	}
	return nil
}

func charge(ctx context.Context, q *db.Queries, debits []debit, at pgtype.Timestamptz, ordered bool) (bool, error) {
	for _, d := range debits {
		n, err := count(ctx, q, d, at)
		if err != nil || n >= d.limit {
			return false, err
		}
		if ordered {
			if err := appendCharge(ctx, q, d, at); err != nil {
				return false, err
			}
		}
	}
	if !ordered {
		for _, d := range debits {
			if err := appendCharge(ctx, q, d, at); err != nil {
				return false, err
			}
		}
	}
	return true, nil
}

// Charge preserves the SQL admission convention: earlier qualifying debits
// survive a known denial from a later dimension.
func (s *Store) Charge(ctx context.Context, budgets []Budget) error {
	debits, locks, err := s.prepare(budgets)
	if err != nil {
		return err
	}
	var allowed bool
	err = s.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lock(ctx, tx, locks...); err != nil {
			return err
		}
		q := db.New(tx)
		at, err := q.SessionDecisionTime(ctx)
		if err != nil {
			return ErrUnavailable
		}
		allowed, err = charge(ctx, q, debits, at, true)
		return err
	})
	if err == nil && !allowed {
		return ErrLimited
	}
	return err
}

// Allow implements the limiter interface for a single SQL-backed scope.
func (s *Store) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, error) {
	err := s.Charge(ctx, []Budget{{Key: key, Limit: limit, Window: window}})
	if errors.Is(err, ErrLimited) {
		return false, nil
	}
	return err == nil, err
}

// Reserve charges admission and creates an inactive code before dispatch.
func (s *Store) Reserve(ctx context.Context, code Code, budgets []Budget, capacity int, ordered bool) error {
	digest, err := identity(code.Domain, code.Handle)
	if err != nil || !validKey(code.LockKey) || capacity < 1 || capacity > 10000 || len(code.Payload) < 1 || len(code.Payload) > 4096 ||
		len(code.Verifier) != sha256.Size || code.MaxAttempts < 1 || code.MaxAttempts > 3 || code.Lockout < 15*time.Minute || code.Lockout > 24*time.Hour {
		return ErrUnavailable
	}
	debits, locks, err := s.prepare(budgets)
	if err != nil {
		return err
	}
	lockTag := s.tag("lockout", code.LockKey)
	locks = append(locks, lockID(lockTag), lockID(s.tag("capacity", code.Domain)))
	sealed := s.sealed.Seal(nil, nil, code.Payload, digest[:])
	params := db.ReserveContactCodeParams{Domain: code.Domain, Digest: digest[:], Binding: sealed,
		Verifier: code.Verifier, LockTag: lockTag, LockoutMs: int32(code.Lockout.Milliseconds()), // #nosec G115 -- checked above.
		Deadline: stamp(code.Deadline.Truncate(time.Microsecond)), MaxAttempts: int16(code.MaxAttempts)} // #nosec G115 -- checked above.
	capacityLimit := int32(capacity) // #nosec G115 -- checked above.
	var rejection error
	err = s.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lock(ctx, tx, locks...); err != nil {
			return err
		}
		q := db.New(tx)
		at, err := q.SessionDecisionTime(ctx)
		if err != nil {
			return ErrUnavailable
		}
		if !at.Time.Before(params.Deadline.Time) {
			return ErrInactive
		}
		n, err := count(ctx, q, debit{"contact-lockout", lockTag, 24 * time.Hour, 1}, at)
		if err != nil {
			return err
		}
		if n != 0 {
			return ErrLocked
		}
		if ordered {
			allowed, err := charge(ctx, q, debits, at, true)
			if err != nil || !allowed {
				rejection = ErrLimited
				return err
			}
		}
		n, err = q.CountPendingContactCodes(ctx, db.CountPendingContactCodesParams{Domain: code.Domain, At: at, MaxRows: capacityLimit})
		if err != nil {
			return ErrUnavailable
		}
		if n >= capacityLimit {
			rejection = ErrLimited
			return nil
		}
		if !ordered {
			allowed, err := charge(ctx, q, debits, at, false)
			if err != nil || !allowed {
				rejection = ErrLimited
				return err
			}
		}
		rows, err := q.ReserveContactCode(ctx, params)
		return changed(rows, err)
	})
	if err != nil {
		return err
	}
	return rejection
}

// Activate makes a still-live reservation active after confirmed submission.
func (s *Store) Activate(ctx context.Context, domain, handle string) error {
	return s.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return s.ActivateTx(ctx, tx, domain, handle)
	})
}

// ActivateTx joins activation to the caller's generation check.
func (s *Store) ActivateTx(ctx context.Context, tx pgx.Tx, domain, handle string) error {
	digest, err := identity(domain, handle)
	if err != nil || s == nil || tx == nil {
		return ErrInactive
	}
	rows, err := db.New(tx).ActivateContactCode(ctx, db.ActivateContactCodeParams{Domain: domain, Digest: digest[:]})
	return changed(rows, err)
}

// Get reads a live binding for preliminary checks; it does not authorize use.
func (s *Store) Get(ctx context.Context, domain, handle string) ([]byte, error) {
	digest, err := identity(domain, handle)
	if err != nil {
		return nil, err
	}
	var sealed []byte
	err = s.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		sealed, err = db.New(tx).GetActiveContactCode(ctx, db.GetActiveContactCodeParams{Domain: domain, Digest: digest[:]})
		return lookupError(err)
	})
	if err != nil {
		return nil, err
	}
	payload, err := s.sealed.Open(nil, nil, sealed, digest[:])
	if err != nil {
		return nil, ErrUnavailable
	}
	return payload, nil
}

// Verify charges a failed guess, or claims a matching proof before releasing an
// internal result. Only SpendTx can join a claim to a business operation.
func (s *Store) Verify(ctx context.Context, domain, handle string, payload, candidate []byte) (Claim, error) {
	digest, err := identity(domain, handle)
	if err != nil || len(candidate) != sha256.Size || len(payload) < 1 || len(payload) > 4096 {
		return Claim{}, ErrInactive
	}
	var claim Claim
	var rejected error
	err = s.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		q := db.New(tx)
		params := db.LockContactCodeParams{Domain: domain, Digest: digest[:]}
		tag, err := q.ContactCodeLockTag(ctx, db.ContactCodeLockTagParams(params))
		if err != nil {
			return lookupError(err)
		}
		if err := lock(ctx, tx, lockID(tag)); err != nil {
			return err
		}
		row, err := q.LockContactCode(ctx, params)
		if err != nil {
			return lookupError(err)
		}
		at, err := q.SessionDecisionTime(ctx)
		if err != nil {
			return ErrUnavailable
		}
		if row.State != "active" || !at.Time.Before(row.Deadline.Time) {
			return ErrInactive
		}
		decoded, err := s.sealed.Open(nil, nil, row.Binding, digest[:])
		if err != nil {
			return ErrUnavailable
		}
		defer clear(decoded)
		if !bytes.Equal(decoded, payload) {
			return ErrInactive
		}
		n, err := count(ctx, q, debit{"contact-lockout", tag, 24 * time.Hour, 1}, at)
		if err != nil {
			return err
		}
		if n != 0 {
			return ErrLocked
		}
		if hmac.Equal(candidate, row.Verifier) {
			claim = Claim{at.Time, row.Deadline.Time, domain, digest, tag, uuid.New()}
			rows, err := q.ClaimContactCode(ctx, db.ClaimContactCodeParams{Domain: domain, Digest: digest[:], Claim: uuid.NullUUID{UUID: claim.id, Valid: true}})
			return changed(rows, err)
		}
		rows, err := q.RejectContactCodeAttempt(ctx, db.RejectContactCodeAttemptParams(params))
		if err := changed(rows, err); err != nil {
			return err
		}
		rejected = ErrIncorrect
		if row.Attempts+1 == row.MaxAttempts {
			rejected = ErrLocked
			return appendCharge(ctx, q, debit{"contact-lockout", tag, time.Duration(row.LockoutMs) * time.Millisecond, 1}, at)
		}
		return nil
	})
	if err != nil {
		return Claim{}, err
	}
	return claim, rejected
}

// SpendTx takes only the code locks, after the caller locks its current account
// or operation. Call it after all potentially blocking business writes.
func (s *Store) SpendTx(ctx context.Context, tx pgx.Tx, claim Claim) error {
	if s == nil || tx == nil || claim.id == uuid.Nil {
		return ErrInactive
	}
	if err := lock(ctx, tx, lockID(claim.lockTag)); err != nil {
		return err
	}
	q := db.New(tx)
	at, err := q.SessionDecisionTime(ctx)
	if err != nil {
		return ErrUnavailable
	}
	n, err := count(ctx, q, debit{"contact-lockout", claim.lockTag, 24 * time.Hour, 1}, at)
	if err != nil {
		return err
	}
	if n != 0 {
		return ErrLocked
	}
	rows, err := q.SpendContactCode(ctx, db.SpendContactCodeParams{Domain: claim.domain, Digest: claim.digest[:], Claim: uuid.NullUUID{UUID: claim.id, Valid: true}})
	return changed(rows, err)
}

func lookupError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInactive
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func changed(rows int64, err error) error {
	if err != nil {
		var dbErr *pgconn.PgError
		if errors.As(err, &dbErr) && dbErr.ConstraintName == "contact_code_live" {
			return ErrInactive
		}
		return ErrUnavailable
	}
	if rows != 1 {
		return ErrInactive
	}
	return nil
}
