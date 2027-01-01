package recovery

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/emailaddress"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

const recoveryTransactionBytes = 32

// RecoveryTransactionTTL bounds the opaque transaction, not the independent
// enrollment fence issued when a code is successfully consumed.
const RecoveryTransactionTTL = 10 * time.Minute

// UserLookup is the account lookup needed by the enumeration-resistant start
// endpoint. *db.Queries satisfies it.
type UserLookup interface {
	contactproof.EvidenceReader
	GetUserByEmail(ctx context.Context, email string) (db.User, error)
}

// TransactionSubject binds the account to the original protected email proof.
type TransactionSubject struct {
	UserID       uuid.UUID
	EmailBinding string
}

// TransactionStore holds only hash-addressed, short-lived recovery state.
// Take must atomically consume an entry.
type TransactionStore interface {
	Save(ctx context.Context, tokenHash string, subject TransactionSubject, expiresAt time.Time) error
	Take(ctx context.Context, tokenHash string) (TransactionSubject, error)
}

// FlowService starts anonymous recovery transactions and consumes them before
// delegating recovery-code destruction to Service's ACID transaction.
type FlowService struct {
	codes        *Service
	primary      *db.Queries
	users        UserLookup
	bindEmail    contactproof.EmailBinder
	transactions TransactionStore
	floor        time.Duration
	now          func() time.Time
	sleep        func(time.Duration)
}

// StartResult is deliberately identical for real, unavailable, and unknown
// accounts. TransactionID carries 256 bits of CSPRNG entropy.
type StartResult struct {
	TransactionID string
	ExpiresAt     time.Time
	Remaining     time.Duration
}

// NewFlowService constructs the restricted recovery workflow.
func NewFlowService(codes *Service, users UserLookup, transactions TransactionStore, floor time.Duration, bindEmail contactproof.EmailBinder) (*FlowService, error) {
	if codes == nil {
		return nil, errors.New("recovery: code service is required")
	}
	if users == nil || bindEmail == nil {
		return nil, errors.New("recovery: verified user lookup is required")
	}
	if transactions == nil {
		return nil, errors.New("recovery: transaction store is required")
	}
	if floor < 0 {
		return nil, errors.New("recovery: timing floor cannot be negative")
	}
	primary, sql := users.(*db.Queries)
	if sql != (codes.tx != nil) {
		return nil, errors.New("recovery: primary transaction required")
	}
	return &FlowService{primary: primary,
		codes:        codes,
		users:        users,
		bindEmail:    bindEmail,
		transactions: transactions,
		floor:        floor,
		now:          time.Now,
		sleep:        time.Sleep,
	}, nil
}

// Start creates an opaque transaction while concealing whether email names an
// active account. Unavailable identities receive a deterministic decoy UUID.
func (s *FlowService) Start(ctx context.Context, email string) (*StartResult, error) {
	started := s.now()
	waitFloor := func() {
		if remaining := s.floor - s.now().Sub(started); remaining > 0 {
			s.sleep(remaining)
		}
	}
	defer waitFloor()

	normalized, err := emailaddress.Canonicalize(email)
	if err != nil {
		return nil, ErrInvalidCode
	}
	subject := TransactionSubject{UserID: decoyRecoverySubject(normalized)}
	user, err := s.users.GetUserByEmail(ctx, normalized)
	switch {
	case err == nil && user.Status == "active" && !user.PrivilegedGoverned && user.Email != nil && *user.Email == normalized:
		privileged := false
		if checker, ok := s.users.(interface {
			UserHasPrivilegedRole(context.Context, uuid.UUID) (bool, error)
		}); ok {
			var checkErr error
			privileged, checkErr = checker.UserHasPrivilegedRole(ctx, user.ID)
			if checkErr != nil {
				return nil, fmt.Errorf("recovery: check privileged role: %w", checkErr)
			}
		}
		if !privileged {
			binding, err := s.bindEmail(ctx, s.users, user)
			if err != nil {
				return nil, fmt.Errorf("recovery: read primary email evidence: %w", err)
			}
			if binding != "" {
				subject = TransactionSubject{UserID: user.ID, EmailBinding: binding}
			}
		}
	case err == nil:
		// Non-active accounts intentionally retain the decoy subject.
	case errors.Is(err, pgx.ErrNoRows):
		// Unknown accounts intentionally retain the decoy subject.
	default:
		return nil, fmt.Errorf("recovery: lookup recovery subject: %w", err)
	}

	raw := make([]byte, recoveryTransactionBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("recovery: generate transaction: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	var expiresAt time.Time
	if s.primary != nil {
		handle := sha256.Sum256([]byte(token))
		basis := sha256.Sum256([]byte(subject.EmailBinding))
		reservation, err := s.primary.StartRecoveryTransaction(ctx, db.StartRecoveryTransactionParams{
			UserID: subject.UserID, Handle: handle[:], Basis: basis[:], Eligible: subject.EmailBinding != "",
		})
		if err != nil || !reservation.Deadline.Valid {
			return nil, errors.New("recovery: transaction reservation unavailable")
		}
		expiresAt = reservation.Deadline.Time.UTC()
		if !reservation.Reserved {
			subject = TransactionSubject{UserID: decoyRecoverySubject(normalized)}
		}
	} else {
		expiresAt = s.now().UTC().Add(RecoveryTransactionTTL)
	}
	if err := s.transactions.Save(ctx, hashTransactionToken(token), subject, expiresAt); err != nil {
		return nil, fmt.Errorf("recovery: save transaction: %w", err)
	}
	remaining := RecoveryTransactionTTL
	if s.primary != nil {
		// Include the response floor in the elapsed budget, even for decoys.
		waitFloor()
		now, err := s.primary.SessionDecisionTime(ctx)
		remaining = expiresAt.Sub(now.Time)
		if err != nil || !now.Valid || remaining < time.Second || remaining > RecoveryTransactionTTL {
			return nil, errors.New("recovery: transaction deadline unavailable")
		}
	}
	return &StartResult{TransactionID: token, ExpiresAt: expiresAt, Remaining: remaining}, nil
}

// Verify consumes the recovery transaction before checking the backup code.
// A wrong code therefore cannot be retried under the same transaction, and
// concurrent submissions have exactly one database candidate.
func (s *FlowService) Verify(ctx context.Context, transactionID, code, clientIP string) (uuid.UUID, error) {
	id, _, err := s.VerifyWithVersion(ctx, transactionID, code, clientIP)
	return id, err
}

// VerifyWithVersion binds the restricted session to the consumed proof's state.
func (s *FlowService) VerifyWithVersion(ctx context.Context, transactionID, code, clientIP string) (uuid.UUID, int64, error) {
	enrollment, err := s.VerifyEnrollment(ctx, transactionID, code, clientIP)
	return enrollment.UserID, enrollment.AuthVersion, err
}

// Enrollment carries only the known-committed restricted decision.
type Enrollment struct {
	UserID, SessionID uuid.UUID
	AuthVersion       int64
	Deadline          time.Time
}

// VerifyEnrollment allocates the restricted SID inside the code decision.
// The cookie secret is independently generated only after known commit.
func (s *FlowService) VerifyEnrollment(ctx context.Context, transactionID, code, clientIP string) (Enrollment, error) {
	raw, err := base64.RawURLEncoding.DecodeString(transactionID)
	if err != nil || len(raw) != recoveryTransactionBytes {
		return Enrollment{}, ErrInvalidCode
	}
	subject, err := s.transactions.Take(ctx, hashTransactionToken(transactionID))
	if err != nil {
		if errors.Is(err, errTransactionNotFound) {
			return Enrollment{}, ErrInvalidCode
		}
		return Enrollment{}, fmt.Errorf("recovery: consume transaction: %w", err)
	}
	var expires time.Time
	basis := sha256.Sum256([]byte(subject.EmailBinding))
	if s.primary != nil && subject.EmailBinding != "" {
		// GETDEL alone cannot fence restored, modified or extended Redis data.
		handle := sha256.Sum256([]byte(transactionID))
		deadline, err := s.primary.TakeRecoveryFence(ctx, db.TakeRecoveryFenceParams{UserID: subject.UserID, Handle: handle[:], Basis: basis[:], Consume: true})
		if err != nil {
			return Enrollment{}, ErrOutcomeUnknown
		}
		if !deadline.Valid {
			return Enrollment{}, ErrInvalidCode
		}
		expires = deadline.Time
	}
	sid := uuid.New()
	var enrollmentDeadline time.Time
	version, err := s.codes.verifyWithVersion(ctx, subject.UserID, code, clientIP, func(store Store, user db.User, tx pgx.Tx) error {
		binding, err := s.bindEmail(ctx, store, user)
		if err != nil {
			return fmt.Errorf("recovery: read primary email evidence: %w", err)
		}
		if binding == "" || binding != subject.EmailBinding {
			return ErrInvalidCode
		}
		if tx != nil {
			handle := sha256.Sum256([]byte(sid.String()))
			deadline, err := db.New(tx).ReserveRecoveryFence(ctx, db.ReserveRecoveryFenceParams{UserID: user.ID, Handle: handle[:], Basis: basis[:], Enrollment: true})
			if err != nil {
				return errors.New("recovery: enrollment reservation unavailable")
			}
			if !deadline.Valid || session.CheckDecisionDeadlineTx(ctx, tx, expires) != nil {
				return ErrInvalidCode
			}
			enrollmentDeadline = deadline.Time.UTC()
		} else {
			enrollmentDeadline = s.now().UTC().Add(session.RecoveryEnrollmentTTL)
		}
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidCode), errors.Is(err, ErrUserNotFound), errors.Is(err, ErrAccountNotActive):
			return Enrollment{}, ErrInvalidCode
		default:
			return Enrollment{}, err
		}
	}
	return Enrollment{UserID: subject.UserID, AuthVersion: version, SessionID: sid, Deadline: enrollmentDeadline}, nil
}

func hashTransactionToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func decoyRecoverySubject(email string) uuid.UUID {
	return uuid.NewSHA1(uuid.Nil, []byte("recovery-decoy:"+email))
}
