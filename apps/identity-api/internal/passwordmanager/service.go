// Package passwordmanager performs freshly authorized, version-fenced password mutations.
package passwordmanager

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/password"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification/securitynotice"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

// Errors expose only fixed categories, never credential or dependency details.
var (
	ErrInvalid        = errors.New("passwordmanager: invalid request")
	ErrUnauthorized   = errors.New("passwordmanager: fresh authority unavailable")
	ErrConflict       = errors.New("passwordmanager: operation conflicts with account state")
	ErrUnavailable    = errors.New("passwordmanager: dependency unavailable")
	ErrRateLimited    = errors.New("passwordmanager: rate limited")
	ErrOutcomeUnknown = errors.New("passwordmanager: commit outcome unknown")
)

// Beginner opens short caller-owned transactions without retries.
type Beginner interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}

// SessionReader checks live Redis authority without renewing or acquiring SQL locks.
type SessionReader interface {
	LookupByID(context.Context, string, string) (session.Session, error)
}

// Proofs admits only password-change authority and consumes it with the mutation.
type Proofs interface {
	CheckPasswordChange(context.Context, session.Session, string) error
	ConsumePasswordChangeTx(context.Context, pgx.Tx, session.Session, string) error
	ConsumePasswordChangeSQLTx(context.Context, pgx.Tx, session.Session, string) (time.Time, error)
}

// Deps shares current login policy, rate admission and account/session infrastructure.
type Deps struct {
	Primary  *session.PrimaryDB
	DB       Beginner
	Queries  *db.Queries
	Sessions SessionReader
	Limiter  ratelimit.Limiter
	Policy   accountpolicy.Policy
	Proofs   Proofs
	Notices  *securitynotice.Writer
}

// Authorization has exactly one source. Only the isolated non-SQL composition
// accepts a detached Grant. SQLToken is unspent until the deciding transaction.
type Authorization struct {
	Grant    *stepup.Grant
	SQLToken string
	Proof    string
}

// Service does not issue sessions or retain plaintext passwords.
type Service struct {
	deps   Deps
	hash   func(context.Context, string) (string, error)
	verify func(context.Context, string, string) (bool, error)
}

// New requires shared bounded infrastructure; proof issuance can remain disabled.
func New(deps Deps) (*Service, error) {
	if deps.Limiter == nil || deps.Queries == nil || deps.Primary == nil && (deps.DB == nil || deps.Sessions == nil) ||
		deps.Primary != nil && (deps.Primary.Pool == nil || deps.Notices == nil) {
		return nil, ErrUnavailable
	}
	return &Service{deps: deps, hash: password.HashContext, verify: password.VerifyContext}, nil
}

func (s *Service) live(ctx context.Context, sess session.Session) error {
	id, err := uuid.Parse(sess.UserID)
	if err != nil || id == uuid.Nil || id.String() != sess.UserID || sess.Kind != session.KindAuthenticated || !sess.AuthVersionSet || sess.AuthVersion < 0 || sess.ID == "" || sess.DPoPJKT == "" {
		return ErrUnauthorized
	}
	if s.deps.Primary != nil || sess.SQLSource() != uuid.Nil {
		if s.deps.Primary == nil || sess.SQLSource() == uuid.Nil || !time.Now().Before(session.ActionDeadline(sess)) {
			return ErrUnauthorized
		}
		return nil // Admitted snapshot only. LockActionTx decides later.
	}
	current, err := s.deps.Sessions.LookupByID(ctx, sess.UserID, sess.ID)
	if err != nil {
		if errors.Is(err, session.ErrSessionNotFound) || errors.Is(err, session.ErrAccountIneligible) {
			return ErrUnauthorized
		}
		return ErrUnavailable
	}
	now := time.Now()
	if current.UserID != sess.UserID || current.ID != sess.ID || current.Kind != session.KindAuthenticated || !current.AuthVersionSet || current.AuthVersion != sess.AuthVersion || current.DPoPJKT != sess.DPoPJKT || !now.Before(current.AbsoluteExpiry) || !now.Before(current.IdleExpiry) {
		return ErrUnauthorized
	}
	return nil
}

func checkGrant(sess session.Session, grant *stepup.Grant) error {
	if grant == nil || grant.UserID != sess.UserID || grant.SessionID != sess.ID || !grant.AuthVersionSet || grant.AuthVersion != sess.AuthVersion || grant.DPoPJKT != sess.DPoPJKT || !time.Now().Before(grant.ExpiresAt) {
		return ErrUnauthorized
	}
	if !slices.Contains(grant.AMR, "otp") && (!slices.Contains(grant.AMR, "hwk") || !slices.Contains(grant.AMR, "user")) {
		return ErrUnauthorized
	}
	return nil
}

func (s *Service) checkAuthorization(ctx context.Context, sess session.Session, operation string, auth Authorization) error {
	if s.deps.Primary != nil {
		if auth.Grant != nil || (auth.SQLToken == "") == (auth.Proof == "") {
			return ErrUnauthorized
		}
		if auth.SQLToken != "" {
			if len(auth.SQLToken) > 16*1024 || strings.Contains(auth.SQLToken, ",") {
				return ErrUnauthorized
			}
			return nil
		}
	} else if auth.SQLToken != "" || (auth.Grant == nil) == (auth.Proof == "") {
		return ErrUnauthorized
	}
	if auth.Proof != "" {
		if operation != "change" || s.deps.Proofs == nil {
			return ErrUnauthorized
		}
		return s.deps.Proofs.CheckPasswordChange(ctx, sess, auth.Proof)
	}
	return checkGrant(sess, auth.Grant)
}

func sqlError(err error) error {
	switch {
	case errors.Is(err, session.ErrSQLCommitUnknown):
		return ErrOutcomeUnknown
	case errors.Is(err, session.ErrNoSession), errors.Is(err, session.ErrAccountIneligible), errors.Is(err, session.ErrSessionNotFound):
		return ErrUnauthorized
	case errors.Is(err, session.ErrStoreUnavailable):
		return ErrUnavailable
	default:
		return err
	}
}

func (s *Service) transaction(ctx context.Context, preflight bool, run func(context.Context, pgx.Tx) error) error {
	if s.deps.Primary != nil {
		var rejection error
		err := s.deps.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
			rejection = run(ctx, tx)
			return rejection
		})
		if rejection != nil || err == nil || errors.Is(err, session.ErrSQLCommitUnknown) {
			return sqlError(err)
		}
		return ErrUnavailable // Known acquisition, begin or commit failure.
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.deps.DB.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return ErrUnavailable
	}
	defer rollback(ctx, tx)
	if err := run(ctx, tx); err != nil || preflight {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrOutcomeUnknown
	}
	return nil
}

func (s *Service) lock(ctx context.Context, tx pgx.Tx, sess session.Session, id uuid.UUID) (db.User, error) {
	if s.deps.Primary != nil {
		if err := (&session.SQLAuthority{Usernames: s.deps.Policy.Usernames}).GuardIdentifierSourceTx(ctx, tx, sess.SQLSource()); err != nil {
			return db.User{}, err
		}
		return session.LockActionTx(ctx, tx, sess)
	}
	if err := pglock.LockAccount(ctx, tx, id); err != nil {
		return db.User{}, ErrUnavailable
	}
	current, err := db.New(tx).GetUserByIDForUpdate(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return db.User{}, ErrUnauthorized
	}
	if err != nil {
		return db.User{}, ErrUnavailable
	}
	return current, s.live(ctx, sess)
}

// Mutate derives outside all account locks, then rechecks every earned binding.
// A false result is an authorized no-op that preserves the verifier and session.
func (s *Service) Mutate(ctx context.Context, sess session.Session, operation, secret string, auth Authorization, sourceIP string, locales ...notification.Locale) (bool, error) {
	if operation != "add" && operation != "change" && operation != "remove" || operation == "remove" && secret != "" {
		return false, ErrInvalid
	}
	if operation != "remove" {
		if err := password.Validate(secret); err != nil {
			return false, err
		}
	}
	if err := s.live(ctx, sess); err != nil {
		return false, err
	}
	if err := s.checkAuthorization(ctx, sess, operation, auth); err != nil {
		return false, err
	}
	subnet := ratelimit.Subnet(sourceIP)
	if sourceIP == "" || strings.HasPrefix(subnet, "invalid/") {
		return false, ErrInvalid
	}
	for _, budget := range []struct {
		key   string
		limit int
	}{
		{"rate:actionproof:password:mutation:account:" + sess.UserID, 5},
		{"rate:actionproof:password:mutation:source:" + subnet, 20},
	} {
		allowed, err := s.deps.Limiter.Allow(ctx, budget.key, budget.limit, time.Minute)
		if err != nil {
			return false, ErrUnavailable
		}
		if !allowed {
			return false, ErrRateLimited
		}
	}
	id, _ := uuid.Parse(sess.UserID)
	// Capture policy and verifier together. Release the guard and connection
	// before any Argon2 work; both must still match after the final lock waits.
	var expected db.User
	var authority username.GuardAuthority
	err := s.transaction(ctx, true, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		authority, err = s.deps.Policy.ManagementGuard(ctx, tx)
		if err != nil {
			return err
		}
		expected, err = s.deps.Queries.WithTx(tx).GetUserByID(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthorized
		}
		if err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	if expected.Status != "active" || expected.DeletedAt.Valid || expected.AuthVersion != sess.AuthVersion {
		return false, ErrUnauthorized
	}
	if operation != "remove" && (!s.deps.Policy.PasswordLoginEnabled || operation == "add" && expected.PasswordHash != nil || operation == "change" && expected.PasswordHash == nil) {
		return false, ErrConflict
	}
	var proposed *string
	noop := operation == "remove" && expected.PasswordHash == nil
	if operation == "change" {
		noop, err = s.verify(ctx, secret, *expected.PasswordHash)
		if err != nil {
			return false, err
		}
		if noop {
			proposed = expected.PasswordHash
		}
	}
	if operation != "remove" && !noop {
		hash, err := s.hash(ctx, secret)
		if err != nil {
			return false, err
		}
		proposed = &hash
	}
	err = s.transaction(ctx, false, func(ctx context.Context, tx pgx.Tx) error {
		currentAuthority, err := s.deps.Policy.ManagementGuard(ctx, tx)
		if err != nil {
			return err
		}
		if currentAuthority != authority {
			return ErrUnauthorized
		}
		current, err := s.lock(ctx, tx, sess, id)
		if err != nil {
			return err
		}
		if current.ID != id || current.Status != "active" || current.DeletedAt.Valid || current.AuthVersion != sess.AuthVersion || !sameVerifier(current.PasswordHash, expected.PasswordHash) {
			return ErrUnauthorized
		}
		var deadline time.Time
		var grant session.ActionGrant
		if s.deps.Primary != nil {
			if auth.SQLToken != "" {
				grant, err = stepup.ConsumePasswordGrantTx(ctx, tx, sess, auth.SQLToken, operation)
				deadline = grant.Deadline
			} else {
				deadline, err = s.deps.Proofs.ConsumePasswordChangeSQLTx(ctx, tx, sess, auth.Proof)
			}
			if err != nil {
				return err
			}
			deadline = session.ActionDeadline(sess, deadline)
			if deadline.IsZero() {
				return ErrUnauthorized
			}
		} else if auth.Grant != nil {
			if err := checkGrant(sess, auth.Grant); err != nil {
				return err
			}
		}
		currentState, err := s.deps.Policy.ReadManagement(ctx, tx, current, currentAuthority)
		if err != nil {
			return err
		}
		state := currentState.WithPassword(proposed)
		if operation != "remove" && !state.Password {
			return ErrConflict
		}
		if err := state.CheckResulting(); err != nil {
			return err
		}
		if s.deps.Primary != nil {
			if auth.SQLToken != "" {
				switch grant.Method {
				case session.ActionGrantUV:
					if state.Passkeys == 0 {
						return ErrUnauthorized
					}
				case session.ActionGrantTOTP:
					if !state.TOTP {
						return ErrUnauthorized
					}
				default:
					return ErrUnauthorized
				}
			}
			// Recheck before our own version fence deliberately ends the parent.
			if err := session.RecheckActionTx(ctx, tx, sess); err != nil {
				return err
			}
		} else if auth.Grant != nil {
			if slices.Contains(auth.Grant.AMR, "hwk") && slices.Contains(auth.Grant.AMR, "user") {
				if state.Passkeys == 0 {
					return ErrUnauthorized
				}
			} else if !state.TOTP {
				return ErrUnauthorized
			}
			if err := checkGrant(sess, auth.Grant); err != nil {
				return err
			}
		} else if err := s.deps.Proofs.ConsumePasswordChangeTx(ctx, tx, sess, auth.Proof); err != nil {
			return err
		}
		if !noop {
			q := s.deps.Queries.WithTx(tx)
			rows, err := q.UpdateUserPassword(ctx, db.UpdateUserPasswordParams{ID: id, PasswordHash: proposed})
			if err != nil || rows != 1 {
				return ErrUnavailable
			}
			if err := q.RevokeUserCredentials(ctx, id); err != nil {
				return ErrUnavailable
			}
			committed, err := q.GetUserByID(ctx, id)
			if err != nil || committed.AuthVersion != current.AuthVersion+1 || !sameVerifier(committed.PasswordHash, proposed) {
				return ErrUnavailable
			}
			eventOperation := map[string]string{"add": "added", "change": "changed", "remove": "removed"}[operation]
			metadata := map[string]string{"operation": eventOperation}
			if s.deps.Primary != nil {
				locale := notification.English
				if len(locales) == 1 && locales[0].Valid() {
					locale = locales[0]
				}
				writer := *s.deps.Notices
				writer.AuditSubject = audit.SecurityIntentSubject(ctx)
				if _, err := writer.Record(ctx, tx, securitynotice.Change{Subject: id, Actor: id, Category: "password",
					Revision: committed.AuthVersion, Metadata: metadata, Locale: locale}); err != nil {
					return ErrUnavailable
				}
			} else if err := audit.EnqueueSecurityChangeTx(ctx, tx, audit.SecurityIntentSubject(ctx), id, id, "password", committed.AuthVersion, metadata); err != nil {
				return ErrUnavailable
			}
		}
		if s.deps.Primary != nil {
			return session.CheckDecisionDeadlineTx(ctx, tx, deadline)
		}
		return nil
	})
	return err == nil && !noop, err
}

func sameVerifier(a, b *string) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func rollback(ctx context.Context, tx pgx.Tx) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = tx.Rollback(cleanup)
}
