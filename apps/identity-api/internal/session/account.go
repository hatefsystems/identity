package session

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
)

// ErrAccountIneligible includes revoked versions, inactive and deleted accounts.
var ErrAccountIneligible = errors.New("session: account authentication is no longer valid")

// AccountState is the shared, authoritative revocation boundary. WithActive
// holds the account row lock while issuing artifacts with a previously captured
// version; it must never replace that version with a newly read one.
type AccountState interface {
	Validate(context.Context, string, int64) error
	WithActive(context.Context, string, int64, func() error) error
	Epoch(context.Context) (int64, error)
}

// EvidenceAccountState optionally adds current factor policy without changing
// the AccountState contract used by existing isolated callers.
type EvidenceAccountState interface {
	AccountState
	ValidateEvidence(context.Context, string, int64, Kind, Evidence) error
	WithActiveEvidence(context.Context, string, int64, Kind, Evidence, func() error) error
}

// ValidateAuthority is shared by session and user-token use boundaries.
func ValidateAuthority(ctx context.Context, accounts AccountState, userID string, version int64, kind Kind, evidence Evidence) error {
	if !evidence.admitsSession(kind) {
		return ErrAccountIneligible
	}
	if accounts == nil {
		return nil
	}
	if state, ok := accounts.(EvidenceAccountState); ok {
		return state.ValidateEvidence(ctx, userID, version, kind, evidence)
	}
	return accounts.Validate(ctx, userID, version)
}

// WithActiveAuthority checks current policy while holding the issuance lock.
func WithActiveAuthority(ctx context.Context, accounts AccountState, userID string, version int64, kind Kind, evidence Evidence, fn func() error) error {
	if !evidence.admitsSession(kind) {
		return ErrAccountIneligible
	}
	if accounts == nil {
		return fn()
	}
	if state, ok := accounts.(EvidenceAccountState); ok {
		return state.WithActiveEvidence(ctx, userID, version, kind, evidence, fn)
	}
	return accounts.WithActive(ctx, userID, version, fn)
}

// DBAccountState uses primary PostgreSQL state, not a process-local cache.
type DBAccountState struct {
	pool            *pgxpool.Pool
	queries         *db.Queries
	requireOrdinary bool
}

// NewDBAccountState uses primary database state as the revocation boundary.
func NewDBAccountState(pool *pgxpool.Pool) *DBAccountState {
	return &DBAccountState{pool: pool, queries: db.New(pool)}
}

// NewOrdinaryAccountState checks current category at the same revocation
// boundary as the account version. Privileged admission awaits T17A.
func NewOrdinaryAccountState(pool *pgxpool.Pool) *DBAccountState {
	return &DBAccountState{pool: pool, queries: db.New(pool), requireOrdinary: true}
}

type sqlAccountState struct{ *DBAccountState }

// NewSQLAccountState uses the scoped discoverable epoch allocator rather than
// granting the SQL session login access to the account ordering sequence.
func NewSQLAccountState(pool *pgxpool.Pool) AccountState {
	return &sqlAccountState{NewDBAccountState(pool)}
}

func (a *sqlAccountState) Epoch(ctx context.Context) (int64, error) {
	var epoch int64
	err := (PrimaryDB{Pool: a.pool}).Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		epoch, err = db.New(tx).CaptureDiscoverableEpoch(ctx)
		return err
	})
	return epoch, err
}

var _ EvidenceAccountState = (*DBAccountState)(nil)

// ValidateEvidence serializes the use decision with account and MFA changes.
func (a *DBAccountState) ValidateEvidence(ctx context.Context, userID string, version int64, kind Kind, evidence Evidence) error {
	return a.WithActiveEvidence(ctx, userID, version, kind, evidence, func() error { return nil })
}

// WithActiveEvidence reads enabled TOTP on the locked account, not from a login
// snapshot or passkey enrollment. Recovery sessions remain deliberately limited.
func (a *DBAccountState) WithActiveEvidence(ctx context.Context, userID string, version int64, kind Kind, evidence Evidence, fn func() error) error {
	return a.withActive(ctx, userID, version, &kind, evidence, fn)
}

// WithActivePreauth checks the current independent-factor requirement while
// holding the same account lock used to decide normal session issuance.
func (a *DBAccountState) WithActivePreauth(ctx context.Context, userID string, version int64, evidence Evidence, fn func() error) error {
	if !evidence.Admits(ProfilePreauth, true, false) {
		return ErrAccountIneligible
	}
	return a.withActive(ctx, userID, version, nil, evidence, fn)
}

// Validate rejects stale versions and accounts ineligible for authentication.
func (a *DBAccountState) Validate(ctx context.Context, userID string, version int64) error {
	if a.requireOrdinary {
		return a.WithActive(ctx, userID, version, func() error { return nil })
	}
	id, err := uuid.Parse(userID)
	if err != nil || version < 0 {
		return ErrAccountIneligible
	}
	state, err := a.queries.GetUnbarredAccountAuthState(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrAccountIneligible
	}
	if err != nil {
		return fmt.Errorf("session: account state: %w", err)
	}
	if state.Status != "active" || state.DeletedAt.Valid || state.AuthVersion != version || state.PrivilegedGoverned {
		return ErrAccountIneligible
	}
	return nil
}

// WithActive serializes artifact issuance with account restrictions.
func (a *DBAccountState) WithActive(ctx context.Context, userID string, version int64, fn func() error) error {
	return a.withActive(ctx, userID, version, nil, Evidence{}, fn)
}

func (a *DBAccountState) withActive(ctx context.Context, userID string, version int64, kind *Kind, evidence Evidence, fn func() error) error {
	id, err := uuid.Parse(userID)
	if err != nil || version < 0 || kind != nil && !evidence.admitsSession(*kind) {
		return ErrAccountIneligible
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := db.New(tx)
	state, err := queries.GetAccountAuthStateForUpdate(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrAccountIneligible
	}
	if err != nil {
		return err
	}
	if state.Status != "active" || state.DeletedAt.Valid || state.AuthVersion != version || state.PrivilegedGoverned {
		return ErrAccountIneligible
	}
	if err := RequireRepairBarrierClearTx(ctx, tx, id); err != nil {
		return err
	}
	if a.requireOrdinary {
		privileged, err := queries.UserHasPrivilegedRole(ctx, id)
		if err != nil {
			return err
		}
		if privileged {
			return ErrAccountIneligible
		}
	}
	preauth := evidence.Earned.Profile == ProfilePreauth
	if preauth || kind != nil {
		var required, hasSecret bool
		if err := tx.QueryRow(ctx, `SELECT is_mfa_enabled, COALESCE(octet_length(mfa_totp_secret_encrypted), 0) > 0 FROM users WHERE id=$1`, id).Scan(&required, &hasSecret); err != nil {
			return err
		}
		if preauth && (!required || !hasSecret) {
			return ErrAccountIneligible
		}
		if kind != nil && *kind == KindAuthenticated {
			if evidence.Earned != (Earned{}) {
				if !evidence.Admits(ProfileNormal, required, false) || evidence.TOTP && (!required || !hasSecret) {
					return ErrAccountIneligible
				}
			} else if required && (!evidence.TOTPSet || !evidence.TOTP || evidence.AuthenticatedAt.IsZero()) {
				return ErrAccountIneligible
			}
		}
	}
	if err := fn(); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Epoch allocates a strict ordering boundary for a usernameless ceremony.
func (a *DBAccountState) Epoch(ctx context.Context) (int64, error) {
	return a.queries.NextAccountAuthEpoch(ctx)
}
