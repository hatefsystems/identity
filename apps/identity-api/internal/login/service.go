// Package login coordinates first-factor proof and non-session MFA authority.
package login

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/password"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

// Login failures contain no submitted secrets or account/destination diagnostics.
var (
	ErrInvalidCredentials = errors.New("login: invalid credentials")
	ErrChallengeExpired   = errors.New("login: challenge expired or exhausted")
	ErrUnavailable        = errors.New("login: unavailable")
	ErrOutcomeUnknown     = errors.New("login: outcome unknown; do not repeat mutation")
	ErrRateLimited        = errors.New("login: rate limited")
)

// UsernameLookup resolves only the admitted username namespace.
type UsernameLookup interface {
	Lookup(context.Context, string) (uuid.UUID, error)
	NormalizeLookup(string) (username.Value, error)
}

// Users supplies authoritative account snapshots, never an email lookup.
type Users interface {
	GetUserByID(context.Context, uuid.UUID) (db.User, error)
}

// Result never contains both session issuance parameters and preauthentication.
type Result struct {
	Issue             *session.IssueParams
	Preauthentication string
	ExpiresAt         time.Time
}

// Deps reuses the existing account, factor and session infrastructure.
type Deps struct {
	Usernames UsernameLookup
	Users     Users
	Pending   PendingStore
	TOTP      interface {
		VerifyEnabledEvidence(context.Context, uuid.UUID, string) (mfa.VerifiedTOTP, error)
	}
	Replay   stepup.ReplayGuard
	Accounts interface {
		session.EvidenceAccountState
		WithActivePreauth(context.Context, string, int64, session.Evidence, func() error) error
	}
	Limiter ratelimit.Limiter
}

// Service coordinates proof without writing a normal session cookie itself.
type Service struct {
	deps Deps
	now  func() time.Time
}

// New requires shared MFA completion authority even when new first factors are off.
func New(deps Deps) (*Service, error) {
	if deps.Users == nil || deps.Pending == nil || deps.TOTP == nil || deps.Replay == nil || deps.Accounts == nil || deps.Limiter == nil {
		return nil, ErrUnavailable
	}
	return &Service{deps: deps, now: time.Now}, nil
}

func (s *Service) limit(ctx context.Context, name, ip string) error {
	if s.deps.Usernames == nil {
		return ErrUnavailable
	}
	if canonical, err := s.deps.Usernames.NormalizeLookup(name); err == nil {
		name = canonical.SecurityName()
	}
	key := sha256.Sum256([]byte(name))
	for _, budget := range []struct {
		key    string
		max    int
		window time.Duration
	}{
		{"rate:login:source:" + ratelimit.Subnet(ip), 60, time.Minute},
		{"rate:login:identifier:" + hex.EncodeToString(key[:]), 10, time.Minute},
	} {
		ok, err := s.deps.Limiter.Allow(ctx, budget.key, budget.max, budget.window)
		if err != nil {
			return ErrOutcomeUnknown
		}
		if !ok {
			return ErrRateLimited
		}
	}
	return nil
}

// Password verifies exact input bytes. Creation policy never runs at this boundary.
func (s *Service) Password(ctx context.Context, name, secret, jkt, ip string) (Result, error) {
	if err := s.limit(ctx, name, ip); err != nil {
		return Result{}, err
	}
	var user db.User
	var lookupErr error
	if s.deps.Usernames == nil {
		return Result{}, ErrUnavailable
	}
	id, err := s.deps.Usernames.Lookup(ctx, name)
	if err == nil {
		user, lookupErr = s.deps.Users.GetUserByID(ctx, id)
	} else {
		lookupErr = err
	}
	var stored *string
	if lookupErr == nil && secret != "" && user.Status == "active" && !user.DeletedAt.Valid && !user.PrivilegedGoverned {
		stored = user.PasswordHash
	}
	matched, err := verifyLoginPassword(ctx, secret, stored)
	if err != nil {
		return Result{}, ErrUnavailable
	}
	if lookupErr != nil && !errors.Is(lookupErr, username.ErrNotFound) && !errors.Is(lookupErr, pgx.ErrNoRows) && !errors.Is(lookupErr, username.ErrInvalidUsername) {
		return Result{}, ErrUnavailable
	}
	if !matched || user.ID == uuid.Nil || user.Status != "active" || user.DeletedAt.Valid || user.PrivilegedGoverned {
		return Result{}, ErrInvalidCredentials
	}
	return s.Prepare(ctx, session.IssueParams{UserID: user.ID.String(), AuthVersion: user.AuthVersion, AuthVersionSet: true, DPoPJKT: jkt,
		Evidence: session.PrimaryEvidence(session.MethodPassword, session.UVNotApplicable, "password", s.now())}, time.Time{})
}

// Unsupported stored credentials take the same bounded verifier path as a
// missing credential. Verification uses the supplied password bytes unchanged.
func verifyLoginPassword(ctx context.Context, secret string, stored *string) (bool, error) {
	if stored != nil {
		matched, err := password.VerifyContext(ctx, secret, *stored)
		if !errors.Is(err, password.ErrInvalidHash) && !errors.Is(err, password.ErrIncompatibleVariant) && !errors.Is(err, password.ErrIncompatibleVersion) {
			return matched, err
		}
	}
	return false, password.DummyVerifyContext(ctx, secret)
}

func opaque() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", ErrUnavailable
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

// Prepare rechecks captured authority. It never stamps a previously earned proof
// with a newer version, nor turns enrollment into authentication evidence.
func (s *Service) Prepare(ctx context.Context, p session.IssueParams, sourceDeadline time.Time) (Result, error) {
	id, err := uuid.Parse(p.UserID)
	if err != nil || p.DPoPJKT == "" || !p.AuthVersionSet || !p.Evidence.Admits(session.ProfilePreauth, true, false) {
		return Result{}, ErrInvalidCredentials
	}
	user, err := s.deps.Users.GetUserByID(ctx, id)
	if err != nil {
		return Result{}, ErrUnavailable
	}
	if user.Status != "active" || user.DeletedAt.Valid || user.PrivilegedGoverned || user.AuthVersion != p.AuthVersion {
		return Result{}, ErrInvalidCredentials
	}
	if !sourceDeadline.IsZero() && !s.now().Before(sourceDeadline) {
		return Result{}, ErrChallengeExpired
	}
	if !user.IsMfaEnabled {
		p.Evidence.Earned.Profile = session.ProfileNormal
		p.Evidence.Earned.CompletedAt = s.now().UTC()
		return Result{Issue: &p}, nil
	}
	handle, err := opaque()
	if err != nil {
		return Result{}, err
	}
	deadline := p.Evidence.AuthenticatedAt.Add(5 * time.Minute).Truncate(time.Millisecond)
	admitBefore := deadline
	if !sourceDeadline.IsZero() && sourceDeadline.Before(admitBefore) {
		admitBefore = sourceDeadline
	}
	err = s.deps.Accounts.WithActivePreauth(ctx, p.UserID, p.AuthVersion, p.Evidence, func() error {
		if !s.now().Before(admitBefore) {
			return ErrChallengeExpired
		}
		return s.deps.Pending.Create(ctx, handle, Pending{Issue: p, ExpiresAt: deadline})
	})
	if errors.Is(err, ErrChallengeExpired) || errors.Is(err, session.ErrAccountIneligible) {
		return Result{}, ErrChallengeExpired
	}
	if err != nil {
		return Result{}, ErrOutcomeUnknown
	}
	if !s.now().Before(admitBefore) {
		return Result{}, ErrChallengeExpired
	}
	return Result{Preauthentication: handle, ExpiresAt: deadline}, nil
}

// CompleteMFA reserves one attempt and shares TOTP replay protection with step-up.
func (s *Service) CompleteMFA(ctx context.Context, handle, jkt, code string) (Result, error) {
	claim, err := opaque()
	if err != nil {
		return Result{}, err
	}
	pending, err := s.deps.Pending.Claim(ctx, handle, jkt, claim)
	if err != nil {
		return Result{}, err
	}
	id, err := uuid.Parse(pending.Issue.UserID)
	if err != nil || !pending.valid(jkt) || !s.now().Before(pending.ExpiresAt) {
		return Result{}, ErrChallengeExpired
	}
	if err := s.deps.Accounts.Validate(ctx, pending.Issue.UserID, pending.Issue.AuthVersion); err != nil {
		if errors.Is(err, session.ErrAccountIneligible) {
			return Result{}, ErrInvalidCredentials
		}
		return Result{}, ErrOutcomeUnknown
	}
	var match mfa.VerifiedTOTP
	verify := func(ctx context.Context, id uuid.UUID, code string) error {
		var err error
		match, err = s.deps.TOTP.VerifyEnabledEvidence(ctx, id, code)
		return err
	}
	if err := stepup.VerifyTOTPWithReplay(ctx, verify, s.deps.Replay, id, code, s.now()); err != nil {
		if errors.Is(err, stepup.ErrInvalidCredentials) || errors.Is(err, stepup.ErrCodeReplayed) || errors.Is(err, stepup.ErrMethodUnavailable) {
			if releaseErr := s.deps.Pending.Release(ctx, handle, claim); releaseErr != nil {
				return Result{}, releaseErr
			}
			return Result{}, ErrInvalidCredentials
		}
		// An unknown replay/verification result leaves this challenge claimed.
		return Result{}, ErrOutcomeUnknown
	}
	if err := s.deps.Pending.Consume(ctx, handle, claim); err != nil {
		return Result{}, err
	}
	pending.Issue.Evidence.TOTP, pending.Issue.Evidence.TOTPSet = true, true
	deadline := pending.ExpiresAt
	if match.ExpiresAt.Before(deadline) {
		deadline = match.ExpiresAt
	}
	pending.Issue.PreauthDeadline = deadline
	facts := &pending.Issue.Evidence.Earned
	facts.Profile = session.ProfileNormal
	facts.TOTPVerifiedAt = match.VerifiedAt
	facts.TOTPStep = match.Step
	facts.CompletedAt = s.now().UTC()
	if !facts.CompletedAt.Before(deadline) {
		return Result{}, ErrChallengeExpired
	}
	if err := session.ValidateAuthority(ctx, s.deps.Accounts, pending.Issue.UserID, pending.Issue.AuthVersion, session.KindAuthenticated, pending.Issue.Evidence); err != nil {
		if errors.Is(err, session.ErrAccountIneligible) {
			return Result{}, ErrInvalidCredentials
		}
		return Result{}, ErrOutcomeUnknown
	}
	if !s.now().Before(deadline) {
		return Result{}, ErrChallengeExpired
	}
	return Result{Issue: &pending.Issue}, nil
}
