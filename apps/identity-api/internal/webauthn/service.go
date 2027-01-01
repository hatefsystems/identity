package webauthn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/jackc/pgx/v5"

	"github.com/go-webauthn/webauthn/protocol"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/actionproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/emailaddress"
	"github.com/hatefsystems/identity/apps/identity-api/internal/identification"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
	"github.com/hatefsystems/identity/apps/identity-api/internal/profile"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

// BeginRegistration starts an additional-key attestation ceremony. Zero-key
// ordinary accounts must use BeginAuthorizedRegistration with explicit authority.
//
// The options carry the account's anonymised 64-bit user handle plus an
// exclusion list of the credentials already registered, so an authenticator the
// user already enrolled refuses to create a duplicate. The generated challenge
// and its SessionData are held server-side under a short TTL; the response is
// only accepted if it echoes that exact challenge back.
func (s *Service) BeginRegistration(ctx context.Context, userID uuid.UUID, sessionID, name string) (*protocol.CredentialCreation, error) {
	name, err := profile.NormalizeName(name)
	if err != nil {
		return nil, err
	}
	return s.beginRegistration(ctx, userID, sessionID, FlowRegistration, false, name)
}

// BeginRecoveryRegistration starts the sole ceremony permitted to a restricted
// recovery session. The resulting credential must perform user verification.
func (s *Service) BeginRecoveryRegistration(ctx context.Context, userID uuid.UUID, sessionID string) (*protocol.CredentialCreation, error) {
	return s.beginRegistration(ctx, userID, sessionID, FlowRecoveryRegistration, true, "")
}

func (s *Service) beginRegistration(ctx context.Context, userID uuid.UUID, sessionID string, flow Flow, requireUV bool, name string) (*protocol.CredentialCreation, error) {
	if sessionID == "" {
		return nil, errors.New("webauthn: initiating session id is required")
	}
	user, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("webauthn: load user: %w", err)
	}
	if !isLoginEligible(user.Status) || user.PrivilegedGoverned {
		return nil, ErrAccountNotActive
	}
	if err := s.checkSessionVersion(ctx, user); err != nil {
		return nil, err
	}

	if flow == FlowRecoveryRegistration && s.tx != nil {
		if _, err := s.recoveryContact(ctx, s.users, user, sessionID, false); err != nil {
			return nil, err
		}
	}
	// Reuse the persisted handle so every credential of an account signs over
	// the same user.id; mint one only for the first registration.
	handle := user.WebauthnUserHandle
	if len(handle) == 0 {
		if handle, err = newUserHandle(); err != nil {
			return nil, err
		}
	}

	rows, err := s.creds.ListWebauthnCredentialsByUser(ctx, user.ID)
	if err != nil {
		return nil, fmt.Errorf("webauthn: list credentials: %w", err)
	}
	existing := dbToCredentials(rows)
	if flow == FlowRegistration && len(rows) == 0 {
		return nil, ErrRegistrationUnauthorized
	}
	if len(handle) != userHandleByteLen {
		return nil, ErrVerification
	}

	registrationOptions := []gowebauthn.RegistrationOption{
		gowebauthn.WithExclusions(gowebauthn.Credentials(existing).CredentialDescriptors()),
		gowebauthn.WithResidentKeyRequirement(s.residentKey),
	}
	if requireUV {
		registrationOptions = append(registrationOptions, gowebauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			RequireResidentKey: protocol.ResidentKeyRequired(),
			ResidentKey:        s.residentKey,
			UserVerification:   protocol.VerificationRequired,
		}))
	}
	creation, session, err := s.wa.BeginRegistration(
		newUserAdapter(user, handle, existing),
		registrationOptions...,
	)
	if err != nil {
		return nil, fmt.Errorf("webauthn: begin registration: %w", err)
	}

	if err := s.challenges.Save(ctx, session.Challenge, PendingChallenge{
		AuthVersion: user.AuthVersion,
		Session:     *session,
		UserRef:     user.ID,
		SessionID:   sessionID,
		DPoPJKT:     challengeDPoPJKT(ctx),
		Name:        name,
		Flow:        flow,
		Expires:     s.now().Add(s.challengeTTL),
	}); err != nil {
		return nil, fmt.Errorf("webauthn: save challenge: %w", err)
	}

	return creation, nil
}

// FinishRegistration verifies an attestation response and stores the resulting
// credential for userID.
//
// body is the raw JSON returned by navigator.credentials.create(). It is parsed
// first so the challenge embedded in the signed clientDataJSON can locate the
// pending ceremony: the challenge itself is the lookup key, which means no
// client-supplied flow identifier is trusted. The pending entry is consumed on
// read (single-use) and must belong to the caller, then the library verifies
// origin, RP ID hash, client-data type, and attestation before the credential
// is persisted together with its initial signature counter.
func (s *Service) FinishRegistration(ctx context.Context, userID uuid.UUID, sessionID string, body []byte) (db.WebauthnCredential, error) {
	return s.finishRegistration(ctx, userID, sessionID, FlowRegistration, false, body)
}

// FinishRecoveryRegistration completes a session-bound, UV-required recovery
// ceremony and persists the replacement passkey.
func (s *Service) FinishRecoveryRegistration(ctx context.Context, userID uuid.UUID, sessionID string, body []byte) (db.WebauthnCredential, error) {
	return s.finishRegistration(ctx, userID, sessionID, FlowRecoveryRegistration, true, body)
}

func (s *Service) finishRegistration(ctx context.Context, userID uuid.UUID, sessionID string, flow Flow, requireUV bool, body []byte) (db.WebauthnCredential, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return db.WebauthnCredential{}, fmt.Errorf("%w: %v", ErrInvalidResponse, err)
	}

	pending, err := s.challenges.Take(ctx, parsed.Response.CollectedClientData.Challenge, ChallengeBinding{
		Flows: []Flow{flow}, UserRef: userID, SessionID: sessionID, DPoPJKT: challengeDPoPJKT(ctx),
	})
	if err != nil {
		if flow == FlowRegistration && errors.Is(err, ErrChallengeStoreUnavailable) {
			err = errors.Join(ErrRegistrationOutcomeUnknown, err)
		}
		return db.WebauthnCredential{}, err
	}
	first := pending.FirstRegistration != nil
	if first {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if validatePendingChallenge(parsed.Response.CollectedClientData.Challenge, pending) != nil {
			return db.WebauthnCredential{}, ErrInvalidChallenge
		}
		requireUV = true
	}

	user, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return db.WebauthnCredential{}, ErrUserNotFound
		}
		return db.WebauthnCredential{}, fmt.Errorf("webauthn: load user: %w", err)
	}
	if !isLoginEligible(user.Status) || user.PrivilegedGoverned || user.AuthVersion != pending.AuthVersion {
		return db.WebauthnCredential{}, ErrAccountNotActive
	}

	rows, err := s.creds.ListWebauthnCredentialsByUser(ctx, user.ID)
	if err != nil {
		return db.WebauthnCredential{}, fmt.Errorf("webauthn: list credentials: %w", err)
	}

	// The handle must come from the stored session, not the user row: on a
	// first registration the row is still NULL, and the library requires the
	// adapter's WebAuthnID to equal the SessionData UserID it issued.
	adapter := newUserAdapter(user, pending.Session.UserID, dbToCredentials(rows))

	cred, err := s.wa.CreateCredential(adapter, pending.Session, parsed)
	if err != nil {
		return db.WebauthnCredential{}, fmt.Errorf("%w: %v", ErrVerification, err)
	}
	if requireUV && (!cred.Flags.UserVerified || !cred.Flags.UserPresent) {
		return db.WebauthnCredential{}, ErrUserVerificationRequired
	}

	var row db.WebauthnCredential
	var recoveryDeadline time.Time
	if flow == FlowRecoveryRegistration && s.tx != nil {
		current, ok := session.FromContext(ctx)
		if !ok || current.Kind != session.KindRecoveryEnrollment || current.ID != sessionID || pending.Expires.IsZero() {
			return db.WebauthnCredential{}, ErrRegistrationUnauthorized
		}
		recoveryDeadline = pending.Expires
	}
	err = s.runRegistrationPolicyTx(ctx, user.ID, true, false, recoveryDeadline, func(users UserStore, creds CredentialStore, tx pgx.Tx, locked db.User, state accountpolicy.ManagementState, _ string) error {
		if !isLoginEligible(locked.Status) || locked.PrivilegedGoverned || locked.AuthVersion != pending.AuthVersion {
			return ErrAccountNotActive
		}
		user = locked
		if flow == FlowRegistration {
			if !first && state.StoredKeys == 0 {
				return ErrRegistrationUnauthorized
			}
			if first {
				if state.StoredKeys != 0 || !s.now().Before(pending.Expires) {
					return ErrRegistrationUnauthorized
				}
				live, err := s.registrationSession(ctx, locked, sessionID)
				if err != nil {
					return err
				}
				store, ok := s.challenges.(FirstRegistrationStore)
				if !ok {
					return ErrRegistrationUnauthorized
				}
				if err := store.CheckFirstRegistration(ctx, pending.Session.Challenge, pending); err != nil {
					return err
				}
				if pending.FirstRegistration.Authorization == FirstPasskeyEnrollment {
					if s.firstProofs == nil || tx == nil {
						return ErrRegistrationUnauthorized
					}
					if err := s.firstProofs.ValidateFirstPasskeyTx(ctx, tx, live, actionproof.FirstPasskeyAuthorization{
						ExpiresAt: pending.Expires, Channel: pending.FirstRegistration.Channel, ContactBinding: pending.FirstRegistration.ContactBinding,
					}); err != nil {
						return err
					}
				}
				// Re-read the clock after every dependency/lock wait, before writes.
				if !s.now().Before(pending.Expires) {
					return ErrChallengeExpired
				}
			}
		}
		if tx != nil {
			result := state
			if cred.Flags.UserVerified && cred.Flags.UserPresent && accountpolicy.EligiblePasskey(pending.Session.UserID, cred.ID, cred.PublicKey) {
				result.Passkeys++
			}
			if err := result.CheckResulting(); err != nil {
				return err
			}
		}
		// Persist the handle only after a successful ceremony, so a failed or
		// abandoned registration never pins a handle to the account.
		if len(user.WebauthnUserHandle) == 0 {
			affected, err := users.SetWebauthnUserHandle(ctx, db.SetWebauthnUserHandleParams{
				ID:                 user.ID,
				WebauthnUserHandle: pending.Session.UserID,
			})
			if err != nil {
				return fmt.Errorf("webauthn: persist user handle: %w", err)
			}
			if affected == 0 {
				// The query only writes while the column is NULL, so zero rows
				// means a concurrent first registration already pinned a different
				// handle. Storing this credential would bind it to a handle the
				// account no longer advertises, breaking later handle-based
				// lookups, so fail instead and let the user retry.
				return errors.New("webauthn: user handle was set by a concurrent registration")
			}
		} else if !bytes.Equal(user.WebauthnUserHandle, pending.Session.UserID) {
			return errors.New("webauthn: user handle was set by a concurrent registration")
		}

		var createErr error
		params := credentialToCreateParams(user.ID, cred)
		params.Name = pending.Name
		row, createErr = creds.CreateWebauthnCredential(ctx, params)
		if createErr != nil {
			return fmt.Errorf("webauthn: persist credential: %w", createErr)
		}
		return nil
	})
	if err != nil {
		var commit *transactionCommitError
		if errors.As(err, &commit) {
			err = errors.Join(ErrRegistrationOutcomeUnknown, err)
		}
		return db.WebauthnCredential{}, err
	}
	return row, nil
}

// BeginDiscoverableLogin starts a usernameless assertion ceremony and returns
// the PublicKeyCredentialRequestOptions for navigator.credentials.get().
//
// This is the primary login path (docs/architecture.md, "User Harvesting &
// Timing Attack Defenses"). No identity is supplied and allowCredentials is
// empty, so the ceremony is identical for every caller: the authenticator
// prompts for user verification, picks a credential it holds for this RP ID,
// and reports the owning account only inside the signed assertion. Because the
// server never looks anything up before answering, there is simply no account
// to enumerate — the options do not include any account-specific descriptor content.
func (s *Service) BeginDiscoverableLogin(ctx context.Context) (*protocol.CredentialAssertion, error) {
	jkt := challengeDPoPJKT(ctx)
	if jkt == "" {
		return nil, ErrDPoPBindingRequired
	}
	var epoch int64
	if s.accounts != nil {
		var err error
		epoch, err = s.accounts.Epoch(ctx)
		if err != nil {
			return nil, err
		}
	}
	assertion, session, err := s.wa.BeginDiscoverableLogin(gowebauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, fmt.Errorf("webauthn: begin discoverable login: %w", err)
	}

	// UserRef stays uuid.Nil: the identity is unknown until the assertion
	// arrives and is resolved from the authenticator-reported user handle.
	if err := s.challenges.Save(ctx, session.Challenge, PendingChallenge{
		AuthEpoch: epoch,
		Session:   *session,
		DPoPJKT:   jkt,
		Flow:      FlowLoginDiscoverable,
		Expires:   s.now().Add(s.challengeTTL),
	}); err != nil {
		return nil, fmt.Errorf("webauthn: save challenge: %w", err)
	}

	return assertion, nil
}

// BeginNamedLogin uses the same descriptor-free options for every selection.
func (s *Service) BeginNamedLogin(ctx context.Context, selection identification.Selection) (*protocol.CredentialAssertion, error) {
	if !selection.Kind.Valid() {
		return nil, ErrInvalidResponse
	}
	if store, ok := s.challenges.(*SQLChallenges); ok {
		jkt := challengeDPoPJKT(ctx)
		if jkt == "" {
			return nil, ErrDPoPBindingRequired
		}
		defer s.enforceFloor(s.now())
		assertion, data, err := s.wa.BeginDiscoverableLogin(gowebauthn.WithUserVerification(protocol.VerificationRequired))
		if err != nil {
			return nil, err
		}
		pc := PendingChallenge{Session: *data, Flow: FlowLoginMock, DPoPJKT: jkt, Expires: s.now().Add(s.challengeTTL)}
		if err := store.save(ctx, data.Challenge, pc, &selection); err != nil {
			return nil, err
		}
		return assertion, nil
	}
	if selection.Kind == identification.Email {
		return s.BeginLogin(ctx, selection.Value)
	}
	// SQL authority exclusively supports the new named username primary.
	defer s.enforceFloor(s.now())
	return s.beginMockLogin(ctx)
}

// BeginLogin is the internal email-specific ceremony used by the existing
// non-SQL service. Its public options are also descriptor-free.
func (s *Service) BeginLogin(ctx context.Context, email string) (*protocol.CredentialAssertion, error) {
	if _, ok := s.challenges.(*SQLChallenges); ok {
		return s.BeginNamedLogin(ctx, identification.Selection{Kind: identification.Email, Value: email})
	}
	jkt := challengeDPoPJKT(ctx)
	if jkt == "" {
		return nil, ErrDPoPBindingRequired
	}
	defer s.enforceFloor(s.now())

	canonical, err := emailaddress.Canonicalize(email)
	if err != nil {
		return nil, ErrInvalidResponse
	}
	email = canonical
	user, err := s.users.GetUserByEmail(ctx, email)
	switch {
	case err == nil:
		// Fall through to the checks below.
	case errors.Is(err, pgx.ErrNoRows):
		return s.beginMockLogin(ctx)
	default:
		return nil, fmt.Errorf("webauthn: load user: %w", err)
	}

	// A suspended, deleted, or governed account must not start a real ceremony,
	// and must stay indistinguishable from an absent one.
	if !isLoginEligible(user.Status) || user.DeletedAt.Valid || user.PrivilegedGoverned || user.Email == nil || *user.Email != email || s.bindEmail == nil {
		return s.beginMockLogin(ctx)
	}
	binding, err := s.bindEmail(ctx, s.users, user)
	if err != nil {
		return nil, fmt.Errorf("webauthn: read primary email evidence: %w", err)
	}
	if binding == "" || len(user.WebauthnUserHandle) == 0 {
		return s.beginMockLogin(ctx)
	}

	assertion, session, err := s.wa.BeginDiscoverableLogin(gowebauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, fmt.Errorf("webauthn: begin login: %w", err)
	}
	session.UserID = user.WebauthnUserHandle

	if err := s.challenges.Save(ctx, session.Challenge, PendingChallenge{
		AuthVersion:  user.AuthVersion,
		Session:      *session,
		UserRef:      user.ID,
		Flow:         FlowLoginNamed,
		EmailBinding: binding,
		DPoPJKT:      jkt,
		Expires:      s.now().Add(s.challengeTTL),
	}); err != nil {
		if errors.Is(err, ErrAccountNotActive) {
			return s.beginMockLogin(ctx)
		}
		return nil, fmt.Errorf("webauthn: save challenge: %w", err)
	}

	return assertion, nil
}

// beginMockLogin stores a non-earning source with the same public options.
func (s *Service) beginMockLogin(ctx context.Context) (*protocol.CredentialAssertion, error) {
	assertion, session, err := s.wa.BeginDiscoverableLogin(gowebauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, fmt.Errorf("webauthn: begin mock login: %w", err)
	}

	if err := s.challenges.Save(ctx, session.Challenge, PendingChallenge{
		Session: *session,
		Flow:    FlowLoginMock,
		DPoPJKT: challengeDPoPJKT(ctx),
		Expires: s.now().Add(s.challengeTTL),
	}); err != nil {
		return nil, fmt.Errorf("webauthn: save challenge: %w", err)
	}

	return assertion, nil
}

// enforceFloor pads a user-named login options request out to
// s.namedLoginFloor measured from start, so the real and mock branches take the
// same minimum duration; work above the floor remains observable.
func (s *Service) enforceFloor(start time.Time) {
	if s.namedLoginFloor <= 0 {
		return
	}
	if remaining := s.namedLoginFloor - s.now().Sub(start); remaining > 0 {
		s.sleep(remaining)
	}
}

// isLoginEligible reports whether an account's status permits authentication.
// Only fully active accounts may sign in: 'suspended' and 'banned' accounts are
// barred by moderation, 'pending_verification' has not proven ownership of its
// email, and 'pending_deletion' is inside the 30-day grace window, where
// reclamation is a separate, deliberate flow rather than an ordinary login
// (docs/architecture.md, "Grace Period & Soft Deletes").
func isLoginEligible(status string) bool {
	return status == "active"
}

// FinishLogin verifies an assertion response and returns the authenticated
// account's UUID, which the caller uses to issue a session. It serves all three
// login variants; which one applies is decided by the tag recorded when the
// challenge was issued, never by anything in the request body.
//
// The pending ceremony is located by the challenge inside the signed
// clientDataJSON and consumed on read, so an assertion cannot be replayed. The
// library verifies the origin against the configured RPOrigins, the RP ID hash,
// credential ownership, and the signature; this method then enforces the
// signature-counter policy from docs/architecture.md: the counter reported by
// the authenticator must strictly exceed the stored value (unless the
// authenticator does not implement a counter and reports zero), otherwise the
// credential is treated as cloned and the login is rejected.
func (s *Service) FinishLogin(ctx context.Context, body []byte) (uuid.UUID, error) {
	user, err := s.FinishLoginVersioned(ctx, body)
	return user.ID, err
}

// LoginResult carries the authority and actual assertion UV earned by sign-in.
// The session issuer must preserve these values, never infer UV from enrollment.
type LoginResult struct {
	ID              uuid.UUID
	AuthVersion     int64
	DPoPJKT         string
	UserVerified    bool
	AuthenticatedAt time.Time
	Deadline        time.Time
	CredentialID    []byte
}

// FinishLoginVersioned returns the account version validated by the ceremony.
func (s *Service) FinishLoginVersioned(ctx context.Context, body []byte) (LoginResult, error) {
	jkt := challengeDPoPJKT(ctx)
	if jkt == "" {
		return LoginResult{}, ErrDPoPBindingRequired
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return LoginResult{}, fmt.Errorf("%w: %v", ErrInvalidResponse, err)
	}

	pending, err := s.challenges.Take(ctx, parsed.Response.CollectedClientData.Challenge, ChallengeBinding{
		Flows: []Flow{FlowLoginNamed, FlowLoginDiscoverable, FlowLoginMock}, DPoPJKT: jkt,
	})
	if err != nil {
		return LoginResult{}, err
	}

	if _, sqlMode := s.challenges.(*SQLChallenges); sqlMode || pending.IdentifierBinding != nil {
		return LoginResult{}, ErrVerification
	}
	result, err := s.verifyReservedLogin(ctx, pending, parsed, s.completeLogin)
	if err != nil {
		return LoginResult{}, err
	}
	// Taking the challenge and verifying the signature can precede a wait on
	// the account and credential locks. The source must still be live when
	// the verified assertion is handed over for primary admission.
	result.Deadline = pending.Expires
	if expires := pending.Session.Expires; !expires.IsZero() && expires.Before(result.Deadline) {
		result.Deadline = expires
	}
	if !s.now().Before(result.Deadline) {
		return LoginResult{}, ErrChallengeExpired
	}
	return result, nil
}

type loginVerifierResult func(context.Context, db.User, *gowebauthn.Credential, string) (LoginResult, error)

func (s *Service) verifyReservedLogin(ctx context.Context, pending PendingChallenge, parsed *protocol.ParsedCredentialAssertionData, finish loginVerifierResult) (LoginResult, error) {
	switch pending.Flow {
	case FlowLoginNamed, FlowLoginDiscoverable:
	case FlowLoginMock:
		// The caller completed a decoy. No signature over a credential that
		// does not exist can verify, so this is simply "invalid credentials",
		// and the handler renders it as the same opaque 401 as a genuinely
		// failed assertion.
		return LoginResult{}, ErrMockChallenge
	default:
		// A registration challenge submitted to the login verifier.
		return LoginResult{}, ErrChallengeFlowMismatch
	}
	// Independently enforce exact ceremony type, same-origin top-level context,
	// exact configured origin, exact RP ID hash (never an all-zero appIDHash
	// fallback), canonical credential ID, and actual signed UP/UV/backup flags.
	client := parsed.Response.CollectedClientData
	flags := parsed.Response.AuthenticatorData.Flags
	rpHash := sha256.Sum256([]byte(s.wa.Config.RPID))
	if client.Type != protocol.AssertCeremony || client.CrossOrigin || client.TopOrigin != "" ||
		!slices.Contains(s.wa.Config.RPOrigins, client.Origin) ||
		!bytes.Equal(parsed.Response.AuthenticatorData.RPIDHash, rpHash[:]) ||
		!flags.HasUserPresent() || !flags.HasUserVerified() ||
		(flags.HasBackupState() && !flags.HasBackupEligible()) ||
		len(parsed.RawID) == 0 || parsed.ID != base64.RawURLEncoding.EncodeToString(parsed.RawID) {
		return LoginResult{}, ErrVerification
	}
	verified := func(ctx context.Context, user db.User, credential *gowebauthn.Credential, binding string) (LoginResult, error) {
		// These are the assertion flags returned after signature verification,
		// independently of the options and the flags stored at enrollment.
		if !credential.Flags.UserPresent || !credential.Flags.UserVerified {
			return LoginResult{}, ErrVerification
		}
		return finish(ctx, user, credential, binding)
	}
	var login LoginResult
	var err error
	if pending.Flow == FlowLoginNamed {
		login, err = s.finishNamedLogin(ctx, pending, parsed, verified)
	} else {
		login, err = s.finishDiscoverableLogin(ctx, pending, parsed, verified)
	}
	if err != nil {
		return LoginResult{}, err
	}
	login.DPoPJKT = pending.DPoPJKT
	return login, nil
}

// finishNamedLogin completes a user-named assertion, where the challenge itself
// records which account the ceremony was issued for.
func (s *Service) finishNamedLogin(
	ctx context.Context,
	pending PendingChallenge,
	parsed *protocol.ParsedCredentialAssertionData,
	finish loginVerifierResult,
) (LoginResult, error) {
	user, err := s.users.GetUserByID(ctx, pending.UserRef)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return LoginResult{}, ErrUserNotFound
		}
		return LoginResult{}, fmt.Errorf("webauthn: load user: %w", err)
	}
	if !isLoginEligible(user.Status) || user.DeletedAt.Valid || user.PrivilegedGoverned || user.AuthVersion != pending.AuthVersion || (pending.IdentifierBinding == nil && (pending.EmailBinding == "" || s.bindEmail == nil)) {
		return LoginResult{}, ErrAccountNotActive
	}
	// Defensive: the account's handle must still be the one the challenge was
	// issued for, otherwise the assertion is validated against a different
	// identity than the browser was told about.
	if len(user.WebauthnUserHandle) != userHandleByteLen || !bytes.Equal(user.WebauthnUserHandle, pending.Session.UserID) || !bytes.Equal(parsed.Response.UserHandle, user.WebauthnUserHandle) {
		return LoginResult{}, ErrVerification
	}

	rows, err := s.creds.ListWebauthnCredentialsByUser(ctx, user.ID)
	if err != nil {
		return LoginResult{}, fmt.Errorf("webauthn: list credentials: %w", err)
	}
	if len(rows) == 0 {
		return LoginResult{}, ErrNoCredentials
	}

	adapter := newUserAdapter(user, pending.Session.UserID, dbToCredentials(rows))

	cred, err := s.wa.ValidateLogin(adapter, pending.Session, parsed)
	if err != nil {
		return LoginResult{}, fmt.Errorf("%w: %v", ErrVerification, err)
	}
	return finish(ctx, user, cred, pending.EmailBinding)
}

// finishDiscoverableLogin completes a usernameless assertion.
//
// The account is unknown when the ceremony starts, so the library resolves it
// through a DiscoverableUserHandler callback, invoked with the credential ID and
// the user handle the authenticator reported. Resolution happens *inside*
// ValidatePasskeyLogin, before the signature is checked, which is why the
// handler must not trust its inputs: it only ever uses them as lookup keys, and
// the returned user's stored credentials are what the signature is then verified
// against. A handle naming a non-existent or ineligible account therefore fails
// exactly like a bad signature.
func (s *Service) finishDiscoverableLogin(
	ctx context.Context,
	pending PendingChallenge,
	parsed *protocol.ParsedCredentialAssertionData,
	finish loginVerifierResult,
) (LoginResult, error) {
	var (
		resolved db.User
		// internalErr carries an infrastructure failure back out of the
		// callback. The library wraps whatever the handler returns in its own
		// lookup error, which would otherwise flatten a database outage into an
		// indistinguishable "verification failed" — a 401 where the caller
		// deserves a 500, and a silent way to lose an outage among ordinary
		// failed logins.
		internalErr error
	)

	handler := func(_, userHandle []byte) (gowebauthn.User, error) {
		user, err := s.resolveDiscoverableUser(ctx, userHandle)
		if err != nil {
			if !isDomainError(err) {
				internalErr = err
			}
			return nil, err
		}
		if s.accounts != nil && (pending.AuthEpoch == 0 || user.AuthEpoch >= pending.AuthEpoch) {
			return nil, ErrAccountNotActive
		}

		rows, err := s.creds.ListWebauthnCredentialsByUser(ctx, user.ID)
		if err != nil {
			internalErr = fmt.Errorf("webauthn: list credentials: %w", err)
			return nil, internalErr
		}
		if len(rows) == 0 {
			return nil, ErrNoCredentials
		}

		resolved = user
		// The handle from the account row is authoritative; the library
		// compares it against the one the authenticator sent.
		return newUserAdapter(user, user.WebauthnUserHandle, dbToCredentials(rows)), nil
	}

	_, cred, err := s.wa.ValidatePasskeyLogin(handler, pending.Session, parsed)
	if err != nil {
		// An infrastructure fault must not be reported as a failed assertion.
		if internalErr != nil {
			return LoginResult{}, internalErr
		}
		return LoginResult{}, fmt.Errorf("%w: %v", ErrVerification, err)
	}

	// Unreachable when err is nil, but asserted rather than assumed: the rest of
	// this function dereferences the resolved account.
	if resolved.ID == uuid.Nil {
		return LoginResult{}, ErrVerification
	}
	return finish(ctx, resolved, cred, "")
}

// resolveDiscoverableUser maps the user handle an authenticator reported back to
// an account.
//
// The handle is only a *lookup key* here, never evidence of anything: whether
// the caller actually holds the corresponding private key is settled by the
// signature check the library performs immediately afterwards, against the
// credentials of whichever account this returns. A handle naming no account is
// therefore an ordinary authentication failure.
//
// The library rejects an assertion with a blank handle before this is reached
// (the spec requires a discoverable credential to return one), so there is no
// handle-less case to serve.
func (s *Service) resolveDiscoverableUser(ctx context.Context, userHandle []byte) (db.User, error) {
	user, err := s.users.GetUserByWebauthnUserHandle(ctx, userHandle)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return db.User{}, ErrUserNotFound
		}
		return db.User{}, fmt.Errorf("webauthn: resolve discoverable user: %w", err)
	}

	// Checked here as well as in BeginLogin because the discoverable flow never
	// names an account up front: this is the first and only opportunity to
	// refuse a suspended, pending-deletion, or privileged-governed account.
	if !isLoginEligible(user.Status) || user.DeletedAt.Valid || user.PrivilegedGoverned {
		return db.User{}, ErrAccountNotActive
	}
	return user, nil
}

// completeLogin applies the checks shared by every login variant once the
// assertion has verified: clone detection, then the durable counter update.
func (s *Service) completeLogin(
	ctx context.Context,
	user db.User,
	cred *gowebauthn.Credential,
	emailBinding string,
) (LoginResult, error) {
	// The library reports a non-increasing counter as a warning flag on the
	// credential rather than an error, so it must be inspected explicitly.
	if cred.Authenticator.CloneWarning {
		return LoginResult{}, ErrCredentialCloned
	}
	// Re-checked after verification: the named flow validated status at Begin,
	// but the account may have been suspended or placed under privileged
	// governance while the ceremony was in flight.
	if !isLoginEligible(user.Status) || user.PrivilegedGoverned {
		return LoginResult{}, ErrAccountNotActive
	}

	verified := s.now().UTC()
	if err := s.commitSignCountWithEmail(ctx, cred, &user, emailBinding); err != nil {
		return LoginResult{}, err
	}
	return LoginResult{ID: user.ID, AuthVersion: user.AuthVersion, UserVerified: cred.Flags.UserVerified, AuthenticatedAt: verified, CredentialID: cred.ID}, nil
}

// commitSignCount re-reads the credential with SELECT ... FOR UPDATE and
// persists the counter observed in the assertion. The re-read is what makes the
// check-then-write safe: the counter validated inside the library used the row
// as it looked when the ceremony's credential list was loaded, so a concurrent
// assertion could have advanced it since. Comparing against the locked row
// closes that window (and serialises competing assertions for the same
// credential once the store is a transaction-scoped *db.Queries).
func (s *Service) commitSignCount(ctx context.Context, cred *gowebauthn.Credential) error {
	// Reclaim has its own pending-deletion eligibility policy, not active login.
	return s.commitSignCountChecked(ctx, cred, nil)
}

func (s *Service) commitSignCountChecked(ctx context.Context, cred *gowebauthn.Credential, authenticated *db.User) error {
	return s.commitSignCountWithEmail(ctx, cred, authenticated, "")
}

func (s *Service) commitSignCountWithEmail(ctx context.Context, cred *gowebauthn.Credential, authenticated *db.User, emailBinding string) error {
	return s.runInTx(ctx, func(users UserStore, creds CredentialStore) error {
		if authenticated != nil {
			current, err := users.GetUserByIDForUpdate(ctx, authenticated.ID)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrAccountNotActive
			}
			if err != nil {
				return err
			}
			if !isLoginEligible(current.Status) || current.PrivilegedGoverned || current.AuthVersion != authenticated.AuthVersion {
				return ErrAccountNotActive
			}
			if emailBinding != "" {
				binding, err := s.bindEmail(ctx, users, current)
				if err != nil {
					return fmt.Errorf("webauthn: read primary email evidence: %w", err)
				}
				if binding != emailBinding {
					return ErrVerification
				}
			}
		}
		row, err := creds.GetWebauthnCredentialForUpdate(ctx, cred.ID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				// Deleted between the ceremony starting and completing.
				return ErrVerification
			}
			return fmt.Errorf("webauthn: lock credential: %w", err)
		}

		stored := signCountToUint32(row.SignCount)
		observed := cred.Authenticator.SignCount
		// Authenticators that do not implement a counter always report zero; that
		// is the one case where a non-increasing value is legitimate.
		if observed <= stored && (observed != 0 || stored != 0) {
			return ErrCredentialCloned
		}

		affected, err := creds.UpdateWebauthnSignCount(ctx, db.UpdateWebauthnSignCountParams{
			ID:        cred.ID,
			SignCount: int64(observed),
		})
		if err != nil {
			return fmt.Errorf("webauthn: update sign count: %w", err)
		}
		if affected == 0 {
			return ErrVerification
		}
		return nil
	})
}

// runInTx executes fn inside a database transaction if a Transacter is
// configured, or directly against s.users and s.creds otherwise.
func (s *Service) runInTx(ctx context.Context, fn func(users UserStore, creds CredentialStore) error) error {
	return s.runInTxContext(ctx, func(users UserStore, creds CredentialStore, _ pgx.Tx) error {
		return fn(users, creds)
	})
}

func (s *Service) runInTxContext(ctx context.Context, fn func(UserStore, CredentialStore, pgx.Tx) error) error {
	if s.tx == nil {
		if _, production := s.users.(*db.Queries); production {
			return errors.New("webauthn: database transaction opener is required")
		}
		if _, production := s.creds.(*db.Queries); production {
			return errors.New("webauthn: database transaction opener is required")
		}
		return fn(s.users, s.creds, nil)
	}

	tx, err := s.tx.Begin(ctx)
	if err != nil {
		return fmt.Errorf("webauthn: begin tx: %w", err)
	}

	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()

	txQueries := db.New(tx)
	if err := fn(txQueries, txQueries, tx); err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return &transactionCommitError{err}
	}
	committed = true
	return nil
}

type transactionCommitError struct{ err error }

func (e *transactionCommitError) Error() string { return "webauthn: commit tx: " + e.err.Error() }
func (e *transactionCommitError) Unwrap() error { return e.err }

// runAccountPolicyTx serializes protection reads and mutations with every other
// credential writer. The policy authority precedes the account advisory and row
// locks; separate READ COMMITTED statements observe a preceding writer's commit.
func (s *Service) runAccountPolicyTx(ctx context.Context, userID uuid.UUID, revoke bool, fn func(UserStore, CredentialStore, pgx.Tx, db.User, accountpolicy.ManagementState) error) error {
	return s.runRegistrationPolicyTx(ctx, userID, revoke, false, time.Time{}, func(users UserStore, creds CredentialStore, tx pgx.Tx, user db.User, state accountpolicy.ManagementState, _ string) error {
		return fn(users, creds, tx, user, state)
	})
}

func (s *Service) runRegistrationPolicyTx(ctx context.Context, userID uuid.UUID, revoke, registration bool, recoveryDeadline time.Time, fn func(UserStore, CredentialStore, pgx.Tx, db.User, accountpolicy.ManagementState, string) error) error {
	return s.runInTxContext(ctx, func(users UserStore, creds CredentialStore, tx pgx.Tx) error {
		var state accountpolicy.ManagementState
		var authority username.GuardAuthority
		var names *username.Store
		var display string
		if tx != nil {
			if _, err := tx.Exec(ctx, "SET TRANSACTION ISOLATION LEVEL READ COMMITTED"); err != nil {
				return err
			}
			var err error
			if registration {
				// Select actual username authority before account locks. GetInTx
				// under those locks refuses an out-of-order authority upgrade.
				before, readErr := users.GetUserByID(ctx, userID)
				if readErr != nil {
					return readErr
				}
				if nullRegistrationUsername(before) {
					err = username.AcquireOwnershipGuard(ctx, tx)
				} else {
					names = s.firstUsernames
					if names == nil {
						return username.ErrUnavailable
					}
					authority, err = names.GuardAuthority(ctx, tx)
				}
			} else {
				authority, err = s.policy.ManagementGuard(ctx, tx)
			}
			if err != nil {
				return err
			}
			if !recoveryDeadline.IsZero() {
				if err := pglock.LockSessionPolicy(ctx, tx); err != nil {
					return err
				}
			}
			if err := pglock.LockAccount(ctx, tx, userID); err != nil {
				return err
			}
		}
		user, err := users.GetUserByIDForUpdate(ctx, userID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}
		if err != nil {
			return fmt.Errorf("webauthn: lock credential owner: %w", err)
		}
		if !isLoginEligible(user.Status) || user.DeletedAt.Valid {
			return ErrAccountNotActive
		}
		if err := s.checkSessionVersion(ctx, user); err != nil {
			return err
		}
		if tx != nil {
			if !recoveryDeadline.IsZero() {
				if err := lockRecoveryContact(ctx, tx, user); err != nil {
					return err
				}
				current, _ := session.FromContext(ctx)
				expires, err := s.recoveryContact(ctx, users, user, current.ID, true)
				if err != nil {
					return err
				}
				if expires.Before(recoveryDeadline) {
					recoveryDeadline = expires
				}
				if recoveryDeadline.IsZero() {
					return ErrRegistrationUnauthorized
				}
			}
			if registration {
				name, readErr := names.GetInTx(ctx, tx, userID, user.AuthVersion, authority)
				if readErr != nil {
					return readErr
				}
				if name != nil {
					display = name.Display
				}
				q := db.New(tx)
				state.Passkeys, err = q.CountWebauthnCredentialsByUser(ctx, userID)
				if err != nil {
					return err
				}
				state.Privileged, err = q.UserHasPrivilegedRole(ctx, userID)
				state.TOTP = user.IsMfaEnabled && len(user.MfaTotpSecretEncrypted) > 0
			} else {
				state, err = s.policy.ReadManagement(ctx, tx, user, authority)
			}
			if err != nil {
				return err
			}
		} else {
			// Pure-memory stores cannot assert admitted password authority.
			if registration && !nullRegistrationUsername(user) {
				return username.ErrUnavailable
			}
			rows, err := creds.ListWebauthnCredentialsByUser(ctx, userID)
			if err != nil {
				return err
			}
			state.StoredKeys = len(rows)
			state.State = accountpolicy.State{Passkeys: int64(len(rows)), TOTP: user.IsMfaEnabled && len(user.MfaTotpSecretEncrypted) > 0}
		}
		if err := fn(users, creds, tx, user, state, display); err != nil {
			return err
		}
		if tx != nil && revoke {
			q := db.New(tx)
			if err := q.RevokeUserCredentials(ctx, userID); err != nil {
				return err
			}
			beforeCount := int64(state.StoredKeys)
			if registration {
				beforeCount = state.Passkeys
			}
			count, err := q.CountWebauthnCredentialsByUser(ctx, userID)
			if err != nil {
				return err
			}
			if count != beforeCount {
				if count-beforeCount != 1 && beforeCount-count != 1 {
					return audit.ErrSecurityIntent
				}
				operation := "added"
				if count < beforeCount {
					operation = "removed"
				}
				committed, err := q.GetUserByID(ctx, userID)
				if err != nil {
					return err
				}
				if err := audit.EnqueueSecurityChangeTx(ctx, tx, audit.SecurityIntentSubject(ctx), userID, userID, "passkey", committed.AuthVersion, map[string]string{"operation": operation}); err != nil {
					return err
				}
			}
		}
		if !recoveryDeadline.IsZero() {
			return session.CheckDecisionDeadlineTx(ctx, tx, recoveryDeadline)
		}
		return nil
	})
}

// ListCredentials returns the credentials registered for an account, ordered by
// the underlying query, for the self-service key listing endpoint.
func (s *Service) ListCredentials(ctx context.Context, userID uuid.UUID) ([]db.WebauthnCredential, error) {
	rows, err := s.creds.ListWebauthnCredentialsByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("webauthn: list credentials: %w", err)
	}
	return rows, nil
}

// CredentialPolicy carries an advisory removal decision, not mutation authority.
type CredentialPolicy struct {
	db.WebauthnCredential
	CanRemove bool
}

// ListCredentialsWithPolicy projects the same resulting-state check as deletion.
// A later delete must recheck policy under its own locks and captured authority.
func (s *Service) ListCredentialsWithPolicy(ctx context.Context, userID uuid.UUID) ([]CredentialPolicy, error) {
	if store, ok := s.challenges.(*SQLChallenges); ok {
		return s.listSQLCredentials(ctx, store, userID)
	}
	out := make([]CredentialPolicy, 0)
	err := s.runAccountPolicyTx(ctx, userID, false, func(_ UserStore, creds CredentialStore, tx pgx.Tx, _ db.User, state accountpolicy.ManagementState) error {
		rows, err := creds.ListWebauthnCredentialsByUser(ctx, userID)
		if err != nil {
			return err
		}
		for _, row := range rows {
			result := state.WithoutPasskey(row.ID)
			if tx == nil {
				result.Passkeys--
			}
			check := result.CheckResulting
			if tx == nil {
				check = result.Check
			}
			out = append(out, CredentialPolicy{WebauthnCredential: row, CanRemove: check() == nil})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// BeginStepUp starts a re-authentication assertion ceremony for an account the
// caller already holds a session for (Task 4.7), returning the
// PublicKeyCredentialRequestOptions for navigator.credentials.get().
//
// It differs from BeginLogin in three ways, all deliberate:
//
//   - userVerification is forced to "required" rather than taking the configured
//     default (which ships as "preferred"). A step-up grant asserts that the
//     account *holder* re-authenticated, so a bare presence test — a security key
//     tapped by whoever is at the keyboard — is not sufficient.
//   - There is no mock/decoy branch. The caller is already authenticated as this
//     account, so there is no identity to enumerate and nothing to pad; an
//     account with no passkey gets an honest ErrNoCredentials, which the step-up
//     service turns into "offer TOTP instead".
//   - The challenge is tagged FlowStepUp, so it can never be redeemed at the
//     login verifier to mint a session.
func (s *Service) BeginStepUp(ctx context.Context, userID uuid.UUID, sessionID string) (*protocol.CredentialAssertion, error) {
	return s.beginStepUp(ctx, userID, sessionID, "")
}

// BeginSQLStepUp binds the native ceremony to the SQL caller's selected action.
func (s *Service) BeginSQLStepUp(ctx context.Context, userID uuid.UUID, sessionID, purpose string) (*protocol.CredentialAssertion, error) {
	if _, ok := s.challenges.(*SQLChallenges); !ok {
		return nil, ErrChallengeStoreUnavailable
	}
	return s.beginStepUp(ctx, userID, sessionID, purpose)
}

func (s *Service) beginStepUp(ctx context.Context, userID uuid.UUID, sessionID, purpose string) (*protocol.CredentialAssertion, error) {
	if sessionID == "" {
		return nil, errors.New("webauthn: initiating session id is required")
	}
	user, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("webauthn: load user: %w", err)
	}
	if !isLoginEligible(user.Status) || user.PrivilegedGoverned {
		return nil, ErrAccountNotActive
	}
	if err := s.checkSessionVersion(ctx, user); err != nil {
		return nil, err
	}
	if len(user.WebauthnUserHandle) == 0 {
		return nil, ErrNoCredentials
	}

	rows, err := s.creds.ListWebauthnCredentialsByUser(ctx, user.ID)
	if err != nil {
		return nil, fmt.Errorf("webauthn: list credentials: %w", err)
	}
	if len(rows) == 0 {
		return nil, ErrNoCredentials
	}

	assertion, session, err := s.wa.BeginLogin(
		newUserAdapter(user, user.WebauthnUserHandle, dbToCredentials(rows)),
		gowebauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return nil, fmt.Errorf("webauthn: begin step-up: %w", err)
	}

	if err := s.challenges.Save(ctx, session.Challenge, PendingChallenge{
		AuthVersion: user.AuthVersion,
		Session:     *session,
		UserRef:     user.ID,
		SessionID:   sessionID,
		Flow:        FlowStepUp,
		Purpose:     purpose,
		DPoPJKT:     challengeDPoPJKT(ctx),
		Expires:     s.now().Add(s.challengeTTL),
	}); err != nil {
		return nil, fmt.Errorf("webauthn: save challenge: %w", err)
	}

	return assertion, nil
}

// FinishStepUp verifies a step-up assertion for userID. A nil return is the proof
// that a user-verified assertion from one of the account's own credentials was
// presented; the caller (internal/stepup) mints the ACR grant from it.
//
// User verification is checked twice, before and after the library's validation,
// and the reason for each is different:
//
//   - The early check exists to give an actionable answer. The stored SessionData
//     carries UserVerification: "required", so the library also rejects a UV-less
//     assertion — but it does so as a generic validation failure, indistinguishable
//     from a bad signature. Since the user's only remedy ("use a PIN-capable
//     authenticator, or TOTP") depends on knowing which it was, the flag is read
//     first and reported precisely. This is safe to trust for *routing* the error
//     because the flag lives inside the signed authenticator data: an attacker who
//     flips it to claim verification simply fails the signature check below and
//     gets the generic rejection instead.
//   - The late check is defence in depth, so the guarantee does not rest solely on
//     the SessionData field being carried through the library correctly. It mirrors
//     how completeLogin re-checks the clone warning explicitly.
func (s *Service) FinishStepUp(ctx context.Context, userID uuid.UUID, sessionID string, body []byte) error {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidResponse, err)
	}

	pending, err := s.challenges.Take(ctx, parsed.Response.CollectedClientData.Challenge, ChallengeBinding{
		Flows: []Flow{FlowStepUp}, UserRef: userID, SessionID: sessionID, DPoPJKT: challengeDPoPJKT(ctx),
	})
	if err != nil {
		return err
	}

	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return ErrUserVerificationRequired
	}

	user, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}
		return fmt.Errorf("webauthn: load user: %w", err)
	}
	if !bytes.Equal(user.WebauthnUserHandle, pending.Session.UserID) {
		return ErrVerification
	}

	rows, err := s.creds.ListWebauthnCredentialsByUser(ctx, user.ID)
	if err != nil {
		return fmt.Errorf("webauthn: list credentials: %w", err)
	}
	if len(rows) == 0 {
		return ErrNoCredentials
	}

	cred, err := s.wa.ValidateLogin(
		newUserAdapter(user, pending.Session.UserID, dbToCredentials(rows)),
		pending.Session,
		parsed,
	)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrVerification, err)
	}

	if !cred.Flags.UserVerified {
		return ErrUserVerificationRequired
	}
	if cred.Authenticator.CloneWarning {
		return ErrCredentialCloned
	}
	// Re-checked after verification: the account may have been suspended while
	// the ceremony was in flight.
	if !isLoginEligible(user.Status) || user.PrivilegedGoverned || user.AuthVersion != pending.AuthVersion {
		return ErrAccountNotActive
	}

	// A step-up assertion advances the authenticator's counter exactly like a
	// login, so it must be persisted or the next authentication would compare
	// against a stale value — either failing a legitimate user or masking a
	// genuine cloned authenticator.
	return s.commitSignCountChecked(ctx, cred, &user)
}

// RenameCredential changes only an owner's cosmetic label. The account mutex
// and captured auth version preserve the authority established by step-up.
func (s *Service) RenameCredential(ctx context.Context, userID uuid.UUID, credentialID []byte, name string) (db.WebauthnCredential, error) {
	if len(credentialID) == 0 {
		return db.WebauthnCredential{}, ErrCredentialNotFound
	}
	name, err := profile.NormalizeName(name)
	if err != nil {
		return db.WebauthnCredential{}, err
	}
	var row db.WebauthnCredential
	err = s.runInTxContext(ctx, func(users UserStore, creds CredentialStore, tx pgx.Tx) error {
		if tx != nil {
			if err := pglock.LockAccount(ctx, tx, userID); err != nil {
				return err
			}
		}
		user, err := users.GetUserByIDForUpdate(ctx, userID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}
		if err != nil {
			return fmt.Errorf("webauthn: lock credential owner: %w", err)
		}
		if !isLoginEligible(user.Status) || user.PrivilegedGoverned {
			return ErrAccountNotActive
		}
		if err := s.checkSessionVersion(ctx, user); err != nil {
			return err
		}
		row, err = creds.RenameWebauthnCredential(ctx, db.RenameWebauthnCredentialParams{
			ID: credentialID, UserID: userID, Name: name,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrCredentialNotFound
		}
		if err != nil {
			return fmt.Errorf("webauthn: rename credential: %w", err)
		}
		return nil
	})
	if err != nil {
		return db.WebauthnCredential{}, err
	}
	return row, nil
}

// DeleteCredential removes one of an account's registered credentials
// (DELETE /api/v1/auth/webauthn/keys/{id}, step-up gated).
//
// The resulting state must retain a usable primary credential and, for privileged
// accounts, a strong factor. Advisory listing decisions are never trusted here.
func (s *Service) DeleteCredential(ctx context.Context, userID uuid.UUID, credentialID []byte) error {
	if len(credentialID) == 0 {
		return ErrCredentialNotFound
	}

	return s.runAccountPolicyTx(ctx, userID, true, func(_ UserStore, creds CredentialStore, tx pgx.Tx, _ db.User, state accountpolicy.ManagementState) error {
		locked, err := creds.LockWebauthnCredentialsByUser(ctx, userID)
		if err != nil {
			return fmt.Errorf("webauthn: lock credentials: %w", err)
		}
		if !containsCredentialID(locked, credentialID) {
			return ErrCredentialNotFound
		}
		result := state.WithoutPasskey(credentialID)
		if tx == nil {
			result.Passkeys--
		}
		check := result.CheckResulting
		if tx == nil {
			check = result.Check
		}
		if err := check(); err != nil {
			return err
		}

		affected, err := creds.DeleteWebauthnCredential(ctx, db.DeleteWebauthnCredentialParams{
			ID:     credentialID,
			UserID: userID,
		})
		if err != nil {
			return fmt.Errorf("webauthn: delete credential: %w", err)
		}
		if affected == 0 {
			return ErrCredentialNotFound
		}
		return nil
	})
}

func (s *Service) checkSessionVersion(ctx context.Context, user db.User) error {
	if s.accounts == nil && s.tx == nil {
		return nil
	}
	current, ok := session.FromContext(ctx)
	if !ok || !current.AuthVersionSet || current.UserID != user.ID.String() || current.AuthVersion != user.AuthVersion {
		return ErrAccountNotActive
	}
	return nil
}

func challengeDPoPJKT(ctx context.Context) string {
	if proof := dpop.ProofFromContext(ctx); proof != nil {
		return proof.JKT
	}
	return ""
}

// containsCredentialID reports whether id appears in the locked credential set.
func containsCredentialID(ids [][]byte, id []byte) bool {
	for _, candidate := range ids {
		if bytes.Equal(candidate, id) {
			return true
		}
	}
	return false
}
