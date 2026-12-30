package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/actionproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/clientip"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/identification"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification"
	"github.com/hatefsystems/identity/apps/identity-api/internal/profile"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/webauthn"
)

// maxWebAuthnBodyBytes caps an authenticator response body. Attestation objects
// carrying a certificate chain are the largest legitimate payload and stay well
// under this, so the limit only serves to bound memory for hostile input.
const maxWebAuthnBodyBytes = 64 << 10

// webauthnErrorResponse is the minimal JSON error envelope for the passkey
// routes, matching the first-party account routes rather than the OAuth error
// shape. The codes are deliberately coarse: the verify endpoints never reveal
// which specific check failed.
type webauthnErrorResponse struct {
	Error string `json:"error"`
}

type recoveryEnrollmentResponse struct {
	Next string `json:"next"`
}

// webauthnCredentialResponse is the public projection of a registered
// credential. The COSE public key is never exposed; the credential ID is
// base64url-encoded so it round-trips through a URL path for deletion.
type webauthnCredentialResponse struct {
	// ID is the base64url (unpadded) credential ID.
	ID   string `json:"id"`
	Name string `json:"name"`
	// AAGUID identifies the authenticator model, or the nil UUID when the
	// authenticator withheld it.
	AAGUID string `json:"aaguid"`
	// AttestationType is the attestation conveyance that was verified at
	// registration (e.g. "none", "packed").
	AttestationType string `json:"attestation_type,omitempty"`
	// UserVerified reports whether the registering ceremony performed user
	// verification (PIN/biometric), i.e. whether this key is a second factor
	// on its own.
	UserVerified bool `json:"user_verified"`
	// BackupEligible reports whether the credential may be synced to a
	// multi-device passkey provider.
	BackupEligible bool `json:"backup_eligible"`
	// BackupState reports whether it is currently backed up.
	BackupState bool `json:"backup_state"`
	// SignCount is the last observed authenticator signature counter.
	SignCount int64 `json:"sign_count"`
	// CreatedAt is when the credential was registered (RFC 3339).
	CreatedAt time.Time `json:"created_at"`
	// LastUsedAt is when it last produced a successful assertion; nil when it
	// has never been used to sign in.
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type webauthnCredentialPolicyResponse struct {
	webauthnCredentialResponse
	CanRemove bool `json:"can_remove"`
}

// registerWebAuthnRoutes mounts the passkey ceremony endpoints from
// docs/api-design.md §1.3. It is only called when a WebAuthn service is
// configured (Deps.WebAuthn != nil).
//
// The login endpoints are unauthenticated by definition — they are how a user
// signs in. The registration endpoints and the key listing act on an existing
// account, so they are gated behind RequireSession: a passkey may only be
// enrolled onto the account the caller already holds a live session for, which
// is what stops an attacker from grafting their own authenticator onto someone
// else's account.
//
// Key *deletion* is gated further, behind RequireStepUp: unenrolling an
// authenticator is how an attacker with a hijacked session locks the legitimate
// owner out, so it must cost a freshly re-asserted strong factor. It is left
// unmounted when no step-up service is configured rather than served ungated.
func (s *Server) registerWebAuthnRoutes() {
	// The guards are built once, before routing, because the account-scoped
	// routes must not be mounted at all if they cannot be constructed.
	guard, hasSession := s.sessionGuard("webauthn")
	stepGuard, hasStepUp := s.stepUpGuard("webauthn")

	s.router.Route("/api/v1/auth/webauthn", func(r chi.Router) {
		r.With(s.webAuthnChallengeAdmission, s.browserLogin).Post("/login/generate-options", s.handleWebAuthnLoginOptions())
		r.With(s.webAuthnChallengeAdmission, s.browserLogin).Post("/login/verify", s.handleWebAuthnLoginVerify())

		if !hasSession {
			return
		}
		// A nested group scopes RequireSession to the enrolment routes only,
		// leaving the login routes above reachable without a session.
		r.Group(func(pr chi.Router) {
			pr.Use(guard.Handler)
			pr.Get("/keys", s.handleWebAuthnListKeys())

			// The single-use grant is consumed at ceremony start. Finish relies on
			// the pending challenge's exact session binding, so a second grant is
			// neither needed nor accepted.
			if hasStepUp || s.deps.FirstPasskeyProofs != nil {
				pr.Post("/register/generate-options", s.handleWebAuthnRegisterOptions())
				pr.Post("/register/verify", s.handleWebAuthnRegisterVerify())
			}
			if !hasStepUp {
				return
			}
			// Nested inside the session group so deletion requires both a live
			// session and a fresh step-up grant.
			pr.Group(func(sr chi.Router) {
				sr.Use(stepGuard.Handler)
				sr.Patch("/keys/{id}", s.handleWebAuthnRenameKey())
				sr.Delete("/keys/{id}", s.handleWebAuthnDeleteKey())
			})
		})
	})

	if !hasSession {
		return
	}
	recoveryGuard, err := session.NewRequireRecoveryEnrollment(s.deps.SessionManager)
	if err != nil {
		s.logger.Error("webauthn: failed to build recovery enrollment guard", "error", err.Error())
		return
	}
	s.router.Route("/api/v1/auth/enrollment/webauthn/register", func(r chi.Router) {
		r.Use(recoveryGuard.Handler)
		r.Post("/generate-options", s.handleRecoveryWebAuthnRegisterOptions())
		r.Post("/verify", s.handleRecoveryWebAuthnRegisterVerify())
	})
}

// handleWebAuthnRegisterOptions serves POST
// /api/v1/auth/webauthn/register/generate-options. It returns the
// PublicKeyCredentialCreationOptions for the authenticated account, including
// the anonymised 64-bit user handle and the exclusion list of already-registered
// credentials.
func (s *Server) handleWebAuthnRegisterOptions() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, ok := s.webauthnSessionUser(w, r)
		if !ok {
			return
		}

		name, ok := s.readWebAuthnName(w, r, false)
		if !ok {
			return
		}
		current, _ := session.FromContext(r.Context())
		authorization, ok := s.webAuthnRegistrationAuthorization(w, r, current, userID)
		if !ok {
			return
		}
		var options *protocol.CredentialCreation
		var expiresAt time.Time
		var err error
		if current.SQLSource() != uuid.Nil {
			options, expiresAt, err = s.deps.WebAuthn.BeginSQLRegistration(r.Context(), current, name, authorization)
		} else {
			options, expiresAt, err = s.deps.WebAuthn.BeginAuthorizedRegistration(r.Context(), userID, current.ID, name, authorization)
		}
		if err != nil {
			s.writeWebAuthnRegistrationError(w, "begin registration", err)
			return
		}
		session.OutcomeCommitted(r.Context())
		if expiresAt.IsZero() {
			writeJSON(w, http.StatusOK, options)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			*protocol.CredentialCreation
			ExpiresAt time.Time `json:"expires_at"`
		}{options, expiresAt})
	}
}

// Only this start endpoint selects authority. Body preflight precedes spending,
// and a failed mechanism never falls through to the other one.
func (s *Server) webAuthnRegistrationAuthorization(w http.ResponseWriter, r *http.Request, current session.Session, userID uuid.UUID) (webauthn.RegistrationAuthorization, bool) {
	grants, proofs := r.Header.Values(stepup.HeaderStepUpAuth), r.Header.Values("X-Action-Proof")
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(grants)+len(proofs) != 1 {
		writeJSON(w, http.StatusForbidden, webauthnErrorResponse{Error: "insufficient_user_authentication"})
		return webauthn.RegistrationAuthorization{}, false
	}
	authorization := webauthn.RegistrationAuthorization{
		UserID: userID, SessionID: current.ID, DPoPJKT: current.DPoPJKT, AuthVersion: current.AuthVersion,
	}
	if len(proofs) == 1 {
		if len(proofs[0]) != 43 {
			writeJSON(w, http.StatusForbidden, webauthnErrorResponse{Error: "insufficient_user_authentication"})
			return webauthn.RegistrationAuthorization{}, false
		}
		raw, err := base64.RawURLEncoding.DecodeString(proofs[0])
		if s.deps.FirstPasskeyProofs == nil || err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != proofs[0] {
			writeJSON(w, http.StatusForbidden, webauthnErrorResponse{Error: "insufficient_user_authentication"})
			return webauthn.RegistrationAuthorization{}, false
		}
		authorization.Proof = proofs[0]
		return authorization, true
	}
	if grants[0] == "" || strings.Contains(grants[0], ",") || len(grants[0]) > 16*1024 {
		writeJSON(w, http.StatusForbidden, webauthnErrorResponse{Error: "insufficient_user_authentication"})
		return webauthn.RegistrationAuthorization{}, false
	}
	if current.SQLSource() != uuid.Nil {
		authorization.SQLToken = grants[0]
		return authorization, true
	}
	if s.deps.StepUp == nil {
		writeJSON(w, http.StatusForbidden, webauthnErrorResponse{Error: "insufficient_user_authentication"})
		return webauthn.RegistrationAuthorization{}, false
	}
	grant, err := s.deps.StepUp.Validate(r.Context(), grants[0], current)
	if err != nil {
		s.writeWebAuthnRegistrationError(w, "registration authorization", err)
		return webauthn.RegistrationAuthorization{}, false
	}
	if grant.UserID != userID.String() || grant.SessionID != current.ID || grant.DPoPJKT != current.DPoPJKT || grant.AuthVersion != current.AuthVersion {
		writeJSON(w, http.StatusForbidden, webauthnErrorResponse{Error: "insufficient_user_authentication"})
		return webauthn.RegistrationAuthorization{}, false
	}
	authorization.ExpiresAt = grant.ExpiresAt
	return authorization, true
}

// handleWebAuthnRegisterVerify serves POST /api/v1/auth/webauthn/register/verify.
// It verifies the attestation response against the pending challenge (origin, RP
// ID, and attestation are checked inside the service) and persists the new
// credential for the authenticated account.
func (s *Server) handleWebAuthnRegisterVerify() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values(stepup.HeaderStepUpAuth))+len(r.Header.Values("X-Action-Proof")) != 0 {
			writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "invalid_request"})
			return
		}
		userID, ok := s.webauthnSessionUser(w, r)
		if !ok {
			return
		}

		body, ok := s.readWebAuthnBody(w, r)
		if !ok {
			return
		}
		if !utf8.Valid(body) || !json.Valid(body) || !uniqueJSONFields(body) {
			writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "invalid_request"})
			return
		}

		current, _ := session.FromContext(r.Context())
		var row db.WebauthnCredential
		var err error
		if current.SQLSource() != uuid.Nil {
			row, err = s.deps.WebAuthn.FinishSQLRegistration(r.Context(), current, body, notification.RequestLocale(r.Header.Values(notification.LocaleHeader)))
		} else {
			row, err = s.deps.WebAuthn.FinishRegistration(r.Context(), userID, current.ID, body)
		}
		if err != nil {
			s.writeWebAuthnRegistrationError(w, "finish registration", err)
			return
		}
		session.SecurityChangeCommitted(r.Context())
		s.recordCredentialRegistered(r, userID, row, webauthnFlowSelfService)
		writeJSON(w, http.StatusCreated, toWebAuthnCredentialResponse(row))
	}
}

func (s *Server) handleRecoveryWebAuthnRegisterOptions() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, ok := s.webauthnSessionUser(w, r)
		if !ok {
			return
		}
		current, _ := session.FromContext(r.Context())
		options, err := s.deps.WebAuthn.BeginRecoveryRegistration(r.Context(), userID, current.ID)
		if err != nil {
			s.writeWebAuthnRegistrationError(w, "begin recovery registration", err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, options)
	}
}

func (s *Server) handleRecoveryWebAuthnRegisterVerify() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, ok := s.webauthnSessionUser(w, r)
		if !ok {
			return
		}
		current, _ := session.FromContext(r.Context())
		body, ok := s.readWebAuthnBody(w, r)
		if !ok {
			return
		}

		claimed, err := s.deps.SessionManager.ClaimRecoveryEnrollment(r.Context(), current.UserID, current.ID)
		if err != nil {
			s.logger.Error("webauthn: claim recovery enrollment failed", "error", err.Error())
			writeJSON(w, http.StatusInternalServerError, webauthnErrorResponse{Error: "server_error"})
			return
		}
		if !claimed {
			writeJSON(w, http.StatusConflict, webauthnErrorResponse{Error: "enrollment_already_used"})
			return
		}

		row, err := s.deps.WebAuthn.FinishRecoveryRegistration(r.Context(), userID, current.ID, body)
		if err != nil {
			if isConclusiveWebAuthnCeremonyFailure(err) {
				_ = s.deps.SessionManager.ReleaseRecoveryEnrollment(r.Context(), current.UserID, current.ID)
			}
			s.writeWebAuthnRegistrationError(w, "finish recovery registration", err)
			return
		}

		session.SecurityChangeCommitted(r.Context())
		// Recorded before the session teardown below: the credential now exists and
		// is usable, so a failure to clear the enrollment session must not cost the
		// ledger its record of a new authenticator being bound to the account.
		s.recordCredentialRegistered(r, userID, row, webauthnFlowRecoveryEnrollment)

		// The revoked session is not audited here. This teardown is a step inside
		// recovery enrollment, not a user-initiated logout, and the account-level
		// state change was already recorded above.
		if _, _, err := s.deps.SessionManager.Revoke(w, r); err != nil {
			// The database version cutoff already revoked this authority. Redis
			// cleanup must not replace a committed enrollment's login return.
			s.logger.Error("webauthn: clear completed recovery session failed")
			s.deps.SessionManager.ClearCookie(w)
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, recoveryEnrollmentResponse{Next: "login"})
	}
}

func isConclusiveWebAuthnCeremonyFailure(err error) bool {
	return errors.Is(err, webauthn.ErrInvalidResponse) ||
		errors.Is(err, webauthn.ErrChallengeNotFound) ||
		errors.Is(err, webauthn.ErrChallengeExpired) ||
		errors.Is(err, webauthn.ErrChallengeFlowMismatch) ||
		errors.Is(err, webauthn.ErrVerification) ||
		errors.Is(err, webauthn.ErrUserVerificationRequired)
}

// handleWebAuthnListKeys serves GET /api/v1/auth/webauthn/keys, returning the
// authenticated account's registered credentials so the user can audit and
// manage their enrolled authenticators.
func (s *Server) handleWebAuthnListKeys() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, ok := s.webauthnSessionUser(w, r)
		if !ok {
			return
		}

		rows, err := s.deps.WebAuthn.ListCredentialsWithPolicy(r.Context(), userID)
		if err != nil {
			s.writeWebAuthnDeleteError(w, err)
			return
		}

		out := make([]webauthnCredentialPolicyResponse, 0, len(rows))
		for _, row := range rows {
			out = append(out, webauthnCredentialPolicyResponse{
				webauthnCredentialResponse: toWebAuthnCredentialResponse(row.WebauthnCredential),
				CanRemove:                  row.CanRemove,
			})
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// handleWebAuthnLoginOptions accepts an empty object for discoverable sign-in,
// or an explicit named identifier. Every accepted named selection receives
// descriptor-free options; its private association is bound server-side.
func (s *Server) handleWebAuthnLoginOptions() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "invalid_request"})
			return
		}
		body, ok := s.readWebAuthnBody(w, r)
		if !ok {
			return
		}

		var selection *identification.Selection
		if len(bytes.TrimSpace(body)) > 0 {
			fields, valid := exactObject(body, nil, []string{"identifier_type", "identifier"})
			if !utf8.Valid(body) || !uniqueJSONFields(body) || !valid || (len(fields) != 0 && len(fields) != 2) {
				writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "invalid_request"})
				return
			}
			if len(fields) == 2 {
				var kind, value string
				if !validNameJSONString(fields["identifier_type"]) || !validNameJSONString(fields["identifier"]) ||
					json.Unmarshal(fields["identifier_type"], &kind) != nil || json.Unmarshal(fields["identifier"], &value) != nil ||
					!identification.Kind(kind).Valid() || strings.TrimSpace(value) == "" || len(value) > 1024 {
					writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "invalid_request"})
					return
				}
				selection = &identification.Selection{Kind: identification.Kind(kind), Value: value}
			}
		}
		var options *protocol.CredentialAssertion
		var err error
		op := "begin discoverable login"
		if selection == nil {
			options, err = s.deps.WebAuthn.BeginDiscoverableLogin(r.Context())
		} else {
			op = "begin named login"
			options, err = s.deps.WebAuthn.BeginNamedLogin(r.Context(), *selection)
		}
		if err != nil {
			s.writeWebAuthnLoginError(w, op, err)
			return
		}
		writeJSON(w, http.StatusOK, options)
	}
}

// handleWebAuthnLoginVerify serves POST /api/v1/auth/webauthn/login/verify. On a
// valid assertion (verified origin, RP ID, signature, and a strictly increasing
// signature counter) it issues the hardened session cookie and returns 204; the
// cookie is the whole payload.
//
// Every failure collapses into an opaque 401 so a caller cannot distinguish a
// replayed challenge, a wrong origin, or a cloned authenticator. Clone
// detection is logged at warn level because it is a security event worth
// alerting on, per docs/architecture.md ("Signature Counter Auditing").
func (s *Server) handleWebAuthnLoginVerify() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.deps.SessionManager == nil {
			// Unreachable in a wired process: main always builds both, and the
			// route is only mounted with a WebAuthn service present.
			s.logger.Error("webauthn: login verify reached without a session manager")
			writeJSON(w, http.StatusInternalServerError, webauthnErrorResponse{Error: "server_error"})
			return
		}

		body, ok := s.readWebAuthnBody(w, r)
		if !ok {
			return
		}

		login, err := s.deps.WebAuthn.FinishLoginVersioned(r.Context(), body)
		if err != nil {
			s.recordLoginFailed(r, err)
			s.writeWebAuthnLoginError(w, "finish login", err)
			return
		}

		userID := login.ID
		if !login.UserVerified || len(login.CredentialID) == 0 {
			writeJSON(w, http.StatusUnauthorized, webauthnErrorResponse{Error: "invalid_credentials"})
			return
		}
		uv := session.UVVerified
		reference := sha256.Sum256(login.CredentialID)
		evidence := session.PrimaryEvidence(session.MethodPasskey, uv, base64.RawURLEncoding.EncodeToString(reference[:]), login.AuthenticatedAt)
		params := session.IssueParams{
			AuthVersion:    login.AuthVersion,
			AuthVersionSet: true,
			Evidence:       evidence,
			UserID:         userID.String(),
			DPoPJKT:        login.DPoPJKT,
			IP:             clientip.FromRequest(r),
			UserAgent:      r.UserAgent(),
		}
		if s.deps.Login != nil {
			result, err := s.deps.Login.Prepare(r.Context(), params, login.Deadline)
			if err != nil {
				s.writeLoginError(w, err)
				return
			}
			s.finishLogin(w, r, result)
			return
		}
		params.Evidence.Earned.Profile = session.ProfileNormal
		params.Evidence.Earned.CompletedAt = login.AuthenticatedAt
		if _, err := s.deps.SessionManager.IssueContext(r.Context(), w, params); err != nil {
			if errors.Is(err, session.ErrAccountIneligible) {
				writeJSON(w, http.StatusUnauthorized, webauthnErrorResponse{Error: "invalid_credentials"})
				return
			}
			s.logger.Error("webauthn: issue session after login failed", "error", err.Error())
			writeJSON(w, http.StatusInternalServerError, webauthnErrorResponse{Error: "server_error"})
			return
		}

		// After Issue, not before: the assertion alone is not a login until the
		// caller actually holds a session. Recording earlier would put successful
		// logins in the ledger for requests that ended in a 500 with no session.
		s.record(r, audit.Event{
			EventType:    audit.EventLoginSucceeded,
			ActionStatus: audit.StatusSuccess,
			ActorID:      userID,
			SubjectID:    &userID,
			Payload:      map[string]any{"method": webauthnLoginMethod},
			Security:     &audit.SecurityContext{AccountRef: userID},
		})
		w.WriteHeader(http.StatusNoContent)
	}
}

// SQL admission authenticates the browser, not the mutation. Forward exactly
// one unspent Step-up capability to the transaction that changes the key.
func (s *Server) sqlWebAuthnKeyAction(w http.ResponseWriter, r *http.Request, id []byte) (webauthn.SQLKeyAction, bool) {
	grants, _, count := contactAuthorityHeaders(r.Header)
	if r.URL.RawQuery != "" || r.URL.ForceQuery || count != 1 || len(grants) != 1 ||
		grants[0] == "" || len(grants[0]) > 16*1024 || strings.ContainsAny(grants[0], ", \t\r\n") {
		s.writeWebAuthnDeleteError(w, stepup.ErrInvalidGrant)
		return webauthn.SQLKeyAction{}, false
	}
	if len(id) > 1024 || base64.RawURLEncoding.EncodeToString(id) != chi.URLParam(r, "id") {
		s.writeWebAuthnDeleteError(w, webauthn.ErrCredentialNotFound)
		return webauthn.SQLKeyAction{}, false
	}
	if r.Method == http.MethodDelete && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "invalid_request"})
		return webauthn.SQLKeyAction{}, false
	}
	login := s.deps.SQLSessions.Login
	if login == nil || login.Admission == nil || login.Authority == nil || s.deps.SQLSessions.Cookie == nil {
		s.writeWebAuthnDeleteError(w, session.ErrStoreUnavailable)
		return webauthn.SQLKeyAction{}, false
	}
	return webauthn.SQLKeyAction{
		Primary: login.Admission.Primary, Authority: login.Authority,
		ConsumeStepUpTx: stepup.ConsumeSQLTx, Token: grants[0],
	}, true
}

func (s *Server) handleWebAuthnRenameKey() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, ok := s.webauthnSessionUser(w, r)
		if !ok {
			return
		}
		credentialID, err := base64.RawURLEncoding.DecodeString(chi.URLParam(r, "id"))
		if err != nil || len(credentialID) == 0 || len(credentialID) > 1024 {
			writeJSON(w, http.StatusNotFound, webauthnErrorResponse{Error: "credential_not_found"})
			return
		}
		name, ok := s.readWebAuthnName(w, r, true)
		if !ok {
			return
		}
		var row db.WebauthnCredential
		if s.deps.SQLSessions != nil {
			action, ok := s.sqlWebAuthnKeyAction(w, r, credentialID)
			if !ok {
				return
			}
			row, err = s.deps.WebAuthn.RenameSQLCredential(r.Context(), action, credentialID, name)
		} else {
			row, err = s.deps.WebAuthn.RenameCredential(r.Context(), userID, credentialID, name)
		}
		if err != nil {
			s.writeWebAuthnDeleteError(w, err)
			return
		}
		// Cosmetic metadata is audit-only. Never retain the label or credential ID
		// in either the audit payload or the security attribution ledger.
		s.record(r, audit.Event{
			EventType: webauthnRenamedEvent, ActionStatus: audit.StatusSuccess,
			ActorID: userID, SubjectID: &userID,
			Payload: map[string]any{"method": webauthnLoginMethod},
		})
		writeJSON(w, http.StatusOK, toWebAuthnCredentialResponse(row))
	}
}

// handleWebAuthnDeleteKey serves DELETE /api/v1/auth/webauthn/keys/{id}, removing
// one of the authenticated account's registered authenticators. Step-up gated:
// see registerWebAuthnRoutes.
//
// The {id} path parameter is the unpadded base64url credential ID exactly as
// returned by GET /keys. Deletion is scoped to the caller's account inside the
// service, and checks the remaining primary credential and privileged factor
// protection under the shared policy before mutating the account.
func (s *Server) handleWebAuthnDeleteKey() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID, ok := s.webauthnSessionUser(w, r)
		if !ok {
			return
		}

		credentialID, err := base64.RawURLEncoding.DecodeString(chi.URLParam(r, "id"))
		if err != nil || len(credentialID) == 0 {
			// A malformed ID cannot name any credential, so it is reported the
			// same way as one that names none: nothing distinguishes "bad
			// encoding" from "not yours".
			writeJSON(w, http.StatusNotFound, webauthnErrorResponse{Error: "credential_not_found"})
			return
		}

		if s.deps.SQLSessions != nil {
			action, ok := s.sqlWebAuthnKeyAction(w, r, credentialID)
			if !ok {
				return
			}
			err = s.deps.WebAuthn.DeleteSQLCredential(r.Context(), action, credentialID)
		} else {
			err = s.deps.WebAuthn.DeleteCredential(r.Context(), userID, credentialID)
		}
		if err != nil {
			s.writeWebAuthnDeleteError(w, err)
			return
		}
		session.SecurityChangeCommitted(r.Context())
		s.record(r, audit.Event{
			EventType:    audit.EventWebAuthnCredentialDeleted,
			ActionStatus: audit.StatusSuccess,
			ActorID:      userID,
			SubjectID:    &userID,
			Payload:      map[string]any{"method": webauthnLoginMethod},
			Security:     &audit.SecurityContext{AccountRef: userID},
		})
		w.WriteHeader(http.StatusNoContent)
	}
}

// webauthnSessionUser resolves the authenticated account's UUID from the request
// session. RequireSession guarantees a session is present, so both failure paths
// here indicate an internal inconsistency rather than an auth failure.
func (s *Server) webauthnSessionUser(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	current, ok := session.FromContext(r.Context())
	if !ok {
		s.logger.Error("webauthn: handler reached without a session in context")
		writeJSON(w, http.StatusInternalServerError, webauthnErrorResponse{Error: "server_error"})
		return uuid.Nil, false
	}

	userID, err := uuid.Parse(current.UserID)
	if err != nil {
		s.logger.Error("webauthn: session carries a non-UUID user id", "error", err.Error())
		writeJSON(w, http.StatusInternalServerError, webauthnErrorResponse{Error: "server_error"})
		return uuid.Nil, false
	}
	return userID, true
}

// readWebAuthnBody reads a size-capped request body, writing a 400 and
// reporting false when it is unreadable or over the cap.
func (s *Server) readWebAuthnBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebAuthnBodyBytes))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "invalid_request"})
		return nil, false
	}
	return body, true
}

func (s *Server) readWebAuthnName(w http.ResponseWriter, r *http.Request, required bool) (string, bool) {
	body, ok := s.readWebAuthnBody(w, r)
	if !ok {
		return "", false
	}
	if len(bytes.TrimSpace(body)) == 0 && !required {
		return "", true
	}
	var fields map[string]json.RawMessage
	if !utf8.Valid(body) || !uniqueJSONFields(body) || json.Unmarshal(body, &fields) != nil || fields == nil || len(fields) > 1 {
		writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "invalid_request"})
		return "", false
	}
	raw, present := fields["name"]
	if !present {
		if !required && len(fields) == 0 {
			return "", true
		}
		writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "invalid_request"})
		return "", false
	}
	var name *string
	if json.Unmarshal(raw, &name) != nil || name == nil || !validNameJSONString(raw) {
		writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "invalid_request"})
		return "", false
	}
	normalized, err := profile.NormalizeName(*name)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "invalid_request"})
		return "", false
	}
	return normalized, true
}

// writeWebAuthnRegistrationError maps a registration failure to a status code.
// Registration runs inside an authenticated session, so it can afford to
// distinguish a malformed body from a stale challenge (both are user-actionable:
// retry the ceremony) without leaking anything useful to an attacker.
func (s *Server) writeWebAuthnRegistrationError(w http.ResponseWriter, op string, err error) {
	switch {
	case errors.Is(err, actionproof.ErrInvalid), errors.Is(err, actionproof.ErrUnauthorized),
		errors.Is(err, webauthn.ErrRegistrationUnauthorized),
		errors.Is(err, stepup.ErrNoGrant), errors.Is(err, stepup.ErrInvalidGrant), errors.Is(err, stepup.ErrGrantConsumed), errors.Is(err, stepup.ErrGrantNotForSession):
		writeJSON(w, http.StatusForbidden, webauthnErrorResponse{Error: "insufficient_user_authentication"})
	case errors.Is(err, accountpolicy.ErrLastVerifiedContact):
		writeJSON(w, http.StatusConflict, webauthnErrorResponse{Error: "last_verified_contact"})
	case errors.Is(err, accountpolicy.ErrLastCredential):
		writeJSON(w, http.StatusConflict, webauthnErrorResponse{Error: "last_credential"})
	case errors.Is(err, accountpolicy.ErrLastFactor):
		writeJSON(w, http.StatusConflict, webauthnErrorResponse{Error: "last_factor"})
	case errors.Is(err, webauthn.ErrEnrollmentInProgress):
		writeJSON(w, http.StatusConflict, webauthnErrorResponse{Error: "enrollment_in_progress"})
	case errors.Is(err, actionproof.ErrOutcomeUnknown), errors.Is(err, webauthn.ErrRegistrationOutcomeUnknown):
		writeJSON(w, http.StatusServiceUnavailable, webauthnErrorResponse{Error: "outcome_unknown"})
	case errors.Is(err, actionproof.ErrRateLimited):
		writeJSON(w, http.StatusTooManyRequests, webauthnErrorResponse{Error: "rate_limited"})
	case errors.Is(err, webauthn.ErrUserNotFound), errors.Is(err, webauthn.ErrAccountNotActive):
		// The session outlived its account (deleted mid-session).
		s.writeBrowserSessionError(w, session.ErrAccountIneligible)
	case errors.Is(err, webauthn.ErrInvalidResponse), errors.Is(err, profile.ErrInvalidName):
		writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "invalid_request"})
	case errors.Is(err, webauthn.ErrChallengeNotFound), errors.Is(err, webauthn.ErrChallengeExpired), errors.Is(err, webauthn.ErrChallengeFlowMismatch):
		writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "challenge_invalid"})
	case errors.Is(err, webauthn.ErrVerification):
		writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "verification_failed"})
	case errors.Is(err, webauthn.ErrUserVerificationRequired):
		writeJSON(w, http.StatusForbidden, webauthnErrorResponse{Error: "user_verification_required"})
	default:
		s.logger.Error("webauthn: " + op + " failed")
		writeJSON(w, http.StatusServiceUnavailable, webauthnErrorResponse{Error: "temporarily_unavailable"})
	}
}

// writeWebAuthnLoginError collapses every login failure into an opaque 401,
// except a malformed body (400) and an unexpected internal fault (500). Nothing
// in the response distinguishes an unknown account, a passkey-less account, a
// consumed challenge, or a failed signature.
func (s *Server) writeWebAuthnLoginError(w http.ResponseWriter, op string, err error) {
	switch {
	case errors.Is(err, webauthn.ErrInvalidResponse):
		writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "invalid_request"})
	case errors.Is(err, webauthn.ErrCredentialCloned):
		// A non-increasing signature counter means the private key may have
		// been extracted and cloned: log loudly, tell the client nothing.
		s.logger.Warn("webauthn: cloned authenticator detected; login rejected", "operation", op)
		writeJSON(w, http.StatusUnauthorized, webauthnErrorResponse{Error: "invalid_credentials"})
	case errors.Is(err, webauthn.ErrUserNotFound),
		errors.Is(err, webauthn.ErrNoCredentials),
		errors.Is(err, webauthn.ErrChallengeNotFound),
		errors.Is(err, webauthn.ErrChallengeExpired),
		errors.Is(err, webauthn.ErrVerification),
		// The caller completed a decoy ceremony. Rendering it exactly like a
		// failed real assertion is the entire point: any distinct status or
		// code here would re-expose whether the named account exists.
		errors.Is(err, webauthn.ErrMockChallenge),
		// A suspended, unverified, or pending-deletion account. Also opaque:
		// "this account is banned" is itself an existence oracle.
		errors.Is(err, webauthn.ErrAccountNotActive),
		errors.Is(err, webauthn.ErrDPoPBindingRequired),
		errors.Is(err, webauthn.ErrChallengeFlowMismatch):
		writeJSON(w, http.StatusUnauthorized, webauthnErrorResponse{Error: "invalid_credentials"})

	default:
		s.logger.Error("webauthn: " + op + " failed")
		writeJSON(w, http.StatusServiceUnavailable, webauthnErrorResponse{Error: "temporarily_unavailable"})
	}
}

// writeWebAuthnDeleteError maps a key-deletion failure to a status code.
//
// A credential that does not exist and one owned by another account render
// identically as 404, so the endpoint cannot be used to probe for credential IDs.
// The last-factor refusal is a 409 with a distinct code because it is the one
// outcome the user must understand to act on: enrol another passkey, enable TOTP,
// or set a password, then retry.
func (s *Server) writeWebAuthnDeleteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, session.ErrSQLCommitUnknown):
		writeJSON(w, http.StatusServiceUnavailable, webauthnErrorResponse{Error: "outcome_unknown"})
	case errors.Is(err, session.ErrNoSession), errors.Is(err, session.ErrAccountIneligible):
		s.writeBrowserSessionError(w, err)
	case errors.Is(err, stepup.ErrNoGrant), errors.Is(err, stepup.ErrInvalidGrant),
		errors.Is(err, stepup.ErrGrantConsumed), errors.Is(err, stepup.ErrGrantNotForSession):
		writeJSON(w, http.StatusForbidden, webauthnErrorResponse{Error: "insufficient_user_authentication"})
	case errors.Is(err, webauthn.ErrCredentialNotFound):
		writeJSON(w, http.StatusNotFound, webauthnErrorResponse{Error: "credential_not_found"})
	case errors.Is(err, accountpolicy.ErrLastVerifiedContact):
		writeJSON(w, http.StatusConflict, webauthnErrorResponse{Error: "last_verified_contact"})
	case errors.Is(err, webauthn.ErrLastCredential):
		writeJSON(w, http.StatusConflict, webauthnErrorResponse{Error: "last_credential"})
	case errors.Is(err, webauthn.ErrLastFactor):
		writeJSON(w, http.StatusConflict, webauthnErrorResponse{Error: "last_factor"})
	case errors.Is(err, profile.ErrInvalidName):
		writeJSON(w, http.StatusBadRequest, webauthnErrorResponse{Error: "invalid_request"})
	case errors.Is(err, webauthn.ErrUserNotFound), errors.Is(err, webauthn.ErrAccountNotActive):
		// The session outlived its account (deleted mid-session).
		s.writeBrowserSessionError(w, session.ErrAccountIneligible)
	default:
		s.logger.Error("webauthn: update credential failed")
		writeJSON(w, http.StatusServiceUnavailable, webauthnErrorResponse{Error: "temporarily_unavailable"})
	}
}

// toWebAuthnCredentialResponse projects a stored credential into its public
// representation, dropping the public key and encoding the binary credential ID
// as unpadded base64url.
func toWebAuthnCredentialResponse(row db.WebauthnCredential) webauthnCredentialResponse {
	out := webauthnCredentialResponse{
		ID:              base64.RawURLEncoding.EncodeToString(row.ID),
		Name:            row.Name,
		AAGUID:          row.Aaguid.String(),
		AttestationType: row.AttestationType,
		UserVerified:    row.UserVerified,
		BackupEligible:  row.BackupEligible,
		BackupState:     row.BackupState,
		SignCount:       row.SignCount,
	}
	if row.CreatedAt.Valid {
		out.CreatedAt = row.CreatedAt.Time
	}
	if row.LastUsedAt.Valid {
		lastUsed := row.LastUsedAt.Time
		out.LastUsedAt = &lastUsed
	}
	return out
}

// Audit payload constants for the passkey routes (Task 5.2).
const (
	webauthnRenamedEvent = "auth.webauthn.credential.renamed"
	// webauthnLoginMethod names the factor in the audit payload. It exists so a
	// future second session-issuing method is distinguishable in the ledger rather
	// than being retroactively indistinguishable from a passkey login.
	webauthnLoginMethod = "webauthn"

	// webauthnFlowSelfService is an enrolment performed inside an ordinary
	// authenticated session.
	webauthnFlowSelfService = "self_service"
	// webauthnFlowRecoveryEnrollment is an enrolment performed with a restricted
	// session minted by spending a recovery code. It is the higher-risk of the two —
	// it is the path an attacker with a stolen recovery code would take — so the two
	// are never collapsed into one event.
	webauthnFlowRecoveryEnrollment = "recovery_enrollment"
)

// recordCredentialRegistered audits a newly bound authenticator. Both enrolment
// routes funnel through it so the two flows cannot drift into recording different
// shapes for the same security event.
//
// The credential ID is deliberately absent from the payload (Event.Payload's
// contract): it is a stable, per-account identifier that would outlive the erasure
// of the account it belongs to. The AAGUID is included instead — it names the
// authenticator *model*, which is what an investigator actually needs ("a new
// YubiKey was enrolled at 03:00") and carries no per-user information.
func (s *Server) recordCredentialRegistered(
	r *http.Request, userID uuid.UUID, row db.WebauthnCredential, flow string,
) {
	payload := map[string]any{
		"method": webauthnLoginMethod,
		"flow":   flow,
	}
	if row.Aaguid != uuid.Nil {
		payload["aaguid"] = row.Aaguid.String()
	}
	if row.AttestationType != "" {
		payload["attestation_type"] = row.AttestationType
	}
	payload["user_verified"] = row.UserVerified
	// Backup eligibility distinguishes a synced passkey (recoverable, present on
	// every device in the user's cloud account) from a device-bound one. That
	// materially changes the blast radius of a compromised platform account, so it
	// belongs in the record of the credential's creation.
	payload["backup_eligible"] = row.BackupEligible

	s.record(r, audit.Event{
		EventType:    audit.EventWebAuthnCredentialRegistered,
		ActionStatus: audit.StatusSuccess,
		ActorID:      userID,
		SubjectID:    &userID,
		Payload:      payload,
		Security:     &audit.SecurityContext{AccountRef: userID},
	})
}

// recordLoginFailed audits a rejected assertion.
//
// It is audit-only, with no SecurityContext, because a failed login usually has no
// resolvable account: FinishLogin returns an opaque error for an unknown handle, a
// decoy ceremony, and a bad signature alike, and security_event_ledger.account_ref
// is NOT NULL. Attributing these would require guessing, and a ledger row
// attributed to the wrong account is worse than no row.
//
// The payload carries a precise reason even though the HTTP response is
// deliberately opaque. That is not a contradiction: the opacity exists to deny an
// *external* caller an enumeration oracle, while the audit trail is internal and is
// useless for incident response if every failure reads "invalid_credentials". The
// subnet is recorded because it is the only correlation key available when there is
// no account to group by.
func (s *Server) recordLoginFailed(r *http.Request, err error) {
	clientIP := clientip.FromRequest(r)
	s.record(r, audit.Event{
		EventType:     audit.EventLoginFailed,
		ActionStatus:  audit.StatusFailure,
		ActorSPIFFEID: audit.APIActorSPIFFEID,
		ClientIP:      clientIP,
		Payload: map[string]any{
			"method":    webauthnLoginMethod,
			"reason":    webauthnLoginFailureReason(err),
			"ip_subnet": ratelimit.Subnet(clientIP),
		},
	})
}

// webauthnLoginFailureReason maps a login failure to a coarse, stable label for the
// audit payload. The labels are grouped by what an operator would do about them,
// not by Go error identity:
//
//   - credential_cloned is the only one that indicates a compromised authenticator
//     and should page someone;
//   - challenge_invalid means a stale or replayed ceremony, which is usually a slow
//     user or a broken client;
//   - rejected covers every outcome that is indistinguishable to the caller
//     (unknown account, no credentials, decoy ceremony, inactive account, failed
//     signature). Splitting these apart in the audit trail would reconstruct the
//     enumeration oracle the response format exists to prevent, because audit
//     records are exportable.
func webauthnLoginFailureReason(err error) string {
	switch {
	case errors.Is(err, webauthn.ErrCredentialCloned):
		return "credential_cloned"
	case errors.Is(err, webauthn.ErrInvalidResponse):
		return "malformed_response"
	case errors.Is(err, webauthn.ErrChallengeNotFound),
		errors.Is(err, webauthn.ErrChallengeExpired),
		errors.Is(err, webauthn.ErrChallengeFlowMismatch):
		return "challenge_invalid"
	case errors.Is(err, webauthn.ErrUserNotFound),
		errors.Is(err, webauthn.ErrNoCredentials),
		errors.Is(err, webauthn.ErrMockChallenge),
		errors.Is(err, webauthn.ErrAccountNotActive),
		errors.Is(err, webauthn.ErrVerification):
		return "rejected"
	default:
		return "internal_error"
	}
}
