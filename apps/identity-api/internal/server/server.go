// Package server wires the HTTP router, middleware, and route handlers for the
// identity-api service. At this scaffolding stage it exposes health and
// readiness probes plus the OIDC discovery and JWKS endpoints; token,
// WebAuthn, and admin routes are added in later tasks.
package server

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/hatefsystems/identity/apps/identity-api/internal/adminaction"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit/ledgerproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/clientip"
	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/legalhold"
	"github.com/hatefsystems/identity/apps/identity-api/internal/legalreport"
	"github.com/hatefsystems/identity/apps/identity-api/internal/legalworkflow"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/clients"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/keys"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/token"
	"github.com/hatefsystems/identity/apps/identity-api/internal/passwordmanager"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privacy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/profile"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/rbac"
	"github.com/hatefsystems/identity/apps/identity-api/internal/recovery"
	"github.com/hatefsystems/identity/apps/identity-api/internal/registration"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/webauthn"
)

// Deps carries the optional service dependencies injected into the Server.
// Most zero-valued fields disable dependent routes. Geography reads instead
// remain mounted and report availability failures, including in development.
type Deps struct {
	SQLSessions          *SQLSessions
	Login                *login.Service
	PasswordLoginEnabled bool
	AdminReady           func(context.Context) error
	AdminRevoke          func(context.Context, string) error
	GRPCReady            func(context.Context) error
	AdminActions         *adminaction.Service
	AdminStore           AdminStore
	// LedgerProofDB opens a snapshot separate from the admin audit transaction.
	LedgerProofDB ledgerproof.Beginner
	RBAC          rbac.PermissionChecker
	LegalHold     *legalhold.Service
	LegalWorkflow *legalworkflow.Service
	LegalReports  *legalreport.Service
	AdminLimiter  ratelimit.Limiter
	// OIDC provides the issuer identity used to build the discovery document.
	OIDC config.OIDCConfig
	// Keys is the signing keystore backing /oauth2/jwks; when nil, the OIDC
	// discovery and JWKS routes are not mounted.
	Keys *keys.Manager
	// Clients is the OAuth/OIDC client registry backing the authorization
	// endpoint (/oauth2/auth); when nil, the authorization route is not
	// mounted.
	Clients clients.Registry
	// TokenService implements the /oauth2/token grant exchanges; when nil,
	// the token route is not mounted.
	TokenService *token.Service
	// DPoPValidator sender-constrains tokens issued at /oauth2/token (RFC
	// 9449). When nil, proof-bearing requests fail closed; when set, a proof is validated
	// (with the server-nonce lifecycle) and its key bound into the token.
	DPoPValidator *dpop.Validator
	// SessionManager backs the browser session lifecycle: the logout endpoint
	// and the self-service session list/revoke routes
	// (/api/v1/users/me/sessions). When nil, those routes are not mounted.
	SessionManager *session.Manager
	// Profile exposes the minimized shared account projection and revisioned edits.
	Profile *profile.Service
	// PrivateProfile provides an explicit, locked protected read/edit boundary.
	PrivateProfile PrivateProfileReader
	// WebAuthn drives the passkey ceremonies at /api/v1/auth/webauthn. It
	// requires a database, so when nil (no DATABASE_URL configured) those
	// routes are not mounted. The enrolment subset additionally requires
	// SessionManager, since a passkey may only be added to an account the
	// caller already holds a live session for.
	WebAuthn *webauthn.Service
	// Registration is separate purpose-bound authority, never a session issuer.
	// Parent composition only supplies it after enabled/readiness prerequisites.
	Registration      *registration.Service
	RegistrationReady func(context.Context) error
	Usernames         UsernameReader
	UsernameReady     func(context.Context) error
	// Geography reads stay mounted and fail with 503 if either dependency is absent.
	Geography        GeographyReader
	GeographyLimiter ratelimit.Limiter
	// WebAuthnLimiter bounds anonymous ceremony allocation by trusted subnet.
	WebAuthnLimiter ratelimit.Limiter
	// MFA drives the TOTP MFA setup, verification, and teardown routes
	// at /api/v1/auth/mfa.
	MFA *mfa.Service
	// Contacts owns the frozen-authority primary contact transaction boundary.
	Contacts ContactManager
	// ContactManagementProofs issues action/target-bound password-contact authority.
	ContactManagementProofs ContactManagementProofs
	// Recovery drives the recovery (backup) code routes at
	// /api/v1/auth/recovery-codes and /api/v1/auth/mfa/verify-recovery-code. It
	// requires a database, so when nil (no DATABASE_URL configured) those
	// routes are not mounted; the routes additionally require SessionManager,
	// since every recovery-code operation is scoped to the caller's session.
	Recovery *recovery.Service
	// RecoveryFlow is the anonymous, enumeration-resistant transaction that
	// converts one physical recovery code into a restricted enrollment session.
	RecoveryFlow *recovery.FlowService
	// StepUp drives the step-up challenge/verify routes at
	// /api/v1/auth/stepup and gates every high-risk endpoint documented as
	// requiring the X-Step-Up-Auth grant (docs/api-design.md §1.3-1.5).
	//
	// When nil, those routes are not mounted AND neither is any step-up-gated
	// route. That is deliberate: a route documented as step-up gated must never
	// be reachable without the gate, so an absent service fails closed
	// (404/route-absent) rather than open.
	StepUp *stepup.Service
	// AccountDeletionProofs is default-off until explicitly injected. It grants
	// only deletion-specific authority, never Step-up or a new session.
	AccountDeletionProofs AccountDeletionProofs
	PasswordChangeProofs  AccountDeletionProofs
	FirstPasskeyProofs    FirstPasskeyProofs
	MFAEnrollmentProofs   MFAEnrollmentProofs
	Passwords             *passwordmanager.Service
	// Privacy serves anonymous recovery even when new deletion requests are off.
	Privacy *privacy.Service
	// PrivacyDeletionEnabled is the default-off rollout gate for new requests.
	PrivacyDeletionEnabled bool
	// AuditRecorder receives the security-relevant events raised by the handlers
	// (Task 5.2). It is the publishing half of the audit pipeline: a handler hands
	// off an unchained Event and returns, while a separate signing worker owns the
	// hash chain and both tables.
	//
	// When nil, recording degrades to a no-op rather than disabling any route. That
	// asymmetry with every other field above is deliberate. The others are
	// capabilities a route cannot function without, so their absence must close the
	// route; auditing is an observation of a route that is already functioning.
	// Refusing to authenticate because the audit transport is unset would turn a
	// monitoring gap into an outage, and audit.Recorder's own contract already says
	// a transport failure must not fail the caller.
	//
	// The no-op default is also what keeps existing handler tests free of audit
	// wiring: a test asserting an HTTP status has no business building a message bus.
	AuditRecorder audit.Recorder
	// SecurityIntentSubject is checked installation routing for transactional events.
	SecurityIntentSubject string
}

// Server encapsulates the HTTP server, its configuration, and dependencies.
type Server struct {
	cfg config.Config

	deps   Deps
	logger *slog.Logger
	router chi.Router
	http   *http.Server
}

// New constructs a Server, builds the router and registers routes. If logger is
// nil, a default JSON logger writing to stderr is used.
func New(cfg config.Config, logger *slog.Logger, deps Deps) *Server {
	cfg.Geography = cfg.Geography.WithDefaults()
	if logger == nil {
		logger = slog.Default()
	}

	s := &Server{
		cfg:    cfg,
		deps:   deps,
		logger: logger,
		router: chi.NewRouter(),
	}

	s.registerMiddleware()
	s.registerRoutes()

	s.http = &http.Server{
		Addr:         cfg.Addr(),
		Handler:      s.router,
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout,
		IdleTimeout:  cfg.IdleTimeout,
	}

	return s
}

// Handler exposes the underlying router, primarily for testing with httptest.
func (s *Server) Handler() http.Handler {
	return s.router
}

// Close terminates connections after the graceful HTTP shutdown budget expires.
func (s *Server) Close() error { return s.http.Close() }

// record emits one audit Event for the request being served (Task 5.2).
//
// It takes the *http.Request rather than a context so the request-scoped fields
// every handler would otherwise have to repeat — client IP and user agent — are
// filled in one place. Thirteen call sites each spelling out
// clientip.FromRequest(r) and r.UserAgent() is thirteen chances to omit one, and an
// audit row missing the caller's address is materially less useful for the incident
// response it exists to serve.
//
// It never returns an error, and callers must not treat auditing as part of their
// success path: a failure to record is logged at Warn and the request proceeds. The
// alternative — failing a successful login because a message bus is unreachable —
// would make the audit system an availability liability.
func (s *Server) record(r *http.Request, e audit.Event) {
	if s.deps.AuditRecorder == nil {
		return
	}

	// Defaults, not overrides: a call site that has better information (a worker
	// identity, an IP resolved before the request context existed) keeps it.
	if e.ActorSPIFFEID == "" {
		e.ActorSPIFFEID = audit.APIActorSPIFFEID
	}
	if e.ClientIP == "" {
		e.ClientIP = clientip.FromRequest(r)
	}
	if e.UserAgent == "" && r != nil {
		e.UserAgent = r.UserAgent()
	}

	ctx := context.Background()
	if r != nil {
		ctx = r.Context()
	}
	if err := s.deps.AuditRecorder.Record(ctx, e); err != nil {
		s.logger.Warn("record audit event",
			slog.String("event_type", e.EventType),
			slog.String("action_status", e.ActionStatus),
			slog.String("error", err.Error()))
	}
}

// registerMiddleware installs the base middleware chain. Security-specific
// middleware (strict-nonce CSP, DPoP, rate limiting) is layered on in later
// tasks.
func (s *Server) registerMiddleware() {
	s.router.Use(middleware.RequestID)
	s.router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.deps.SecurityIntentSubject != "" {
				r = r.WithContext(audit.WithSecurityIntentSubject(r.Context(), s.deps.SecurityIntentSubject))
			}
			next.ServeHTTP(w, r)
		})
	})
	s.router.Use(clientip.Middleware(s.cfg.TrustedProxyCIDRs))
	s.router.Use(s.browserBoundary)
	s.router.Use(middleware.Recoverer)
}

// registerRoutes maps URL paths to handlers.
func (s *Server) registerRoutes() {
	s.router.Get("/healthz", s.handleLiveness())
	s.router.Get("/readyz", s.handleReadiness())
	if s.deps.SQLSessions != nil {
		s.registerSQLSessionRoutes()
		return
	}
	s.registerGeographyRoutes()

	// OIDC discovery and JWKS are only exposed when a signing keystore has
	// been provisioned; without keys there is nothing meaningful to publish.
	if s.deps.Keys != nil {
		s.registerOIDCRoutes()
	}

	// Session lifecycle routes (logout, self-service session list/revoke) are
	// only mounted when a session manager has been provisioned.
	if s.deps.SessionManager != nil {
		s.registerSessionRoutes()
	}
	if s.deps.Login != nil && s.deps.SessionManager != nil {
		s.registerLoginRoutes()
	}
	if s.deps.Profile != nil {
		s.registerProfileRoutes()
	}
	if s.deps.PrivateProfile != nil {
		s.registerPrivateProfileRoutes()
	}
	if s.deps.Usernames != nil {
		s.registerUsernameRoutes()
	}

	// Passkey ceremony routes are only mounted when a WebAuthn service has
	// been provisioned (it requires a database).
	if s.deps.WebAuthn != nil {
		s.registerWebAuthnRoutes()
	}
	if s.deps.Registration != nil {
		s.registerRegistrationRoutes()
	}

	// TOTP MFA routes are mounted when an MFA service is provisioned.
	if s.deps.MFA != nil {
		s.registerMFARoutes()
	}

	if s.deps.Contacts != nil {
		s.registerContactRoutes()
	}
	if s.deps.ContactManagementProofs != nil {
		s.registerContactProofRoutes()
	}

	// Recovery (backup) code routes are mounted when the service is
	// provisioned (it requires a database).
	if s.deps.Recovery != nil || s.deps.RecoveryFlow != nil {
		s.registerRecoveryRoutes()
	}

	// Step-up challenge/verify routes are mounted when the service is
	// provisioned (it requires a database and at least one verifiable factor).
	if s.deps.StepUp != nil {
		s.registerStepUpRoutes()
	}
	if s.deps.AccountDeletionProofs != nil {
		s.registerActionProofRoutes()
	}
	if s.deps.PasswordChangeProofs != nil {
		s.registerPasswordChangeProofRoutes()
	}
	if s.deps.FirstPasskeyProofs != nil {
		s.registerFirstPasskeyProofRoutes()
	}
	if s.deps.MFAEnrollmentProofs != nil {
		s.registerMFAEnrollmentProofRoutes()
	}
	if s.deps.Passwords != nil {
		s.registerPasswordRoutes()
	}

	// GDPR privacy routes are mounted when the service is provisioned, which
	// additionally requires a notifier that can deliver the reclaim token.
	if s.deps.Privacy != nil {
		s.registerPrivacyRoutes()
	}
	if s.cfg.Admin.Enabled && s.deps.AdminActions != nil && s.deps.AdminStore != nil && s.deps.RBAC != nil && s.deps.AdminLimiter != nil {
		s.registerAdminRoutes()
	}
}

// sessionGuard builds the session-enforcement middleware shared by every
// first-party account route, reporting false when it cannot be constructed.
//
// A false return means the caller must leave its routes unmounted rather than
// expose them unguarded: without a session manager there is no way to
// authenticate the caller at all. subsystem names the caller in the log line.
func (s *Server) sessionGuard(subsystem string) (*browserSessionGuard, bool) {
	if s.deps.SessionManager == nil {
		s.logger.Warn(subsystem + ": no session manager configured; routes not mounted")
		return nil, false
	}
	return &browserSessionGuard{server: s}, true
}

// stepUpGuard builds the step-up enforcement middleware for the high-risk routes,
// reporting false when it cannot be constructed.
//
// A false return must leave the gated routes unmounted. This is the fail-closed
// half of the Deps.StepUp contract: an endpoint documented as requiring
// X-Step-Up-Auth is strictly less safe if it becomes reachable without the
// header, so "no gate" resolves to "no route" rather than "no check".
func (s *Server) stepUpGuard(subsystem string) (*stepup.RequireStepUp, bool) {
	if s.deps.StepUp == nil {
		s.logger.Warn(subsystem + ": no step-up service configured; step-up gated routes not mounted")
		return nil, false
	}
	guard, err := stepup.NewRequireStepUp(s.deps.StepUp, s.logger)
	if err != nil {
		s.logger.Error(subsystem+": failed to build RequireStepUp middleware", "error", err.Error())
		return nil, false
	}
	return guard, true
}

// Start begins serving HTTP requests and blocks until the server is shut down.
// It returns nil on a graceful shutdown triggered via http.ErrServerClosed.
func (s *Server) Start() error {
	s.logger.Info("http server listening", slog.String("addr", s.cfg.Addr()), slog.String("env", s.cfg.Environment))
	if err := s.http.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// Shutdown gracefully stops the server, allowing in-flight requests to complete
// within the provided context deadline.
func (s *Server) Shutdown(ctx context.Context) error {
	s.logger.Info("http server shutting down")
	return s.http.Shutdown(ctx)
}
