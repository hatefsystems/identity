// Command server is the entry point for the Hatef Identity Platform IdP
// backend (identity-api). It loads configuration from the environment, builds
// the OIDC signing keystore, starts the HTTP server, and shuts down gracefully
// on SIGINT/SIGTERM.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactadmission"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/blindindex"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/envelope"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/kms"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa"
	"github.com/hatefsystems/identity/apps/identity-api/internal/natsjs"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/clientauth"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/clients"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/keys"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/token"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privacy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/profile"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/recovery"
	"github.com/hatefsystems/identity/apps/identity-api/internal/server"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/smsotp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/smsotp/smsir"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/webauthn"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	if err := run(logger); err != nil {
		logger.Error("server terminated with error", slog.String("error", err.Error()))

		os.Exit(1)
	}
}

// run wires up configuration and the server, then blocks until a termination
// signal is received and a graceful shutdown completes. It is separated from
// main so it can return errors instead of calling os.Exit directly.
func run(logger *slog.Logger) (runErr error) {
	if err := checkServerBuild(); err != nil {
		return err
	}
	if mode := os.Getenv("CONTACT_ADMISSION_CLEANUP_MODE"); mode != "" {
		return runContactAdmissionCleanup(mode, logger)
	}
	if os.Getenv("SESSION_AUTHORITY_MODE") == "sql-cleanup" {
		return runSessionCleanup(logger)
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	oidcCfg, err := config.LoadOIDC(cfg.Environment)
	if err != nil {
		return err
	}
	webAuthnCfg, err := config.LoadWebAuthn(cfg.Environment)
	if err != nil {
		return err
	}
	cfg.PortalOrigin, err = config.LoadPortal(cfg.Environment, oidcCfg.Issuer, webAuthnCfg.RPOrigins)
	if err != nil {
		return err
	}

	switch os.Getenv("SESSION_AUTHORITY_MODE") {
	case "sql", "sql-fingerprint":
		return runSQLSessions(cfg, webAuthnCfg, logger)
	case "": // A fenced changeover is separately authorized per installation.
	default:
		return errors.New("main: unknown session authority mode")
	}

	clientRegistry, err := config.LoadClients(cfg.Environment)
	if err != nil {
		return err
	}
	admissionKey, err := validateStartupInputs(cfg)
	if err != nil {
		return err
	}
	defer clear(admissionKey)
	keyManager, err := buildKeyManager(oidcCfg, cfg.Environment, logger)
	if err != nil {
		return err
	}

	redisClient, err := buildRedisClient(cfg.Environment, logger)
	if err != nil {
		return err
	}
	if redisClient != nil {
		defer func() { _ = redisClient.Close() }()
	}
	webauthnService, pool, err := buildWebAuthnService(cfg.Environment, webAuthnCfg, redisClient, logger)
	if err != nil {
		return err
	}
	if pool != nil {
		defer pool.Close()
	}
	var admission *contactadmission.Store
	if len(admissionKey) != 0 {
		admission, err = contactadmission.New(session.PrimaryDB{Pool: pool}, admissionKey)
		clear(admissionKey)
		if err != nil {
			return err
		}
		if err := checkContactAdmissionReady(context.Background(), pool); err != nil {
			return err
		}
	}
	geographyService, geographyLimiter, err := buildGeographyService(pool, redisClient)
	if err != nil {
		return err
	}
	var accounts session.AccountState
	var tokenAccounts session.AccountState
	var profileService *profile.Service
	if pool != nil {
		accounts = session.NewDBAccountState(pool)
		tokenAccounts = session.NewOrdinaryAccountState(pool)
		if cfg.Environment == "production" {
			accounts = tokenAccounts
		}
		profileService, err = buildProfileService(pool)
		if err != nil {
			return err
		}
	}
	if cfg.GRPC.Enabled && (pool == nil || redisClient == nil) {
		return errors.New("main: enabled gRPC requires DATABASE_URL and REDIS_URL")
	}
	sessionManager, err := buildSessionManager(cfg.Environment, accounts, redisClient)
	if err != nil {
		return err
	}
	revokeUser := func(ctx context.Context, userID string) error {
		// Persistent invalidation precedes cache cleanup and fences in-flight
		// ceremonies through the existing auth-epoch trigger.
		if pool != nil {
			id, err := uuid.Parse(userID)
			if err != nil {
				return errors.New("main: invalid revocation subject")
			}
			if err := db.New(pool).RevokeUserCredentials(ctx, id); err != nil {
				return err
			}
		}
		return sessionManager.RevokeAllForUser(ctx, userID)
	}
	tokenService, refreshTokenStore, err := buildTokenService(cfg.Environment, oidcCfg, keyManager, clientRegistry, logger, tokenAccounts, sessionManager, redisClient, revokeUser)
	if err != nil {
		return err
	}
	dpopValidator, err := buildDPoPValidator(cfg.Environment, redisClient)
	if err != nil {
		return err
	}
	var webAuthnLimiter ratelimit.Limiter
	if redisClient != nil {
		webAuthnLimiter, err = ratelimit.NewRedisLimiter(redisClient)
		if err != nil {
			return err
		}
	}

	// Phone removal remains DB-only when delivery is disabled; signup binds SMS
	// to the same durable admission authority as every mounted contact-code lane.
	smsotpService, err := buildSMSOTPService(cfg.Environment, pool, admission, logger)
	if err != nil {
		return err
	}
	usernameService, usernameReady, err := buildUsernameService(pool)
	if err != nil {
		return err
	}
	privateProfileService, err := buildPrivateProfileService(pool, usernameService, sessionManager)
	if err != nil {
		return err
	}
	var privateProfileReader server.PrivateProfileReader
	if privateProfileService != nil {
		privateProfileReader = privateProfileService
	}
	registrationService, registrationReady, err := buildRegistrationService(cfg.Environment, pool, redisClient, admission, webauthnService, smsotpService, usernameService)
	if err != nil {
		return err
	}
	var usernameReader server.UsernameReader
	if usernameService != nil {
		usernameReader = usernameService
	}

	// The TOTP MFA service reuses the WebAuthn database pool. When no database
	// is configured (development only) it is skipped and its routes are left
	// unmounted.
	mfaService, err := buildMFAService(pool, logger)
	if err != nil {
		return err
	}
	loginService, passwordLoginEnabled, err := buildLoginService(cfg.Environment, pool, redisClient, usernameService, mfaService)
	if err != nil {
		return err
	}
	protection := accountpolicy.Policy{PasswordLoginEnabled: passwordLoginEnabled, Usernames: usernameService}
	if pool != nil {
		protection.ContactCipher, err = buildProfileCipher()
		if err != nil {
			return err
		}
	}
	if webauthnService != nil {
		webauthnService.SetAccountPolicy(protection)
	}
	if mfaService != nil {
		mfaService.SetAccountPolicy(protection)
		mfaService.SetSessions(sessionManager)
	}
	deletionProofService, err := buildAccountDeletionProofs(cfg.Environment, pool, admission, sessionManager, smsotpService)
	if err != nil {
		return err
	}
	var deletionProofs server.AccountDeletionProofs
	if deletionProofService != nil {
		deletionProofs = deletionProofService
	}
	passwordProofService, err := buildPasswordChangeProofs(cfg.Environment, pool, admission, sessionManager, smsotpService)
	if err != nil {
		return err
	}
	var passwordProofs server.AccountDeletionProofs
	if passwordProofService != nil {
		passwordProofs = passwordChangeCeremony{service: passwordProofService}
	}
	firstProofService, err := buildFirstPasskeyProofs(cfg.Environment, pool, admission, sessionManager, smsotpService)
	if err != nil {
		return err
	}
	var firstProofs server.FirstPasskeyProofs
	if firstProofService != nil {
		firstProofs = firstProofService
	}
	mfaEnrollmentProofService, err := buildMFAEnrollmentProofs(cfg.Environment, pool, admission, sessionManager, smsotpService)
	if err != nil {
		return err
	}
	var mfaEnrollmentProofs server.MFAEnrollmentProofs
	if mfaEnrollmentProofService != nil {
		mfaEnrollmentProofService.SetAccountPolicy(protection)
		mfaEnrollmentProofs = mfaEnrollmentProofService
	}
	if mfaService != nil && mfaEnrollmentProofService != nil {
		mfaService.SetEnrollmentProofs(mfaEnrollmentProofService)
	}
	if webauthnService != nil {
		// Raw sessions and protected identity are required even for Step-up first
		// enrollment, independently of password-login or proof-issuance switches.
		webauthnService.SetFirstPasskeyDependencies(firstProofs, sessionManager, usernameService)
	}
	passwordService, err := buildPasswordManager(pool, sessionManager, webAuthnLimiter, protection, passwordProofService)
	if err != nil {
		return err
	}
	contactService, contactProofService, err := buildContactMaintenance(cfg.Environment, pool, admission, sessionManager, smsotpService, protection)
	if err != nil {
		return err
	}
	var contactProofs server.ContactManagementProofs
	if contactProofService != nil {
		contactProofs = contactProofService
	}
	var contacts server.ContactManager
	if contactService != nil {
		contacts = contactService
	}

	// The recovery-code service reuses the WebAuthn database pool and, when
	// present, the Redis client for its optional rate limits. When no database
	// is configured (development only) it is skipped and its routes are left
	// unmounted.
	recoveryService, recoveryFlow, err := buildRecoveryService(cfg.Environment, pool, redisClient, logger)
	if err != nil {
		return err
	}

	// The step-up service reuses the WebAuthn database pool, the OIDC keystore
	// (grants are signed by the same rotating keys as access tokens), and both
	// factor verifiers built above. When no database is configured (development
	// only) it is skipped, which also leaves every step-up-gated route
	// unmounted — the fail-closed behaviour documented on server.Deps.StepUp.
	stepupService, err := buildStepUpService(
		cfg.Environment, pool, redisClient, keyManager, oidcCfg, webauthnService, mfaService, logger)
	if err != nil {
		return err
	}

	// The audit transport is built before the services that record through it so a
	// single recorder — one bounded buffer, one publishing goroutine, one drop
	// counter — is shared by the HTTP handlers and the privacy service.
	auditRecorder, closeAudit, err := buildAuditRecorder(context.Background(), cfg.Environment, logger)
	if err != nil {
		return err
	}
	var grpcServer *privateGRPC
	defer func() {
		runErr = errors.Join(runErr, drainAuditRecorder(closeAudit, cfg.ShutdownTimeout, logger))
		if grpcServer != nil {
			runErr = errors.Join(runErr, grpcServer.Close())
		}
	}()

	// Capture attribution before ordinary security events cross the async boundary.
	auditRecorder, err = withAuditIndex(auditRecorder, pool, logger)
	if err != nil {
		return err
	}

	adminDeps, err := buildAdminServices(cfg.Admin, cfg.Environment, pool, redisClient)
	if err != nil {
		return err
	}

	// The GDPR privacy service reuses the WebAuthn database pool, the session
	// manager and refresh-token store (both revoked at soft-delete), the two factor
	// verifiers (as the reclaim ceremony's factors), and Redis for rate limiting and
	// passcode replay protection. It additionally requires a notifier that can
	// actually deliver the reclaim token; outside development, when none is
	// configured it returns nil so the deletion routes stay unmounted.
	privacyService, privacyDeletionEnabled, err := buildPrivacyService(
		cfg.Environment, pool, redisClient, sessionManager, refreshTokenStore,
		webauthnService, mfaService, auditRecorder, logger)
	if err != nil {
		return err
	}
	if privacyDeletionEnabled && stepupService == nil {
		return fmt.Errorf("main: enabled deletion requires step-up authentication")
	}

	var grpcReady func(context.Context) error
	if cfg.GRPC.Enabled {
		validator, err := token.NewAccessValidator(token.AccessValidatorConfig{Issuer: oidcCfg.Issuer, Keys: keyManager,
			Clients: clientRegistry, Grants: refreshTokenStore, Sessions: sessionManager, Accounts: tokenAccounts})
		if err != nil {
			return err
		}
		grpcServer, err = buildPrivateGRPC(context.Background(), cfg.GRPC, grpcDependencies{Validator: validator,
			Queries: db.New(pool), DPoP: dpopValidator, Recorder: auditRecorder, Redis: redisClient,
			DatabaseReady: pool.Ping, AllowHTTP: cfg.Environment == "development"}, logger, nil)
		if err != nil {
			return err
		}
		grpcReady = grpcServer.Ready
	}

	intentAuditConfig, err := config.LoadAudit(cfg.Environment)
	if err != nil {
		return err
	}
	if pool != nil {
		startup, cancel := context.WithTimeout(context.Background(), dbConnectTimeout)
		// A public geography reader has no account mutation capability and must
		// remain read-only. Every runtime with relevant writes must admit intent
		// before serving; actual mutation transactions always fail closed too.
		var writer bool
		probeErr := pool.QueryRow(startup, `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE ((n.nspname='public' AND c.relname IN ('users','webauthn_credentials')) OR
        (n.nspname='session_auth' AND c.relname='browser_session'))
 AND (pg_catalog.has_any_column_privilege(current_user,c.oid,'INSERT') OR
      pg_catalog.has_any_column_privilege(current_user,c.oid,'UPDATE') OR
      pg_catalog.has_table_privilege(current_user,c.oid,'DELETE'))
)`).Scan(&writer)
		ready := !writer
		if probeErr == nil && writer {
			ready, probeErr = db.New(pool).SecurityEnqueueReady(startup, intentAuditConfig.Subject)
		}
		cancel()
		if probeErr != nil || !ready {
			return errors.New("main: mandatory security intent routing unavailable")
		}
	}
	srv := newRedisServer(cfg, logger, server.Deps{
		SecurityIntentSubject: intentAuditConfig.Subject,
		Geography:             geographyService,
		GeographyLimiter:      geographyLimiter,
		Registration:          registrationService,
		RegistrationReady:     registrationReady,
		Usernames:             usernameReader,
		UsernameReady:         usernameReady,
		AdminActions:          adminDeps.AdminActions,
		AdminReady:            adminDeps.AdminReady,
		AdminRevoke: func(ctx context.Context, userID string) error {
			return errors.Join(sessionManager.RevokeAllForUser(ctx, userID), refreshTokenStore.RevokeAllForUser(ctx, userID))
		},
		GRPCReady:               grpcReady,
		AdminStore:              adminDeps.AdminStore,
		LedgerProofDB:           pool,
		RBAC:                    adminDeps.RBAC,
		LegalHold:               adminDeps.LegalHold,
		LegalWorkflow:           adminDeps.LegalWorkflow,
		LegalReports:            adminDeps.LegalReports,
		AdminLimiter:            adminDeps.AdminLimiter,
		OIDC:                    oidcCfg,
		Keys:                    keyManager,
		Clients:                 clientRegistry,
		TokenService:            tokenService,
		DPoPValidator:           dpopValidator,
		SessionManager:          sessionManager,
		Login:                   loginService,
		PasswordLoginEnabled:    passwordLoginEnabled,
		AccountDeletionProofs:   deletionProofs,
		PasswordChangeProofs:    passwordProofs,
		FirstPasskeyProofs:      firstProofs,
		MFAEnrollmentProofs:     mfaEnrollmentProofs,
		Passwords:               passwordService,
		Contacts:                contacts,
		ContactManagementProofs: contactProofs,
		Profile:                 profileService,
		PrivateProfile:          privateProfileReader,
		WebAuthn:                webauthnService,
		WebAuthnLimiter:         webAuthnLimiter,
		MFA:                     mfaService,
		Recovery:                recoveryService,
		RecoveryFlow:            recoveryFlow,
		StepUp:                  stepupService,
		Privacy:                 privacyService,
		PrivacyDeletionEnabled:  privacyDeletionEnabled,
		AuditRecorder:           auditRecorder,
	})

	// Listen for OS termination signals to trigger graceful shutdown.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var proofCleanupDone chan struct{}
	if deletionProofService != nil {
		proofCleanupDone = make(chan struct{})
		go func() {
			defer close(proofCleanupDone)
			maintainAccountDeletionProofs(ctx, deletionProofService, logger)
		}()
	}
	var passwordProofCleanupDone chan struct{}
	if passwordProofService != nil {
		passwordProofCleanupDone = make(chan struct{})
		go func() {
			defer close(passwordProofCleanupDone)
			maintainPasswordChangeProofs(ctx, passwordProofService, logger)
		}()
	}
	var firstProofCleanupDone chan struct{}
	if firstProofService != nil {
		firstProofCleanupDone = make(chan struct{})
		go func() {
			defer close(firstProofCleanupDone)
			maintainFirstPasskeyProofs(ctx, firstProofService, logger)
		}()
	}
	var mfaProofCleanupDone chan struct{}
	if mfaEnrollmentProofService != nil {
		mfaProofCleanupDone = make(chan struct{})
		go func() {
			defer close(mfaProofCleanupDone)
			maintainActionProofs(ctx, mfaEnrollmentProofService.CleanupExpiredMFAEnrollment, logger, "MFA enrollment proof cleanup unavailable")
		}()
	}
	var contactCleanupDone chan struct{}
	if contactService != nil {
		contactCleanupDone = make(chan struct{})
		go func() {
			defer close(contactCleanupDone)
			maintainActionProofs(ctx, func(ctx context.Context, batchSize int32) (int64, error) {
				count, err := contactService.CleanupExpired(ctx, batchSize)
				if err != nil || contactProofService == nil {
					return count, err
				}
				proofCount, err := contactProofService.CleanupExpiredContacts(ctx, batchSize)
				return count + proofCount, err
			}, logger, "contact maintenance cleanup unavailable")
		}()
	}

	// Run the server in a goroutine so we can wait on the signal context.
	serverErr := make(chan error, 2)
	go func() {
		serverErr <- srv.Start()
	}()
	if grpcServer != nil {
		go func() { serverErr <- grpcServer.Start() }()
	}

	var serveErr error
	select {
	case err := <-serverErr:
		serveErr = err
	case <-ctx.Done():
	}
	stop()
	if proofCleanupDone != nil {
		<-proofCleanupDone
	}
	if passwordProofCleanupDone != nil {
		<-passwordProofCleanupDone
	}
	if firstProofCleanupDone != nil {
		<-firstProofCleanupDone
	}
	if mfaProofCleanupDone != nil {
		<-mfaProofCleanupDone
	}
	if contactCleanupDone != nil {
		<-contactCleanupDone
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	return errors.Join(serveErr, shutdownServers(shutdownCtx, srv, grpcServer))
}

// Validate mode-dependent settings before constructing adapters or dialing any
// service. A dependency outage must not hide a configuration admission failure.
func validateStartupInputs(cfg config.Config) ([]byte, error) {
	loginCfg, err := config.LoadLogin(cfg.Environment)
	if err != nil {
		return nil, err
	}
	deletionProofCfg, err := config.LoadAccountDeletionProofs(cfg.Environment)
	if err != nil {
		return nil, err
	}
	passwordProofCfg, err := config.LoadPasswordChangeProofs(cfg.Environment)
	if err != nil {
		return nil, err
	}
	firstProofCfg, err := config.LoadFirstPasskeyProofs(cfg.Environment)
	if err != nil {
		return nil, err
	}
	mfaProofCfg, err := config.LoadMFAEnrollmentProofs(cfg.Environment)
	if err != nil {
		return nil, err
	}
	contactCfg, err := config.LoadContactManagement(cfg.Environment)
	if err != nil {
		return nil, err
	}
	if _, err := config.LoadSession(); err != nil {
		return nil, err
	}
	if _, err := config.LoadAudit(cfg.Environment); err != nil {
		return nil, err
	}
	privacyCfg, err := config.LoadPrivacy(cfg.Environment)
	if err != nil {
		return nil, err
	}
	smsCfg, err := config.LoadSMS(cfg.Environment)
	if err != nil {
		return nil, err
	}
	registrationCfg, err := config.LoadRegistration(cfg.Environment)
	if err != nil {
		return nil, err
	}
	usernameCfg, err := config.LoadUsername()
	if err != nil {
		return nil, err
	}
	if registrationCfg.Enabled && !usernameCfg.Enabled {
		return nil, errors.New("main: enabled registration requires USERNAME_ENABLED and an admitted username policy")
	}
	if loginCfg.Enabled && !usernameCfg.Enabled {
		return nil, errors.New("main: enabled username login requires USERNAME_ENABLED")
	}
	if mfaProofCfg.Enabled && (!loginCfg.Enabled || !usernameCfg.Enabled) {
		return nil, errors.New("main: MFA enrollment proofs require usable admitted username password login")
	}
	if contactCfg.ProofsEnabled && (!loginCfg.Enabled || !usernameCfg.Enabled) {
		return nil, errors.New("main: contact management proofs require usable admitted username password login")
	}
	hasDB := strings.TrimSpace(os.Getenv("DATABASE_URL")) != ""
	hasRedis := strings.TrimSpace(os.Getenv("REDIS_URL")) != ""
	usesContactAdmission := registrationCfg.Enabled || len(contactCfg.CodeKey) > 0 || deletionProofCfg.Enabled || passwordProofCfg.Enabled || firstProofCfg.Enabled || mfaProofCfg.Enabled
	needsRedis := cfg.Environment != "development" || cfg.GRPC.Enabled || cfg.Admin.Enabled || privacyCfg.DeletionEnabled || registrationCfg.Enabled || usernameCfg.Enabled || loginCfg.Enabled
	if !hasDB && (needsRedis || smsCfg.Enabled || usesContactAdmission || len(mfaProofCfg.BindingKey) > 0 || len(contactCfg.BindingKey) > 0) {
		return nil, errors.New("main: DATABASE_URL is required")
	}
	if !hasRedis && needsRedis {
		return nil, errors.New("main: REDIS_URL is required")
	}
	if smsCfg.Enabled || registrationCfg.Enabled {
		if _, err := config.LoadCrypto(); err != nil {
			return nil, err
		}
	}
	if registrationCfg.Enabled {
		if _, err := config.LoadRegistrationCleanup(); err != nil {
			return nil, err
		}
	}
	if hasDB {
		if _, err := config.LoadEnvelopeCrypto(); err != nil {
			return nil, err
		}
		if _, err := config.LoadRecovery(); err != nil {
			return nil, err
		}
		if _, err := config.LoadStepUp(cfg.Environment); err != nil {
			return nil, err
		}
	}
	if os.Getenv(config.EnvBlindIndexPepper) != "" {
		if _, err := config.LoadBlindIndexPepper(); err != nil {
			return nil, err
		}
		if _, err := config.LoadBlindIndexPepperVersion(); err != nil {
			return nil, err
		}
	}
	if usesContactAdmission {
		return loadContactAdmissionKey()
	}
	return nil, nil
}

func shutdownServers(ctx context.Context, httpServer *server.Server, grpcServer *privateGRPC) error {
	results := make(chan error, 2)
	go func() {
		err := httpServer.Shutdown(ctx)
		if err != nil {
			err = errors.Join(err, httpServer.Close())
		}
		results <- err
	}()
	count := 1
	if grpcServer != nil {
		count++
		go func() { results <- grpcServer.Shutdown(ctx) }()
	}
	var result error
	for range count {
		result = errors.Join(result, <-results)
	}
	return result
}

// drainAuditRecorder flushes the audit transport during shutdown.
//
// It builds its own deadline rather than reusing the HTTP shutdown context: that one
// may already be spent by a slow in-flight request, and the buffered events must
// still get a full, predictable window to reach the stream. A failure here is
// returned, not swallowed — the undrained remainder is precisely the set of audit
// events this process lost.
func drainAuditRecorder(closeAudit func(context.Context) error, timeout time.Duration, logger *slog.Logger) error {
	drainCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if err := closeAudit(drainCtx); err != nil {
		logger.Error("audit transport did not drain cleanly; some audit events were not published",
			slog.String("marker", audit.AuditTransportFailureMarker),
			slog.String("error", err.Error()))
		return err
	}
	return nil
}

// buildKeyManager assembles the OIDC signing keystore. In production it parses
// the KMS-injected PEM key material for the active/next (and optional previous)
// rotation slots. In development, when no keys are injected, it generates
// ephemeral ES256 keys so the server can boot for local testing — these keys
// are process-local and never persisted.
func buildKeyManager(cfg config.OIDCConfig, environment string, logger *slog.Logger) (*keys.Manager, error) {
	if !cfg.HasKeys() {
		if environment != "development" {
			// LoadOIDC already enforces this, but guard defensively so a
			// production process can never come up with ephemeral keys.
			return nil, fmt.Errorf("main: signing keys are required in %q environment", environment)
		}
		logger.Warn("no OIDC signing keys configured; generating ephemeral development keys (do not use in production)")
		active, err := keys.NewEphemeralES256()
		if err != nil {
			return nil, err
		}
		next, err := keys.NewEphemeralES256()
		if err != nil {
			return nil, err
		}
		return keys.NewManager(active, next, nil)
	}

	active, err := keys.ParsePrivateKeyPEM(cfg.ActiveKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("main: parse active signing key: %w", err)
	}
	next, err := keys.ParsePrivateKeyPEM(cfg.NextKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("main: parse next signing key: %w", err)
	}

	var previous *keys.SigningKey
	if len(cfg.PreviousKeyPEM) > 0 {
		previous, err = keys.ParsePrivateKeyPEM(cfg.PreviousKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("main: parse previous signing key: %w", err)
		}
	}

	return keys.NewManager(active, next, previous)
}

// buildTokenService assembles shared code/grant authority and the RFC 7523 private_key_jwt client
// authenticator for the client_credentials grant. The authenticator's expected
// audience is the fully-qualified token endpoint URL so an assertion minted for
// a different endpoint is rejected (audience-confusion defence).
//
// The refresh-token store is returned alongside the service because the GDPR
// deletion flow must revoke every refresh-token family for a subject
// (docs/architecture.md "The 30-Day Recovery Window"). Constructing it here and
// handing out the same instance is what keeps that revocation effective; building a
// second store for the privacy service would revoke tokens nobody holds.
func buildTokenService(
	environment string,
	oidcCfg config.OIDCConfig,
	keyManager *keys.Manager,
	clientRegistry *clients.StaticRegistry,
	logger *slog.Logger,
	accounts session.AccountState,
	sessions *session.Manager,
	redisClient *redis.Client,
	revokeUser func(context.Context, string) error,
) (*token.Service, token.RefreshTokenStore, error) {
	if err := config.ValidateEnvironment(environment); err != nil {
		return nil, nil, err
	}
	var replay clientauth.JTIReplayGuard = clientauth.NewMemoryJTIGuard()
	if redisClient != nil {
		shared, err := clientauth.NewRedisJTIGuard(redisClient)
		if err != nil {
			return nil, nil, err
		}
		replay = shared
	} else if environment != "development" {
		return nil, nil, errors.New("main: shared Redis token authority is required outside development")
	}
	tokenEndpoint := oidcCfg.Issuer + "/oauth2/token"
	authenticator, err := clientauth.New(clientRegistry, tokenEndpoint, replay)
	if err != nil {
		return nil, nil, fmt.Errorf("main: build client authenticator: %w", err)
	}

	var codes token.AuthorizationCodeStore = token.NewMemoryCodeStore()
	var refreshTokens token.RefreshTokenStore = token.NewMemoryRefreshTokenStore()
	if redisClient != nil {
		codes, err = token.NewRedisCodeStore(redisClient)
		if err != nil {
			return nil, nil, err
		}
		refreshTokens, err = token.NewRedisRefreshTokenStore(redisClient)
		if err != nil {
			return nil, nil, err
		}
	}
	svc, err := token.NewService(
		token.Config{Issuer: oidcCfg.Issuer, AccountState: accounts, Sessions: sessions, RevokeUser: revokeUser},
		keyManager,
		clientRegistry,
		codes,
		refreshTokens,
		authenticator,
		nil,
		logger,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("main: build token service: %w", err)
	}
	return svc, refreshTokens, nil
}

// buildDPoPValidator shares replay and nonce authority across HTTP and gRPC.
// Memory stores are used only for development without Redis and without gRPC.
func buildDPoPValidator(environment string, redisClient *redis.Client) (*dpop.Validator, error) {
	if err := config.ValidateEnvironment(environment); err != nil {
		return nil, err
	}
	if redisClient == nil && environment != "development" {
		return nil, errors.New("main: shared Redis DPoP authority is required outside development")
	}
	var replay dpop.ReplayGuard = dpop.NewMemoryReplayGuard()
	var nonces dpop.NonceStore = dpop.NewMemoryNonceStore()
	var err error
	if redisClient != nil {
		replay, err = dpop.NewRedisReplayGuard(redisClient)
		if err != nil {
			return nil, err
		}
		nonces, err = dpop.NewRedisNonceStore(redisClient)
		if err != nil {
			return nil, err
		}
	}
	validator, err := dpop.NewValidator(replay, nonces)
	if err != nil {
		return nil, fmt.Errorf("main: build DPoP validator: %w", err)
	}
	return validator, nil
}

// buildSessionManager assembles the stateful browser-session lifecycle: the
// hardened __Host- cookie codec, shared Redis authority when configured, and the
// Manager that owns the absolute/idle lifetime policy. Configuration (cookie
// name/Secure and the two TTLs) is loaded from the environment; the
// __Host-/Secure invariant is enforced inside NewCookieCodec so a misconfigured
// dev override fails fast at startup.
func buildSessionManager(environment string, accounts session.AccountState, redisClient *redis.Client) (*session.Manager, error) {
	if err := config.ValidateEnvironment(environment); err != nil {
		return nil, err
	}
	if redisClient == nil && environment != "development" {
		return nil, errors.New("main: shared Redis session authority is required outside development")
	}
	sc, err := config.LoadSession()
	if err != nil {
		return nil, err
	}

	codec, err := session.NewCookieCodec(session.CookieConfig{
		Name:   sc.CookieName,
		Secure: sc.CookieSecure,
		TTL:    sc.AbsoluteTTL,
	})
	if err != nil {
		return nil, fmt.Errorf("main: build session cookie codec: %w", err)
	}

	var store session.Store = session.NewMemoryStore()
	if redisClient != nil {
		store, err = session.NewRedisStore(redisClient)
		if err != nil {
			return nil, err
		}
	}
	manager, err := session.NewManager(store, codec, session.ManagerConfig{
		AccountState: accounts,
		AbsoluteTTL:  sc.AbsoluteTTL,
		IdleTTL:      sc.IdleTTL,
	})
	if err != nil {
		return nil, fmt.Errorf("main: build session manager: %w", err)
	}
	return manager, nil
}

// dbConnectTimeout bounds the startup connectivity probe against PostgreSQL so
// an unreachable database fails the boot quickly instead of hanging the process.
const dbConnectTimeout = 10 * time.Second

// buildWebAuthnService assembles the passkey ceremony service: the Relying Party
// identity from the environment, the sqlc-generated queries as the user and
// credential stores, and shared Redis ceremony state. Memory state is limited
// to isolated development without Redis; a Redis fault never falls back to it.
//
// Unlike the other subsystems this one needs durable storage: credentials and
// the anonymised user handle live in PostgreSQL. When DATABASE_URL is unset the
// service is skipped entirely (returning a nil service, which leaves the passkey
// routes unmounted) so the rest of the API still boots for local work on
// unrelated endpoints — the same philosophy as the ephemeral development signing
// keys. Outside development a database is mandatory, so a missing DATABASE_URL
// is a startup error there.
//
// It returns the pool alongside the service so the caller owns its lifetime and
// can close it on shutdown.
func buildWebAuthnService(environment string, wc config.WebAuthnConfig, redisClient *redis.Client, logger *slog.Logger) (*webauthn.Service, *pgxpool.Pool, error) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		if environment != "development" {
			return nil, nil, fmt.Errorf("main: DATABASE_URL is required in %q environment", environment)
		}
		logger.Warn("no DATABASE_URL configured; WebAuthn passkey routes are disabled")
		return nil, nil, nil
	}

	var challenges webauthn.ChallengeStore = webauthn.NewMemoryChallengeStore()
	if redisClient != nil {
		shared, err := webauthn.NewRedisChallengeStore(redisClient)
		if err != nil {
			return nil, nil, err
		}
		challenges = shared
	} else if environment != "development" {
		return nil, nil, errors.New("main: shared Redis WebAuthn challenges are required outside development")
	}

	ctx, cancel := context.WithTimeout(context.Background(), dbConnectTimeout)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, nil, fmt.Errorf("main: open database pool: %w", err)
	}
	// Probe once at startup: a misconfigured DSN should fail the boot rather
	// than surface as a 500 on the first passkey ceremony.
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, nil, fmt.Errorf("main: ping database: %w", err)
	}

	cipher, err := buildProfileCipher()
	if err != nil {
		pool.Close()
		return nil, nil, err
	}
	queries := db.New(pool)
	svc, err := webauthn.New(webauthn.Config{
		AccountState:     session.NewDBAccountState(pool),
		RPID:             wc.RPID,
		RPDisplayName:    wc.RPDisplayName,
		RPOrigins:        wc.RPOrigins,
		ChallengeTTL:     wc.ChallengeTTL,
		UserVerification: wc.UserVerification,
		ResidentKey:      wc.ResidentKey,
		MockChallengeKey: wc.MockChallengeKey,
		NamedLoginFloor:  wc.NamedLoginFloor,
	}, queries, queries, challenges, webauthn.WithTransacter(pool), webauthn.WithPrimaryEmailBinding(contactproof.BindPrimaryEmail(cipher)))

	if err != nil {
		pool.Close()
		return nil, nil, fmt.Errorf("main: build webauthn service: %w", err)
	}

	logger.Info("webauthn relying party configured",
		slog.String("rp_id", wc.RPID),
		slog.Int("origins", len(wc.RPOrigins)),
		slog.String("user_verification", wc.UserVerification),
		slog.String("resident_key", wc.ResidentKey),
	)

	return svc, pool, nil
}

// redisConnectTimeout bounds the startup connectivity probe against Redis so an
// unreachable cache fails the boot quickly instead of hanging the process.
const redisConnectTimeout = 5 * time.Second

// buildRedisClient opens and probes the shared Redis connection for legacy
// session and ceremony state and other independent features. Development may
// omit REDIS_URL when its enabled features do not require Redis.
func buildRedisClient(environment string, logger *slog.Logger) (*redis.Client, error) {
	url := os.Getenv("REDIS_URL")
	if url == "" {
		if environment != "development" {
			return nil, fmt.Errorf("main: REDIS_URL is required in %q environment", environment)
		}
		logger.Warn("no REDIS_URL configured; SMS OTP phone routes are disabled")
		return nil, nil
	}

	opts, err := redis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("main: parse REDIS_URL: %w", err)
	}
	// These stores consume single-use credentials. Do not transparently replay
	// an operation after an ambiguous response, or ignore a caller's deadline.
	opts.ContextTimeoutEnabled = true
	opts.MaxRetries = -1
	opts.DialTimeout = 2 * time.Second
	opts.ReadTimeout = time.Second
	opts.WriteTimeout = time.Second
	opts.PoolTimeout = time.Second
	client := redis.NewClient(opts)

	ctx, cancel := context.WithTimeout(context.Background(), redisConnectTimeout)
	defer cancel()
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("main: ping redis: %w", err)
	}
	return client, nil
}

// Disabled delivery retains fenced phone removal without gateway or OTP secrets.
// Enabling delivery requires real SMS.ir, encryption and shared OTP/rate authority.
func buildSMSOTPService(environment string, pool *pgxpool.Pool, admission *contactadmission.Store, logger *slog.Logger) (*smsotp.Service, error) {
	smsCfg, err := config.LoadSMS(environment)
	if err != nil {
		return nil, err
	}
	if pool == nil {
		if smsCfg.Enabled {
			return nil, errors.New("main: enabled SMS requires DATABASE_URL")
		}
		return nil, nil
	}
	// Contact evidence must be readable even when SMS delivery is disabled.
	envelopeCfg, err := config.LoadEnvelopeCrypto()
	if err != nil {
		return nil, err
	}
	provider, err := kms.NewMockProvider(envelopeCfg.MasterKEK, envelopeCfg.MasterKEKVersion)
	if err != nil {
		return nil, fmt.Errorf("main: build KMS provider: %w", err)
	}
	encryptor, err := envelope.New(provider)
	if err != nil {
		return nil, fmt.Errorf("main: build envelope encryptor: %w", err)
	}
	users, err := smsotp.NewUserStore(pool, encryptor)
	if err != nil {
		return nil, err
	}
	if !smsCfg.Enabled {
		return smsotp.NewDisabled(users)
	}
	registrationCfg, err := config.LoadRegistration(environment)
	if err != nil {
		return nil, err
	}
	if registrationCfg.Enabled && admission == nil {
		return nil, errors.New("main: signup SMS requires durable contact admission")
	}

	cryptoCfg, err := config.LoadCrypto()
	if err != nil {
		return nil, err
	}

	indexer, err := blindindex.New(cryptoCfg.BlindIndexPepper, cryptoCfg.BlindIndexPepperVersion)
	if err != nil {
		return nil, fmt.Errorf("main: build blind indexer: %w", err)
	}

	sender, err := smsir.New(smsir.Config{
		APIKey: smsCfg.GatewayAPIKey, TemplateID: smsCfg.TemplateID, CodeParameter: smsCfg.CodeParameter,
	})
	if err != nil {
		return nil, err
	}
	deletionCfg, err := config.LoadAccountDeletionProofs(environment)
	if err != nil {
		return nil, err
	}
	var deletionSender smsotp.Sender
	if deletionCfg.SMSEnabled {
		deletionSender, err = smsir.New(smsir.Config{APIKey: smsCfg.GatewayAPIKey,
			TemplateID: deletionCfg.DeletionTemplateID, CodeParameter: smsCfg.CodeParameter})
		if err != nil {
			return nil, err
		}
	}
	passwordChangeSender, err := buildPasswordChangeSMSSender(environment)
	if err != nil {
		return nil, err
	}
	firstPasskeySender, err := buildFirstPasskeySMSSender(environment)
	if err != nil {
		return nil, err
	}
	mfaEnrollmentSender, err := buildMFAEnrollmentSMSSender(environment)
	if err != nil {
		return nil, err
	}
	contactChangeSender, contactRemovalSender, err := buildContactSMSSenders(environment)
	if err != nil {
		return nil, err
	}

	svc, err := smsotp.NewContactDelivery(smsotp.Config{
		CodeTTL:              smsCfg.CodeTTL,
		MaxAttempts:          smsCfg.MaxAttempts,
		LockoutTTL:           smsCfg.LockoutTTL,
		PerPhonePerMinute:    smsCfg.PerPhonePerMinute,
		PerPhonePerHour:      smsCfg.PerPhonePerHour,
		PerSubnetPerHour:     smsCfg.PerSubnetPerHour,
		HashPepper:           smsCfg.HashPepper,
		SignupEnabled:        registrationCfg.Enabled,
		SignupStore:          admission,
		GlobalPerDay:         smsCfg.GlobalPerDay,
		MaxPendingSignup:     smsCfg.MaxPendingSignup,
		DeletionSender:       deletionSender,
		PasswordChangeSender: passwordChangeSender,
		FirstPasskeySender:   firstPasskeySender,
		MFAEnrollmentSender:  mfaEnrollmentSender,
		ContactChangeSender:  contactChangeSender,
		ContactRemovalSender: contactRemovalSender,
	}, users, encryptor, indexer, sender)
	if err != nil {
		return nil, fmt.Errorf("main: build SMS OTP service: %w", err)
	}

	logger.Info("sms otp service configured",
		slog.Int("per_phone_per_minute", smsCfg.PerPhonePerMinute),
		slog.Int("per_phone_per_hour", smsCfg.PerPhonePerHour),
		slog.Int("per_subnet_per_hour", smsCfg.PerSubnetPerHour),
		slog.Int("max_attempts", smsCfg.MaxAttempts),
	)
	return svc, nil
}

// buildMFAService assembles the TOTP MFA service (Task 4.4). It reuses the
// WebAuthn database pool for the user store and the crypto module for
// envelope-encrypting the stored TOTP secret.
//
// When no database is configured — development only, since buildWebAuthnService
// already makes it mandatory elsewhere — the service is skipped (nil return)
// and its routes are left unmounted, matching the WebAuthn precedent.
func buildMFAService(pool *pgxpool.Pool, logger *slog.Logger) (*mfa.Service, error) {
	if pool == nil {
		logger.Warn("MFA service disabled (requires DATABASE_URL)")
		return nil, nil
	}

	cryptoCfg, err := config.LoadEnvelopeCrypto()
	if err != nil {
		return nil, err
	}

	provider, err := kms.NewMockProvider(cryptoCfg.MasterKEK, cryptoCfg.MasterKEKVersion)
	if err != nil {
		return nil, fmt.Errorf("main: build KMS provider: %w", err)
	}
	encryptor, err := envelope.New(provider)
	if err != nil {
		return nil, fmt.Errorf("main: build envelope encryptor: %w", err)
	}

	svc, err := mfa.New(mfa.Config{}, db.New(pool), encryptor, mfa.WithTransacter(pool))
	if err != nil {
		return nil, fmt.Errorf("main: build MFA service: %w", err)
	}

	logger.Info("totp mfa service configured")
	return svc, nil
}

// buildRecoveryService assembles the recovery (backup) code service (Task 4.6).
// It reuses the WebAuthn database pool for the code store and, when Redis is
// configured, the shared sliding-window limiter to throttle generate/verify by
// account and subnet. The optional hash pepper is injected from the
// environment/KMS; when unset the service falls back to plain SHA-256.
//
// When no database is configured — development only, since buildWebAuthnService
// already makes it mandatory elsewhere — the service is skipped (nil return)
// and its routes are left unmounted, matching the WebAuthn precedent.
func buildRecoveryService(environment string, pool *pgxpool.Pool, redisClient *redis.Client, logger *slog.Logger) (*recovery.Service, *recovery.FlowService, error) {
	if pool == nil {
		logger.Warn("recovery-code service disabled (requires DATABASE_URL)")
		return nil, nil, nil
	}

	rc, err := config.LoadRecovery()
	if err != nil {
		return nil, nil, err
	}

	opts := []recovery.Option{recovery.WithTransacter(pool)}

	// The recovery limiter is best-effort hardening: when Redis is present it
	// throttles brute force against the verify endpoint and abuse of generate,
	// but its absence (development) must not disable the codes themselves.
	if redisClient != nil {
		limiter, err := ratelimit.NewRedisLimiter(redisClient)
		if err != nil {
			return nil, nil, fmt.Errorf("main: build rate limiter: %w", err)
		}
		opts = append(opts, recovery.WithRateLimiter(limiter))
	}

	svc, err := recovery.New(recovery.Config{
		Count:             rc.Count,
		EntropyBits:       rc.EntropyBits,
		LowThreshold:      rc.LowThreshold,
		HashPepper:        rc.HashPepper,
		PerAccountPerHour: rc.PerAccountPerHour,
		PerSubnetPerHour:  rc.PerSubnetPerHour,
	}, db.New(pool), opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("main: build recovery service: %w", err)
	}

	var transactionStore recovery.TransactionStore
	if redisClient != nil {
		transactionStore, err = recovery.NewRedisTransactionStore(redisClient)
		if err != nil {
			return nil, nil, fmt.Errorf("main: build recovery transaction store: %w", err)
		}
	} else {
		transactionStore = recovery.NewMemoryTransactionStore()
		logger.Warn("recovery transactions use development-only in-memory storage")
	}
	webAuthnCfg, err := config.LoadWebAuthn(environment)
	if err != nil {
		return nil, nil, err
	}
	cipher, err := buildProfileCipher()
	if err != nil {
		return nil, nil, err
	}
	flow, err := recovery.NewFlowService(svc, db.New(pool), transactionStore, webAuthnCfg.NamedLoginFloor, contactproof.BindRecoveryEmail(cipher))
	if err != nil {
		return nil, nil, fmt.Errorf("main: build recovery flow: %w", err)
	}

	logger.Info("recovery code service configured",
		slog.Int("count", rc.Count),
		slog.Int("entropy_bits", rc.EntropyBits),
		slog.Int("low_threshold", rc.LowThreshold),
		slog.Bool("rate_limited", redisClient != nil),
		slog.Bool("peppered", len(rc.HashPepper) > 0),
	)
	return svc, flow, nil
}

// buildStepUpService assembles the Step-up Authentication service (Task 4.7). It
// reuses the WebAuthn database pool for the user lookup, the OIDC keystore to
// sign and verify grants (so they follow the same active/next/previous rotation
// as access and ID tokens), and the WebAuthn and TOTP services as the two factor
// verifiers.
//
// When no database is configured — development only, since buildWebAuthnService
// already makes it mandatory elsewhere — the service is skipped (nil return).
// That leaves not only the step-up routes unmounted but every step-up-gated route
// as well: an endpoint documented as requiring X-Step-Up-Auth must never become
// reachable without it, so an absent service fails closed. See server.Deps.StepUp.
//
// Production replay claims are stored cluster-wide in Redis as HMAC-derived
// opaque keys. The in-memory guard is retained only for explicit development
// when no replay HMAC key or Redis connection is configured.
//
// Unlike the recovery-code limiter, throttling here is not merely best-effort
// hardening: the per-minute account window is what keeps a 6-digit TOTP passcode
// out of brute-force reach. Redis is already mandatory outside development (see
// buildRedisClient), so the limiter is always present in production.
func buildStepUpService(
	environment string,
	pool *pgxpool.Pool,
	redisClient *redis.Client,
	keyManager *keys.Manager,
	oidcCfg config.OIDCConfig,
	webauthnSvc *webauthn.Service,
	mfaSvc *mfa.Service,
	logger *slog.Logger,
) (*stepup.Service, error) {
	if pool == nil {
		logger.Warn("step-up service disabled (requires DATABASE_URL); step-up gated routes will not be mounted")
		return nil, nil
	}

	sc, err := config.LoadStepUp(environment)
	if err != nil {
		return nil, err
	}

	// Only pass a verifier that actually exists; stepup.New requires at least
	// one, so a process with neither fails at startup rather than mounting gated
	// routes no caller could ever satisfy.
	var passkeys stepup.PasskeyVerifier
	if webauthnSvc != nil {
		passkeys = webauthnSvc
	}
	var totp stepup.TOTPVerifier
	if mfaSvc != nil {
		totp = mfaSvc
	}

	opts := []stepup.Option{}
	var replayGuard stepup.ReplayGuard
	distributedReplay := redisClient != nil && len(sc.ReplayHMACKey) > 0
	if redisClient != nil {
		limiter, err := ratelimit.NewRedisLimiter(redisClient)
		if err != nil {
			return nil, fmt.Errorf("main: build rate limiter: %w", err)
		}
		opts = append(opts, stepup.WithRateLimiter(limiter))
	}
	if distributedReplay {
		var err error
		replayGuard, err = stepup.NewRedisReplayGuard(redisClient, sc.ReplayHMACKey)
		if err != nil {
			return nil, fmt.Errorf("main: build distributed replay guard: %w", err)
		}
	} else {
		if redisClient == nil {
			logger.Warn("step-up verification is not rate limited (requires REDIS_URL)")
		}
		replayGuard = stepup.NewMemoryReplayGuard()
		logger.Warn("step-up replay protection uses development-only in-memory storage")
	}

	svc, err := stepup.New(stepup.Config{
		AccountState:        session.NewDBAccountState(pool),
		Issuer:              oidcCfg.Issuer,
		TokenTTL:            sc.TokenTTL,
		PerAccountPerMinute: sc.PerAccountPerMinute,
		PerAccountPerHour:   sc.PerAccountPerHour,
		PerSubnetPerHour:    sc.PerSubnetPerHour,
	}, keyManager, db.New(pool), passkeys, totp, replayGuard, opts...)
	if err != nil {
		return nil, fmt.Errorf("main: build step-up service: %w", err)
	}

	logger.Info("step-up service configured",
		slog.Duration("token_ttl", sc.TokenTTL),
		slog.String("acr", stepup.ACRStepUp),
		slog.Bool("webauthn_factor", passkeys != nil),
		slog.Bool("totp_factor", totp != nil),
		slog.Bool("rate_limited", redisClient != nil),
		slog.Bool("distributed_replay", distributedReplay),
	)
	return svc, nil
}

// buildPrivacyService keeps anonymous recovery independent of the new-request
// switch and SMTP availability. The API persists encrypted intents; only the
// separately provisioned notifier worker needs SMTP credentials.
func buildPrivacyService(
	environment string,
	pool *pgxpool.Pool,
	redisClient *redis.Client,
	sessionManager *session.Manager,
	refreshTokens token.RefreshTokenStore,
	webauthnSvc *webauthn.Service,
	mfaSvc *mfa.Service,
	auditRecorder audit.Recorder,
	logger *slog.Logger,
) (*privacy.Service, bool, error) {
	pc, err := config.LoadPrivacy(environment)
	if err != nil {
		return nil, false, err
	}
	if pc.DeletionEnabled && (pool == nil || redisClient == nil || sessionManager == nil ||
		refreshTokens == nil || webauthnSvc == nil) {
		return nil, false, fmt.Errorf("main: enabled deletion requires database, Redis, sessions, token revocation and WebAuthn")
	}
	if pool == nil {
		logger.Warn("privacy service disabled (requires DATABASE_URL)")
		return nil, false, nil
	}
	if environment != "development" && environment != "test" && redisClient == nil {
		return nil, false, fmt.Errorf("main: privacy recovery requires shared Redis protection")
	}

	opts := []privacy.Option{
		privacy.WithTransacter(pool),
		privacy.WithLogger(logger),
	}
	if sessionManager != nil {
		opts = append(opts, privacy.WithSessionRevoker(sessionManager))
	}
	if refreshTokens != nil {
		opts = append(opts, privacy.WithTokenRevoker(refreshTokens))
	}
	if webauthnSvc != nil {
		opts = append(opts, privacy.WithPasskeyReclaimer(webauthnSvc))
	}
	if mfaSvc != nil {
		opts = append(opts, privacy.WithTOTPReclaimer(mfaSvc))
	}

	if redisClient != nil {
		limiter, err := ratelimit.NewRedisLimiter(redisClient)
		if err != nil {
			return nil, false, fmt.Errorf("main: build rate limiter: %w", err)
		}
		opts = append(opts, privacy.WithRateLimiter(limiter))
	}

	// The reclaim passcode reuses the step-up replay guard so a code cannot be
	// replayed across its ±1-step acceptance window. Distributed claims need both
	// Redis and the shared HMAC key; without them the in-memory guard is
	// process-local, which is only acceptable in development.
	sc, err := config.LoadStepUp(environment)
	if err != nil {
		return nil, false, err
	}
	if redisClient != nil && len(sc.ReplayHMACKey) > 0 {
		guard, err := stepup.NewRedisReplayGuard(redisClient, sc.ReplayHMACKey)
		if err != nil {
			return nil, false, fmt.Errorf("main: build privacy replay guard: %w", err)
		}
		opts = append(opts, privacy.WithReplayGuard(guard))
	} else {
		if pc.DeletionEnabled || environment != "development" && environment != "test" {
			return nil, false, fmt.Errorf("main: privacy requires a shared Redis replay guard")
		}
		opts = append(opts, privacy.WithReplayGuard(stepup.NewMemoryReplayGuard()))
		logger.Warn("privacy reclaim replay protection uses development-only in-memory storage")
	}

	var cipher privacy.Cipher
	if pc.DeletionEnabled || os.Getenv(config.EnvMasterKEK) != "" {
		cryptoCfg, err := config.LoadEnvelopeCrypto()
		if err != nil {
			return nil, false, err
		}
		provider, err := kms.NewMockProvider(cryptoCfg.MasterKEK, cryptoCfg.MasterKEKVersion)
		if err != nil {
			return nil, false, fmt.Errorf("main: build KMS provider: %w", err)
		}
		cipher, err = envelope.New(provider)
		if err != nil {
			return nil, false, fmt.Errorf("main: build envelope encryptor: %w", err)
		}
	}

	svc, err := privacy.New(privacy.Config{
		GracePeriod:              pc.GracePeriod,
		ReclaimMaxAttempts:       pc.ReclaimMaxAttempts,
		ReclaimPerAccountPerHour: pc.ReclaimPerAccountPerHour,
		ReclaimPerSubnetPerHour:  pc.ReclaimPerSubnetPerHour,
		DeletePerAccountPerDay:   pc.DeletePerAccountPerDay,
	}, db.New(pool), cipher, auditRecorder, opts...)
	if err != nil {
		return nil, false, fmt.Errorf("main: build privacy service: %w", err)
	}

	logger.Info("privacy configured",
		slog.Duration("grace_period", pc.GracePeriod),
		slog.Bool("deletion_enabled", pc.DeletionEnabled),
		slog.Int("reclaim_max_attempts", pc.ReclaimMaxAttempts),
		slog.Bool("webauthn_factor", webauthnSvc != nil),
		slog.Bool("totp_factor", mfaSvc != nil),
		slog.Bool("rate_limited", redisClient != nil),
	)
	return svc, pc.DeletionEnabled, nil
}

func withAuditIndex(recorder audit.Recorder, pool *pgxpool.Pool, logger *slog.Logger) (audit.Recorder, error) {
	if pool == nil || os.Getenv(config.EnvBlindIndexPepper) == "" {
		return recorder, nil
	}
	indexer, err := buildAuditIndexer()
	if err != nil {
		return nil, err
	}
	return audit.NewIndexingRecorder(recorder, db.New(pool), indexer, logger)
}

func buildAuditIndexer() (*blindindex.Indexer, error) {
	pepper, err := config.LoadBlindIndexPepper()
	if err != nil {
		return nil, err
	}
	version, err := config.LoadBlindIndexPepperVersion()
	if err != nil {
		return nil, err
	}
	return blindindex.New(pepper, version)
}

// buildAuditRecorder assembles the audit transport shared by the HTTP handlers and
// the privacy service (Task 5.2).
//
// It never declares JetStream topology. internal/natsjs documents why:
// CreateOrUpdateStream is authoritative, so an API replica rolled out with a stale
// value would silently rewrite the stream's limits underneath the signing worker.
// The signer owns the definition; every API instance is only a publisher. The
// visible consequence is that publishing before the signer has ever run finds no
// stream and takes the publisher's log-fallback path, which is loud and recoverable
// rather than silent.
//
// Without NATS_URL it degrades to the Task 5.1 LogRecorder. LoadAudit already
// refuses that outside development, so this fallback cannot reach production: there,
// a missing audit transport is a startup failure, not a downgrade to unchained logs.
//
// The returned closer is safe to call even when nothing was started.
func buildAuditRecorder(
	ctx context.Context,
	environment string,
	logger *slog.Logger,
) (audit.Recorder, func(context.Context) error, error) {
	ac, err := config.LoadAudit(environment)
	if err != nil {
		return nil, func(context.Context) error { return nil }, err
	}

	if !ac.HasNATS() {
		logger.Warn("audit pipeline disabled (requires NATS_URL); events are logged unchained and are not written to either ledger",
			slog.String("environment", environment))
		return audit.NewLogRecorder(logger), func(context.Context) error { return nil }, nil
	}

	nc, js, err := natsjs.Connect(ctx, ac.NATSURL, "identity-api", logger)
	if err != nil {
		return nil, func(context.Context) error { return nil }, err
	}

	// The durable fallback sink, when configured. Opening it here rather than
	// lazily is deliberate: a fallback only exercised during an outage must fail
	// at boot if it is misconfigured, not at the moment it is first needed.
	var spool *audit.Spool
	var options []audit.RecorderOption
	if ac.SpoolPath != "" {
		spool, err = audit.OpenSpool(ac.SpoolPath, int64(ac.SpoolLimitBytes))
		if err != nil {
			nc.Close()
			return nil, func(context.Context) error { return nil }, fmt.Errorf("main: open audit spool: %w", err)
		}
		options = append(options, audit.WithSpool(spool))
	}

	recorder, err := audit.NewJetStreamRecorder(js, ac.Subject, ac.PublishBuffer, logger, options...)
	if err != nil {
		nc.Close()
		if spool != nil {
			_ = spool.Close()
		}
		return nil, func(context.Context) error { return nil }, fmt.Errorf("main: build audit recorder: %w", err)
	}

	logger.Info("audit pipeline configured",
		slog.String("subject", ac.Subject),
		slog.Int("publish_buffer", ac.PublishBuffer),
		slog.String("spool_path", ac.SpoolPath),
	)
	if ac.SpoolPath == "" {
		logger.Warn("audit spool not configured; an unpublishable event survives only as a log line",
			slog.String("environment", environment))
	}

	closer := func(shutdownCtx context.Context) error {
		// Order matters: drain the recorder's buffer and wait for its acks before the
		// connection goes away, or the tail of the buffer is published into a closed
		// connection and lands in the fallback log instead of the ledger.
		closeErr := recorder.Close(shutdownCtx)

		// Drain rather than Close: it flushes what the client still holds and waits
		// for the server to process it. A drain failure is reported but does not mask
		// the recorder's own error, which is the one that says whether audit events
		// were lost.
		if drainErr := nc.Drain(); drainErr != nil {
			if closeErr != nil {
				return closeErr
			}
			return fmt.Errorf("main: drain NATS connection: %w", drainErr)
		}
		// The spool closes last: the recorder's drain above is exactly when the
		// tail of the buffer may fail to publish and need spooling.
		if spool != nil {
			if spoolErr := spool.Close(); spoolErr != nil && closeErr == nil {
				return spoolErr
			}
		}
		return closeErr
	}
	return recorder, closer, nil
}
