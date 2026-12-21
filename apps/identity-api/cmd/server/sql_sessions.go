package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/legalpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privileged"
	"github.com/hatefsystems/identity/apps/identity-api/internal/server"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/webauthn"
)

func runSQLSessions(cfg config.Config, wc config.WebAuthnConfig, logger *slog.Logger) (runErr error) {
	if cfg.GRPC.Enabled {
		return errors.New("main: SQL mode requires a compatible admitted gRPC authority")
	}
	privilegedMode := os.Getenv("T17A_DISPOSABLE_PRIVILEGED_LOGIN")
	if privilegedMode != "" && (privilegedMode != "true" || cfg.Environment != "test") {
		return errors.New("main: privileged hardware login requires a disposable test installation")
	}
	if cfg.Admin.Enabled && privilegedMode != "true" {
		return errors.New("main: SQL admin mode requires the disposable CP03 account operations configuration")
	}
	// Named passkeys use the username namespace even when passwords are disabled.
	if os.Getenv(config.EnvUsernameEnabled) != "true" {
		return errors.New("main: SQL sign-in requires USERNAME_ENABLED=true")
	}
	if len(wc.RPOrigins) != 1 || wc.RPOrigins[0] != cfg.PortalOrigin || wc.ChallengeTTL != 5*time.Minute || wc.ResidentKey != "required" {
		return errors.New("main: unsupported SQL session RP policy")
	}
	keys := [][]byte{}
	for i, name := range []string{"SESSION_AUTHORITY_SCOPE_KEY", "SESSION_AUTHORITY_PREVIOUS_SCOPE_KEY"} {
		raw := os.Getenv(name)
		if i == 1 && raw == "" {
			continue
		}
		key, err := base64.RawURLEncoding.Strict().DecodeString(raw)
		if err != nil || len(key) != 32 || bytes.Equal(key, make([]byte, 32)) || (i == 1 && bytes.Equal(key, keys[0])) {
			return errors.New("main: invalid SQL admission key")
		}
		keys = append(keys, key)
		defer clear(key)
	}
	loginSwitch := os.Getenv("LOGIN_ENABLED")
	if loginSwitch != "" && loginSwitch != "true" && loginSwitch != "false" {
		return errors.New("main: invalid SQL password login switch")
	}
	passwordEnabled := loginSwitch == "true"
	// MFA remains dormant unless independently provisioned shared replay keys
	// are supplied. Provision only on disposable systems until acceptance closes.
	codeKeys := []session.CodeKey{}
	fingerprintKeys := append([][]byte{}, keys...)
	if privilegedMode == "true" {
		fingerprintKeys = append(fingerprintKeys, []byte("CP03 disposable privileged login"))
	}
	for _, prefix := range []string{"SESSION_AUTHORITY_CODE", "SESSION_AUTHORITY_PREVIOUS_CODE"} {
		raw, version := os.Getenv(prefix+"_KEY"), os.Getenv(prefix+"_VERSION")
		if raw == "" && version == "" {
			continue
		}
		k, err := base64.RawURLEncoding.Strict().DecodeString(raw)
		v, ve := strconv.ParseInt(version, 10, 64)
		if err != nil || ve != nil || v < 1 || len(k) != 32 || bytes.Equal(k, make([]byte, 32)) || (len(codeKeys) > 0 && (codeKeys[0].Version == v || bytes.Equal(codeKeys[0].Key, k))) {
			return errors.New("main: invalid shared TOTP replay key")
		}
		codeKeys = append(codeKeys, session.CodeKey{Version: v, Key: k})
		fingerprintKeys = append(fingerprintKeys, []byte(version), k)
		defer clear(k)
	}
	if len(codeKeys) > 0 && os.Getenv("SESSION_AUTHORITY_CODE_KEY") == "" {
		return errors.New("main: current shared TOTP replay key required")
	}
	actionMode := os.Getenv("T22A_DISPOSABLE_ACTIONS")
	var actionTTL time.Duration
	if actionMode != "" {
		if actionMode != "true" || cfg.Environment != "test" || privilegedMode != "" || len(codeKeys) == 0 {
			return errors.New("main: ordinary SQL actions require an isolated test installation with shared MFA")
		}
		policy, err := config.LoadStepUp(cfg.Environment)
		if err != nil {
			return err
		}
		clear(policy.ReplayHMACKey)
		if policy.PerAccountPerMinute != 5 || policy.PerAccountPerHour != 20 || policy.PerSubnetPerHour != 40 {
			return errors.New("main: unsupported SQL Step-up admission policy")
		}
		actionTTL = policy.TokenTTL
		fingerprintKeys = append(fingerprintKeys, []byte("T22A disposable ordinary actions"), []byte(actionTTL.String()))
		fingerprintKeys = append(fingerprintKeys, sqlActionFingerprintInputs()...)
	}
	fingerprint := session.InstallationDigest(cfg.PortalOrigin, wc.RPID, wc.ResidentKey, wc.NamedLoginFloor.String(), strconv.FormatBool(passwordEnabled), wc.MockChallengeKey, fingerprintKeys...)
	if os.Getenv("SESSION_AUTHORITY_MODE") == "sql-fingerprint" {
		_, err := fmt.Fprintf(os.Stdout, "%x\n", fingerprint)
		return err
	}
	startup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	id := sessionPrimaryIdentity(fingerprint)
	openSessionPrimary := session.OpenSessionPrimary
	if privilegedMode == "true" {
		openSessionPrimary = session.OpenPrivilegedSessionPrimary
	} else if actionMode == "true" {
		openSessionPrimary = session.OpenActionPrimary
	}
	pool, err := openSessionPrimary(startup, os.Getenv("DATABASE_URL"), id)
	if err != nil {
		return err
	}
	defer pool.Close()
	primary := session.PrimaryDB{Pool: pool}
	admission, err := session.NewSQLAdmission(primary, "browser:"+cfg.PortalOrigin, keys...)
	if err != nil {
		return err
	}
	validator, err := dpop.NewAtomicValidator(admission)
	if err != nil {
		return err
	}
	cipher, err := buildProfileCipher()
	if err != nil {
		return err
	}
	auth := &session.SQLAuthority{BindEmail: contactproof.BindPrimaryEmail(cipher), VerifyContact: func(ctx context.Context, q *db.Queries, id uuid.UUID) error {
		for _, channel := range []string{contactproof.Email, contactproof.Phone} {
			evidence, err := contactproof.Read(ctx, q, cipher, id, channel)
			if err != nil {
				return err
			}
			if evidence != nil {
				return nil
			}
		}
		return session.ErrAccountIneligible
	}}
	sc, err := config.LoadSession()
	if err != nil {
		return err
	}
	if sc.AbsoluteTTL != 24*time.Hour || sc.IdleTTL != 2*time.Hour || !sc.CookieSecure || sc.CookieName != session.DefaultCookieName {
		return errors.New("main: incompatible SQL session lifetime or cookie policy")
	}
	codec, err := session.NewCookieCodec(session.CookieConfig{Name: sc.CookieName, Secure: true, TTL: sc.AbsoluteTTL})
	if err != nil {
		return err
	}
	names, nameReady, err := buildUsernameService(pool)
	if err != nil {
		return err
	}
	if names == nil {
		return errors.New("main: SQL sign-in requires the admitted username policy")
	}
	auth.Usernames = names
	q := db.New(pool)
	passkeys, err := webauthn.New(webauthn.Config{AccountState: session.NewSQLAccountState(pool), RPID: wc.RPID, RPDisplayName: wc.RPDisplayName, RPOrigins: wc.RPOrigins,
		ChallengeTTL: wc.ChallengeTTL, UserVerification: string(protocol.VerificationRequired), ResidentKey: wc.ResidentKey, MockChallengeKey: wc.MockChallengeKey, NamedLoginFloor: wc.NamedLoginFloor}, q, q,
		&webauthn.SQLChallenges{Admission: admission, RPID: wc.RPID, Authority: auth}, webauthn.WithTransacter(pool), webauthn.WithPrimaryEmailBinding(contactproof.BindPrimaryEmail(cipher)))
	if err != nil {
		return err
	}
	recorder, closeAudit, err := buildAuditRecorder(context.Background(), cfg.Environment, logger)
	if err != nil {
		return err
	}
	defer func() { runErr = errors.Join(runErr, drainAuditRecorder(closeAudit, cfg.ShutdownTimeout, logger)) }()
	recorder, err = withAuditIndex(recorder, pool, logger)
	if err != nil {
		return err
	}
	var sqlMFA *login.SQLMFA
	if len(codeKeys) > 0 {
		sqlMFA = &login.SQLMFA{Keys: codeKeys, Decrypt: cipher.Decrypt}
	}
	b := &server.SQLSessions{Login: &login.SQLLogin{Admission: admission, Authority: auth, Usernames: names, MFA: sqlMFA}, Cookie: codec, Cipher: cipher, Ready: func(ctx context.Context) error {
		if err := pool.Ping(ctx); err != nil {
			return session.ErrStoreUnavailable
		}
		if nameReady != nil {
			return nameReady(ctx)
		}
		return nil
	}}
	if privilegedMode == "true" {
		b.PrivilegedLogin = &privileged.HardwareLogin{
			Primary: primary, Authority: auth, RPID: wc.RPID, Origin: cfg.PortalOrigin,
		}
	}
	enrollment, ceremonyPool, err := configurePrivilegedEnrollment(startup, cfg, wc, id, privilegedMode)
	if err != nil {
		return err
	}
	if enrollment != nil {
		defer ceremonyPool.Close()
		b.PrivilegedEnrollment = enrollment
	}
	deps := server.Deps{SQLSessions: b, WebAuthn: passkeys, DPoPValidator: validator, PasswordLoginEnabled: passwordEnabled, AuditRecorder: recorder}
	if actionMode == "true" {
		policy := accountpolicy.Policy{Usernames: names, PasswordLoginEnabled: passwordEnabled, ContactCipher: cipher}
		passkeys.SetAccountPolicy(policy)
		passkeys.SetSQLRegistrationGrants(session.ActionGrantAuthority{Consume: stepup.ConsumeSQLGrantTx, Validate: stepup.ValidateSQLGrantTx})
		b.StepUp = &stepup.SQL{Admission: admission, Authority: auth, Keys: codeKeys, Decrypt: cipher.Decrypt, TTL: actionTTL, Passkeys: passkeys}
		deps.MFA, err = mfa.New(mfa.Config{}, q, cipher)
		if err != nil {
			return err
		}
		deps.MFA.SetAccountPolicy(policy)
		if err := deps.MFA.SetSQLMaintenance(mfa.SQLMaintenance{Primary: primary, Authority: auth, Keys: codeKeys,
			Grants: session.ActionGrantAuthority{Consume: stepup.ConsumeSQLGrantTx, Validate: stepup.ValidateSQLGrantTx}}); err != nil {
			return err
		}
		if err := configureSQLActionProofs(startup, cfg.Environment, primary, policy, &deps, logger); err != nil {
			return err
		}
	}
	if cfg.Admin.Enabled {
		adminID := id
		adminID.Role = os.Getenv("T17A_ADMIN_DB_ROLE")
		if adminID.Role == "" || adminID.Role == id.Role {
			return errors.New("main: CP03 admin requires its own restricted primary login")
		}
		adminPool, err := session.OpenPrivilegedAdminPrimary(startup, os.Getenv("T17A_ADMIN_DATABASE_URL"), adminID)
		if err != nil {
			return err
		}
		defer adminPool.Close()
		baselineID, err := uuid.Parse(cfg.Admin.GovernancePolicyID)
		if err != nil || baselineID == uuid.Nil {
			return errors.New("main: CP03 admin requires the disposable governance baseline ID")
		}
		baseline, err := legalpolicy.LoadBaseline(startup, adminPool, baselineID, cfg.Environment)
		if err != nil || !baseline.Fixture {
			return errors.New("main: CP03 admin requires the installed disposable governance baseline")
		}
		redisClient, err := buildRedisClient(cfg.Environment, logger)
		if err != nil {
			return err
		}
		defer func() { runErr = errors.Join(runErr, redisClient.Close()) }()
		adminDeps, err := buildAdminServices(cfg.Admin, cfg.Environment, adminPool, redisClient)
		if err != nil {
			return err
		}
		deps.AdminActions = adminDeps.AdminActions
		deps.AdminStore = adminDeps.AdminStore
		deps.RBAC = adminDeps.RBAC
		deps.LegalHold = adminDeps.LegalHold
		deps.LegalWorkflow = adminDeps.LegalWorkflow
		deps.LegalReports = adminDeps.LegalReports
		deps.AdminLimiter = adminDeps.AdminLimiter
		deps.AdminReady = adminDeps.AdminReady
		deps.LedgerProofDB = adminPool
	}
	srv := server.New(cfg, logger, deps)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if actionMode == "true" {
		done := make(chan struct{})
		go func() { defer close(done); maintainSQLActions(ctx, primary, logger) }()
		defer func() { stop(); <-done }()
	}
	serve := make(chan error, 1)
	go func() { serve <- srv.Start() }()
	select {
	case err = <-serve:
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	return errors.Join(err, shutdownServers(shutdown, srv, nil))
}

func sessionPrimaryIdentity(fingerprint [32]byte) session.PrimaryIdentity {
	return session.PrimaryIdentity{Cluster: os.Getenv("SESSION_AUTHORITY_CLUSTER"), Database: os.Getenv("SESSION_AUTHORITY_DATABASE"), Role: os.Getenv("SESSION_AUTHORITY_ROLE"), Installation: fingerprint,
		Fence: session.MountedFence(os.Getenv("SESSION_AUTHORITY_FENCE_FILE"), os.Getenv("SESSION_AUTHORITY_FENCE_ID"))}
}

// This worker has its own role and no HTTP listener or Redis dependency.
func runSessionCleanup(logger *slog.Logger) error {
	raw, err := hex.DecodeString(os.Getenv("SESSION_AUTHORITY_INSTALLATION"))
	if err != nil || len(raw) != 32 {
		return errors.New("main: invalid session cleanup installation")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	startup, cancel := context.WithTimeout(ctx, 10*time.Second)
	pool, err := session.OpenCleanupPrimary(startup, os.Getenv("DATABASE_URL"), sessionPrimaryIdentity([32]byte(raw)))
	cancel()
	if err != nil {
		return err
	}
	defer pool.Close()
	const (
		batchSize  = 200
		maxBatches = 2048
		passLimit  = 45 * time.Second
	)
	primary := session.PrimaryDB{Pool: pool}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		pass, cancelPass := context.WithTimeout(ctx, passLimit)
		rows, batches := 0, 0
		var batchErr error
		for batches < maxBatches && pass.Err() == nil {
			var count int
			batchErr = primary.Transaction(pass, func(ctx context.Context, tx pgx.Tx) error {
				return tx.QueryRow(ctx, "SELECT session_auth.purge_expired($1)", batchSize).Scan(&count)
			})
			if batchErr != nil {
				break
			}
			batches++
			rows += count
			// A short nonzero batch can still leave another subject or class due.
			if count == 0 {
				break
			}
		}
		limited := batches == maxBatches || pass.Err() != nil
		cancelPass()
		if ctx.Err() != nil {
			return nil
		}
		if batchErr != nil {
			logger.Warn("session cleanup deferred", "rows", rows, "batches", batches, "pass_limited", limited)
		} else {
			logger.Info("session cleanup completed", "rows", rows, "batches", batches, "pass_limited", limited)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
