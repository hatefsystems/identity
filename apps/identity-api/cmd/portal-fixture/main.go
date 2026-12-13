//go:build portalfixture

// Command portal-fixture provisions disposable browser-test data. It is excluded
// from ordinary builds and runtime images; it never registers an HTTP endpoint.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/redis/go-redis/v9"

	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/blindindex"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/envelope"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/kms"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/migrate"
	"github.com/hatefsystems/identity/apps/identity-api/internal/natsjs"
	"github.com/hatefsystems/identity/apps/identity-api/internal/recovery"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

var runIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

type request struct {
	DeviceID    string `json:"device_id,omitempty"`
	Credentials int    `json:"credentials,omitempty"`
	TOTP        bool   `json:"totp,omitempty"`
	UserID      string `json:"user_id,omitempty"`
	SessionID   string `json:"session_id,omitempty"`
	Code        string `json:"code,omitempty"`
	Role        string `json:"role,omitempty"`
	Status      string `json:"status,omitempty"`
	Scenario    string `json:"scenario,omitempty"`
	FixtureID   string `json:"fixture_id,omitempty"`
	AccountRef  string `json:"account_ref,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
	RequestKind string `json:"request_kind,omitempty"`
}

type totpCode struct {
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expires_at"`
}

type credential struct {
	CredentialID         string `json:"credentialId"`
	IsResidentCredential bool   `json:"isResidentCredential"`
	RPID                 string `json:"rpId"`
	PrivateKey           string `json:"privateKey"`
	UserHandle           string `json:"userHandle"`
	SignCount            uint32 `json:"signCount"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		// Inputs include one-time codes and private fixture material. Never print
		// decoder/driver errors, connection strings, or the request body.
		fmt.Fprintln(os.Stderr, "portal-fixture: operation failed:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 1 {
		return errors.New("expected one fixture action")
	}
	switch args[0] {
	case "tls", "migrate", "seed", "login-policy", "login-seed", "login-session-state", "totp-code", "expire-session", "consume-code", "notifier-role", "deletion-state", "reclaim-totp-code", "reclaim-totp-only", "email-absent", "private-geography", "protect-management":
	case "admin-policy", "admin-worker-roles", "admin-seed", "admin-audit", "admin-delivery", "admin-grant", "admin-revoke", "admin-state", "admin-audit-failure", "admin-tamper", "admin-chain-state", "admin-revision":
	case "privileged-seed", "privileged-contain":
	case "admin-legal-probe", "admin-legal-seed", "admin-legal-state", "admin-legal-append", "admin-legal-cleanup":
	default:
		return errors.New("unsupported fixture action")
	}
	environment, err := config.LoadEnvironment()
	if err != nil {
		return err
	}
	runID := os.Getenv("PORTAL_FIXTURE_RUN_ID")
	if os.Getenv("PORTAL_FIXTURE_ALLOW") != "1" || !runIDPattern.MatchString(runID) || (environment != "development" && environment != "test") {
		return errors.New("explicit disposable-fixture configuration is required")
	}
	if (strings.HasPrefix(args[0], "admin-") || strings.HasPrefix(args[0], "privileged-")) && (os.Getenv("PORTAL_FIXTURE_ADMIN") != "1" || environment != "test") {
		return errors.New("explicit test-only administrative fixture mode is required")
	}
	var input request
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 8193))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return errors.New("expected a bounded fixture JSON object on stdin")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected trailing fixture input")
	}
	if args[0] == "tls" {
		output, err := localCertificate()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(output)
	}
	dsn := os.Getenv("DATABASE_URL")
	if err := validateDatabase(dsn, runID); err != nil {
		return err
	}
	opts, err := redis.ParseURL(os.Getenv("REDIS_URL"))
	if err != nil || opts == nil {
		return errors.New("a disposable loopback Redis URL is required")
	}
	host, _, err := net.SplitHostPort(opts.Addr)
	if err != nil || !loopback(host) || opts.DB != 0 {
		return errors.New("fixture Redis must be a dedicated loopback database zero")
	}
	opts.ContextTimeoutEnabled, opts.MaxRetries = true, -1
	opts.DialTimeout, opts.ReadTimeout, opts.WriteTimeout = time.Second, time.Second, time.Second
	client := redis.NewClient(opts)
	defer func() { _ = client.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	owner, err := client.Get(ctx, "portal-fixture:owner").Result()
	if args[0] == "migrate" && errors.Is(err, redis.Nil) {
		size, sizeErr := client.DBSize(ctx).Result()
		if sizeErr != nil || size != 0 {
			return errors.New("refusing to claim a nonempty Redis instance")
		}
		claimed, claimErr := client.SetNX(ctx, "portal-fixture:owner", runID, time.Hour).Result()
		if claimErr != nil || !claimed {
			return errors.New("cannot claim disposable Redis")
		}
		owner, err = runID, nil
	}
	if err != nil || owner != runID {
		return errors.New("fixture Redis does not belong to this run")
	}
	if args[0] == "migrate" {
		sqldb, err := migrate.Open(ctx, dsn)
		if err != nil {
			return errors.New("cannot connect to disposable PostgreSQL")
		}
		defer func() { _ = sqldb.Close() }()
		if err := migrate.Up(ctx, sqldb); err != nil {
			return errors.New("cannot migrate disposable PostgreSQL")
		}
		if err := provisionAuditStream(ctx, runID); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]bool{"migrated": true})
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return errors.New("cannot open disposable PostgreSQL")
	}
	defer pool.Close()
	if strings.HasPrefix(args[0], "privileged-") {
		output, err := privilegedFixture(ctx, pool, runID, args[0], input)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(output)
	}
	if args[0] == "login-policy" || args[0] == "login-seed" {
		output, err := loginFixture(ctx, pool, runID, args[0], input)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(output)
	}
	if strings.HasPrefix(args[0], "admin-") {
		if strings.HasPrefix(args[0], "admin-legal-") {
			output, err := legalFixture(ctx, pool, runID, args[0], input)
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(output)
		}
		output, err := adminFixture(ctx, pool, runID, args[0], input)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(output)
	}
	if args[0] == "seed" {
		return seed(ctx, pool, runID, input.Credentials, input.TOTP)
	}
	if args[0] == "notifier-role" {
		return notifierRole(ctx, pool, runID, dsn)
	}
	if args[0] == "private-geography" {
		return privateGeography(ctx, pool)
	}
	userID, err := uuid.Parse(input.UserID)
	if err != nil || userID == uuid.Nil {
		return errors.New("invalid fixture subject")
	}
	var owned bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND email LIKE $2)`, userID, "%@"+runID+".example.test").Scan(&owned); err != nil || !owned {
		return errors.New("subject does not belong to this fixture run")
	}
	if args[0] == "protect-management" {
		if err := protectManagementFixture(ctx, pool, userID); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]bool{"protected": true})
	}
	if args[0] == "email-absent" {
		if err := seedMobileOnlyContact(ctx, pool, userID, runID); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]bool{"absent": true})
	}
	if args[0] == "deletion-state" {
		var state struct {
			Status        string     `json:"status"`
			AuthVersion   string     `json:"auth_version"`
			DeletedAt     *time.Time `json:"deleted_at"`
			ExpiresAt     *time.Time `json:"expires_at"`
			Requests      int        `json:"requests"`
			Notifications int        `json:"notifications"`
			Accepted      int        `json:"accepted"`
			Attempts      int        `json:"attempts"`
			Payloads      int        `json:"payloads"`
		}
		if err := pool.QueryRow(ctx, `SELECT status, auth_version::text, deleted_at,
			(SELECT max(expires_at) FROM deletion_requests WHERE user_id=$1),
			(SELECT count(*) FROM deletion_requests WHERE user_id=$1),
			(SELECT count(*) FROM deletion_notifications WHERE user_id=$1),
			(SELECT count(*) FROM deletion_notifications WHERE user_id=$1 AND accepted_at IS NOT NULL),
			(SELECT coalesce(sum(attempts),0) FROM deletion_notifications WHERE user_id=$1),
			(SELECT count(*) FROM deletion_notifications WHERE user_id=$1 AND payload_encrypted IS NOT NULL)
			FROM users WHERE id=$1`, userID).Scan(&state.Status, &state.AuthVersion, &state.DeletedAt, &state.ExpiresAt,
			&state.Requests, &state.Notifications, &state.Accepted, &state.Attempts, &state.Payloads); err != nil {
			return errors.New("cannot inspect owned deletion state")
		}
		return json.NewEncoder(os.Stdout).Encode(state)
	}
	if args[0] == "reclaim-totp-only" {
		// Model an already-pending TOTP-only/legacy account without weakening
		// production enrollment, deletion authorization, or factor selection.
		tx, err := pool.Begin(ctx)
		if err != nil {
			return errors.New("cannot lock pending fixture account")
		}
		defer func() { _ = tx.Rollback(ctx) }()
		user, err := db.New(tx).GetUserForUpdateIncludingDeleted(ctx, userID)
		if err != nil {
			return errors.New("cannot load pending fixture account")
		}
		if _, err := currentTOTPCode(ctx, user, runID, time.Now(), true); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM webauthn_credentials WHERE user_id=$1`, userID); err != nil {
			return errors.New("cannot prepare pending TOTP-only fixture")
		}
		if err := tx.Commit(ctx); err != nil {
			return errors.New("cannot commit pending TOTP-only fixture")
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]bool{"totp_only": true})
	}
	if args[0] == "totp-code" || args[0] == "reclaim-totp-code" {
		// The admin read includes deleted accounts; the explicit fixture policy
		// below still keeps active-code and pending-code actions disjoint.
		user, err := db.New(pool).GetUserByIDForAdmin(ctx, userID)
		if err != nil {
			return errors.New("cannot load fixture TOTP account")
		}
		output, err := currentTOTPCode(ctx, user, runID, time.Now(), args[0] == "reclaim-totp-code")
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(output)
	}
	if args[0] == "consume-code" {
		svc, err := recovery.New(recovery.Config{}, db.New(pool), recovery.WithTransacter(pool))
		if err != nil {
			return errors.New("cannot construct fixture recovery verifier")
		}
		err = svc.Verify(ctx, userID, input.Code, "127.0.0.1")
		if err != nil && !errors.Is(err, recovery.ErrInvalidCode) {
			return errors.New("fixture recovery verification failed")
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]bool{"consumed": err == nil})
	}
	if _, err := uuid.Parse(input.SessionID); err != nil {
		return errors.New("invalid fixture session")
	}
	store, err := session.NewRedisStore(client)
	if err != nil {
		return errors.New("cannot open fixture session store")
	}
	currentSession, err := store.GetByID(ctx, input.UserID, input.SessionID)
	if err != nil {
		return errors.New("fixture session is not live or owner-scoped")
	}
	if args[0] == "login-session-state" {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"primary_method": currentSession.Evidence.PrimaryMethod, "uv": currentSession.Evidence.UV,
			"totp": currentSession.Evidence.TOTP, "totp_set": currentSession.Evidence.TOTPSet,
			"authenticated_at": currentSession.Evidence.AuthenticatedAt, "auth_version": strconv.FormatInt(currentSession.AuthVersion, 10),
			"profile": currentSession.Evidence.Earned.Profile, "policy_version": currentSession.Evidence.Earned.PolicyVersion,
			"totp_verified_at": currentSession.Evidence.Earned.TOTPVerifiedAt, "completed_at": currentSession.Evidence.Earned.CompletedAt,
			"backup_consumed": currentSession.Evidence.Earned.Backup != (session.BackupConsumption{}),
		})
	}
	// Exercise native expiry, not a public revocation bypass. This test-only
	// knowledge of the versioned layout must track internal/session/redis.go.
	idKey := fmt.Sprintf("identity:session:v1:id:%d:%s:%s", len(input.UserID), input.UserID, input.SessionID)
	hash, err := client.Get(ctx, idKey).Result()
	if err != nil || !validSessionHash(hash) {
		return errors.New("cannot resolve fixture session record")
	}
	pipe := client.TxPipeline()
	recordKey := "identity:session:v1:token:" + hash
	pipe.PExpire(ctx, recordKey, time.Millisecond)
	pipe.PExpire(ctx, idKey, time.Millisecond)
	if _, err := pipe.Exec(ctx); err != nil {
		return errors.New("cannot expire fixture session")
	}
	// Observe native expiration before releasing the browser. An immediate
	// authenticated lookup could otherwise renew this deliberately tiny TTL.
	expiry, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		remaining, err := client.Exists(expiry, recordKey, idKey).Result()
		if err != nil {
			return errors.New("cannot observe fixture session expiration")
		}
		if remaining == 0 {
			break
		}
		select {
		case <-expiry.Done():
			return errors.New("fixture session did not expire")
		case <-tick.C:
		}
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]bool{"expired": true})
}

func validSessionHash(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func privateGeography(ctx context.Context, pool *pgxpool.Pool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return errors.New("cannot begin owned geography fixture")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var empty bool
	if err := tx.QueryRow(ctx, `SELECT active_revision IS NULL FROM geography_catalog_state WHERE singleton FOR UPDATE`).Scan(&empty); err != nil || !empty {
		return errors.New("refusing to replace an installed geography catalog")
	}
	// Synthetic reference data, not an imported or redistributed source dataset.
	for _, statement := range []string{
		`INSERT INTO geography_catalogs(revision,country,source_release,cities_sha256,types_sha256,cities_bytes,types_bytes,place_count,type_count,province_count,importer_version,normalization_version) VALUES(1,'IR','portal-private-fixture',decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),1,1,2,2,1,'portal-fixture','nfc-yeh-kaf-space-v1')`,
		`INSERT INTO geography_types(revision,id,label) VALUES(1,2,'Synthetic province'),(1,5,'Synthetic locality')`,
		`INSERT INTO geography_places(id,first_seen_revision,last_seen_revision) VALUES(7001,1,1),(7002,1,1)`,
		`INSERT INTO geography_place_versions(revision,id,label,type_id,parent_id,province_id,search_label) VALUES(1,7001,'Synthetic province',2,NULL,7001,'synthetic province'),(1,7002,'Synthetic locality',5,7001,7001,'synthetic locality')`,
		`UPDATE geography_catalog_state SET active_revision=1 WHERE singleton`,
	} {
		if _, err := tx.Exec(ctx, statement); err != nil {
			return errors.New("cannot install owned synthetic geography fixture")
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("cannot commit owned geography fixture")
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"country": "IR", "province_id": "7001", "locality_id": "7002", "catalog_revision": "1"})
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateDatabase(dsn, runID string) error {
	u, err := url.Parse(dsn)
	if err != nil || u == nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || !loopback(u.Hostname()) || u.Path != "/portal_browser_"+runID || u.Fragment != "" {
		return errors.New("fixture database must be a run-owned loopback portal_browser_<run-id> URL")
	}
	for key := range u.Query() {
		if key != "sslmode" {
			return errors.New("fixture database URL may only configure sslmode")
		}
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || !loopback(cfg.Host) || cfg.Database != "portal_browser_"+runID {
		return errors.New("fixture database resolved outside its run boundary")
	}
	return nil
}

func fixtureAuditConfig(runID string) (config.AuditConfig, error) {
	cfg, err := config.LoadAudit("test")
	if err != nil {
		return config.AuditConfig{}, errors.New("invalid fixture audit configuration")
	}
	u, err := url.Parse(cfg.NATSURL)
	if err != nil || u == nil || u.Scheme != "nats" || !loopback(u.Hostname()) || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return config.AuditConfig{}, errors.New("fixture NATS must be a dedicated loopback URL")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return config.AuditConfig{}, errors.New("fixture NATS requires an explicit TCP port")
	}
	if !runIDPattern.MatchString(runID) || cfg.StreamName != "PORTAL_BROWSER_AUDIT_"+runID {
		return config.AuditConfig{}, errors.New("audit stream does not belong to this fixture run")
	}
	return cfg, nil
}

func provisionAuditStream(ctx context.Context, runID string) error {
	cfg, err := fixtureAuditConfig(runID)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	nc, js, err := natsjs.Connect(ctx, cfg.NATSURL, "portal-fixture", logger)
	if err != nil {
		return errors.New("cannot connect to disposable JetStream")
	}
	defer nc.Close()
	return ensureAuditStream(ctx, js, cfg)
}

func ensureAuditStream(ctx context.Context, js jetstream.JetStream, cfg config.AuditConfig) error {
	info, err := js.AccountInfo(ctx)
	if err != nil {
		return errors.New("cannot inspect disposable JetStream")
	}
	if info.Streams > 0 {
		if info.Streams != 1 {
			return errors.New("refusing to provision a nonempty JetStream instance")
		}
		if _, err := js.Stream(ctx, cfg.StreamName); err != nil {
			return errors.New("fixture JetStream does not belong to this run")
		}
	}
	if _, err := natsjs.EnsureStream(ctx, js, natsjs.StreamOptions{
		Name: cfg.StreamName, Subjects: cfg.StreamSubjects(),
		MaxBytes: cfg.StreamMaxBytes, Duplicates: cfg.DuplicateWindow,
	}); err != nil {
		return errors.New("cannot provision fixture audit stream")
	}
	return nil
}

func fixtureEncryptor() (*envelope.Encryptor, error) {
	cfg, err := config.LoadEnvelopeCrypto()
	if err != nil {
		return nil, errors.New("invalid fixture envelope configuration")
	}
	defer clear(cfg.MasterKEK)
	provider, err := kms.NewMockProvider(cfg.MasterKEK, cfg.MasterKEKVersion)
	if err != nil {
		return nil, errors.New("cannot construct fixture KMS provider")
	}
	enc, err := envelope.New(provider)
	if err != nil {
		return nil, errors.New("cannot construct fixture envelope encryptor")
	}
	return enc, nil
}

func newTOTPSecret(ctx context.Context) ([]byte, error) {
	enc, err := fixtureEncryptor()
	if err != nil {
		return nil, err
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		return nil, errors.New("cannot generate fixture TOTP secret")
	}
	// Use the same envelope format as buildMFAService, including its nil AAD.
	ciphertext, err := enc.Encrypt(ctx, []byte(secret))
	if err != nil {
		return nil, errors.New("cannot encrypt fixture TOTP secret")
	}
	return ciphertext, nil
}

func currentTOTPCode(ctx context.Context, user db.User, runID string, now time.Time, reclaim bool) (totpCode, error) {
	if !runIDPattern.MatchString(runID) || user.ID == uuid.Nil || user.Email == nil || !strings.HasSuffix(*user.Email, "@"+runID+".example.test") {
		return totpCode{}, errors.New("subject does not belong to this fixture run")
	}
	eligible := user.Status == "active" && !user.DeletedAt.Valid
	if reclaim {
		eligible = user.Status == "pending_deletion" && user.DeletedAt.Valid &&
			!now.Before(user.DeletedAt.Time) && now.Before(user.DeletedAt.Time.Add(720*time.Hour))
	}
	if !eligible || !user.IsMfaEnabled || len(user.MfaTotpSecretEncrypted) == 0 {
		return totpCode{}, errors.New("fixture account has no eligible TOTP factor")
	}
	enc, err := fixtureEncryptor()
	if err != nil {
		return totpCode{}, err
	}
	secret, err := enc.Decrypt(ctx, user.MfaTotpSecretEncrypted)
	if err != nil {
		return totpCode{}, errors.New("cannot decrypt fixture TOTP secret")
	}
	defer clear(secret)
	code, err := totp.GenerateCode(string(secret), now)
	if err != nil {
		return totpCode{}, errors.New("cannot generate fixture TOTP code")
	}
	// This is the production engine's 30-second step boundary, not its drift
	// window. Never consume or reset the real API's shared replay guard here.
	return totpCode{Code: code, ExpiresAt: now.UTC().Truncate(30 * time.Second).Add(30 * time.Second)}, nil
}

func newCredential(handle []byte) (credential, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return credential{}, nil, nil, errors.New("cannot generate fixture key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return credential{}, nil, nil, errors.New("cannot encode fixture key")
	}
	cose, err := webauthncbor.Marshal(map[int]any{
		1: 2, 3: -7, -1: 1,
		-2: key.X.FillBytes(make([]byte, 32)), -3: key.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		return credential{}, nil, nil, errors.New("cannot encode fixture public key")
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return credential{}, nil, nil, errors.New("cannot generate fixture credential ID")
	}
	return credential{
		CredentialID: base64.StdEncoding.EncodeToString(id), IsResidentCredential: true,
		RPID: "localhost", PrivateKey: base64.StdEncoding.EncodeToString(der),
		UserHandle: base64.StdEncoding.EncodeToString(handle),
	}, id, cose, nil
}

type fixtureAccount struct {
	UserID      string       `json:"user_id"`
	Email       string       `json:"email"`
	Credentials []credential `json:"credentials"`
}

func seed(ctx context.Context, pool interface {
	Begin(context.Context) (pgx.Tx, error)
}, runID string, count int, enableTOTP bool) error {
	account, err := seedAccount(ctx, pool, runID, count, enableTOTP)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(account)
}

func seedAccount(ctx context.Context, pool interface {
	Begin(context.Context) (pgx.Tx, error)
}, runID string, count int, enableTOTP bool) (fixtureAccount, error) {
	if count == 0 {
		count = 1
	}
	if count < 1 || count > 2 {
		return fixtureAccount{}, errors.New("fixture credential count must be one or two")
	}
	return seedCredentialAccount(ctx, pool, runID, count, enableTOTP)
}

func seedCredentialAccount(ctx context.Context, pool interface {
	Begin(context.Context) (pgx.Tx, error)
}, runID string, count int, enableTOTP bool) (fixtureAccount, error) {
	if !runIDPattern.MatchString(runID) || count < 0 || count > 2 {
		return fixtureAccount{}, errors.New("invalid owned credential fixture")
	}
	handle := make([]byte, 8)
	if _, err := rand.Read(handle); err != nil {
		return fixtureAccount{}, errors.New("cannot generate fixture handle")
	}
	userID := uuid.New()
	email := "portal-" + userID.String() + "@" + runID + ".example.test"
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fixtureAccount{}, errors.New("cannot begin fixture transaction")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// An intentionally non-JavaScript-safe revision tests decimal-string handling.
	if _, err := tx.Exec(ctx, `INSERT INTO users (id,email,webauthn_user_handle,display_name,lifecycle_revision) VALUES ($1,$2,$3,'',9007199254740993)`, userID, email, handle); err != nil {
		return fixtureAccount{}, errors.New("cannot insert fixture account (apply portal migration first)")
	}
	credentials := make([]credential, 0, count)
	for i := range count {
		cred, id, cose, err := newCredential(handle)
		if err != nil {
			return fixtureAccount{}, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO webauthn_credentials (id,user_id,public_key,attestation_type,user_present,user_verified,aaguid,name) VALUES ($1,$2,$3,'none',true,true,$4,$5)`, id, userID, cose, uuid.Nil, fmt.Sprintf("Fixture passkey %d", i+1)); err != nil {
			return fixtureAccount{}, errors.New("cannot insert fixture public credential")
		}
		credentials = append(credentials, cred)
	}
	if enableTOTP {
		ciphertext, err := newTOTPSecret(ctx)
		if err != nil {
			return fixtureAccount{}, err
		}
		affected, err := db.New(tx).CompleteMfaTotpEnrollment(ctx, db.CompleteMfaTotpEnrollmentParams{
			ID: userID, MfaTotpSecretEncrypted: ciphertext,
			ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(time.Minute), Valid: true},
		})
		if err != nil || affected != 1 {
			return fixtureAccount{}, errors.New("cannot enable fixture TOTP factor")
		}
		if err := db.New(tx).AdvanceTOTPGeneration(ctx, db.AdvanceTOTPGenerationParams{Account: userID, Enabled: true}); err != nil {
			return fixtureAccount{}, errors.New("cannot initialize fixture TOTP generation")
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fixtureAccount{}, errors.New("cannot commit fixture account")
	}
	return fixtureAccount{userID.String(), email, credentials}, nil
}

func localCertificate() (map[string]string, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errors.New("cannot generate local TLS CA")
	}
	caSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, errors.New("cannot generate local CA serial")
	}
	ca := &x509.Certificate{
		SerialNumber: caSerial, Subject: pkix.Name{CommonName: "Portal fixture CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		MaxPathLen: 0, MaxPathLenZero: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, errors.New("cannot create local TLS CA")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errors.New("cannot generate local TLS key")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, errors.New("cannot generate local TLS serial")
	}
	certificate := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, errors.New("cannot create local TLS certificate")
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, errors.New("cannot encode local TLS private key")
	}
	return map[string]string{
		"ca":   strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))),
		"cert": strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))),
		"key":  strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey}))),
	}, nil
}

func notifierRole(ctx context.Context, pool *pgxpool.Pool, runID, dsn string) error {
	if !runIDPattern.MatchString(runID) || validateDatabase(dsn, runID) != nil {
		return errors.New("invalid notifier database boundary")
	}
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		return errors.New("cannot generate notifier credential")
	}
	secret := base64.RawURLEncoding.EncodeToString(password)
	clear(password)
	role := "portal_notice_" + runID
	identifier := pgx.Identifier{role}.Sanitize()
	tx, err := pool.Begin(ctx)
	if err != nil {
		return errors.New("cannot provision notifier role")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// The random base64url password contains no SQL metacharacters. This role
	// can read only the authority/hold columns needed for delivery. The worker
	// serializes through the shared advisory lock without user/request writes.
	for _, statement := range []string{
		"CREATE ROLE " + identifier + " LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '" + secret + "'",
		"GRANT USAGE ON SCHEMA public TO " + identifier,
		"GRANT SELECT (id, status, auth_version, deleted_at) ON users TO " + identifier,
		"GRANT SELECT (id, user_id, token_hash, expires_at, consumed_at, failed_attempts, requested_auth_version) ON deletion_requests TO " + identifier,
		"GRANT SELECT (account_ref, is_active) ON legal_holds TO " + identifier,
		"GRANT SELECT ON deletion_notifications TO " + identifier,
		"GRANT UPDATE (payload_encrypted, lease_token, lease_until, attempts, next_attempt_at, accepted_at, failed_at, last_error_code) ON deletion_notifications TO " + identifier,
	} {
		if _, err := tx.Exec(ctx, statement); err != nil {
			return errors.New("cannot provision notifier privileges")
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("cannot commit notifier privileges")
	}
	endpoint, _ := url.Parse(dsn)
	endpoint.User = url.UserPassword(role, secret)
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"database_url": endpoint.String()})
}

// seedMobileOnlyContact is test-only and never calls public signup or contact removal.
func seedMobileOnlyContact(ctx context.Context, pool *pgxpool.Pool, id uuid.UUID, runID string) error {
	cipher, err := fixtureEncryptor()
	if err != nil {
		return err
	}
	pepper, err := config.LoadBlindIndexPepper()
	if err != nil {
		return errors.New("invalid fixture blind index configuration")
	}
	defer clear(pepper)
	indexer, err := blindindex.New(pepper, 0)
	if err != nil {
		return errors.New("cannot construct fixture blind indexer")
	}
	phone := fmt.Sprintf("+989%09d", binary.BigEndian.Uint64(id[:8])%1_000_000_000)
	encrypted, err := cipher.Encrypt(ctx, []byte(phone))
	if err != nil {
		return errors.New("cannot protect fixture phone")
	}
	evidence, err := contactproof.Seal(ctx, cipher, id, contactproof.Phone, phone, contactproof.SMSOTP, time.Now(), contactproof.OriginMaintenance)
	if err != nil {
		return errors.New("cannot seal fixture phone evidence")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return errors.New("cannot begin fixture contact transaction")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	result, err := tx.Exec(ctx, `UPDATE users SET email=NULL, phone_encrypted=$2, phone_blind_index=$3
		WHERE id=$1 AND email LIKE $4`, id, encrypted, indexer.Compute(phone), "%@"+runID+".example.test")
	if err != nil || result.RowsAffected() != 1 {
		return errors.New("cannot set owned mobile-only fixture")
	}
	if err := db.New(tx).PutContactVerificationEvidence(ctx, db.PutContactVerificationEvidenceParams{
		UserID: id, Channel: contactproof.Phone, EvidenceEncrypted: evidence,
	}); err != nil {
		return errors.New("cannot persist fixture phone evidence")
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("cannot commit fixture contact transaction")
	}
	return nil
}
