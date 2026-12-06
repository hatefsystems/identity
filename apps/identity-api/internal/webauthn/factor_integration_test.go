//go:build integration

// These tests exercise the account-level authentication-factor invariant with
// real PostgreSQL transactions. Unit-test stores cannot prove that concurrent
// requests actually serialize on the shared users row.
package webauthn

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa"
	"github.com/hatefsystems/identity/apps/identity-api/internal/migrate"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/testaccount"
)

const factorIntegrationTimeout = 2 * time.Minute

// factorBeginBarrier opens each transaction and then holds it until both race
// participants have begun. This prevents a scheduler-only serial execution
// from making a concurrency test pass without exercising PostgreSQL locking.
type factorBeginBarrier struct {
	pool *pgxpool.Pool

	mu        sync.Mutex
	remaining int
	release   chan struct{}
}

func newFactorBeginBarrier(pool *pgxpool.Pool, participants int) *factorBeginBarrier {
	return &factorBeginBarrier{
		pool:      pool,
		remaining: participants,
		release:   make(chan struct{}),
	}
}

func (b *factorBeginBarrier) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := b.pool.Begin(ctx)
	b.arrive()
	if err != nil {
		return nil, err
	}

	select {
	case <-b.release:
		return tx, nil
	case <-ctx.Done():
		_ = tx.Rollback(context.Background())
		return nil, ctx.Err()
	}
}

func (b *factorBeginBarrier) arrive() {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.remaining <= 0 {
		return
	}
	b.remaining--
	if b.remaining == 0 {
		close(b.release)
	}
}

// factorTestEncryptor is required to construct the MFA service. Disable never
// encrypts or decrypts, but keeping a functioning implementation makes the
// fixture safe if that setup changes.
type factorTestEncryptor struct{}

func (factorTestEncryptor) Encrypt(_ context.Context, plaintext []byte) ([]byte, error) {
	return append([]byte(nil), plaintext...), nil
}

func (factorTestEncryptor) Decrypt(_ context.Context, ciphertext []byte) ([]byte, error) {
	return append([]byte(nil), ciphertext...), nil
}

func openFactorIntegrationPool(ctx context.Context, t *testing.T) *pgxpool.Pool {
	t.Helper()

	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Fatal("DATABASE_URL is required for integration-tag factor concurrency tests")
	}

	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal("open provisioning database failed")
	}
	t.Cleanup(admin.Close)
	name := "passkey_fixture_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted+" TEMPLATE template0"); err != nil {
		t.Fatal("create run-owned passkey database failed")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Minute)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("drop run-owned passkey database failed")
		}
		var exists bool
		if err := admin.QueryRow(cleanup, `SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)`, name).Scan(&exists); err != nil || exists {
			t.Error("run-owned passkey database teardown not confirmed")
		}
	})
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal("parse provisioning configuration failed")
	}
	cfg.ConnConfig.Database = name
	cfg.ConnConfig.RuntimeParams["search_path"] = "public"
	sqldb := stdlib.OpenDB(*cfg.ConnConfig)
	var actual string
	if err := sqldb.QueryRowContext(ctx, "SELECT current_database()").Scan(&actual); err != nil || actual != name {
		_ = sqldb.Close()
		t.Fatal("migration target is not run-owned")
	}
	if err := migrate.Up(ctx, sqldb); err != nil {
		_ = sqldb.Close()
		t.Fatalf("apply migrations: %v", err)
	}
	if err := sqldb.Close(); err != nil {
		t.Fatalf("close migration database: %v", err)
	}

	if cfg.MaxConns < 8 {
		cfg.MaxConns = 8
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open PostgreSQL pool: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatalf("ping PostgreSQL: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func createFactorIntegrationUser(ctx context.Context, t *testing.T, pool *pgxpool.Pool, label string) uuid.UUID {
	t.Helper()

	q := db.New(pool)
	user, err := q.CreateUser(ctx, db.CreateUserParams{
		Email:  new(fmt.Sprintf("factor-%s@%s.test", uuid.NewString(), label)),
		Status: "active",
	})
	if err != nil {
		t.Fatalf("create factor test user: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		// Only this fixture's terminal account may cross the new generation
		// retention fence. The run-owned database is also dropped and verified.
		if _, err := pool.Exec(cleanupCtx, `UPDATE users SET status='pending_deletion', deleted_at=clock_timestamp() WHERE id=$1`, user.ID); err != nil {
			t.Error("retire factor fixture account", err)
			return
		}
		if _, err := pool.Exec(cleanupCtx, `DELETE FROM users WHERE id = $1`, user.ID); err != nil {
			t.Errorf("cleanup factor test user %s: %v", user.ID, err)
		}
	})
	return user.ID
}

func createFactorIntegrationCredential(ctx context.Context, t *testing.T, q *db.Queries, userID uuid.UUID) []byte {
	t.Helper()

	return testaccount.CreatePasskey(ctx, t, q, userID)
}

func newFactorIntegrationWebAuthn(t *testing.T, q *db.Queries, tx Transacter) *Service {
	t.Helper()

	svc, err := New(Config{
		RPID:             "identity.test",
		RPDisplayName:    "Factor integration test",
		RPOrigins:        []string{"https://identity.test"},
		ChallengeTTL:     time.Minute,
		MockChallengeKey: []byte("factor-integration-mock-key-32b"),
	}, q, q, NewMemoryChallengeStore(), WithTransacter(tx))
	if err != nil {
		t.Fatalf("construct WebAuthn service: %v", err)
	}
	return svc
}

func factorSessionContext(ctx context.Context, user db.User) context.Context {
	return session.WithSession(ctx, session.Session{
		ID: "factor-session", UserID: user.ID.String(), Kind: session.KindAuthenticated,
		AuthVersion: user.AuthVersion, AuthVersionSet: true,
	})
}

func TestIntegrationConcurrentPasskeyDeletionsLeaveOneCredential(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), factorIntegrationTimeout)
	defer cancel()

	pool := openFactorIntegrationPool(ctx, t)
	q := db.New(pool)
	userID := createFactorIntegrationUser(ctx, t, pool, "delete-delete")
	first := createFactorIntegrationCredential(ctx, t, q, userID)
	second := createFactorIntegrationCredential(ctx, t, q, userID)
	admitted, err := q.GetUserByID(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	ctx = factorSessionContext(ctx, admitted)

	barrier := newFactorBeginBarrier(pool, 2)
	svc := newFactorIntegrationWebAuthn(t, q, barrier)
	policy := factorAccountPolicy(ctx, t, pool)
	seedFactorProtection(ctx, t, pool, policy, admitted)
	svc.SetAccountPolicy(policy)

	start := make(chan struct{})
	results := make(chan error, 2)
	for _, credentialID := range [][]byte{first, second} {
		credentialID := append([]byte(nil), credentialID...)
		go func() {
			<-start
			results <- svc.DeleteCredential(ctx, userID, credentialID)
		}()
	}
	close(start)

	var succeeded, refused int
	for range 2 {
		err := <-results
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrAccountNotActive):
			refused++
		default:
			t.Fatalf("concurrent DeleteCredential returned unexpected error: %v", err)
		}
	}
	if succeeded != 1 || refused != 1 {
		t.Fatalf("delete outcomes: succeeded=%d refused_last=%d, want 1 and 1", succeeded, refused)
	}

	remaining, err := q.ListWebauthnCredentialsByUser(ctx, userID)
	if err != nil {
		t.Fatalf("list remaining credentials: %v", err)
	}
	if len(remaining) != 1 {
		t.Fatalf("credentials after simultaneous deletion = %d, want exactly 1", len(remaining))
	}
	current, err := q.GetUserByID(ctx, userID)
	if err != nil || current.AuthVersion != admitted.AuthVersion+1 {
		t.Fatalf("delete race changed version other than once: %v", err)
	}
	svc.tx = pool
	if err := svc.DeleteCredential(factorSessionContext(ctx, current), userID, remaining[0].ID); !errors.Is(err, ErrLastCredential) {
		t.Fatalf("fresh final-passkey deletion = %v, want ErrLastCredential", err)
	}
}

func TestIntegrationPasskeyDeletionRacingMFADisablePreservesLoginPasskey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), factorIntegrationTimeout)
	defer cancel()

	pool := openFactorIntegrationPool(ctx, t)
	q := db.New(pool)
	userID := createFactorIntegrationUser(ctx, t, pool, "delete-mfa")
	credentialID := createFactorIntegrationCredential(ctx, t, q, userID)

	policy := factorAccountPolicy(ctx, t, pool)
	secret, err := policy.ContactCipher.Encrypt(ctx, []byte("JBSWY3DPEHPK3PXP"))
	if err != nil {
		t.Fatal(err)
	}
	if affected, err := q.SetMfaTotpSecret(ctx, db.SetMfaTotpSecretParams{
		ID:                     userID,
		MfaTotpSecretEncrypted: secret,
	}); err != nil || affected != 1 {
		t.Fatalf("store TOTP secret: affected=%d error=%v", affected, err)
	}
	if affected, err := q.EnableMfa(ctx, userID); err != nil || affected != 1 {
		t.Fatalf("enable TOTP: affected=%d error=%v", affected, err)
	}

	// Both services share this barrier and the production users-row mutex. The
	// final passkey is the only factor currently capable of issuing a login
	// session, so deletion must be refused even while TOTP teardown is racing.
	admitted, err := q.GetUserByID(ctx, userID)
	if err != nil {
		t.Fatal("read admitted MFA version failed")
	}
	codec, err := session.NewCookieCodec(session.CookieConfig{Name: "session", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := session.NewManager(session.NewMemoryStore(), codec, session.ManagerConfig{AbsoluteTTL: time.Hour, IdleTTL: time.Hour, AccountState: session.NewDBAccountState(pool)})
	if err != nil {
		t.Fatal(err)
	}
	current, err := manager.Issue(httptest.NewRecorder(), session.IssueParams{UserID: admitted.ID.String(), AuthVersion: admitted.AuthVersion, AuthVersionSet: true,
		DPoPJKT:  base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		Evidence: session.Evidence{PrimaryMethod: session.MethodPasskey, UV: session.UVVerified, TOTPSet: true, TOTP: true, AuthenticatedAt: time.Now().UTC()}})
	if err != nil {
		t.Fatal(err)
	}
	ctx = session.WithSession(ctx, current)
	barrier := newFactorBeginBarrier(pool, 2)
	webAuthnService := newFactorIntegrationWebAuthn(t, q, barrier)
	seedFactorProtection(ctx, t, pool, policy, admitted)
	webAuthnService.SetAccountPolicy(policy)
	mfaService, err := mfa.New(mfa.Config{}, q, policy.ContactCipher, mfa.WithTransacter(barrier))
	if err != nil {
		t.Fatalf("construct MFA service: %v", err)
	}
	mfaService.SetSessions(manager)
	mfaService.SetAccountPolicy(policy)

	start := make(chan struct{})
	deleteResult := make(chan error, 1)
	disableResult := make(chan error, 1)
	go func() {
		<-start
		deleteResult <- webAuthnService.DeleteCredential(ctx, userID, credentialID)
	}()
	go func() {
		<-start
		_, err := mfaService.Disable(ctx, current, mfa.Authorization{UserID: current.UserID, SessionID: current.ID, JKT: current.DPoPJKT,
			AuthVersion: current.AuthVersion, Method: mfa.AuthorizationTOTP, ExpiresAt: time.Now().Add(5 * time.Minute)})
		disableResult <- err
	}()
	close(start)

	if err := <-deleteResult; !errors.Is(err, ErrLastCredential) && !errors.Is(err, ErrAccountNotActive) {
		t.Fatalf("racing final-passkey deletion = %v, want policy or stale authority refusal", err)
	}
	if err := <-disableResult; err != nil {
		t.Fatalf("racing MFA disable: %v", err)
	}

	remaining, err := q.CountWebauthnCredentialsByUser(ctx, userID)
	if err != nil {
		t.Fatalf("count remaining passkeys: %v", err)
	}
	if remaining != 1 {
		t.Fatalf("login-capable passkeys after deletion/MFA race = %d, want 1", remaining)
	}
	user, err := q.GetUserByID(ctx, userID)
	if err != nil {
		t.Fatalf("reload user: %v", err)
	}
	if user.IsMfaEnabled || len(user.MfaTotpSecretEncrypted) != 0 {
		t.Fatalf("MFA disable did not finish atomically: enabled=%v secret_bytes=%d", user.IsMfaEnabled, len(user.MfaTotpSecretEncrypted))
	}
}
