//go:build integration

// Integration tests for Task 4.6, exercising the recovery-code service against
// real PostgreSQL.
//
// The unit tests in service_test.go run without a Transacter, so every atomicity
// claim the design rests on — the FOR UPDATE row lock, the physical delete inside
// the same transaction as the match, the all-or-nothing regeneration — is
// unverified there. These tests close that gap by driving the service with a real
// pgxpool and a migrated schema.
//
// They require a run-owned disposable PostgreSQL instance addressed by DATABASE_URL.
// The mandatory Nx security-DB target
// checks the variable before invoking this integration-tagged package.
//
// With DATABASE_URL set, run the DB-backed packages serially:
//
//	npm exec -- nx run identity-api:test-security-db --skipNxCache
//
// Some integration packages still provision or clean shared fixture state, so
// the mandatory suite keeps packages serial. Migration tests own separate
// disposable databases; the forward-only baseline cannot be reset by Down.
//
// Coverage:
//   - Verify consumes exactly one row and the row is physically deleted, not
//     used_at-stamped.
//   - Several concurrent submissions of one code: exactly one succeeds.
//   - Regeneration destroys the whole previous batch atomically.
//   - A code belonging to another account is refused.
//   - A non-active account is refused against the real users.status CHECK.
package recovery

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/migrate"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
)

// testTimeout bounds the whole lifecycle per test run.
const testTimeout = 2 * time.Minute

// openTestPool applies the embedded migrations and returns a connection pool,
// skipping the test when DATABASE_URL is unset or the database is unreachable.
//
// MinConns/MaxConns are raised because the concurrency test needs several
// simultaneous transactions: with a single connection the racing Verify calls
// would serialize behind each other at the pool rather than at the row lock, and
// the test would pass without ever exercising FOR UPDATE.
func openTestPool(ctx context.Context, t *testing.T) *pgxpool.Pool {
	t.Helper()

	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Fatal("DATABASE_URL is required for integration-tag recovery tests")
	}

	sqldb, err := migrate.Open(ctx, url)
	if err != nil {
		t.Fatalf("open recovery integration database: %v", err)
	}
	if err := migrate.Up(ctx, sqldb); err != nil {
		_ = sqldb.Close()
		t.Fatalf("apply migrations: %v", err)
	}
	_ = sqldb.Close()

	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatalf("parse DATABASE_URL: %v", err)
	}
	cfg.MinConns = 2
	if cfg.MaxConns < 8 {
		cfg.MaxConns = 8
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open recovery integration pool: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatalf("ping recovery integration database: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// newIntegrationService builds the real service over the pool: queries through
// the sqlc layer and transactions opened on the pool itself, which is the exact
// wiring cmd/server uses.
func newIntegrationService(t *testing.T, pool *pgxpool.Pool) *Service {
	t.Helper()

	svc, err := New(Config{}, db.New(pool), WithTransacter(pool))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc
}

// createTestUser inserts an active account and registers a physical cleanup. The
// recovery_codes FK is ON DELETE CASCADE, so removing the user removes its codes
// and leaves no residue for the next run's unique index to collide with.
func createTestUser(ctx context.Context, t *testing.T, pool *pgxpool.Pool, email string) uuid.UUID {
	t.Helper()

	q := db.New(pool)
	// Allocate run-owned identities; never adopt or clear a previous fixture.
	email = uuid.NewString() + "." + email
	user, err := q.CreateUser(ctx, db.CreateUserParams{Email: &email, Status: "active"})
	if err != nil {
		t.Fatalf("CreateUser %s: %v", email, err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := pool.Exec(cleanupCtx, `DELETE FROM users WHERE id = $1`, user.ID); err != nil {
			t.Errorf("cleanup user %s: %v", email, err)
		}
	})
	return user.ID
}

// countRows reports the raw number of recovery_codes rows for a user, ignoring
// used_at. CountActiveRecoveryCodes filters on `used_at IS NULL`, so it alone
// cannot distinguish a physically deleted row from one merely stamped as used;
// this does.
func countRows(ctx context.Context, t *testing.T, pool *pgxpool.Pool, userID uuid.UUID) int {
	t.Helper()

	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM recovery_codes WHERE user_id = $1`, userID).Scan(&n); err != nil {
		t.Fatalf("count recovery_codes rows: %v", err)
	}
	return n
}

func TestIntegrationVerifyPhysicallyDeletesOneRow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	pool := openTestPool(ctx, t)
	svc := newIntegrationService(t, pool)
	q := db.New(pool)
	userID := createTestUser(ctx, t, pool, "recovery-consume@test.local")

	batch, err := svc.Generate(ctx, userID, 0, "")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if got := countRows(ctx, t, pool, userID); got != batch.Count {
		t.Fatalf("rows after Generate = %d, want %d", got, batch.Count)
	}

	if err := svc.Verify(ctx, userID, batch.Codes[0], ""); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	active, err := q.CountActiveRecoveryCodes(ctx, userID)
	if err != nil {
		t.Fatalf("CountActiveRecoveryCodes: %v", err)
	}
	if want := int64(batch.Count - 1); active != want {
		t.Errorf("active codes = %d, want %d", active, want)
	}
	// The decisive assertion: the raw row count dropped too. A used_at stamp
	// would leave the row present and this would still read batch.Count.
	if got := countRows(ctx, t, pool, userID); got != batch.Count-1 {
		t.Errorf("raw rows = %d, want %d; the consumed code was not physically deleted", got, batch.Count-1)
	}

	// Replay against the real schema: the row is gone, so the indexed lookup
	// misses.
	if err := svc.Verify(ctx, userID, batch.Codes[0], ""); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("replayed Verify = %v, want ErrInvalidCode", err)
	}
	// Sibling codes are unaffected.
	if err := svc.Verify(ctx, userID, batch.Codes[1], ""); err != nil {
		t.Errorf("Verify of a sibling code = %v, want nil", err)
	}
}

func TestIntegrationPrivilegedAccountCannotUseConsumerRecoveryCodes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	pool := openTestPool(ctx, t)
	svc := newIntegrationService(t, pool)
	account := createTestUser(ctx, t, pool, "privileged-recovery@test.local")
	batch, err := svc.Generate(ctx, account, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	q := db.New(pool)
	if err := q.AssignRoleToUser(ctx, db.AssignRoleToUserParams{UserID: account, RoleID: "dpo"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Verify(ctx, account, batch.Codes[0], ""); !errors.Is(err, ErrAccountNotActive) {
		t.Fatalf("consumer verification for privileged account: %v", err)
	}
	if _, err := svc.Generate(ctx, account, 0, ""); !errors.Is(err, ErrAccountNotActive) {
		t.Fatalf("consumer code generation for privileged account: %v", err)
	}
	// The fixture enters governance inside the restricted owner role. Removing
	// all membership must leave the saved-code boundary in force at the current
	// account revision. Production does not grant this fixture access.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := pglock.LockSessionPolicy(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := pglock.LockAccount(ctx, tx, account); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `GRANT SELECT (id), UPDATE (privileged_governed) ON public.users TO identity_session_owner;
		SET LOCAL ROLE identity_session_owner`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE public.users SET privileged_governed=true WHERE id=$1`, account); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `RESET ROLE;
		REVOKE SELECT (id), UPDATE (privileged_governed) ON public.users FROM identity_session_owner`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.New(tx).RemoveRoleFromUser(ctx, db.RemoveRoleFromUserParams{UserID: account, RoleID: "dpo"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	state, err := q.GetAccountAuthState(ctx, account)
	if err != nil || !state.PrivilegedGoverned {
		t.Fatalf("fixture governance was not retained: %v", err)
	}
	if err := svc.Verify(ctx, account, batch.Codes[0], ""); !errors.Is(err, ErrAccountNotActive) {
		t.Fatalf("consumer verification after governed role removal: %v", err)
	}
	if _, err := svc.Generate(ctx, account, state.AuthVersion, ""); !errors.Is(err, ErrAccountNotActive) {
		t.Fatalf("consumer code generation after governed role removal: %v", err)
	}
	if _, err := svc.Status(ctx, account); !errors.Is(err, ErrAccountNotActive) {
		t.Fatalf("consumer code status after governed role removal: %v", err)
	}
	if rows := countRows(ctx, t, pool, account); rows != batch.Count {
		t.Fatalf("denied recovery changed the saved-code inventory: %d", rows)
	}
}

// TestIntegrationConcurrentVerifyAllowsOneWinner is the test the whole atomicity
// design exists for: several clients submit the identical code at the same
// instant. The FOR UPDATE lock plus the delete-in-the-same-transaction mean the
// losers block on the lock, then find the row gone under READ COMMITTED
// re-evaluation and fail. Exactly one must win, and exactly one row must
// disappear.
func TestIntegrationConcurrentVerifyAllowsOneWinner(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	pool := openTestPool(ctx, t)
	svc := newIntegrationService(t, pool)
	userID := createTestUser(ctx, t, pool, "recovery-race@test.local")

	batch, err := svc.Generate(ctx, userID, 0, "")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	code := batch.Codes[0]

	const racers = 8
	var start sync.WaitGroup
	var done sync.WaitGroup
	start.Add(1)
	done.Add(racers)

	results := make([]error, racers)
	for i := 0; i < racers; i++ {
		go func(idx int) {
			defer done.Done()
			// Release every goroutine from the same barrier so the transactions
			// genuinely overlap and actually contend for the row lock.
			start.Wait()
			results[idx] = svc.Verify(ctx, userID, code, "")
		}(i)
	}
	start.Done()
	done.Wait()

	winners, losers := 0, 0
	for i, err := range results {
		switch {
		case err == nil:
			winners++
		case errors.Is(err, ErrInvalidCode):
			losers++
		default:
			t.Errorf("racer %d returned an unexpected error: %v", i, err)
		}
	}
	if winners != 1 {
		t.Errorf("%d concurrent verifications succeeded, want exactly 1 (double-spend)", winners)
	}
	if losers != racers-1 {
		t.Errorf("%d concurrent verifications were refused with ErrInvalidCode, want %d", losers, racers-1)
	}

	// A single code was spent, no matter how the two transactions interleaved.
	if got := countRows(ctx, t, pool, userID); got != batch.Count-1 {
		t.Errorf("raw rows = %d, want %d; the race consumed the wrong number of codes", got, batch.Count-1)
	}
}

// TestIntegrationRegenerateInvalidatesPreviousBatch proves a regeneration is
// all-or-nothing against the real database: every code from the old batch is
// gone, exactly one batch survives, and the new codes work.
func TestIntegrationRegenerateInvalidatesPreviousBatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	pool := openTestPool(ctx, t)
	svc := newIntegrationService(t, pool)
	userID := createTestUser(ctx, t, pool, "recovery-regen@test.local")

	first, err := svc.Generate(ctx, userID, 0, "")
	if err != nil {
		t.Fatalf("Generate first batch: %v", err)
	}
	second, err := svc.Generate(ctx, userID, 0, "")
	if err != nil {
		t.Fatalf("Generate second batch: %v", err)
	}

	// Never a union of the two batches.
	if got := countRows(ctx, t, pool, userID); got != second.Count {
		t.Errorf("rows after regeneration = %d, want %d", got, second.Count)
	}

	for i, code := range first.Codes {
		if err := svc.Verify(ctx, userID, code, ""); !errors.Is(err, ErrInvalidCode) {
			t.Errorf("old-batch code %d verified with %v, want ErrInvalidCode", i, err)
		}
	}
	if err := svc.Verify(ctx, userID, second.Codes[0], ""); err != nil {
		t.Errorf("new-batch code = %v, want nil", err)
	}
}

// TestIntegrationConcurrentGenerateLeavesOneWholeBatch exercises the stable
// users-row mutex rather than relying on recovery-code rows to serialize the
// replacement. The user intentionally starts with no codes: without the mutex,
// every DELETE can observe an empty table and concurrent inserts may leave a
// union of independently returned batches live.
func TestIntegrationConcurrentGenerateLeavesOneWholeBatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	pool := openTestPool(ctx, t)
	svc := newIntegrationService(t, pool)
	userID := createTestUser(ctx, t, pool, "recovery-concurrent-regen@test.local")

	const racers = 8
	var start sync.WaitGroup
	var done sync.WaitGroup
	start.Add(1)
	done.Add(racers)

	results := make([]*GenerateResult, racers)
	errs := make([]error, racers)
	for i := 0; i < racers; i++ {
		go func(idx int) {
			defer done.Done()
			start.Wait()
			results[idx], errs[idx] = svc.Generate(ctx, userID, 0, "")
		}(i)
	}
	start.Done()
	done.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("Generate racer %d: %v", i, err)
		}
	}
	if got := countRows(ctx, t, pool, userID); got != defaultCount {
		t.Fatalf("rows after concurrent Generate = %d, want one batch of %d", got, defaultCount)
	}

	rows, err := pool.Query(ctx, `SELECT code_hash FROM recovery_codes WHERE user_id = $1`, userID)
	if err != nil {
		t.Fatalf("query surviving hashes: %v", err)
	}
	defer rows.Close()
	surviving := make(map[string]struct{}, defaultCount)
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			t.Fatalf("scan surviving hash: %v", err)
		}
		surviving[hash] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate surviving hashes: %v", err)
	}

	matchingBatches := 0
	for i, result := range results {
		matches := 0
		for _, code := range result.Codes {
			if _, ok := surviving[hashCode(nil, Normalize(code))]; ok {
				matches++
			}
		}
		switch matches {
		case 0:
			// This complete batch was superseded by a later regeneration.
		case result.Count:
			matchingBatches++
		default:
			t.Errorf("returned batch %d partially survived: %d/%d hashes", i, matches, result.Count)
		}
	}
	if matchingBatches != 1 {
		t.Errorf("surviving rows match %d complete returned batches, want exactly 1", matchingBatches)
	}
}

// TestIntegrationGenerateContendsOnUserRow proves Generate actually takes the
// stable account mutex. A transaction holding that row forces Generate to time
// out before it can delete or insert recovery-code rows; after release, an
// ordinary call succeeds.
func TestIntegrationGenerateContendsOnUserRow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	pool := openTestPool(ctx, t)
	svc := newIntegrationService(t, pool)
	userID := createTestUser(ctx, t, pool, "recovery-user-lock@test.local")

	blocker, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin blocker: %v", err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if _, err := db.New(blocker).GetUserByIDForUpdate(ctx, userID); err != nil {
		t.Fatalf("lock user row: %v", err)
	}

	blockedCtx, blockedCancel := context.WithTimeout(ctx, 500*time.Millisecond)
	_, err = svc.Generate(blockedCtx, userID, 0, "")
	blockedCancel()
	if err == nil {
		t.Fatal("Generate completed while another transaction held the user row lock")
	}
	if got := countRows(ctx, t, pool, userID); got != 0 {
		t.Fatalf("blocked Generate changed %d recovery rows, want 0", got)
	}

	if err := blocker.Commit(ctx); err != nil {
		t.Fatalf("release user row lock: %v", err)
	}
	if _, err := svc.Generate(ctx, userID, 0, ""); err != nil {
		t.Fatalf("Generate after releasing user row lock: %v", err)
	}
	if got := countRows(ctx, t, pool, userID); got != defaultCount {
		t.Fatalf("rows after unblocked Generate = %d, want %d", got, defaultCount)
	}
}

// TestIntegrationCrossUserCodeRefused confirms the user_id predicate on the
// lookup, not just the hash match: idx_recovery_codes_hash is globally unique
// rather than per-user, so without that predicate a stolen code would verify
// under whichever session presented it.
func TestIntegrationCrossUserCodeRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	pool := openTestPool(ctx, t)
	svc := newIntegrationService(t, pool)
	victimID := createTestUser(ctx, t, pool, "recovery-victim@test.local")
	attackerID := createTestUser(ctx, t, pool, "recovery-attacker@test.local")

	victimBatch, err := svc.Generate(ctx, victimID, 0, "")
	if err != nil {
		t.Fatalf("Generate for the victim: %v", err)
	}
	if _, err := svc.Generate(ctx, attackerID, 0, ""); err != nil {
		t.Fatalf("Generate for the attacker: %v", err)
	}

	// The attacker holds a valid session for their own account and submits the
	// victim's code.
	if err := svc.Verify(ctx, attackerID, victimBatch.Codes[0], ""); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("cross-user Verify = %v, want ErrInvalidCode", err)
	}
	if got := countRows(ctx, t, pool, victimID); got != victimBatch.Count {
		t.Errorf("victim rows = %d, want %d; a cross-user attempt consumed a code", got, victimBatch.Count)
	}
	// And the code still works for its rightful owner.
	if err := svc.Verify(ctx, victimID, victimBatch.Codes[0], ""); err != nil {
		t.Errorf("victim's own Verify after the attempt = %v, want nil", err)
	}
}

// TestIntegrationNonActiveAccountRefused exercises the account-status gate
// against the real users.status CHECK constraint, so the gate is proven against
// the states the database actually allows rather than a fake's string field.
func TestIntegrationNonActiveAccountRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	pool := openTestPool(ctx, t)
	svc := newIntegrationService(t, pool)
	q := db.New(pool)
	userID := createTestUser(ctx, t, pool, "recovery-suspended@test.local")

	batch, err := svc.Generate(ctx, userID, 0, "")
	if err != nil {
		t.Fatalf("Generate while active: %v", err)
	}

	for _, status := range []string{"suspended", "pending_verification", "pending_deletion"} {
		if _, err := q.UpdateUserStatus(ctx, db.UpdateUserStatusParams{ID: userID, Status: status}); err != nil {
			t.Fatalf("UpdateUserStatus %s: %v", status, err)
		}

		if _, err := svc.Generate(ctx, userID, 0, ""); !errors.Is(err, ErrAccountNotActive) {
			t.Errorf("Generate for a %s account = %v, want ErrAccountNotActive", status, err)
		}
		if _, err := svc.Status(ctx, userID); !errors.Is(err, ErrAccountNotActive) {
			t.Errorf("Status for a %s account = %v, want ErrAccountNotActive", status, err)
		}
		if err := svc.Verify(ctx, userID, batch.Codes[0], ""); !errors.Is(err, ErrAccountNotActive) {
			t.Errorf("Verify for a %s account = %v, want ErrAccountNotActive", status, err)
		}
		if got := countRows(ctx, t, pool, userID); got != batch.Count {
			t.Fatalf("a refused %s account lost codes: rows = %d, want %d", status, got, batch.Count)
		}
	}

	// Reinstatement restores access to the untouched batch.
	if _, err := q.UpdateUserStatus(ctx, db.UpdateUserStatusParams{ID: userID, Status: "active"}); err != nil {
		t.Fatalf("UpdateUserStatus active: %v", err)
	}
	if err := svc.Verify(ctx, userID, batch.Codes[0], ""); err != nil {
		t.Errorf("Verify after reinstatement = %v, want nil", err)
	}
}

type regenerationAdmissionStore struct {
	Store
	admitted chan struct{}
}

func (s *regenerationAdmissionStore) GetUserByID(ctx context.Context, id uuid.UUID) (db.User, error) {
	user, err := s.Store.GetUserByID(ctx, id)
	close(s.admitted)
	return user, err
}

func TestIntegrationGenerationFencesAdmittedVersionAfterRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	pool := openTestPool(ctx, t)
	id := createTestUser(ctx, t, pool, "version-fence@test.local")
	initial := newIntegrationService(t, pool)
	oldBatch, err := initial.Generate(ctx, id, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	revocation, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = revocation.Rollback(context.Background()) }()
	if err := pglock.LockAccount(ctx, revocation, id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.New(revocation).GetUserByIDForUpdate(ctx, id); err != nil {
		t.Fatal(err)
	}
	store := &regenerationAdmissionStore{Store: db.New(pool), admitted: make(chan struct{})}
	svc, err := New(Config{}, store, WithTransacter(pool))
	if err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		result *GenerateResult
		err    error
	}
	done := make(chan outcome, 1)
	go func() { res, err := svc.Generate(ctx, id, 0, ""); done <- outcome{res, err} }()
	select {
	case <-store.admitted:
	case <-ctx.Done():
		t.Fatal("generation was never admitted")
	}
	if err := db.New(revocation).RevokeUserCredentials(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := revocation.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var result outcome
	select {
	case result = <-done:
	case <-ctx.Done():
		t.Fatal("generation did not finish after revocation")
	}
	if result.result != nil || !errors.Is(result.err, ErrAccountNotActive) {
		t.Fatalf("stale Generate = %v, %v", result.result, result.err)
	}
	if got := countRows(ctx, t, pool, id); got != oldBatch.Count {
		t.Fatalf("stale Generate changed row count: %d", got)
	}
	for _, code := range oldBatch.Codes {
		if err := initial.Verify(ctx, id, code, ""); err != nil {
			t.Fatalf("old batch was changed: %v", err)
		}
	}
	if _, err := initial.Generate(ctx, id, 1, ""); err != nil {
		t.Fatalf("fresh version rejected: %v", err)
	}
}
