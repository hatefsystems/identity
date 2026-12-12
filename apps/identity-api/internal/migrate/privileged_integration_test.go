package migrate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
)

const publishFixture = `SELECT privileged_auth.publish_metadata_v1(
    $1,sha256(convert_to($2::text,'UTF8')),statement_timestamp(),date_trunc('day',statement_timestamp())+interval '3 days',statement_timestamp()+interval '1 day')`

func TestPrivilegedTrustUpgradeAndPublication(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	database := openTestDB(ctx, t)
	p, err := NewProvider(database)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.UpTo(ctx, 19); err != nil {
		t.Fatal(err)
	}
	if _, err = p.ApplyVersion(ctx, 20, true); err != nil {
		t.Fatal(err)
	}
	if _, err = p.Down(ctx); err == nil {
		t.Fatal("privileged evidence migration allowed rollback")
	}
	var count int
	if err := database.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM privileged_auth.metadata)+
		(SELECT count(*) FROM privileged_auth.profile)+(SELECT count(*) FROM privileged_auth.hardware)+
		(SELECT count(*) FROM privileged_auth.pair)`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("migration seeded privilege: %d, %v", count, err)
	}

	execFixture(ctx, t, database, `CREATE ROLE identity_fixture_privileged_publisher NOLOGIN;
		GRANT USAGE ON SCHEMA privileged_auth TO identity_fixture_privileged_publisher;
		GRANT EXECUTE ON FUNCTION privileged_auth.publish_metadata_v1(bigint,bytea,timestamptz,timestamptz,timestamptz)
		TO identity_fixture_privileged_publisher`)
	t.Cleanup(func() {
		_, _ = database.ExecContext(context.Background(), `DROP OWNED BY identity_fixture_privileged_publisher; DROP ROLE identity_fixture_privileged_publisher`)
	})
	for _, test := range []struct {
		number  int
		content string
		want    bool
	}{
		{11, "synthetic initial content", true},
		{11, "synthetic initial content", true},
		{10, "synthetic rollback", false},
		{11, "synthetic substitution", false},
		{12, "synthetic next content", true},
	} {
		func() {
			tx := beginFixtureTx(ctx, t, database)
			defer func() { _ = tx.Rollback() }()
			if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE identity_fixture_privileged_publisher`); err != nil {
				t.Fatal(err)
			}
			var published bool
			if err := tx.QueryRowContext(ctx, publishFixture, test.number, test.content).Scan(&published); err != nil || published != test.want {
				t.Fatalf("publication revision %d: %v, %v", test.number, published, err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}()
	}
	tx := beginFixtureTx(ctx, t, database)
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE identity_fixture_privileged_publisher`); err != nil {
		t.Fatal(err)
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM privileged_auth.profile`)
	var rejected *pgconn.PgError
	if !errors.As(err, &rejected) || rejected.Code != "42501" {
		t.Fatalf("publisher could reach profile inventory: %v", err)
	}
}

func TestGovernedAccountPairFencing(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	database := openTestDB(ctx, t)
	if err := Up(ctx, database); err != nil {
		t.Fatal(err)
	}
	account := uuid.New()
	execFixture(ctx, t, database, `INSERT INTO public.users(id,email,status) VALUES ($1,'privileged@fixture.invalid','active')`, account)
	execFixture(ctx, t, database, `INSERT INTO public.user_roles(user_id,role_id) VALUES ($1,'support')`, account)
	var version int64
	if err := database.QueryRowContext(ctx, `SELECT auth_version FROM public.users WHERE id=$1`, account).Scan(&version); err != nil {
		t.Fatal(err)
	}
	previousVersion := version
	if _, err := database.ExecContext(ctx, `UPDATE public.users SET privileged_governed=true WHERE id=$1`, account); err == nil {
		t.Fatal("entry through general user mutation succeeded")
	}
	execFixture(ctx, t, database, `GRANT SELECT(id,privileged_governed,auth_version,auth_epoch,status,deleted_at),
		UPDATE (privileged_governed) ON public.users TO identity_session_owner`)
	govern := beginFixtureTx(ctx, t, database)
	defer func() { _ = govern.Rollback() }()
	if _, err := govern.ExecContext(ctx, `SET LOCAL ROLE identity_session_owner`); err != nil {
		t.Fatal(err)
	}
	if _, err := govern.ExecContext(ctx, `UPDATE public.users SET privileged_governed=true WHERE id=$1`, account); err != nil {
		t.Fatal(err)
	}
	if err := govern.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRowContext(ctx, `SELECT auth_version FROM public.users WHERE id=$1`, account).Scan(&version); err != nil || version != previousVersion+1 {
		t.Fatalf("governance did not fence existing authority: %d, %v", version, err)
	}

	var published bool
	if err := database.QueryRowContext(ctx, publishFixture, 1, "fixture").Scan(&published); err != nil || !published {
		t.Fatalf("publish fixture: %v", err)
	}
	profile, primary, shared, backup, dependency := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	execFixture(ctx, t, database, `INSERT INTO privileged_auth.profile
		(id,aaguid,format,attestation_root,attestation_batch,firmware,approved_revision)
		VALUES($1,gen_random_uuid(),'packed',sha256('fixture-root'),sha256('fixture-leaf'),1,sha256('fixture-approval'))`, profile)
	for _, device := range []struct {
		id, dependency uuid.UUID
		label          string
	}{
		{primary, dependency, "primary"},
		{shared, dependency, "shared"},
		{backup, uuid.New(), "backup"},
	} {
		execFixture(ctx, t, database, `INSERT INTO privileged_auth.hardware
			(id,account,credential_digest,key_digest,asset,custody,dependencies,profile,
			 attestation_leaf,metadata_number,metadata_digest,witnessed_at,chain_until)
			VALUES ($1,$2,sha256(convert_to($3::text,'UTF8')),sha256(convert_to($3::text||'-key','UTF8')),gen_random_uuid(),gen_random_uuid(),ARRAY[$4::uuid],$5,
			 sha256('fixture-leaf'),1,sha256('fixture'),clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour')`,
			device.id, account, device.label, device.dependency, profile)
	}
	const pair = `INSERT INTO privileged_auth.pair (account,generation,primary_device,backup_device,witness,operator,activated_at)
		VALUES($1,1,$2,$3,gen_random_uuid(),gen_random_uuid(),clock_timestamp()-interval '30 seconds')`
	for _, disallowed := range []uuid.UUID{primary, shared} {
		if _, err := database.ExecContext(ctx, pair, account, primary, disallowed); err == nil {
			t.Fatal("same device or shared dependency was admitted")
		}
	}
	execFixture(ctx, t, database, pair, account, primary, backup)
	now := time.Now().UTC()
	keyDigest, credentialDigest := sha256.Sum256([]byte("primary-key")), sha256.Sum256([]byte("primary"))
	decision := db.CheckPrivilegedPairParams{
		Account: account, AuthVersion: version, Generation: 1,
		VerifiedAt: pgtype.Timestamptz{Time: now, Valid: true}, Deadline: pgtype.Timestamptz{Time: now.Add(time.Minute), Valid: true},
		CredentialDigest: credentialDigest[:], KeyDigest: keyDigest[:],
	}
	checkFixturePair(ctx, t, database, decision, true)
	stale := decision
	stale.AuthVersion = previousVersion
	checkFixturePair(ctx, t, database, stale, false)
	stale = decision
	stale.Deadline.Time = now.Add(-time.Second)
	checkFixturePair(ctx, t, database, stale, false)
	execFixture(ctx, t, database, `UPDATE privileged_auth.hardware SET revoked_at=clock_timestamp() WHERE id=$1`, backup)
	checkFixturePair(ctx, t, database, decision, false)
	// The independent record stays contained even after the last membership
	// is removed. Changing back to an ordinary account is forbidden.
	execFixture(ctx, t, database, `DELETE FROM public.user_roles WHERE user_id=$1`, account)
	if _, err := database.ExecContext(ctx, `INSERT INTO public.user_roles(user_id,role_id) VALUES ($1,'support')`, account); err == nil {
		t.Fatal("legacy role grant accepted a governed account")
	}
	if _, err := database.ExecContext(ctx, `UPDATE public.users SET privileged_governed=false WHERE id=$1`, account); err == nil {
		t.Fatal("demotion cleared the consumer recovery fence")
	}
}

func checkFixturePair(ctx context.Context, t *testing.T, database *sql.DB, decision db.CheckPrivilegedPairParams, expected bool) {
	t.Helper()
	conn, err := database.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.Raw(func(raw any) error {
		q := db.New(raw.(*stdlib.Conn).Conn())
		allowed, err := q.CheckPrivilegedPair(ctx, decision)
		if err != nil || allowed != expected {
			t.Errorf("live pair: got %v, want %v, error %v", allowed, expected, err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPrivilegedMetadataWaitsForDecisionGuard(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	database := openTestDB(ctx, t)
	if err := Up(ctx, database); err != nil {
		t.Fatal(err)
	}
	decision := beginFixtureTx(ctx, t, database)
	defer func() { _ = decision.Rollback() }()
	if _, err := decision.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared(5400001::bigint)`); err != nil {
		t.Fatal(err)
	}
	published := make(chan error, 1)
	go func() {
		var accepted bool
		err := database.QueryRowContext(ctx, publishFixture, 1, "fixture policy guard").Scan(&accepted)
		if err == nil && !accepted {
			err = errors.New("publication was denied")
		}
		published <- err
	}()
	wait, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var waiting bool
		if err := decision.QueryRowContext(wait, `SELECT EXISTS (
			SELECT FROM pg_locks WHERE locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
			AND classid=0 AND objid=5400001 AND objsubid=1 AND NOT granted)`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case <-wait.Done():
			t.Fatal("PostgreSQL did not observe publication waiting")
		case err := <-published:
			t.Fatalf("publication bypassed the deciding guard: %v", err)
		case <-tick.C:
		}
	}
	if err := decision.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-published:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func beginFixtureTx(ctx context.Context, t *testing.T, database *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}
