//go:build integration

package migrate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/fixturefault"
	"github.com/hatefsystems/identity/apps/identity-api/internal/legalpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privileged"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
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
	if _, err := database.ExecContext(ctx, `UPDATE privileged_auth.profile SET firmware=2 WHERE id=$1`, profile); err == nil {
		t.Fatal("an approved profile changed under existing hardware")
	}
	profileRevoke := beginFixtureTx(ctx, t, database)
	defer func() { _ = profileRevoke.Rollback() }()
	if _, err := profileRevoke.ExecContext(ctx, `UPDATE privileged_auth.profile SET revoked_at=clock_timestamp() WHERE id=$1`, profile); err != nil {
		t.Fatal(err)
	}
	if _, err := profileRevoke.ExecContext(ctx, `UPDATE privileged_auth.profile SET revoked_at=NULL WHERE id=$1`, profile); err == nil {
		t.Fatal("profile withdrawal was reversible")
	}
	if err := profileRevoke.Rollback(); err != nil {
		t.Fatal(err)
	}
	stale := decision
	stale.AuthVersion = previousVersion
	checkFixturePair(ctx, t, database, stale, false)
	stale = decision
	stale.Deadline.Time = now.Add(-time.Second)
	checkFixturePair(ctx, t, database, stale, false)
	stale.Deadline = pgtype.Timestamptz{}
	checkFixturePair(ctx, t, database, stale, false)
	stale.Deadline = pgtype.Timestamptz{InfinityModifier: pgtype.Infinity, Valid: true}
	checkFixturePair(ctx, t, database, stale, false)
	containFixtureHardware(ctx, t, database, account, primary, backup, version)
	if err := database.QueryRowContext(ctx, publishFixture, 1, "fixture").Scan(&published); err != nil || !published {
		t.Fatalf("restore fixture metadata: %v", err)
	}
	decision.AuthVersion += 2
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

func containFixtureHardware(ctx context.Context, t *testing.T, database *sql.DB, account, primary, backup uuid.UUID, version int64) {
	t.Helper()
	var name, cluster string
	if err := database.QueryRowContext(ctx, "SELECT current_database(), current_setting('cluster_name')").Scan(&name, &cluster); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	login, password := "fixture_containment_"+uuid.NewString()[:8], uuid.NewString()
	role := pgx.Identifier{login}.Sanitize()
	execFixture(ctx, t, database, "CREATE ROLE "+role+" LOGIN NOINHERIT PASSWORD '"+password+"'")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), testTimeout)
		defer cancel()
		execFixture(cleanup, t, database, "DROP OWNED BY "+role+"; DROP ROLE "+role)
	})
	actor := uuid.New()
	const workload = "spiffe://fixture.invalid/operator"
	const subject = "identity.audit.fixture"
	execFixture(ctx, t, database, `INSERT INTO public.operator_role_notice_binding(login,actor_id,actor_spiffe_id,audit_subject)
		VALUES ($1,$2,$3,$4)`, login, actor, workload, subject)
	execFixture(ctx, t, database, "GRANT USAGE ON SCHEMA privileged_auth TO "+role)
	execFixture(ctx, t, database, "GRANT EXECUTE ON FUNCTION privileged_auth.contain_hardware_v1(uuid,uuid,uuid),"+
		" privileged_auth.confirm_containment_v1(uuid,uuid,uuid) TO "+role)
	installation := sha256.Sum256([]byte(name))
	execFixture(ctx, t, database, "ALTER DATABASE "+pgx.Identifier{name}.Sanitize()+
		" SET identity.session_configuration_v1='"+hex.EncodeToString(installation[:])+"'")
	dsn, err := url.Parse(os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal("parse owned database fixture URL")
	}
	dsn.Path, dsn.User = "/"+name, url.UserPassword(login, password)
	pool, err := session.OpenPrivilegedContainmentPrimary(ctx, dsn.String(), session.PrimaryIdentity{
		Cluster: cluster, Database: name, Role: login, Installation: installation, Fence: func(context.Context) error { return nil },
	})
	if err != nil {
		t.Fatal("restricted containment role did not pass the effective privilege probe")
	}
	defer pool.Close()
	cfg.Database, cfg.User, cfg.Password = name, login, password
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal("connect restricted containment login")
	}
	defer func() { _ = conn.Close(context.Background()) }()
	queries := db.New(conn)
	if _, err := conn.Exec(ctx, `UPDATE privileged_auth.hardware SET revoked_at=clock_timestamp()`); err == nil {
		t.Fatal("containment login gained direct hardware writes")
	}
	execFixture(ctx, t, database, "DELETE FROM privileged_auth.metadata")
	operation := uuid.New()
	op := db.ContainPrivilegedHardwareParams{OperationID: operation, Account: account, Device: backup}
	held := beginFixtureTx(ctx, t, database)
	defer func() { _ = held.Rollback() }()
	if _, err := held.ExecContext(ctx, `SELECT pg_advisory_xact_lock(public.security_notice_account_key($1))`, account); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		ok, err := queries.ContainPrivilegedHardware(ctx, op)
		if err == nil && !ok {
			err = errors.New("authorized hardware containment denied")
		}
		done <- err
	}()
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := held.QueryRowContext(wait, `SELECT cardinality(pg_blocking_pids($1))>0`, conn.PgConn().PID()).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("containment bypassed the account lock: %v", err)
		case <-wait.Done():
			t.Fatal("PostgreSQL did not observe containment waiting")
		case <-ticker.C:
		}
	}
	if err := held.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-wait.Done():
		t.Fatal(wait.Err())
	}
	receipt := db.ConfirmPrivilegedContainmentParams{OperationID: operation, Account: account, Device: backup}
	if ok, err := privileged.ConfirmContainment(ctx, session.PrimaryDB{Pool: pool}, operation, account, backup); err != nil || !ok {
		t.Fatalf("original operator receipt unavailable: %v", err)
	}
	receipt.Device = primary
	if ok, err := queries.ConfirmPrivilegedContainment(ctx, receipt); err != nil || ok {
		t.Fatalf("receipt accepted a substituted device: %v", err)
	}
	if ok, err := queries.ContainPrivilegedHardware(ctx, op); err != nil || ok {
		t.Fatalf("replayed denial was accepted as a new mutation: %v", err)
	}
	op.Device = primary
	if _, err := queries.ContainPrivilegedHardware(ctx, op); err == nil {
		t.Fatal("reused operation was allowed to revoke the surviving device")
	}
	var after int64
	var primaryRevoked, backupRevoked bool
	var raw string
	if err := database.QueryRowContext(ctx, `SELECT u.auth_version, a.revoked_at IS NOT NULL, b.revoked_at IS NOT NULL, o.payload
		FROM public.users u JOIN privileged_auth.hardware a ON a.account=u.id AND a.id=$2
		JOIN privileged_auth.hardware b ON b.account=u.id AND b.id=$3
		JOIN public.event_outbox o ON o.id=$4 AND o.subject=$5 AND o.admin_action
		WHERE u.id=$1`, account, primary, backup, operation, subject).Scan(&after, &primaryRevoked, &backupRevoked, &raw); err != nil ||
		after != version+1 || primaryRevoked || !backupRevoked {
		t.Fatalf("containment and audit did not commit as one scoped change: %v", err)
	}
	envelope, err := audit.DecodeEnvelope([]byte(raw))
	if err != nil || envelope.EventID != operation || envelope.ActorID != actor.String() || envelope.ActorSPIFFEID != workload ||
		envelope.SubjectID != account.String() || envelope.EventType != "admin.privileged.hardware.revoked" {
		t.Fatalf("committed containment audit did not meet its wire contract: %v", err)
	}
	checkUnknownContainment(ctx, t, database, pool, account, primary, after)
}

func checkUnknownContainment(ctx context.Context, t *testing.T, database *sql.DB, pool *pgxpool.Pool, account, device uuid.UUID, version int64) {
	t.Helper()
	for _, committed := range []bool{false, true} {
		operation := uuid.New()
		faulted, observed, err := fixturefault.CommitPool(ctx, pool, committed)
		if err != nil {
			t.Fatal("open fault-injection connection")
		}
		err = privileged.ContainHardware(ctx, session.PrimaryDB{Pool: faulted}, operation, account, device)
		faulted.Close()
		if !observed() || !errors.Is(err, session.ErrSQLCommitUnknown) {
			t.Fatalf("containment disclosed a definitive outcome when the commit acknowledgement was lost: %v", err)
		}
		got, err := privileged.ConfirmContainment(ctx, session.PrimaryDB{Pool: pool}, operation, account, device)
		if err != nil || got != committed {
			t.Fatalf("containment receipt disagrees with the commit delivered to PostgreSQL: %v, %v", got, err)
		}
		if committed {
			version++
		}
		var current int64
		var revoked, audited bool
		if err := database.QueryRowContext(ctx, `SELECT u.auth_version,h.revoked_at IS NOT NULL,
			EXISTS(SELECT FROM public.event_outbox o WHERE o.id=$3 AND o.admin_action)
			FROM public.users u JOIN privileged_auth.hardware h ON h.account=u.id AND h.id=$2
			WHERE u.id=$1`, account, device, operation).Scan(&current, &revoked, &audited); err != nil ||
			current != version || revoked != committed || audited != committed {
			t.Fatalf("uncertain containment left partial state: %v", err)
		}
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

func TestPrivilegedAdminLegalActionPolicy(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	database := openTestDB(ctx, t)
	if err := Up(ctx, database); err != nil {
		t.Fatal(err)
	}

	// Disposable authority must be fenced even when the caller has DPO permission.
	var hasConstraint bool
	if err := database.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT FROM pg_catalog.pg_constraint
		WHERE conrelid = 'privileged_auth.reauthentication'::regclass
		  AND conname = 'reauthentication_purpose_check')`).Scan(&hasConstraint); err != nil || !hasConstraint {
		t.Fatalf("migration 25 named purpose constraint missing: %v %v", hasConstraint, err)
	}
	dpo := uuid.New()
	execFixture(ctx, t, database, `INSERT INTO public.users(id,email,status) VALUES ($1,$2,'active')`, dpo, "dpo-m25@example.test")
	execFixture(ctx, t, database, `INSERT INTO public.user_roles(user_id,role_id) VALUES ($1,'dpo')`, dpo)
	target := uuid.New()
	var allowed, reviewReadAllowed bool
	if err := database.QueryRowContext(ctx, `SELECT
		privileged_auth.action_allowed($1,'legal.holds.apply',$2),
		privileged_auth.action_allowed($1,'legal.holds.reviews.read',$2)`, dpo, target).Scan(&allowed, &reviewReadAllowed); err != nil || allowed || reviewReadAllowed {
		t.Fatalf("action permission opened without disposable policy: apply=%v reviews=%v err=%v", allowed, reviewReadAllowed, err)
	}
	policyID := uuid.New()
	artifact, err := json.Marshal(legalpolicy.Policy{
		ID: policyID, ApprovalReference: "migration-25-fixture", Fixture: true,
		ContextRetentionSeconds: 3600, ReleasedHoldRetentionSeconds: 3600,
		ContextClock: legalpolicy.ClockCreatedAt, ReleasedHoldClock: legalpolicy.ClockReleasedAt,
		HoldTombstoneFields: legalpolicy.HoldTombstoneFields(), HoldTombstoneLifetime: legalpolicy.LifetimeNoExpiry,
	})
	if err != nil {
		t.Fatal(err)
	}
	execFixture(ctx, t, database, `INSERT INTO public.legal_governance_policies
		(id,artifact,installed_by,operator_identity,action_id,installed_environment)
		VALUES ($1,$2::jsonb,$3,'spiffe://identity.test/migration-fixture',$4,'test')`, policyID, string(artifact), uuid.New(), uuid.New())
	execFixture(ctx, t, database, `INSERT INTO public.legal_governance_baseline(singleton,policy_id) VALUES (true,$1)`, policyID)
	var nilTargetAllowed, statusWriteAllowed bool
	if err := database.QueryRowContext(ctx, `SELECT
		privileged_auth.action_allowed($1,'legal.holds.apply',$2),
		privileged_auth.action_allowed($1,'legal.holds.apply',$3),
		privileged_auth.action_allowed($1,'admin.users.status.write',$2)`,
		dpo, target, uuid.Nil).Scan(&allowed, &nilTargetAllowed, &statusWriteAllowed); err != nil {
		t.Fatal(err)
	}
	if !allowed || nilTargetAllowed || statusWriteAllowed {
		t.Fatalf("unexpected action matrix: legal=%v nil=%v status=%v", allowed, nilTargetAllowed, statusWriteAllowed)
	}
	var purposeAdmitted bool
	if err := database.QueryRowContext(ctx, `SELECT
		privileged_auth.action_allowed($1,'legal.holds.reviews.read',$2),
		EXISTS (
			SELECT 1 FROM pg_catalog.pg_constraint
			WHERE conrelid = 'privileged_auth.reauthentication'::regclass
			  AND conname = 'reauthentication_purpose_check'
			  AND pg_catalog.pg_get_constraintdef(oid) LIKE '%legal.holds.reviews.read%'
		)`, dpo, target).Scan(&reviewReadAllowed, &purposeAdmitted); err != nil || !reviewReadAllowed || !purposeAdmitted {
		t.Fatalf("hold review disclosure purpose: allowed=%v constraint=%v err=%v", reviewReadAllowed, purposeAdmitted, err)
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
