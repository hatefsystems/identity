package migrate

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/hatefsystems/identity/apps/identity-api/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
)

func TestBundledBaselineInventory(t *testing.T) {
	t.Parallel()
	entries, err := db.Migrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	expected := []string{"00001_initial_schema.sql", "00002_registration_attempts.sql", "00003_username_reservations.sql", "00004_geography_catalog.sql", "00005_private_account_data.sql", "00006_optional_email_contact_evidence.sql", "00007_account_deletion_action_proofs.sql", "00008_password_change_action_proofs.sql", "00009_first_passkey_enrollment_action_proofs.sql", "00010_mfa_enrollment_authorization.sql", "00011_contact_management.sql", "00012_private_profile_revision.sql", "00013_reject_whitespace_only_email.sql", "00014_session_authority.sql", "00015_contact_admission.sql", "00016_totp_generation.sql", "00017_security_change_intent.sql", "00018_security_notices.sql", "00019_operator_role_notices.sql", "00020_privileged_trust.sql", "00021_privileged_containment.sql", "00022_privileged_enrollment.sql", "00023_privileged_action_proofs.sql", "00024_privileged_action_policy_revision.sql", "00025_privileged_admin_legal_operations.sql", "00026_privileged_disclosure_targets.sql", "00027_explicit_login_identification.sql", "00028_ordinary_action_ceremonies.sql", "00029_repair_barrier.sql", "00030_contact_associations.sql", "00031_contact_retirement.sql"}
	if len(entries) != len(expected) {
		t.Fatalf("binary must embed the complete launch migration inventory: %v", entries)
	}
	for i, name := range expected {
		if entries[i].Name() != name {
			t.Fatalf("unexpected bundled migration: %s", entries[i].Name())
		}
	}
	// Provider construction and source listing must not connect to PostgreSQL.
	database, err := sql.Open("pgx", "postgres://localhost/unused?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	p, err := NewProvider(database)
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.runner(0)
	if err != nil {
		t.Fatal(err)
	}
	sources := r.ListSources()
	if len(sources) != len(expected) {
		t.Fatalf("unexpected bundled runner sources: %+v", sources)
	}
	for i, name := range expected {
		if sources[i].Version != int64(i+1) || sources[i].Path != name {
			t.Fatalf("unexpected bundled runner source: %+v", sources[i])
		}
	}
}

func TestSecurityNoticeMigrationUpgradeIsIdleAndForwardOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	database := openTestDB(ctx, t)
	p, err := NewProvider(database)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 17); err != nil {
		t.Fatal(err)
	}
	if version, err := p.GetDBVersion(ctx); err != nil || version != 17 {
		t.Fatalf("expected exact v17 database before upgrade: %d, %v", version, err)
	}
	tables := []string{"security_notice_policies", "security_notice_routes", "security_notices", "security_notice_charges"}
	for _, table := range tables {
		var exists bool
		if err := database.QueryRowContext(ctx, `SELECT pg_catalog.to_regclass($1) IS NOT NULL`, "public."+table).Scan(&exists); err != nil || exists {
			t.Fatalf("unexpected v17 relation %s: %t, %v", table, exists, err)
		}
	}
	execFixture(ctx, t, database, `WITH account AS (
		INSERT INTO public.users(email) VALUES ('notice-upgrade@fixture.invalid') RETURNING id
	), request AS (
		INSERT INTO public.deletion_requests(user_id,token_hash,expires_at)
		SELECT id,repeat('a',64),clock_timestamp()+interval '1 hour' FROM account
		RETURNING id,user_id,expires_at
	)
	INSERT INTO public.deletion_notifications(id,user_id,request_id,recipient_role,payload_encrypted,expires_at)
	SELECT gen_random_uuid(),user_id,id,'primary',decode('0123abcd00ff','hex'),expires_at FROM request`)
	deletionSnapshot := func() string {
		t.Helper()
		var snapshot string
		if err := database.QueryRowContext(ctx, `SELECT jsonb_agg(jsonb_build_array(u,r,n) ORDER BY n.id)::text
			FROM public.deletion_notifications n JOIN public.deletion_requests r ON r.id=n.request_id
			JOIN public.users u ON u.id=n.user_id`).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	beforeDeletion := deletionSnapshot()
	if applied, err := p.ApplyVersion(ctx, 18, true); err != nil || applied == nil || applied.Source == nil || applied.Source.Version != 18 || applied.Empty {
		t.Fatalf("apply exact v18 migration: %+v, %v", applied, err)
	}
	if version, err := p.GetDBVersion(ctx); err != nil || version != 18 {
		t.Fatalf("expected exact v18 database after upgrade: %d, %v", version, err)
	}
	assertIdle := func() {
		t.Helper()
		for _, table := range tables {
			var count int
			if err := database.QueryRowContext(ctx, `SELECT count(*) FROM public.`+table).Scan(&count); err != nil || count != 0 {
				t.Fatalf("upgraded %s must be present but empty: %d, %v", table, count, err)
			}
		}
		var admittedPolicy, admittedRoute bool
		if err := database.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.security_notice_policy_v1(1)),
			EXISTS(SELECT 1 FROM public.security_notice_routes_v1(1))`).Scan(&admittedPolicy, &admittedRoute); err != nil || admittedPolicy || admittedRoute {
			t.Fatalf("migration must not admit a notice policy or route: %t, %t, %v", admittedPolicy, admittedRoute, err)
		}
		if beforeDeletion != deletionSnapshot() {
			t.Fatal("migration changed the existing deletion request or queued notice")
		}
	}
	assertIdle()
	before := metadataSnapshot(ctx, t, database)
	for name, revert := range map[string]func() error{
		"Down":         func() error { _, err := p.Down(ctx); return err },
		"DownTo17":     func() error { _, err := p.DownTo(ctx, 17); return err },
		"ApplyVersion": func() error { _, err := p.ApplyVersion(ctx, 18, false); return err },
	} {
		if err := revert(); err == nil || !strings.Contains(err.Error(), "security notice migration is forward-only") {
			t.Fatalf("%s crossed forward-only v18 boundary: %v", name, err)
		}
		if after := metadataSnapshot(ctx, t, database); before != after {
			t.Fatalf("%s changed schema or migration history after refusal", name)
		}
		assertIdle()
	}
	if applied, err := p.UpTo(ctx, 18); err != nil || len(applied) != 0 || before != metadataSnapshot(ctx, t, database) {
		t.Fatalf("forward retry after rejected rollback was not a no-op: %d, %v", len(applied), err)
	}
}

// The baseline hardcodes both genesis digests into the chain heads' CHECK
// constraints, because a CHECK cannot call into Go. That duplication is the only
// place the canonical format is restated outside internal/audit, so it needs a
// test: a format change that updated the Go constant but not the migration would
// produce a database that rejects the signer's very first write, and the failure
// would surface as an opaque constraint violation at genesis bootstrap rather
// than as a clear format mismatch here.
//
// It reads the embedded migration rather than the on-disk file so it checks what
// actually ships in the binary.
func TestGenesisMatchesMigration(t *testing.T) {
	t.Parallel()

	raw, err := db.Migrations.ReadFile("migrations/00001_initial_schema.sql")
	if err != nil {
		t.Fatalf("read embedded migration: %v", err)
	}
	sql := string(raw)

	for name, want := range map[string]string{
		"audit":  audit.GoldenAuditGenesisHex,
		"ledger": audit.GoldenLedgerGenesisHex,
	} {
		literal := `'\x` + want + `'::bytea`
		if !strings.Contains(sql, literal) {
			t.Errorf("baseline does not contain the %s genesis digest %s;\n"+
				"the schema's CHECK constraint and internal/audit disagree about the canonical format",
				name, want)
		}
	}

	// Guard against the opposite drift: the migration must not still carry v1's
	// all-zero genesis, which a blanked column could satisfy.
	for _, stale := range []string{"repeat('0', 64)", `'\x` + strings.Repeat("00", 32) + `'::bytea`} {
		if strings.Contains(sql, stale) {
			t.Errorf("baseline still accepts the v1 zero genesis via %q", stale)
		}
	}
}

// TestGenesisConstantsMatchDerivation closes the loop: the exported golden
// constants must equal what the live code derives. Without this the parity test
// above could pass against two stale values.
func TestGenesisConstantsMatchDerivation(t *testing.T) {
	t.Parallel()

	if got := audit.Genesis().Hex(); got != audit.GoldenAuditGenesisHex {
		t.Errorf("audit genesis = %s, golden constant = %s", got, audit.GoldenAuditGenesisHex)
	}
	if got := audit.LedgerGenesis().Hex(); got != audit.GoldenLedgerGenesisHex {
		t.Errorf("ledger genesis = %s, golden constant = %s", got, audit.GoldenLedgerGenesisHex)
	}
}
