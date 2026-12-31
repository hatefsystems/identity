package session

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/dbprivilege"
)

// SQLRoleContract is the least privilege inventory for the SQL-mode API
// login. Separate deployment credentials perform migrations and retention.
func SQLRoleContract() dbprivilege.Contract {
	t := func(name, insert, update string) dbprivilege.Table {
		return dbprivilege.Table{Name: name, Select: true, InsertColumns: strings.Fields(insert), UpdateColumns: strings.Fields(update)}
	}
	tables := []dbprivilege.Table{
		t("public.users", "", "id"), t("public.webauthn_credentials", "", "sign_count last_used_at"),
		t("public.user_roles", "", ""), t("public.contact_verification_evidence", "", ""),
		t("public.username_policy_artifacts", "", ""), t("public.username_lookup_keys", "", ""), t("public.username_active_policy", "", "guard"),
		t("session_auth.policy", "", ""), t("session_auth.factor_generation", "", ""),
		t("session_auth.repair_barrier", "", "reset_attempt reset_sid"),
		t("session_auth.attempt", "attempt_id request_hash challenge_hash flow account version begin_epoch policy_revision key binding opened deadline", "account version reserved state"),
		t("session_auth.primary_evidence", "attempt_id account version policy_revision category key method credential_ref credential_generation uv verified requires_mfa", ""),
		t("session_auth.preauth", "attempt_id account handle_hash issued expires", "attempts claim state ended"),
		t("session_auth.completion", "attempt_id account mechanism factor_generation step factor_at completed claim", ""),
		t("session_auth.browser_session", "sid cookie_hash attempt_id account issued last_seen idle_until absolute_until ip user_agent", "last_seen idle_until revoked"),
		t("session_auth.nonce", "nonce_hash realm key expires", "spent"),
		t("session_auth.proof_use", "realm key jti_hash accepted valid_through", ""),
		t("session_auth.code_burn", "account key_version code_tag charged protected_until", "charged protected_until"),
		t("session_auth.accepted_step", "account generation step accepted valid_through purpose source_id", ""),
		t("session_auth.admission_charge", "charge_id budget scope_hash charged expires", ""),
	}
	guards := []dbprivilege.Guard{}
	for _, g := range []struct {
		table, trigger, routine string
		mask                    int
	}{
		{"attempt", "attempt_transition", "guard_attempt", 23}, {"preauth", "preauth_transition", "guard_preauth", 23},
		{"browser_session", "session_transition", "guard_session", 23}, {"nonce", "nonce_transition", "guard_nonce", 23},
		{"code_burn", "burn_transition", "guard_burn", 23}, {"primary_evidence", "primary_admission", "guard_primary", 7},
		{"policy", "policy_revision", "guard_policy", 19},
		{"repair_barrier", "repair_barrier_transition", "guard_repair_barrier", 23},
		{"browser_session", "repair_session_admission", "check_repair_session", 5},
		{"factor_generation", "repair_totp_admission", "guard_repair_totp", 31},
	} {
		guards = append(guards, dbprivilege.Guard{Table: "session_auth." + g.table, Name: g.trigger, Function: "session_auth." + g.routine + "()", Type: g.mask})
	}
	for _, name := range []string{"attempt", "primary_evidence", "preauth", "completion", "browser_session"} {
		guards = append(guards, dbprivilege.Guard{Table: "session_auth." + name, Name: "session_graph", Function: "session_auth.check_graph()", Type: 29})
	}
	guards = append(guards,
		dbprivilege.Guard{Table: "public.user_roles", Name: "repair_role_admission", Function: "session_auth.guard_repair_role()", Type: 23},
		dbprivilege.Guard{Table: "public.users", Name: "repair_user_admission", Function: "session_auth.guard_repair_user()", Type: 19},
		dbprivilege.Guard{Table: "public.webauthn_credentials", Name: "repair_credential_admission", Function: "session_auth.guard_repair_credential()", Type: 31})
	guards = append(guards, dbprivilege.Guard{Table: "public.users", Name: "session_authority_account_purge", Function: "session_auth.before_account_erasure()", Type: 11})
	return dbprivilege.Contract{Tables: tables, Guards: guards, Functions: []string{"session_auth.capture_discoverable_epoch()", "session_auth.lock_active_repair_v1(uuid)", "public.enqueue_security_change(uuid,text,text,timestamptz)", "public.security_enqueue_ready(text)"}}
}

// PrimaryIdentity is provisioned out of band. Fence must attest the exclusive
// writer for this installation, including after reconnect. A writable server
// alone is insufficient to reopen an installation after promotion or restore.
type PrimaryIdentity struct {
	Cluster, Database, Role string
	Installation            [32]byte
	Fence                   func(context.Context) error
}

// Samples from different physical connections can complete out of order. A
// sample within tolerance is admissible but never lowers the high-water mark.
type primaryClock struct{ latest atomic.Int64 }

func (m *primaryClock) healthy(sample, host time.Time) bool {
	if host.Sub(sample).Abs() > time.Second {
		return false
	}
	now := sample.UnixMicro()
	for {
		previous := m.latest.Load()
		if now < previous-time.Second.Microseconds() {
			return false
		}
		if now <= previous || m.latest.CompareAndSwap(previous, now) {
			return true
		}
	}
}

func (id PrimaryIdentity) check(ctx context.Context, c *pgx.Conn, api bool, schema string, monitor *primaryClock) error {
	if id.Installation == ([32]byte{}) || id.Cluster == "" || id.Database == "" || id.Role == "" || id.Fence == nil || id.Fence(ctx) != nil {
		return ErrStoreUnavailable
	}
	var ok bool
	var clock time.Time
	err := c.QueryRow(ctx, `SELECT current_database()=$1 AND current_user=$2 AND session_user=$2
        AND current_setting('cluster_name')=$3 AND NOT pg_is_in_recovery()
        AND current_setting('transaction_read_only')='off' AND current_setting('default_transaction_read_only')='off'
        AND current_setting('fsync')='on' AND current_setting('synchronous_commit') IN ('on','remote_apply','remote_write','local')
        AND has_schema_privilege($5::text,'USAGE') AND NOT has_schema_privilege($5::text,'CREATE'),
        clock_timestamp()
        FROM pg_catalog.pg_database d WHERE d.datname=current_database() AND EXISTS
        (SELECT FROM pg_catalog.pg_db_role_setting s WHERE s.setdatabase=d.oid AND s.setrole=0
         AND ('identity.session_configuration_v1=' || $4::text)=ANY(s.setconfig))`, id.Database, id.Role, id.Cluster, hex.EncodeToString(id.Installation[:]), schema).Scan(&ok, &clock)
	if err != nil || !ok || !monitor.healthy(clock, time.Now()) {
		return ErrStoreUnavailable
	}
	if !api {
		return nil
	}
	p, err := db.New(c).SessionAuthorityPolicy(ctx)
	digest := AuthorityDigest()
	if err != nil || p.Revision != SQLPolicyRevision || !bytes.Equal(digest[:], p.RulesHash) {
		return ErrStoreUnavailable
	}
	return nil
}

// OpenSessionPrimary checks writer eligibility, guarding schema, effective ACLs
// and the external fence on every checkout, including a new connection's first.
func OpenSessionPrimary(ctx context.Context, dsn string, id PrimaryIdentity) (*pgxpool.Pool, error) {
	return openCheckedPrimary(ctx, dsn, id, true, "session_auth", SQLRoleContract())
}

// OpenActionPrimary opts one disposable ordinary installation into the exact
// session_actions.sql delta. The login-only and CP03 ACLs remain unchanged.
func OpenActionPrimary(ctx context.Context, dsn string, id PrimaryIdentity) (*pgxpool.Pool, error) {
	contract := SQLRoleContract()
	for i := range contract.Tables {
		t := &contract.Tables[i]
		switch t.Name {
		case "public.users":
			t.UpdateColumns = append(t.UpdateColumns, "password_hash", "auth_version", "updated_at", "is_mfa_enabled", "mfa_totp_secret_encrypted", "webauthn_user_handle", "email", "phone_encrypted", "phone_blind_index", "lifecycle_revision")
		case "public.webauthn_credentials":
			t.UpdateColumns = append(t.UpdateColumns, "name")
			t.InsertColumns = strings.Fields("id user_id public_key attestation_type sign_count user_present user_verified backup_eligible backup_state aaguid name")
			t.Delete = true
		case "public.contact_verification_evidence":
			t.InsertColumns = strings.Fields("user_id channel evidence_encrypted")
			t.UpdateColumns = []string{"evidence_encrypted"}
			t.Delete = true
		case "session_auth.factor_generation":
			t.InsertColumns = strings.Fields("account generation enabled")
			t.UpdateColumns = strings.Fields("generation enabled")
		}
	}
	contract.Tables = append(contract.Tables, dbprivilege.Table{Name: "public.contact_associations", Select: true})
	contract.Guards = append(contract.Guards, dbprivilege.Guard{Table: "public.contact_verification_evidence", Name: "contact_association_retirement", Function: "public.retire_contact_association()", Type: 25})
	contract.Functions = append(contract.Functions, "public.record_maintenance_contact_v1(uuid,text,timestamptz)")
	contract.Tables = append(contract.Tables, dbprivilege.Table{Name: "public.mfa_totp_enrollments", Select: true, Delete: true,
		InsertColumns: strings.Fields("user_id session_id purpose secret_encrypted expires_at auth_version jkt authorization_method channel contact_binding sql_authority"),
		UpdateColumns: []string{"failed_attempts"}})
	for _, name := range []string{"account_deletion_action_proofs", "password_change_action_proofs", "first_passkey_enrollment_action_proofs", "mfa_enrollment_action_proofs"} {
		contract.Tables = append(contract.Tables, dbprivilege.Table{Name: "public." + name, Select: true, Delete: true, InsertColumns: strings.Fields("proof_digest user_id session_id jkt auth_version action channel contact_binding expires_at")})
	}
	contract.Tables = append(contract.Tables,
		dbprivilege.Table{Name: "session_auth.contact_code", Select: true, InsertColumns: strings.Fields("domain digest binding verifier lock_tag lockout_ms deadline max_attempts"), UpdateColumns: strings.Fields("state attempts claim")},
		dbprivilege.Table{Name: "public.contact_management_action_proofs", Select: true, Delete: true, InsertColumns: strings.Fields("digest user_id session_id dpop_jkt auth_version action target channel contact_mac expires_at")},
		dbprivilege.Table{Name: "public.contact_change_attempts", Select: true, Delete: true, InsertColumns: strings.Fields("digest user_id session_id dpop_jkt auth_version target authorization_method authorization_expires_at channel contact_mac original_state_digest destination_encrypted expires_at sql_authority")},
		dbprivilege.Table{Name: "public.event_outbox", InsertColumns: strings.Fields("id subject payload created_at next_attempt_at lifecycle_user_id lifecycle_revision")})
	contract.Guards = append(contract.Guards, dbprivilege.Guard{Table: "session_auth.contact_code", Name: "contact_code_transition", Function: "session_auth.guard_contact_code()", Type: 23})
	contract.Functions = append(contract.Functions, "public.security_notice_policy_v1(integer)", "public.security_notice_routes_v1(integer)",
		"public.record_security_notice_v1(uuid,text,text,timestamptz,uuid,integer,text,public.security_notice_channel,uuid,text,bytea,bytea,text)")
	contract.Sequences = []string{"public.account_auth_epoch_seq"}
	return openCheckedPrimary(ctx, dsn, id, true, "session_auth", contract)
}

// PrivilegedSessionRoleContract extends the same CP02 login on a disposable
// installation. The login receives no direct grants on hardware or custody.
func PrivilegedSessionRoleContract() dbprivilege.Contract {
	contract := SQLRoleContract()
	contract.Guards = append(contract.Guards, privilegedActionGuards()...)
	contract.Functions = append(contract.Functions,
		"privileged_auth.begin_login_v1(uuid,uuid,uuid,bytea,bytea,bytea)",
		"privileged_auth.reserve_login_v1(uuid,uuid,bytea,bytea,uuid)",
		"privileged_auth.record_login_assertion_v1(uuid,uuid,uuid,bytea,bytea,timestamptz,bytea,bytea,bigint)",
		"privileged_auth.check_login_evidence_v1(uuid,uuid,timestamptz,bytea)",
		"privileged_auth.begin_reauthentication_v1(uuid,uuid,uuid,bytea,bytea,bytea)",
		"privileged_auth.reserve_reauthentication_v1(uuid,uuid,uuid,bytea,bytea,bytea,uuid)",
		"privileged_auth.complete_reauthentication_v1(uuid,uuid,uuid,bytea,bytea,uuid,timestamptz,bytea,bytea,bigint)",
		"privileged_auth.fresh_parent_v1(uuid,uuid,bytea,bytea)",
		"privileged_auth.begin_action_assertion_v1(uuid,uuid,uuid,bytea,bytea,bytea,text,uuid)",
		"privileged_auth.reserve_action_assertion_v1(uuid,uuid,uuid,bytea,bytea,bytea,uuid,text,uuid)",
		"privileged_auth.complete_action_assertion_v1(uuid,uuid,uuid,bytea,bytea,uuid,timestamptz,bytea,bytea,bigint,text,uuid)",
	)
	return contract
}

// OpenPrivilegedSessionPrimary checks the scoped disposable session login.
func OpenPrivilegedSessionPrimary(ctx context.Context, dsn string, id PrimaryIdentity) (*pgxpool.Pool, error) {
	return openCheckedPrimary(ctx, dsn, id, true, "session_auth", PrivilegedSessionRoleContract())
}

// PrivilegedAdminRoleContract scopes the disposable operation writer separately
// from the CP02 role that issues sessions and assertions.
func PrivilegedAdminRoleContract() dbprivilege.Contract {
	return dbprivilege.Contract{
		Guards: privilegedActionGuards(),
		Tables: []dbprivilege.Table{
			{Name: "public.users", Select: true, UpdateColumns: []string{"status", "auth_version", "updated_at", "lifecycle_revision"}},
			{Name: "public.user_roles", Select: true},
			{Name: "public.role_permissions", Select: true},
			{Name: "public.contact_verification_evidence", Select: true},
			{Name: "public.legal_governance_policies", Select: true},
			{Name: "public.legal_governance_baseline", Select: true},
			{Name: "session_auth.policy", Select: true},
			{Name: "public.mvp_audit_logs", Select: true},
			{Name: "public.audit_log_chain", Select: true},
			{Name: "public.audit_log_head", Select: true},
			{Name: "public.security_event_ledger", Select: true},
			{Name: "public.security_ledger_chain", Select: true},
			{Name: "public.security_ledger_head", Select: true},
			{Name: "public.security_ledger_erasures", Select: true},
			{Name: "public.event_outbox", InsertColumns: []string{"id", "subject", "payload", "created_at", "next_attempt_at", "admin_action", "lifecycle_user_id", "lifecycle_revision"}},
			{Name: "public.admin_action_contexts", Insert: true},
			{Name: "public.legal_holds", Select: true,
				InsertColumns: []string{"id", "account_ref", "applied_by", "review_at", "request_kind", "idempotency_key", "details_encrypted"},
				UpdateColumns: []string{"is_active", "released_at", "released_by"}},
			{Name: "public.legal_cases", Select: true, Insert: true,
				UpdateColumns: []string{"status", "version", "content_revision", "proposal_revision", "decision", "closed_at", "next_review_at", "expires_at", "reviewed_revision", "response_content_revision", "approved_proposal_revision", "content_event", "response_event", "preparer", "preparer_auth_version", "approver", "approver_auth_version"}},
			{Name: "public.legal_case_subjects", Select: true, Insert: true, UpdateColumns: []string{"current"}},
			{Name: "public.legal_case_holds", Select: true, Insert: true, UpdateColumns: []string{"current"}},
			{Name: "public.legal_hold_reviews", Select: true, Insert: true, UpdateColumns: []string{"version", "next_review_at"}},
			{Name: "public.legal_workflow_events", Select: true, Insert: true},
			{Name: "public.legal_workflow_replays", Select: true, Insert: true},
			{Name: "public.legal_transparency_coverage", Select: true, Insert: true},
			{Name: "public.legal_transparency_years", Select: true, Insert: true, UpdateColumns: []string{"data_version"}},
			{Name: "public.legal_transparency_months", Select: true, Insert: true, Update: true},
			{Name: "public.legal_transparency_reports", Select: true, Insert: true,
				UpdateColumns: []string{"version", "status", "approved_by", "approved_auth_version", "approved_at", "downloaded_at"}},
			{Name: "public.legal_transparency_replays", Select: true, Insert: true},
		},
		Sequences: []string{"public.account_auth_epoch_seq"},
		InvokerFunctions: []string{
			"public.legal_transparency_lock_year(integer)",
			"public.legal_transparency_count(timestamptz,text)",
		},
		Functions: []string{
			"session_auth.lock_active_repair_v1(uuid)",
			"privileged_auth.fresh_parent_v1(uuid,uuid,bytea,bytea)",
			"privileged_auth.consume_action_assertion_v1(uuid,uuid,uuid,bytea,bytea,text,uuid)",
		},
	}
}

func privilegedActionGuards() []dbprivilege.Guard {
	return []dbprivilege.Guard{
		{Table: "public.role_permissions", Name: "privileged_permission_policy", Function: "privileged_auth.lock_profile_policy()", Type: 62},
		{Table: "public.role_permissions", Name: "privileged_permission_revision", Function: "privileged_auth.advance_action_policy()", Type: 62},
		{Table: "privileged_auth.reauthentication", Name: "privileged_action_policy_source", Function: "privileged_auth.pin_action_policy()", Type: 7},
		{Table: "privileged_auth.reauthentication", Name: "privileged_action_commit", Function: "privileged_auth.check_consumed_action()", Type: 17},
	}
}

// OpenPrivilegedAdminPrimary admits operation consumption and durable writes
// using a distinct checked login on the same fenced primary.
func OpenPrivilegedAdminPrimary(ctx context.Context, dsn string, id PrimaryIdentity) (*pgxpool.Pool, error) {
	return openCheckedPrimary(ctx, dsn, id, true, "session_auth", PrivilegedAdminRoleContract())
}

// PrivilegedCeremonyRoleContract admits only browser-bound enrollment and
// replacement procedures. Witness approval and role admission use other logins.
func PrivilegedCeremonyRoleContract() dbprivilege.Contract {
	return dbprivilege.Contract{Guards: []dbprivilege.Guard{
		{Table: "privileged_auth.enrollment", Name: "enrollment_replacement_commit", Function: "privileged_auth.check_replacement_commit()", Type: 17},
	}, Functions: []string{
		"privileged_auth.redeem_enrollment_v1(uuid,uuid,bytea,bytea)",
		"privileged_auth.begin_enrollment_attempt_v1(uuid,uuid,bytea,smallint,text,bytea)",
		"privileged_auth.reserve_enrollment_attempt_v1(uuid,uuid,bytea,bytea,text,uuid)",
		"privileged_auth.stage_enrollment_device_v1(uuid,uuid,bytea,uuid,timestamptz,uuid,bytea,bytea,bytea,uuid,uuid,text,bytea,bytea,numeric,bigint,bytea,timestamptz,bigint)",
		"privileged_auth.stage_enrollment_assertion_v1(uuid,uuid,bytea,uuid,timestamptz,bytea,bytea,bigint)",
		"privileged_auth.begin_replacement_v1(uuid,uuid,uuid,bytea,bytea)",
		"privileged_auth.commit_replacement_v1(uuid,uuid,bytea)",
		"privileged_auth.confirm_replacement_v1(uuid,uuid,bytea)",
	}}
}

// OpenPrivilegedCeremonyPrimary checks the restricted ceremony login against
// the same fenced installation as the issuing and consuming SQL services.
func OpenPrivilegedCeremonyPrimary(ctx context.Context, dsn string, id PrimaryIdentity) (*pgxpool.Pool, error) {
	return openCheckedPrimary(ctx, dsn, id, false, "privileged_auth", PrivilegedCeremonyRoleContract())
}

// OpenCleanupPrimary admits only the cleanup routine to its distinct role.
func OpenCleanupPrimary(ctx context.Context, dsn string, id PrimaryIdentity) (*pgxpool.Pool, error) {
	return openCheckedPrimary(ctx, dsn, id, false, "session_auth", dbprivilege.Contract{
		Functions: []string{"session_auth.purge_expired(integer)"},
	})
}

// OpenPrivilegedMetadataPrimary gives the importer only the metadata publication
// function. It cannot read device records or admit profiles or sessions.
func OpenPrivilegedMetadataPrimary(ctx context.Context, dsn string, id PrimaryIdentity) (*pgxpool.Pool, error) {
	return openCheckedPrimary(ctx, dsn, id, false, "privileged_auth", dbprivilege.Contract{
		Functions: []string{"privileged_auth.publish_metadata_v1(bigint,bytea,timestamptz,timestamptz,timestamptz)"},
	})
}

// OpenPrivilegedContainmentPrimary admits only denial and receipt lookup.
func OpenPrivilegedContainmentPrimary(ctx context.Context, dsn string, id PrimaryIdentity) (*pgxpool.Pool, error) {
	return openCheckedPrimary(ctx, dsn, id, false, "privileged_auth", dbprivilege.Contract{
		Functions: []string{
			"privileged_auth.contain_hardware_v1(uuid,uuid,uuid)",
			"privileged_auth.confirm_containment_v1(uuid,uuid,uuid)",
		},
	})
}

func openCheckedPrimary(ctx context.Context, dsn string, id PrimaryIdentity, api bool, schema string, contract dbprivilege.Contract) (*pgxpool.Pool, error) {
	if dsn == "" {
		return nil, ErrStoreUnavailable
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, ErrStoreUnavailable
	}
	cfg.MaxConns = 12
	var monitor primaryClock
	if !api {
		cfg.MaxConns = 1
	}
	cfg.ConnConfig.RuntimeParams["synchronous_commit"] = "on"
	cfg.ConnConfig.RuntimeParams["search_path"] = "pg_catalog,public,pg_temp"
	cfg.PrepareConn = func(ctx context.Context, c *pgx.Conn) (bool, error) {
		if err := id.check(ctx, c, api, schema, &monitor); err != nil {
			return false, err
		}
		if err := dbprivilege.Check(ctx, c, contract); err != nil {
			return false, err
		}
		if err := checkSessionSchema(ctx, c); err != nil {
			return false, err
		}
		return true, nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, ErrStoreUnavailable
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, ErrStoreUnavailable
	}
	return pool, nil
}

// Check the guard properties that the shared per-login ACL probe does not cover.
func checkSessionSchema(ctx context.Context, c *pgx.Conn) error {
	// Match catalog OIDs so restricted operators can verify the guards without
	// needing USAGE on session_auth to resolve names through regprocedure.
	var safe bool
	err := c.QueryRow(ctx, `WITH owners AS (
      SELECT oid,rolname FROM pg_catalog.pg_roles r
      WHERE rolname IN ('identity_session_owner','identity_session_expirer')
        AND NOT (rolcanlogin OR rolinherit OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
        AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members WHERE member=r.oid)
    ), ns AS (
      SELECT n.* FROM pg_catalog.pg_namespace n JOIN owners o ON o.oid=nspowner
      WHERE nspname='session_auth' AND o.rolname='identity_session_owner'
        AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(nspacl) a WHERE a.grantee=0)
    ), fks AS (
      SELECT f.* FROM pg_catalog.pg_constraint f
      WHERE f.contype='f' AND f.connamespace=(SELECT oid FROM ns)
    ) SELECT (SELECT count(*) FROM owners)=2 AND EXISTS (SELECT FROM ns)
      AND (SELECT count(*) FROM fks)=12
      AND NOT EXISTS (SELECT FROM fks f WHERE NOT f.convalidated OR f.condeferrable OR f.confdeltype<>'r'
        OR (SELECT count(*) FROM pg_catalog.pg_trigger t WHERE t.tgconstraint=f.oid
              AND t.tgisinternal AND t.tgenabled IN ('O','A'))<>4)
      AND (SELECT count(*) FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
            WHERE c.relnamespace=(SELECT oid FROM ns) AND t.tgname='session_graph' AND t.tgdeferrable AND t.tginitdeferred
              AND t.tgenabled IN ('O','A') AND t.tgtype=29 AND t.tgfoid=(
                SELECT p.oid FROM pg_catalog.pg_proc p WHERE p.pronamespace=c.relnamespace
                  AND p.proname='check_graph' AND p.pronargs=0))=5
      AND EXISTS (SELECT FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
            WHERE c.relnamespace=(SELECT oid FROM ns) AND c.relname='browser_session'
              AND t.tgname='repair_session_admission' AND t.tgdeferrable AND t.tginitdeferred
              AND t.tgenabled IN ('O','A') AND t.tgtype=5 AND t.tgfoid=(
                SELECT p.oid FROM pg_catalog.pg_proc p WHERE p.pronamespace=c.relnamespace
                  AND p.proname='check_repair_session' AND p.pronargs=0))
      AND EXISTS (SELECT FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indrelid
          JOIN pg_catalog.pg_class idx ON idx.oid=i.indexrelid
          WHERE c.relnamespace=(SELECT oid FROM ns) AND c.relname='repair_barrier'
            AND idx.relname='repair_barrier_active' AND i.indisvalid AND i.indisready AND i.indisunique
            AND i.indnkeyatts=1 AND i.indkey[0]=(SELECT attnum FROM pg_catalog.pg_attribute WHERE attrelid=c.oid AND attname='account')
            AND pg_catalog.pg_get_expr(i.indpred,c.oid)='(reset_attempt IS NULL)')
      AND EXISTS (SELECT FROM pg_catalog.pg_trigger t WHERE t.tgrelid='public.users'::regclass
        AND t.tgname='session_authority_account_purge' AND t.tgfoid=(
          SELECT p.oid FROM pg_catalog.pg_proc p WHERE p.pronamespace=(SELECT oid FROM ns)
            AND p.proname='before_account_erasure' AND p.pronargs=0)
        AND t.tgtype=11 AND t.tgenabled IN ('O','A'))
      AND NOT EXISTS (SELECT FROM pg_catalog.pg_class c WHERE c.relnamespace=(SELECT oid FROM ns)
        AND (c.relowner<>(SELECT nspowner FROM ns) OR c.relrowsecurity))
      AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc p LEFT JOIN owners o ON o.oid=p.proowner
        WHERE p.pronamespace=(SELECT oid FROM ns) AND (
           o.rolname IS DISTINCT FROM CASE WHEN p.proname IN ('purge_expired','purge_subject','before_account_erasure','purge_contact_admission')
                                       THEN 'identity_session_expirer' ELSE 'identity_session_owner' END
          OR NOT coalesce(p.proconfig,'{}') @> ARRAY['search_path=pg_catalog, pg_temp']
           OR p.prosecdef IS DISTINCT FROM (p.proname IN ('purge_expired','capture_discoverable_epoch','before_account_erasure','purge_contact_admission','guard_repair_role','guard_repair_user','guard_repair_credential','lock_active_repair_v1'))
          OR EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
                     WHERE a.grantee=0 AND a.privilege_type='EXECUTE')))`).Scan(&safe)
	if err != nil || !safe {
		return ErrStoreUnavailable
	}
	return nil
}

// InstallationDigest pins the effective replica configuration to a database-owner
// setting. Hashes of high-entropy secret keys participate without exposing keys.
func InstallationDigest(origin, rp, resident, namedFloor, passwordSwitch string, mockKey []byte, scopeKeys ...[]byte) [32]byte {
	policy := AuthorityDigest()
	fields := [][]byte{[]byte("session_auth/installation/v1"), policy[:], []byte(origin), []byte(rp), []byte(resident), []byte(namedFloor), []byte(passwordSwitch)}
	for _, k := range append([][]byte{mockKey}, scopeKeys...) {
		h := sha256.Sum256(k)
		fields = append(fields, h[:])
	}
	return [32]byte(framedDigest(sha256.New(), fields...))
}
