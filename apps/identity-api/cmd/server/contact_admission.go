package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/dbprivilege"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

const contactAdmissionKeyEnv = "CONTACT_ADMISSION_HMAC_KEY"

func loadContactAdmissionKey() ([]byte, error) {
	raw := os.Getenv(contactAdmissionKeyEnv)
	encoding := base64.StdEncoding.Strict()
	if len(raw) != encoding.EncodedLen(32) {
		return nil, errors.New("main: CONTACT_ADMISSION_HMAC_KEY must encode 32 nonzero bytes in canonical base64")
	}
	key, err := encoding.DecodeString(raw)
	if err != nil || len(key) != 32 || encoding.EncodeToString(key) != raw || bytes.Equal(key, make([]byte, 32)) {
		clear(key)
		return nil, errors.New("main: CONTACT_ADMISSION_HMAC_KEY must encode 32 nonzero bytes in canonical base64")
	}
	for _, name := range []string{"LOGIN_CODE_HMAC_KEY", "SMS_OTP_HASH_PEPPER", "CONTACT_MANAGEMENT_BINDING_KEY",
		"ACCOUNT_DELETION_PROOFS_BINDING_KEY", "PASSWORD_CHANGE_PROOFS_BINDING_KEY", "FIRST_PASSKEY_PROOFS_BINDING_KEY", "MFA_ENROLLMENT_PROOFS_BINDING_KEY"} {
		other, err := encoding.DecodeString(os.Getenv(name))
		reused := err == nil && bytes.Equal(key, other)
		clear(other)
		if reused {
			clear(key)
			return nil, errors.New("main: CONTACT_ADMISSION_HMAC_KEY must be independent of existing contact keys")
		}
	}
	return key, nil
}

// Probe the configured API login without exercising its write privileges.
func checkContactAdmissionReady(ctx context.Context, pool *pgxpool.Pool) error {
	ctx, cancel := context.WithTimeout(ctx, dbConnectTimeout)
	defer cancel()
	var ready bool
	err := pool.QueryRow(ctx, `WITH authority (rel, insert_cols, update_cols) AS (VALUES
		('session_auth.contact_code'::regclass, ARRAY['domain','digest','binding','verifier','lock_tag','lockout_ms','deadline','max_attempts'], ARRAY['state','attempts','claim']),
		('session_auth.admission_charge'::regclass, ARRAY['charge_id','budget','scope_hash','charged','expires'], ARRAY[]::text[]))
	SELECT current_user = session_user AND r.rolcanlogin AND NOT r.rolinherit
		AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members WHERE member = r.oid)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_database WHERE datname = current_database() AND datdba = r.oid)
		AND NOT pg_catalog.has_parameter_privilege('session_replication_role','SET')
		AND pg_catalog.current_setting('session_replication_role') = 'origin'
		AND NOT pg_catalog.pg_is_in_recovery()
		AND pg_catalog.current_setting('transaction_read_only') = 'off'
		AND pg_catalog.current_setting('fsync') = 'on'
		AND EXISTS (SELECT FROM pg_catalog.pg_namespace n WHERE n.nspname = 'session_auth'
			AND pg_catalog.pg_get_userbyid(n.nspowner) = 'identity_session_owner'
			AND pg_catalog.has_schema_privilege(n.oid,'USAGE') AND NOT pg_catalog.has_schema_privilege(n.oid,'CREATE')
			AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(n.nspacl) acl WHERE acl.grantee = 0))
		AND NOT pg_catalog.has_function_privilege('session_auth.purge_contact_admission(integer)','EXECUTE')
		AND NOT pg_catalog.has_function_privilege('session_auth.purge_expired(integer)','EXECUTE')
		AND EXISTS (SELECT FROM pg_catalog.pg_trigger t WHERE t.tgrelid = 'session_auth.contact_code'::regclass
			AND t.tgfoid = 'session_auth.guard_contact_code()'::regprocedure AND t.tgtype = 23 AND t.tgenabled IN ('O','A'))
		AND NOT EXISTS (SELECT FROM authority a JOIN pg_catalog.pg_class c ON c.oid = a.rel WHERE
			c.relkind <> 'r' OR c.relrowsecurity OR pg_catalog.pg_get_userbyid(c.relowner) <> 'identity_session_owner'
			OR NOT pg_catalog.has_table_privilege(c.oid,'SELECT')
			OR pg_catalog.has_table_privilege(c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
			OR EXISTS (SELECT FROM pg_catalog.aclexplode(c.relacl) acl WHERE acl.grantee = 0 OR (acl.grantee = r.oid AND acl.is_grantable))
			OR EXISTS (SELECT FROM pg_catalog.pg_attribute col WHERE col.attrelid = c.oid AND col.attnum > 0 AND NOT col.attisdropped AND (
				pg_catalog.has_column_privilege(c.oid,col.attnum,'INSERT') IS DISTINCT FROM (col.attname::text = ANY(a.insert_cols))
				OR pg_catalog.has_column_privilege(c.oid,col.attnum,'UPDATE') IS DISTINCT FROM (col.attname::text = ANY(a.update_cols))
				OR pg_catalog.has_column_privilege(c.oid,col.attnum,'REFERENCES')
				OR EXISTS (SELECT FROM pg_catalog.aclexplode(col.attacl) acl WHERE acl.grantee = 0 OR (acl.grantee = r.oid AND acl.is_grantable)))))
	FROM pg_catalog.pg_roles r WHERE r.rolname = current_user`).Scan(&ready)
	if err != nil || !ready {
		return errors.New("main: durable contact admission is not ready")
	}
	return nil
}

// This entrypoint has no API, HMAC, Redis, or delivery dependencies.
func runContactAdmissionCleanup(mode string, logger *slog.Logger) error {
	if mode != "check" && mode != "once" || os.Getenv("SESSION_AUTHORITY_MODE") != "" {
		return errors.New("main: invalid contact admission cleanup mode")
	}
	dsn := os.Getenv("CONTACT_ADMISSION_CLEANUP_DATABASE_URL")
	if dsn == "" {
		return errors.New("main: CONTACT_ADMISSION_CLEANUP_DATABASE_URL is required")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return errors.New("main: invalid contact admission cleanup database URL")
	}
	cfg.MaxConns = 1
	cfg.MinConns = 0
	cfg.MinIdleConns = 0
	cfg.ConnConfig.RuntimeParams["search_path"] = "pg_catalog,pg_temp"
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if err := dbprivilege.Check(ctx, conn, dbprivilege.Contract{Functions: []string{"session_auth.purge_contact_admission(integer)"}}); err != nil {
			return err
		}
		var ready bool
		err := conn.QueryRow(ctx, `SELECT NOT pg_catalog.pg_is_in_recovery()
			AND pg_catalog.current_setting('transaction_read_only') = 'off'
			AND pg_catalog.current_setting('fsync') = 'on'
			AND pg_catalog.has_schema_privilege('session_auth','USAGE')
			AND (SELECT pg_catalog.pg_get_userbyid(proowner) = 'identity_session_expirer'
			FROM pg_catalog.pg_proc WHERE oid = 'session_auth.purge_contact_admission(integer)'::regprocedure)`).Scan(&ready)
		if err != nil || !ready {
			return errors.New("main: contact admission cleanup primary is not ready")
		}
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	startup, cancel := context.WithTimeout(ctx, dbConnectTimeout)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(startup, cfg)
	if err != nil {
		return errors.New("main: contact admission cleanup identity is unavailable")
	}
	defer pool.Close()
	if err := pool.Ping(startup); err != nil {
		return errors.New("main: contact admission cleanup identity is not ready")
	}
	if mode == "check" {
		return nil
	}
	primary := session.PrimaryDB{Pool: pool}
	pass, cancelPass := context.WithTimeout(ctx, 30*time.Second)
	defer cancelPass()
	return drainContactAdmission(pass, func(ctx context.Context, batchSize int32) (int32, error) {
		var count int32
		err := primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
			n, err := db.New(tx).PurgeContactAdmission(ctx, batchSize)
			count = n
			return err
		})
		return count, err
	}, logger)
}

func drainContactAdmission(ctx context.Context, purge func(context.Context, int32) (int32, error), logger *slog.Logger) error {
	const batchSize, maxBatches = 200, 2048
	rows := 0
	for batches := 0; batches < maxBatches && ctx.Err() == nil; batches++ {
		count, err := purge(ctx, batchSize)
		if err != nil {
			return errors.New("main: contact admission cleanup deferred")
		}
		if count == 0 {
			logger.Info("contact admission cleanup completed", "rows", rows, "batches", batches+1)
			return nil
		}
		// A short batch can still leave another class due.
		rows += int(count)
	}
	logger.Warn("contact admission cleanup backlog may remain", "rows", rows)
	return errors.New("main: contact admission cleanup pass limit reached")
}
