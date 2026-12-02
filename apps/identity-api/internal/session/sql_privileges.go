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
		t("session_auth.attempt", "attempt_id request_hash challenge_hash flow account version begin_epoch policy_revision key binding opened deadline", "account version reserved state"),
		t("session_auth.primary_evidence", "attempt_id account version policy_revision category key method credential_ref credential_generation uv verified requires_mfa", ""),
		t("session_auth.preauth", "attempt_id account handle_hash issued expires", "attempts claim state ended"),
		t("session_auth.completion", "attempt_id account mechanism factor_generation step factor_at completed", ""),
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
	} {
		guards = append(guards, dbprivilege.Guard{Table: "session_auth." + g.table, Name: g.trigger, Function: "session_auth." + g.routine + "()", Type: g.mask})
	}
	for _, name := range []string{"attempt", "primary_evidence", "preauth", "completion", "browser_session"} {
		guards = append(guards, dbprivilege.Guard{Table: "session_auth." + name, Name: "session_graph", Function: "session_auth.check_graph()", Type: 29})
	}
	return dbprivilege.Contract{Tables: tables, Guards: guards, Sequences: []string{"public.account_auth_epoch_seq"}}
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

func (id PrimaryIdentity) check(ctx context.Context, c *pgx.Conn, api bool, monitor *primaryClock) error {
	if id.Installation == ([32]byte{}) || id.Cluster == "" || id.Database == "" || id.Role == "" || id.Fence == nil || id.Fence(ctx) != nil {
		return ErrStoreUnavailable
	}
	var ok bool
	var clock time.Time
	err := c.QueryRow(ctx, `SELECT current_database()=$1 AND current_user=$2 AND session_user=$2
        AND current_setting('cluster_name')=$3 AND NOT pg_is_in_recovery()
        AND current_setting('transaction_read_only')='off' AND current_setting('default_transaction_read_only')='off'
        AND current_setting('fsync')='on' AND current_setting('synchronous_commit') IN ('on','remote_apply','remote_write','local')
        AND has_schema_privilege('session_auth','USAGE') AND NOT has_schema_privilege('session_auth','CREATE'),
        clock_timestamp()
        FROM pg_catalog.pg_database d WHERE d.datname=current_database() AND EXISTS
        (SELECT FROM pg_catalog.pg_db_role_setting s WHERE s.setdatabase=d.oid AND s.setrole=0
         AND ('identity.session_configuration_v1=' || $4::text)=ANY(s.setconfig))`, id.Database, id.Role, id.Cluster, hex.EncodeToString(id.Installation[:])).Scan(&ok, &clock)
	if err != nil || !ok || !monitor.healthy(clock, time.Now()) {
		return ErrStoreUnavailable
	}
	if !api {
		return nil
	}
	p, err := db.New(c).SessionAuthorityPolicy(ctx)
	digest := AuthorityDigest()
	if err != nil || p.Revision != 1 || !bytes.Equal(digest[:], p.RulesHash) {
		return ErrStoreUnavailable
	}
	return nil
}

// OpenSessionPrimary performs identity and ACL checks on every new physical
// connection. Checkout rechecks writer eligibility and the external fence.
func OpenSessionPrimary(ctx context.Context, dsn string, id PrimaryIdentity) (*pgxpool.Pool, error) {
	return openCheckedPrimary(ctx, dsn, id, true)
}

// OpenCleanupPrimary admits only the cleanup routine to its distinct role.
func OpenCleanupPrimary(ctx context.Context, dsn string, id PrimaryIdentity) (*pgxpool.Pool, error) {
	return openCheckedPrimary(ctx, dsn, id, false)
}

func openCheckedPrimary(ctx context.Context, dsn string, id PrimaryIdentity, api bool) (*pgxpool.Pool, error) {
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
	cfg.ConnConfig.RuntimeParams["search_path"] = "pg_catalog,public"
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		if err := id.check(ctx, c, api, &monitor); err != nil {
			return err
		}
		if api {
			return dbprivilege.Check(ctx, c, SQLRoleContract())
		}
		return dbprivilege.Check(ctx, c, dbprivilege.Contract{Functions: []string{"session_auth.purge_expired(integer)"}})
	}
	cfg.PrepareConn = func(ctx context.Context, c *pgx.Conn) (bool, error) {
		if err := id.check(ctx, c, api, &monitor); err != nil {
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
