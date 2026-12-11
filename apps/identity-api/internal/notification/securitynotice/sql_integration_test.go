//go:build integration

package securitynotice

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/envelope"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/kms"
	"github.com/hatefsystems/identity/apps/identity-api/internal/migrate"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
)

const (
	noticeMailProfile = "fixture_mail"
	noticeSMSProfile  = "fixture_sms"
	noticeMailSender  = "notices@example.test"
	fixtureAuditLane  = "identity.audit.notice_fixture"
)

var (
	noticeHarnessPath     = regexp.MustCompile(`^/portal_browser_[0-9a-f]{32}$`)
	noticeHarnessPassword = regexp.MustCompile(`^[0-9a-f]{48}$`)
	errNoticeHarness      = errors.New("security notice integration requires the run-owned test-security-db harness")
)

func noticeHarnessConfig(dsn string) (*pgxpool.Config, error) {
	u, err := url.Parse(dsn)
	if err != nil || u == nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") ||
		u.Hostname() != "127.0.0.1" || u.User.Username() != "portal" || u.Fragment != "" || !noticeHarnessPath.MatchString(u.Path) {
		return nil, errNoticeHarness
	}
	query, err := url.ParseQuery(u.RawQuery)
	port, portErr := strconv.ParseUint(u.Port(), 10, 16)
	password, hasPassword := u.User.Password()
	if err != nil || len(query) != 1 || len(query["sslmode"]) != 1 || query.Get("sslmode") != "disable" ||
		portErr != nil || port == 0 || !hasPassword || !noticeHarnessPassword.MatchString(password) {
		return nil, errNoticeHarness
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	database := strings.TrimPrefix(u.Path, "/")
	if err != nil || cfg.ConnConfig.Host != u.Hostname() || uint64(cfg.ConnConfig.Port) != port || cfg.ConnConfig.Database != database ||
		cfg.ConnConfig.User != u.User.Username() || cfg.ConnConfig.Password != password || cfg.ConnConfig.TLSConfig != nil || len(cfg.ConnConfig.Fallbacks) != 0 {
		return nil, errNoticeHarness
	}
	restrictNoticePool(cfg)
	return cfg, nil
}

func restrictNoticePool(cfg *pgxpool.Config) {
	cfg.ConnConfig.RuntimeParams = map[string]string{"search_path": "public"}
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	cfg.MinConns, cfg.MinIdleConns, cfg.MaxConns = 0, 0, 4
}

type noticeFixture struct {
	ctx                                      context.Context
	owner, producer, email, sms, maintenance *pgxpool.Pool
	operator                                 *pgxpool.Pool
	writer                                   Writer
	mailRoute, smsRoute                      uuid.UUID
	contactKey, mailKey, smsKey              contactproof.Cipher
}

func newNoticeFixture(t *testing.T) *noticeFixture {
	t.Helper()
	return newNoticeFixtureWithSettle(t, 120)
}

func newNoticeFixtureWithSettle(t *testing.T, settleSeconds int) *noticeFixture {
	t.Helper()
	return newNoticeFixtureWithOperator(t, settleSeconds, false)
}

func newNoticeFixtureWithOperator(t *testing.T, settleSeconds int, roleNotices bool) *noticeFixture {
	t.Helper()
	cfg, err := noticeHarnessConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	root, err := pgx.ConnectConfig(ctx, cfg.ConnConfig)
	if err != nil {
		t.Fatal("cannot connect to the disposable security notice harness")
	}
	t.Cleanup(func() { _ = root.Close(context.Background()) })
	var owned bool
	if err := root.QueryRow(ctx, `SELECT current_database() = $1 AND
		current_setting('cluster_name') = 'identity-acceptance' AND
		current_setting('server_version_num')::integer / 10000 = 16 AND
		session_user = 'portal' AND current_user = session_user AND
		EXISTS (SELECT FROM pg_catalog.pg_database WHERE datname = current_database()
			AND pg_catalog.pg_get_userbyid(datdba) = session_user)`, cfg.ConnConfig.Database).Scan(&owned); err != nil || !owned {
		t.Fatal(errNoticeHarness)
	}

	name := "notice_it_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	database := pgx.Identifier{name}.Sanitize()
	if _, err := root.Exec(ctx, "CREATE DATABASE "+database+" TEMPLATE template0"); err != nil {
		t.Fatalf("create owned security notice database: %v", err)
	}
	var roles []string
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 20*time.Second)
		defer stop()
		if _, err := root.Exec(cleanup, "DROP DATABASE "+database+" WITH (FORCE)"); err != nil {
			t.Errorf("drop owned security notice database: %v", err)
		}
		for _, role := range roles {
			if _, err := root.Exec(cleanup, "DROP ROLE "+pgx.Identifier{role}.Sanitize()); err != nil {
				t.Errorf("drop owned security notice login: %v", err)
			}
		}
	})
	childConfig := func(role, password string) *pgxpool.Config {
		dsn := url.URL{Scheme: "postgres", Host: cfg.ConnConfig.Host + ":" + strconv.Itoa(int(cfg.ConnConfig.Port)),
			Path: "/" + name, User: url.UserPassword(role, password), RawQuery: "sslmode=disable"}
		child, err := pgxpool.ParseConfig(dsn.String())
		if err != nil || child.ConnConfig.Host != cfg.ConnConfig.Host || child.ConnConfig.Port != cfg.ConnConfig.Port ||
			child.ConnConfig.Database != name || child.ConnConfig.User != role || child.ConnConfig.Password != password ||
			child.ConnConfig.TLSConfig != nil || len(child.ConnConfig.Fallbacks) != 0 {
			t.Fatal("cannot derive a connection scoped to the owned security notice database")
		}
		restrictNoticePool(child)
		return child
	}
	ownerCfg := childConfig(cfg.ConnConfig.User, cfg.ConnConfig.Password)
	migrationDB := stdlib.OpenDB(*ownerCfg.ConnConfig)
	err = migrate.Up(ctx, migrationDB)
	_ = migrationDB.Close()
	if err != nil {
		t.Fatalf("apply complete security notice migration lineage: %v", err)
	}
	owner, err := pgxpool.NewWithConfig(ctx, ownerCfg)
	if err != nil {
		t.Fatal("cannot initialize the owned security notice pool")
	}
	t.Cleanup(owner.Close)
	noticeExec(ctx, t, owner, "REVOKE ALL ON DATABASE "+database+" FROM PUBLIC")

	login := func(suffix string, grants ...string) *pgxpool.Pool {
		role := name + "_" + suffix
		identifier := pgx.Identifier{role}.Sanitize()
		password := rand.Text()
		if _, err := owner.Exec(ctx, "CREATE ROLE "+identifier+
			" LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+password+"'"); err != nil {
			t.Fatalf("create synthetic security notice %s login", suffix)
		}
		roles = append(roles, role)
		noticeExec(ctx, t, owner, "GRANT CONNECT ON DATABASE "+database+" TO "+identifier)
		for _, grant := range grants {
			noticeExec(ctx, t, owner, grant+" TO "+identifier)
		}
		pool, err := pgxpool.NewWithConfig(ctx, childConfig(role, password))
		if err != nil {
			t.Fatalf("initialize security notice %s login", suffix)
		}
		t.Cleanup(pool.Close)
		var restricted bool
		if err := pool.QueryRow(ctx, `SELECT session_user = $1 AND session_user = current_user AND
			current_setting('role') = 'none' AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = session_user
			AND rolcanlogin AND NOT rolinherit AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
			AND NOT rolreplication AND NOT rolbypassrls)`, role).Scan(&restricted); err != nil || !restricted {
			t.Fatalf("security notice %s pool is not an authenticated restricted login", suffix)
		}
		return pool
	}
	producer := login("writer",
		"GRANT USAGE ON TYPE public.security_notice_channel",
		"GRANT SELECT (id, status, deleted_at, email, phone_encrypted) ON public.users",
		"GRANT SELECT (user_id, channel, evidence_encrypted) ON public.contact_verification_evidence",
		`GRANT EXECUTE ON FUNCTION public.security_notice_policy_v1(integer), public.security_notice_routes_v1(integer),
		public.record_security_notice_v1(uuid,text,text,timestamptz,uuid,integer,text,public.security_notice_channel,uuid,text,bytea,bytea,text)`)
	var operator *pgxpool.Pool
	if roleNotices {
		operator = login("operator",
			"GRANT USAGE ON TYPE public.security_notice_channel",
			"GRANT SELECT (id, status, deleted_at, email, phone_encrypted) ON public.users",
			"GRANT SELECT (user_id, channel, evidence_encrypted) ON public.contact_verification_evidence",
			"GRANT INSERT ON public.admin_action_contexts",
			`GRANT EXECUTE ON FUNCTION public.security_notice_policy_v1(integer), public.security_notice_routes_v1(integer),
			public.inspect_operator_role_notice_v1(uuid,uuid),
			public.lock_operator_role_target_v1(text,uuid,text,uuid,text,boolean),
			public.record_operator_role_notice_v1(uuid,text,text,timestamptz,uuid,integer,text,public.security_notice_channel,uuid,text,bytea,bytea,text,text)`)
	}
	workerGrants := []string{
		"GRANT USAGE ON TYPE public.security_notice_channel, public.security_notice_state",
		`GRANT EXECUTE ON FUNCTION public.security_notice_worker_route(uuid), public.claim_security_notices(uuid,integer),
		public.begin_security_notice(uuid,uuid), public.defer_security_notice(uuid,uuid), public.suppress_invalid_security_notice(uuid,uuid),
		public.finish_security_notice(uuid,uuid,text,bytea), public.read_security_notice_attempt(uuid,uuid)`,
	}
	f := &noticeFixture{ctx: ctx, owner: owner, producer: producer, operator: operator,
		email: login("email", workerGrants...), sms: login("sms", workerGrants...),
		maintenance: login("maintenance", "GRANT EXECUTE ON FUNCTION public.maintain_security_notices(integer)"),
		mailRoute:   uuid.New(), smsRoute: uuid.New(), contactKey: newNoticeTestCipher(t),
		mailKey: newNoticeTestCipher(t), smsKey: newNoticeTestCipher(t)}
	f.writer = Writer{PolicyRevision: 1, AuditSubject: fixtureAuditLane,
		ContactKey: f.contactKey, EmailKey: f.mailKey, SMSKey: f.smsKey,
		MailSenders: map[string]string{noticeMailProfile: noticeMailSender}}
	noticeExec(ctx, t, owner, `INSERT INTO public.security_intent_access(role_name,subject,capability) VALUES ($1,$2,'enqueue')`,
		producer.Config().ConnConfig.User, fixtureAuditLane)
	noticeExec(ctx, t, owner, `INSERT INTO public.security_notice_policies(revision,admit_new,settle_s) VALUES (1,true,$1)`, settleSeconds)
	noticeExec(ctx, t, owner, `INSERT INTO public.security_notice_routes(id,policy_revision,channel,locale,profile,worker_role,eai_allowed,admit_new)
		VALUES ($1,1,'email','en',$2,$3,true,true), ($4,1,'sms','en',$5,$6,false,true)`,
		f.mailRoute, noticeMailProfile, f.email.Config().ConnConfig.User, f.smsRoute, noticeSMSProfile, f.sms.Config().ConnConfig.User)
	return f
}

func newNoticeTestCipher(t *testing.T) contactproof.Cipher {
	t.Helper()
	var key [kms.KEKSize]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	defer clear(key[:])
	provider, err := kms.NewMockProvider(key[:], 1)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := envelope.New(provider)
	if err != nil {
		t.Fatal(err)
	}
	return cipher
}

func (f *noticeFixture) user(t *testing.T, email, phone string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	var mailbox any
	var phoneEncrypted []byte
	if email != "" {
		mailbox = email
	}
	if phone != "" {
		var err error
		phoneEncrypted, err = f.contactKey.Encrypt(f.ctx, []byte(phone))
		if err != nil {
			t.Fatal(err)
		}
	}
	tx, err := f.owner.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	noticeExec(f.ctx, t, tx, `INSERT INTO public.users(id,email,phone_encrypted) VALUES ($1,$2,$3)`, id, mailbox, phoneEncrypted)
	for _, proof := range []struct{ channel, destination, method string }{
		{contactproof.Email, email, contactproof.EmailLink}, {contactproof.Phone, phone, contactproof.SMSOTP},
	} {
		if proof.destination == "" {
			continue
		}
		sealed, err := contactproof.Seal(f.ctx, f.contactKey, id, proof.channel, proof.destination, proof.method,
			time.Now().UTC().Add(-time.Minute), contactproof.OriginRegistration)
		if err != nil {
			t.Fatal(err)
		}
		noticeExec(f.ctx, t, tx, `INSERT INTO public.contact_verification_evidence(user_id,channel,evidence_encrypted) VALUES ($1,$2,$3)`,
			id, proof.channel, sealed)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return id
}

type noticeExecutor interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func noticeExec(ctx context.Context, t *testing.T, db noticeExecutor, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(ctx, query, args...); err != nil {
		t.Fatalf("security notice fixture statement failed: %v", err)
	}
}

type noticeQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func noticeValue[T any](ctx context.Context, t *testing.T, db noticeQueryer, query string, args ...any) T {
	t.Helper()
	var value T
	if err := db.QueryRow(ctx, query, args...).Scan(&value); err != nil {
		t.Fatalf("security notice query failed: %v", err)
	}
	return value
}

func requireNoticeSQLState(t *testing.T, err error, want string) {
	t.Helper()
	var sqlErr *pgconn.PgError
	if !errors.As(err, &sqlErr) || sqlErr.Code != want {
		t.Fatalf("expected SQLSTATE %s, got %v", want, err)
	}
}

func noticeSQLChange(account uuid.UUID) Change {
	return Change{Subject: account, Actor: account, Category: "password", Revision: 1,
		Metadata: map[string]string{"operation": "changed"}, Locale: notification.English}
}

func TestOperatorRoleNoticeTransactions(t *testing.T) {
	f := newNoticeFixtureWithOperator(t, 120, true)
	ctx := f.ctx
	account := f.user(t, "role-notices@example.test", "")
	actor := uuid.New()
	const workload = "spiffe://identity.test/operators/role-provisioner"
	noticeExec(ctx, t, f.owner, `INSERT INTO public.operator_role_notice_binding(login, actor_id, actor_spiffe_id, audit_subject)
		VALUES($1,$2,$3,$4)`, f.operator.Config().ConnConfig.User, actor, workload, fixtureAuditLane)
	initialVersion := noticeValue[int64](ctx, t, f.owner, `SELECT auth_version FROM public.users WHERE id=$1`, account)
	if got := noticeValue[int64](ctx, t, f.operator, `SELECT version FROM public.lock_operator_role_target_v1($1,$2,$3,$4,'dpo',false)`,
		fixtureAuditLane, actor, workload, account); got != initialVersion {
		t.Fatalf("scoped target reader returned revision %d, want %d", got, initialVersion)
	}
	state := func(held bool, version, intents int64) {
		t.Helper()
		var actualHeld bool
		var actualVersion, notices, events int64
		if err := f.owner.QueryRow(ctx, `SELECT EXISTS(SELECT FROM public.user_roles WHERE user_id=$1 AND role_id='dpo'),
			(SELECT auth_version FROM public.users WHERE id=$1),
			(SELECT count(*) FROM public.security_notices WHERE account_id=$1),
			(SELECT count(*) FROM public.event_outbox WHERE security_change AND payload::json->>'subject_id'=$2)`,
			account, account.String()).Scan(&actualHeld, &actualVersion, &notices, &events); err != nil {
			t.Fatal(err)
		}
		if actualHeld != held || actualVersion != version || notices != intents || events != intents {
			t.Fatalf("operator committed state: held=%t revision=%d notices=%d audit=%d", actualHeld, actualVersion, notices, events)
		}
	}
	record := func(pool *pgxpool.Pool, op string, revision int64, keepContext bool, writer Writer) (Decision, error) {
		t.Helper()
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		change := Change{Subject: account, Actor: actor, Category: "role", Revision: revision,
			Metadata: map[string]string{"operation": op}, Operator: &OperatorRole{EventID: uuid.New(), SPIFFEID: workload, Role: "dpo"}}
		decision, err := writer.Record(ctx, tx, change)
		if err != nil {
			return Decision{}, err
		}
		if keepContext {
			noticeExec(ctx, t, tx, `INSERT INTO public.admin_action_contexts (action_id,account_ref,details_encrypted,created_at,retain_until)
				VALUES($1,$2,$3,$4,$4::timestamptz+interval '1 hour')`, decision.EventID, account, []byte{1}, decision.OccurredAt)
		}
		return decision, tx.Commit(ctx)
	}

	if _, err := record(f.producer, "granted", initialVersion+1, false, f.writer); !errors.Is(err, ErrIntent) {
		t.Fatalf("API workload could use the operator writer: %v", err)
	}
	if _, err := record(f.operator, "granted", initialVersion+1, false, f.writer); err == nil {
		t.Fatal("role notice committed without the original context")
	}
	badKey := f.writer
	badKey.ContactKey = newNoticeTestCipher(t)
	if _, err := record(f.operator, "granted", initialVersion+1, true, badKey); !errors.Is(err, ErrIntent) {
		t.Fatalf("role notice did not fail closed when recipient evidence was unavailable: %v", err)
	}
	state(false, initialVersion, 0)

	grant, err := record(f.operator, "granted", initialVersion+1, true, f.writer)
	if err != nil || grant.State != "queued" {
		t.Fatalf("genuine grant did not queue an intent: %v", err)
	}
	state(true, initialVersion+1, 1)
	raw := noticeValue[string](ctx, t, f.owner, `SELECT payload FROM public.event_outbox WHERE id=$1`, grant.EventID)
	fact, err := audit.DecodeEnvelope([]byte(raw))
	if err != nil || fact.ActorID != actor.String() || fact.ActorSPIFFEID != workload || fact.SubjectID != account.String() || fact.EventID != grant.EventID {
		t.Fatal("committed audit intent did not preserve original operator and subject binding")
	}
	if !noticeValue[bool](ctx, t, f.operator, `SELECT public.inspect_operator_role_notice_v1($1,$2)`, grant.EventID, grant.ID) {
		t.Fatal("original operator could not read the committed outcome")
	}
	if _, err := record(f.operator, "granted", initialVersion+2, true, f.writer); !errors.Is(err, ErrIntent) {
		t.Fatalf("no-op membership operation produced a change intent: %v", err)
	}
	state(true, initialVersion+1, 1)

	noticeExec(ctx, t, f.owner, `UPDATE public.users SET status='suspended' WHERE id=$1`, account)
	beforeRevoke := noticeValue[int64](ctx, t, f.owner, `SELECT auth_version FROM public.users WHERE id=$1`, account)
	revoked, err := record(f.operator, "revoked", beforeRevoke+1, true, f.writer)
	if err != nil || revoked.State != "suppressed" {
		t.Fatalf("genuine inactive-target revoke did not suppress its notice: %v", err)
	}
	state(false, beforeRevoke+1, 2)
}

func (f *noticeFixture) recordSQL(t *testing.T, writer Writer, account uuid.UUID, state string) Decision {
	t.Helper()
	tx, err := f.producer.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	decision, err := writer.Record(f.ctx, tx, noticeSQLChange(account))
	if err != nil || decision.State != state || decision.ID == uuid.Nil || decision.EventID == uuid.Nil {
		t.Fatalf("expected %s notice, got %q: %v", state, decision.State, err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return decision
}

type noticeSQLLease struct{ id, lease uuid.UUID }

func (f *noticeFixture) claimOneSQL(t *testing.T, worker *pgxpool.Pool, route, id uuid.UUID) noticeSQLLease {
	t.Helper()
	var got noticeSQLLease
	err := worker.QueryRow(f.ctx, `SELECT id, lease_id FROM public.claim_security_notices($1,1)`, route).Scan(&got.id, &got.lease)
	if err != nil || got.id != id || got.lease == uuid.Nil {
		t.Fatalf("claim did not lease the expected notice: %v", err)
	}
	return got
}

const beginNoticeSQL = `SELECT attempt_id,budget_us FROM public.begin_security_notice($1,$2)`

func (f *noticeFixture) startSQL(t *testing.T, worker noticeQueryer, leased noticeSQLLease, admitted bool) uuid.UUID {
	t.Helper()
	var attempt uuid.UUID
	var budget int64
	err := worker.QueryRow(f.ctx, beginNoticeSQL, leased.id, leased.lease).Scan(&attempt, &budget)
	if !admitted {
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("preflight authorized an unexpected marker or failed unexpectedly: %v", err)
		}
		return uuid.Nil
	}
	if err != nil || attempt == uuid.Nil || budget <= 0 || budget > 120_000_000 {
		t.Fatalf("expected a marker with a bounded budget, got %d microseconds: %v", budget, err)
	}
	return attempt
}

func TestNoticeHarnessRejectsUnownedDSNsIntegration(t *testing.T) {
	canonical := "postgres://portal:" + strings.Repeat("a", 48) + "@127.0.0.1:5432/portal_browser_" + strings.Repeat("b", 32) + "?sslmode=disable"
	if _, err := noticeHarnessConfig(canonical); err != nil {
		t.Fatal("canonical harness URL rejected")
	}
	for _, dsn := range []string{
		"", "host=127.0.0.1 dbname=postgres", canonical + "#fragment",
		canonical + "&host=127.0.0.2", canonical + "&sslmode=require", canonical + "&options=-c%20role%3Delsewhere",
		strings.Replace(canonical, "127.0.0.1", "192.0.2.1", 1), strings.Replace(canonical, ":5432", "", 1),
		strings.Replace(canonical, "portal_browser_", "not_owned_", 1), strings.Replace(canonical, "portal:", "owner:", 1),
	} {
		if _, err := noticeHarnessConfig(dsn); !errors.Is(err, errNoticeHarness) {
			t.Fatal("noncanonical service configuration passed the fixture guard")
		}
	}
}

func TestSecurityNoticeSQLCapabilitiesIntegration(t *testing.T) {
	f := newNoticeFixture(t)
	for _, role := range []struct {
		name string
		pool *pgxpool.Pool
	}{
		{"writer", f.producer}, {"email", f.email}, {"sms", f.sms}, {"maintenance", f.maintenance},
	} {
		t.Run(role.name, func(t *testing.T) {
			queries := []string{
				`SET ROLE portal`,
				`SELECT payload_encrypted FROM public.security_notices`,
				`INSERT INTO public.security_notices (id) VALUES (gen_random_uuid())`,
				`UPDATE public.security_notices SET lease_id = NULL`,
				`DELETE FROM public.security_notices`,
				`SELECT * FROM public.security_notice_charges`,
				`DELETE FROM public.security_notice_charges`,
				`SELECT * FROM public.security_notice_policies`,
				`UPDATE public.security_notice_policies SET admit_new = false`,
				`SELECT * FROM public.security_notice_routes`,
				`UPDATE public.security_notice_routes SET admit_new = false`,
				`SELECT password_hash, backup_email_encrypted, phone_blind_index FROM public.users`,
				`UPDATE public.users SET email = NULL`,
				`DELETE FROM public.contact_verification_evidence`,
				`SELECT * FROM public.legal_holds`,
				`SELECT * FROM public.deletion_notifications`,
				`SELECT payload FROM public.event_outbox`,
				`SELECT * FROM public.security_intent_access`,
			}
			if role.pool != f.producer {
				queries = append(queries, `SELECT email,phone_encrypted FROM public.users`,
					`SELECT evidence_encrypted FROM public.contact_verification_evidence`,
					`SELECT * FROM public.security_notice_policy_v1(1)`, `SELECT * FROM public.security_notice_routes_v1(1)`,
					`SELECT public.record_security_notice_v1(NULL,NULL,NULL,NULL,NULL,1,NULL,NULL,NULL,NULL,NULL,NULL,NULL)`)
			}
			if role.pool == f.producer || role.pool == f.maintenance {
				queries = append(queries, `SELECT * FROM public.claim_security_notices(gen_random_uuid(),1)`,
					`SELECT * FROM public.security_notice_worker_route(gen_random_uuid())`,
					`SELECT * FROM public.begin_security_notice(gen_random_uuid(),gen_random_uuid())`,
					`SELECT public.defer_security_notice(gen_random_uuid(),gen_random_uuid())`,
					`SELECT public.suppress_invalid_security_notice(gen_random_uuid(),gen_random_uuid())`,
					`SELECT public.finish_security_notice(gen_random_uuid(),gen_random_uuid(),'accepted',NULL)`,
					`SELECT public.read_security_notice_attempt(gen_random_uuid(),gen_random_uuid())`)
			}
			if role.pool != f.maintenance {
				queries = append(queries, `SELECT * FROM public.maintain_security_notices(1)`)
			}
			for _, statement := range queries {
				if _, err := role.pool.Exec(f.ctx, statement); err == nil {
					t.Errorf("restricted login executed %s", statement)
				} else {
					requireNoticeSQLState(t, err, "42501")
				}
			}
		})
	}

	account := f.user(t, "mailbox@example.test", "")
	old := f.recordSQL(t, f.writer, account, "queued")
	textRoute := `SELECT profile FROM public.security_notice_worker_route($1)`
	if got := noticeValue[string](f.ctx, t, f.email, textRoute, f.mailRoute); got != noticeMailProfile {
		t.Fatal("authorized email worker cannot resolve its exact route")
	}
	if got := noticeValue[string](f.ctx, t, f.sms, textRoute, f.smsRoute); got != noticeSMSProfile {
		t.Fatal("authorized SMS worker cannot resolve its exact route")
	}

	// Inherited function privileges never impersonate a configured worker role.
	emailRole, smsRole := f.email.Config().ConnConfig.User, f.sms.Config().ConnConfig.User
	membership := "GRANT " + pgx.Identifier{emailRole}.Sanitize() + " TO " + pgx.Identifier{smsRole}.Sanitize()
	noticeExec(f.ctx, t, f.owner, membership+" WITH SET FALSE")
	noticeExec(f.ctx, t, f.owner, membership+" WITH INHERIT TRUE")
	if !noticeValue[bool](f.ctx, t, f.sms, `SELECT pg_has_role($1::name,'USAGE')`, emailRole) {
		t.Fatal("expected inherited capabilities in route isolation case")
	}
	newRoute := uuid.New()
	noticeExec(f.ctx, t, f.owner, `UPDATE public.security_notice_policies SET admit_new=false WHERE revision=1`)
	noticeExec(f.ctx, t, f.owner, `INSERT INTO public.security_notice_policies(revision,admit_new) VALUES (2,true)`)
	noticeExec(f.ctx, t, f.owner, `INSERT INTO public.security_notice_routes (id,policy_revision,channel,locale,profile,worker_role,admit_new)
		VALUES ($1,2,'email','en',$2,$3,true)`, newRoute, noticeMailProfile, smsRole)
	newWriter := f.writer
	newWriter.PolicyRevision = 2
	newer := f.recordSQL(t, newWriter, account, "queued")
	if noticeValue[int](f.ctx, t, f.producer, `SELECT count(*) FROM public.security_notice_policy_v1(1)`) != 0 ||
		noticeValue[int](f.ctx, t, f.producer, `SELECT count(*) FROM public.security_notice_routes_v1(1)`) != 0 ||
		noticeValue[uuid.UUID](f.ctx, t, f.producer, `SELECT id FROM public.security_notice_routes_v1(2)`) != newRoute {
		t.Fatal("writer could plan retired policy or could not resolve the admitted revision")
	}
	for _, lane := range []struct {
		pool  *pgxpool.Pool
		route uuid.UUID
	}{{f.sms, f.mailRoute}, {f.email, f.smsRoute}, {f.email, newRoute}} {
		if noticeValue[int](f.ctx, t, lane.pool, `SELECT count(*) FROM public.security_notice_worker_route($1)`, lane.route) != 0 ||
			noticeValue[int](f.ctx, t, lane.pool, `SELECT count(*) FROM public.claim_security_notices($1,1)`, lane.route) != 0 {
			t.Fatal("worker inspected or leased an unowned route")
		}
	}
	f.claimOneSQL(t, f.email, f.mailRoute, old.ID)
	f.claimOneSQL(t, f.sms, newRoute, newer.ID)
	_, err := f.owner.Exec(f.ctx, `UPDATE public.security_notice_policies SET send_age_s=300 WHERE revision=1`)
	requireNoticeSQLState(t, err, "42501")
	_, err = f.owner.Exec(f.ctx, `UPDATE public.security_notice_routes SET profile='different' WHERE id=$1`, newRoute)
	requireNoticeSQLState(t, err, "42501")
}

func TestSecurityNoticeSQLRoutePlanningIsStableUntilCommitIntegration(t *testing.T) {
	f := newNoticeFixture(t)
	account := f.user(t, "route-planning@example.test", "")
	noticeExec(f.ctx, t, f.owner, `UPDATE public.security_notice_routes SET admit_new=false WHERE id=$1`, f.mailRoute)
	tx, err := f.producer.Begin(f.ctx)
	if err != nil {
		t.Fatal("route planning transaction unavailable")
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err := pglock.LockAccount(f.ctx, tx, account); err != nil {
		t.Fatal("route planning account lock unavailable")
	}
	if noticeValue[int](f.ctx, t, tx, `SELECT count(*) FROM public.security_notice_routes_v1(1) WHERE channel='email'`) != 0 {
		t.Fatal("closed route was admitted for planning")
	}
	config, err := f.owner.Begin(f.ctx)
	if err != nil {
		t.Fatal("configuration transaction unavailable")
	}
	defer func() { _ = config.Rollback(f.ctx) }()
	noticeExec(f.ctx, t, config, `SET LOCAL lock_timeout='100ms'`)
	if _, err := config.Exec(f.ctx, `UPDATE public.security_notice_routes SET admit_new=true WHERE id=$1`, f.mailRoute); err == nil {
		t.Fatal("configuration could change during recipient planning")
	} else {
		requireNoticeSQLState(t, err, "55P03")
	}
	if err := config.Rollback(f.ctx); err != nil {
		t.Fatal("configuration rollback failed")
	}
	d, err := f.writer.Record(f.ctx, tx, noticeSQLChange(account))
	if err != nil || d.State != "suppressed" || tx.Commit(f.ctx) != nil {
		t.Fatal("coherent no-route decision did not commit")
	}
	noticeExec(f.ctx, t, f.owner, `UPDATE public.security_notice_routes SET admit_new=true WHERE id=$1`, f.mailRoute)
	f.recordSQL(t, f.writer, account, "queued")
}

func TestSecurityNoticeSQLRecordsBothIntentsOrNeitherIntegration(t *testing.T) {
	f := newNoticeFixture(t)
	account := f.user(t, "atomic@example.test", "")
	tx, err := f.producer.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	decision, err := f.writer.Record(f.ctx, tx, noticeSQLChange(account))
	if err != nil || decision.State != "queued" {
		t.Fatalf("could not stage both intents: %v", err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if !noticeValue[bool](f.ctx, t, f.owner, `SELECT NOT EXISTS (SELECT FROM public.security_notices WHERE id=$1)
		AND NOT EXISTS (SELECT FROM public.event_outbox WHERE id=$2)`, decision.ID, decision.EventID) {
		t.Fatal("one intent survived originating transaction rollback")
	}
	denied, err := f.producer.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = denied.Rollback(f.ctx) }()
	otherSubject := f.writer
	otherSubject.AuditSubject = "identity.audit.unadmitted"
	if _, err := otherSubject.Record(f.ctx, denied, noticeSQLChange(account)); !errors.Is(err, ErrIntent) {
		t.Fatalf("an ungranted audit subject was recorded: %v", err)
	}
	if err := denied.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	queued := f.recordSQL(t, f.writer, account, "queued")
	suppressed := f.recordSQL(t, f.writer, f.user(t, "", ""), "suppressed")
	if !noticeValue[bool](f.ctx, t, f.owner, `SELECT count(*)=2 AND count(*) FILTER (WHERE
		(n.id=$1 AND n.state='queued' AND n.route_id=$2 AND n.payload_encrypted IS NOT NULL AND n.evidence_sha256 IS NOT NULL)
		OR (n.id=$3 AND n.state='suppressed' AND n.reason='no_verified_contact' AND n.route_id IS NULL
			AND n.payload_encrypted IS NULL AND n.evidence_sha256 IS NULL))=2
		FROM public.security_notices n JOIN public.event_outbox a ON a.id=n.source_event_id
		WHERE a.security_change AND a.subject=$4 AND a.created_at=n.created_at`, queued.ID, f.mailRoute, suppressed.ID, fixtureAuditLane) ||
		noticeValue[int](f.ctx, t, f.owner, `SELECT count(*) FROM public.security_notices`) != 2 ||
		noticeValue[int](f.ctx, t, f.owner, `SELECT count(*) FROM public.event_outbox WHERE security_change`) != 2 {
		t.Fatal("admission lost, orphaned or misclassified a mandatory intent")
	}
}

const (
	finishNoticeSQL = `SELECT public.finish_security_notice($1,$2,$3,$4)`
	readNoticeSQL   = `SELECT public.read_security_notice_attempt($1,$2)`
)

func TestSecurityNoticeSQLLeaseAndMarkerFencingIntegration(t *testing.T) {
	f := newNoticeFixture(t)
	d := f.recordSQL(t, f.writer, f.user(t, "fence@example.test", ""), "queued")
	first := f.claimOneSQL(t, f.email, f.mailRoute, d.ID)
	snapshot := noticeValue[[]byte](f.ctx, t, f.owner, `SELECT payload_encrypted FROM public.security_notices WHERE id=$1`, d.ID)
	deferSQL := `SELECT public.defer_security_notice($1,$2)`
	suppressSQL := `SELECT public.suppress_invalid_security_notice($1,$2)`
	f.startSQL(t, f.sms, first, false)
	if noticeValue[bool](f.ctx, t, f.sms, deferSQL, d.ID, first.lease) ||
		noticeValue[bool](f.ctx, t, f.sms, suppressSQL, d.ID, first.lease) ||
		noticeValue[bool](f.ctx, t, f.email, deferSQL, d.ID, uuid.New()) {
		t.Fatal("foreign or stale lease controlled the notice")
	}
	if !noticeValue[bool](f.ctx, t, f.email, deferSQL, d.ID, first.lease) ||
		noticeValue[bool](f.ctx, t, f.email, deferSQL, d.ID, first.lease) ||
		!noticeValue[bool](f.ctx, t, f.owner, `SELECT state='queued' AND lease_id IS NULL AND attempt_id IS NULL
		AND next_at>=created_at+interval '10 seconds' AND next_at<=send_until AND payload_encrypted=$2
		FROM public.security_notices WHERE id=$1`, d.ID, snapshot) ||
		noticeValue[int](f.ctx, t, f.email, `SELECT count(*) FROM public.claim_security_notices($1,1)`, f.mailRoute) != 0 {
		t.Fatal("preflight deferral did not release, preserve and back off the exact unmarked work")
	}

	// Seed elapsed clocks without waiting for the full policy lease and backoff.
	noticeExec(f.ctx, t, f.owner, `UPDATE public.security_notices SET next_at=created_at WHERE id=$1`, d.ID)
	expired := f.claimOneSQL(t, f.email, f.mailRoute, d.ID)
	noticeExec(f.ctx, t, f.owner, `UPDATE public.security_notices SET lease_until=created_at+interval '1 microsecond' WHERE id=$1`, d.ID)
	f.startSQL(t, f.email, expired, false)
	if noticeValue[bool](f.ctx, t, f.email, deferSQL, d.ID, expired.lease) {
		t.Fatal("an expired lease could defer work")
	}
	live := f.claimOneSQL(t, f.email, f.mailRoute, d.ID)
	if live.lease == first.lease || live.lease == expired.lease {
		t.Fatal("reclaim reused an expired or relinquished fence")
	}
	f.startSQL(t, f.email, first, false)
	if noticeValue[bool](f.ctx, t, f.email, suppressSQL, d.ID, expired.lease) {
		t.Fatal("an obsolete worker suppressed a newly leased notice")
	}
	attempt := f.startSQL(t, f.email, live, true)
	if noticeValue[bool](f.ctx, t, f.sms, finishNoticeSQL, d.ID, attempt, "accepted", nil) ||
		noticeValue[*string](f.ctx, t, f.sms, readNoticeSQL, d.ID, attempt) != nil ||
		noticeValue[bool](f.ctx, t, f.email, finishNoticeSQL, d.ID, live.lease, "accepted", nil) ||
		noticeValue[*string](f.ctx, t, f.email, readNoticeSQL, d.ID, live.lease) != nil {
		t.Fatal("attempt visibility or finish permission was not bound to the exact role and marker")
	}
	_, err := f.email.Exec(f.ctx, finishNoticeSQL, d.ID, attempt, "delivered", nil)
	requireNoticeSQLState(t, err, "22023")
	_, err = f.email.Exec(f.ctx, finishNoticeSQL, d.ID, attempt, "accepted", []byte{1})
	requireNoticeSQLState(t, err, "22023")
	_, err = f.owner.Exec(f.ctx, `UPDATE public.security_notice_routes SET reconcile_enabled=true WHERE id=$1`, f.mailRoute)
	requireNoticeSQLState(t, err, "23514")
	_, err = f.owner.Exec(f.ctx, `UPDATE public.security_notice_routes SET reconcile_role=session_user WHERE id=$1`, f.mailRoute)
	requireNoticeSQLState(t, err, "23514")
	if state := noticeValue[*string](f.ctx, t, f.email, readNoticeSQL, d.ID, attempt); state == nil || *state != "submitting" {
		t.Fatal("unapproved delivery or receipt changed the marker outcome")
	}
	if !noticeValue[bool](f.ctx, t, f.email, finishNoticeSQL, d.ID, attempt, "accepted", nil) ||
		noticeValue[bool](f.ctx, t, f.email, finishNoticeSQL, d.ID, attempt, "provider_rejected", nil) {
		t.Fatal("exact attempt CAS did not accept once and reject a conflicting outcome")
	}
	state := noticeValue[*string](f.ctx, t, f.email, readNoticeSQL, d.ID, attempt)
	if state == nil || *state != "accepted" ||
		!noticeValue[bool](f.ctx, t, f.owner, `SELECT accepted_at IS NOT NULL AND receipt_encrypted IS NULL
		AND lease_id IS NULL AND next_at IS NULL AND payload_encrypted=$2 FROM public.security_notices WHERE id=$1`, d.ID, snapshot) ||
		noticeValue[int](f.ctx, t, f.email, `SELECT count(*) FROM public.claim_security_notices($1,1)`, f.mailRoute) != 0 {
		t.Fatal("terminal acceptance changed frozen work or authorized another submission")
	}
	f.startSQL(t, f.email, live, false)
}

func TestSecurityNoticeSQLKnownWithdrawalDoesNotReselectIntegration(t *testing.T) {
	f := newNoticeFixture(t)
	account := f.user(t, "suspended@example.test", "+12025550106")
	suspended := f.recordSQL(t, f.writer, account, "queued")
	lease := f.claimOneSQL(t, f.email, f.mailRoute, suspended.ID)
	f.underNoticeAccountLock(t, account, `UPDATE public.users SET status='suspended' WHERE id=$1`, account)
	f.startSQL(t, f.email, lease, false)
	withdrawn := f.recordSQL(t, f.writer, f.user(t, "withdrawn@example.test", "+12025550107"), "queued")
	lease = f.claimOneSQL(t, f.email, f.mailRoute, withdrawn.ID)
	noticeExec(f.ctx, t, f.owner, `UPDATE public.security_notice_routes SET admit_new=false,revoked_at=clock_timestamp() WHERE id=$1`, f.mailRoute)
	f.startSQL(t, f.email, lease, false)
	if !noticeValue[bool](f.ctx, t, f.owner, `SELECT count(*)=2 FROM public.security_notices WHERE state='suppressed'
		AND lease_id IS NULL AND attempt_id IS NULL AND route_id=$3 AND payload_encrypted IS NOT NULL
		AND ((id=$1 AND reason='subject_no_longer_eligible') OR (id=$2 AND reason='route_withdrawn'))`, suspended.ID, withdrawn.ID, f.mailRoute) ||
		noticeValue[int](f.ctx, t, f.email, `SELECT count(*) FROM public.security_notice_worker_route($1)`, f.mailRoute) != 0 ||
		noticeValue[int](f.ctx, t, f.sms, `SELECT count(*) FROM public.claim_security_notices($1,1)`, f.smsRoute) != 0 ||
		noticeValue[int](f.ctx, t, f.owner, `SELECT count(*) FROM public.security_notice_charges`) != 0 {
		t.Fatal("known account or route withdrawal did not close only the original work")
	}
	_, err := f.owner.Exec(f.ctx, `UPDATE public.security_notice_routes SET admit_new=true,revoked_at=NULL WHERE id=$1`, f.mailRoute)
	requireNoticeSQLState(t, err, "42501")
}

func TestSecurityNoticeSQLConcurrentMarkerHasOneWinnerIntegration(t *testing.T) {
	f := newNoticeFixture(t)
	d := f.recordSQL(t, f.writer, f.user(t, "overlap@example.test", ""), "queued")
	winner, err := f.email.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = winner.Rollback(f.ctx) }()
	var leased noticeSQLLease
	if err := winner.QueryRow(f.ctx, `SELECT id,lease_id FROM public.claim_security_notices($1,1)`, f.mailRoute).
		Scan(&leased.id, &leased.lease); err != nil || leased.id != d.ID {
		t.Fatalf("could not hold claim open: %v", err)
	}
	if noticeValue[int](f.ctx, t, f.email, `SELECT count(*) FROM public.claim_security_notices($1,1)`, f.mailRoute) != 0 {
		t.Fatal("a second claim did not skip the locked row")
	}
	if err := winner.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	winner, err = f.email.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.email.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback(f.ctx) }()
	winnerPID := noticeValue[int32](f.ctx, t, winner, `SELECT pg_backend_pid()`)
	otherPID := noticeValue[int32](f.ctx, t, other, `SELECT pg_backend_pid()`)
	attempt := f.startSQL(t, winner, leased, true)
	if !noticeValue[bool](f.ctx, t, f.owner, `SELECT state='queued' AND attempt_id IS NULL FROM public.security_notices WHERE id=$1`, d.ID) {
		t.Fatal("uncommitted marker leaked outside its transaction")
	}
	probe, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	result, exited := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(exited)
		var second uuid.UUID
		var budget int64
		result <- other.QueryRow(probe, beginNoticeSQL, leased.id, leased.lease).Scan(&second, &budget)
	}()
	defer func() { cancel(); <-exited }()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	// Observe PostgreSQL's wait graph before committing; scheduling alone proves no overlap.
	for !noticeValue[bool](probe, t, f.owner, `SELECT $2=ANY(pg_blocking_pids($1))`, otherPID, winnerPID) {
		select {
		case err := <-result:
			t.Fatalf("competing preflight ended before observing overlap: %v", err)
		case <-probe.Done():
			t.Fatal("competing preflight did not reach the held database lock")
		case <-ticker.C:
		}
	}
	if err := winner.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("competing preflight did not lose the marker CAS: %v", err)
	}
	if err := other.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if !noticeValue[bool](f.ctx, t, f.owner, `SELECT state='submitting' AND attempt_id=$2 AND lease_id IS NULL
		FROM public.security_notices WHERE id=$1`, d.ID, attempt) ||
		noticeValue[int](f.ctx, t, f.owner, `SELECT count(*) FROM public.security_notice_charges`) != 1 {
		t.Fatal("concurrent marker did not leave exactly one durable attempt and charge")
	}
}

func TestSecurityNoticeSQLConcurrentChannelSlotsIntegration(t *testing.T) {
	for _, tc := range []struct {
		channel Channel
		slots   int
	}{{Email, 4}, {SMS, 2}} {
		t.Run(string(tc.channel), func(t *testing.T) {
			f := newNoticeFixture(t)
			if !noticeValue[bool](f.ctx, t, f.owner, `SELECT ROW(lease_s,preflight_backoff_s,send_age_s,settle_s,erase_age_s,
				account_inflight,account_per_minute,account_per_hour,email_inflight,email_per_minute,email_per_hour,email_per_day,
				sms_inflight,sms_per_minute,sms_per_hour,sms_per_day) = ROW(60,10,3600,120,604800,1,3,12,4,6,120,600,2,3,30,60)
				FROM public.security_notice_policies WHERE revision=1`) {
				t.Fatal("disposable policy differs from the approved DP-07 defaults")
			}
			pool, route := f.email, f.mailRoute
			if tc.channel == SMS {
				pool, route = f.sms, f.smsRoute
			}
			leases := make([]noticeSQLLease, 0, tc.slots+1)
			for i := range tc.slots + 1 {
				mailbox, phone := fmt.Sprintf("concurrent-%d@example.test", i), ""
				if tc.channel == SMS {
					mailbox, phone = "", fmt.Sprintf("+120255502%02d", i)
				}
				d := f.recordSQL(t, f.writer, f.user(t, mailbox, phone), "queued")
				leases = append(leases, f.claimOneSQL(t, pool, route, d.ID))
			}
			start := make(chan struct{})
			results := make(chan error, len(leases))
			for _, lease := range leases {
				go func() {
					<-start
					var attempt uuid.UUID
					var budget int64
					results <- pool.QueryRow(f.ctx, beginNoticeSQL, lease.id, lease.lease).Scan(&attempt, &budget)
				}()
			}
			close(start)
			admitted, deferred := 0, 0
			for range leases {
				switch err := <-results; {
				case err == nil:
					admitted++
				case errors.Is(err, pgx.ErrNoRows):
					deferred++
				default:
					t.Error("concurrent quota decision failed")
				}
			}
			if admitted != tc.slots || deferred != 1 || !noticeValue[bool](f.ctx, t, f.owner, `SELECT
				count(*)=$1+1 AND count(*) FILTER (WHERE n.state='submitting' AND n.attempt_id IS NOT NULL)=$1
				AND count(*) FILTER (WHERE n.state='queued' AND n.attempt_id IS NULL AND n.lease_id IS NULL
					AND n.next_at>n.created_at AND n.next_at<=n.send_until AND n.payload_encrypted IS NOT NULL)=1
				AND (SELECT count(*) FROM public.security_notice_charges)=$1
				FROM public.security_notices n JOIN public.event_outbox e ON e.id=n.source_event_id AND e.security_change`, tc.slots) {
				t.Fatal("channel slot contention exceeded the cap or lost committed work")
			}
		})
	}
}

func (f *noticeFixture) requireSQLDeferred(t *testing.T, d Decision, opens time.Time) {
	t.Helper()
	if !noticeValue[bool](f.ctx, t, f.owner, `SELECT state='queued' AND reason IS NULL AND attempt_id IS NULL
		AND lease_id IS NULL AND payload_encrypted IS NOT NULL AND evidence_sha256 IS NOT NULL
		AND next_at>=LEAST(send_until,$3::timestamptz) AND next_at<=send_until
		AND EXISTS (SELECT FROM public.event_outbox WHERE id=$2 AND security_change)
		FROM public.security_notices WHERE id=$1 AND source_event_id=$2`, d.ID, d.EventID, opens) {
		t.Fatal("rate deferral lost, rewrote or prematurely reopened committed work")
	}
}

func TestSecurityNoticeSQLAccountRateDefersWithoutDiscardingIntentIntegration(t *testing.T) {
	f := newNoticeFixture(t)
	account := f.user(t, "quota@example.test", "")
	queue := func() Decision { return f.recordSQL(t, f.writer, account, "queued") }
	start := func(d Decision, admitted bool) uuid.UUID {
		return f.startSQL(t, f.email, f.claimOneSQL(t, f.email, f.mailRoute, d.ID), admitted)
	}
	first := queue()
	firstAttempt := start(first, true)
	active := queue()
	backoff := noticeValue[time.Time](f.ctx, t, f.owner, `SELECT clock_timestamp()+interval '10 seconds'`)
	start(active, false)
	f.requireSQLDeferred(t, active, backoff)
	if !noticeValue[bool](f.ctx, t, f.email, finishNoticeSQL, first.ID, firstAttempt, "proved_not_submitted", nil) {
		t.Fatal("first marker did not settle")
	}
	for range 2 {
		d := queue()
		if !noticeValue[bool](f.ctx, t, f.email, finishNoticeSQL, d.ID, start(d, true), "provider_rejected", nil) {
			t.Fatal("per-account admitted marker did not settle")
		}
	}
	minute := queue()
	start(minute, false)
	reopens := noticeValue[time.Time](f.ctx, t, f.owner, `SELECT attempt_marked_at+interval '60 seconds' FROM public.security_notices WHERE id=$1`, first.ID)
	f.requireSQLDeferred(t, minute, reopens)
	if noticeValue[int](f.ctx, t, f.owner, `SELECT count(*) FROM public.security_notice_charges WHERE inflight_until IS NULL`) != 3 ||
		noticeValue[int](f.ctx, t, f.owner, `SELECT count(*) FROM public.event_outbox WHERE security_change`) != 5 {
		t.Fatal("account deferrals discarded audit intent or refunded a marker")
	}
}

func TestSecurityNoticeSQLChannelAndHardRateIntegration(t *testing.T) {
	f := newNoticeFixture(t)
	queueSMS := func(number int) Decision {
		return f.recordSQL(t, f.writer, f.user(t, "", fmt.Sprintf("+120255501%02d", number)), "queued")
	}
	startSMS := func(d Decision, admitted bool) uuid.UUID {
		return f.startSQL(t, f.sms, f.claimOneSQL(t, f.sms, f.smsRoute, d.ID), admitted)
	}
	first, second := queueSMS(1), queueSMS(2)
	a, b := startSMS(first, true), startSMS(second, true)
	busy := queueSMS(3)
	backoff := noticeValue[time.Time](f.ctx, t, f.owner, `SELECT clock_timestamp()+interval '10 seconds'`)
	startSMS(busy, false)
	f.requireSQLDeferred(t, busy, backoff)
	if !noticeValue[bool](f.ctx, t, f.sms, finishNoticeSQL, first.ID, a, "provider_rejected", nil) ||
		!noticeValue[bool](f.ctx, t, f.sms, finishNoticeSQL, second.ID, b, "submission_unconfirmed", nil) {
		t.Fatal("SMS in-flight markers did not settle")
	}
	third := queueSMS(4)
	if !noticeValue[bool](f.ctx, t, f.sms, finishNoticeSQL, third.ID, startSMS(third, true), "accepted", nil) {
		t.Fatal("SMS lane did not admit a distinct notice when a slot reopened")
	}
	minute := queueSMS(5)
	startSMS(minute, false)
	minuteOpen := noticeValue[time.Time](f.ctx, t, f.owner, `SELECT attempt_marked_at+interval '60 seconds' FROM public.security_notices WHERE id=$1`, first.ID)
	f.requireSQLDeferred(t, minute, minuteOpen)

	// Only the daily cap can block this email: all 600 anonymous charges are over an hour old.
	noticeExec(f.ctx, t, f.owner, `INSERT INTO public.security_notice_charges(channel,marked_at)
		SELECT 'email'::public.security_notice_channel, sample.at_time - interval '2 hours' - ticks.i*interval '1 second'
		FROM (SELECT clock_timestamp() AS at_time) sample CROSS JOIN generate_series(1,600) AS ticks(i)`)
	hard := f.recordSQL(t, f.writer, f.user(t, "daily@example.test", ""), "queued")
	f.startSQL(t, f.email, f.claimOneSQL(t, f.email, f.mailRoute, hard.ID), false)
	dailyOpen := noticeValue[time.Time](f.ctx, t, f.owner, `SELECT min(marked_at)+interval '86400 seconds'
		FROM public.security_notice_charges WHERE channel='email'`)
	f.requireSQLDeferred(t, hard, dailyOpen)
	if noticeValue[int](f.ctx, t, f.owner, `SELECT count(*) FROM public.security_notice_charges WHERE channel='email'`) != 600 ||
		noticeValue[int](f.ctx, t, f.owner, `SELECT count(*) FROM public.security_notice_charges WHERE channel='sms' AND inflight_until IS NULL`) != 3 ||
		noticeValue[int](f.ctx, t, f.owner, `SELECT count(*) FROM public.event_outbox WHERE security_change`) != 6 {
		t.Fatal("channel quotas discarded committed intent or changed anonymous charges")
	}
}

func TestSecurityNoticeSQLRetiredRouteObeysTighterActiveLimitsIntegration(t *testing.T) {
	f := newNoticeFixture(t)
	charged := f.recordSQL(t, f.writer, f.user(t, "charged@example.test", ""), "queued")
	attempt := f.startSQL(t, f.email, f.claimOneSQL(t, f.email, f.mailRoute, charged.ID), true)
	if !noticeValue[bool](f.ctx, t, f.email, finishNoticeSQL, charged.ID, attempt, "proved_not_submitted", nil) {
		t.Fatal("known result did not settle")
	}
	old := f.recordSQL(t, f.writer, f.user(t, "older-policy@example.test", ""), "queued")
	noticeExec(f.ctx, t, f.owner, `UPDATE public.security_notice_policies SET admit_new=false WHERE revision=1`)
	noticeExec(f.ctx, t, f.owner, `INSERT INTO public.security_notice_policies(revision,admit_new,email_per_day) VALUES (2,true,1)`)
	f.startSQL(t, f.email, f.claimOneSQL(t, f.email, f.mailRoute, old.ID), false)
	reopens := noticeValue[time.Time](f.ctx, t, f.owner, `SELECT marked_at+interval '86400 seconds' FROM public.security_notice_charges WHERE channel='email'`)
	f.requireSQLDeferred(t, old, reopens)
}

func (f *noticeFixture) seedAgedSQL(t *testing.T, account uuid.UUID, mailbox string, age time.Duration) uuid.UUID {
	t.Helper()
	created := noticeValue[time.Time](f.ctx, t, f.owner, `SELECT clock_timestamp() - $1::integer*interval '1 second'`, int(age/time.Second))
	digest := noticeValue[[]byte](f.ctx, t, f.owner, `SELECT sha256(evidence_encrypted) FROM public.contact_verification_evidence
		WHERE user_id=$1 AND channel='email'`, account)
	b := Binding{ID: uuid.New(), EventID: uuid.New(), AccountID: account, RouteID: f.mailRoute, Channel: Email,
		Profile: noticeMailProfile, Locale: notification.English, Kind: "password_changed", PolicyRevision: 1, TemplateRevision: 1,
		CreatedAt: created.UTC(), SendUntil: created.Add(time.Hour).UTC(), EvidenceSHA256: digest}
	sealed, err := Seal(f.ctx, f.mailKey, b, mailbox, noticeMailSender)
	if err != nil {
		t.Fatal(err)
	}
	// Only chronology is synthetic. Both schema guards and the sealed row binding remain intact.
	noticeExec(f.ctx, t, f.owner, `INSERT INTO public.security_notices (id,source_event_id,account_id,policy_revision,kind,template_revision,
		created_at,erase_due_at,channel,route_id,locale,send_until,evidence_sha256,payload_encrypted,state,state_at,next_at)
		VALUES ($1,$2,$3,1,'password_changed',1,$4,$5,'email',$6,'en',$7,$8,$9,'queued',$4,$4)`,
		b.ID, b.EventID, account, b.CreatedAt, created.Add(7*24*time.Hour), f.mailRoute, b.SendUntil, digest, sealed)
	return b.ID
}

type noticeMaintenanceCounts struct{ suppressed, unknown, scrubbed, erased, held, chargesErased int }

func (f *noticeFixture) maintainSQL(t *testing.T, want noticeMaintenanceCounts) {
	t.Helper()
	var got noticeMaintenanceCounts
	if err := f.maintenance.QueryRow(f.ctx, `SELECT * FROM public.maintain_security_notices(50)`).
		Scan(&got.suppressed, &got.unknown, &got.scrubbed, &got.erased, &got.held, &got.chargesErased); err != nil || got != want {
		t.Fatalf("maintenance counts: got %+v, want %+v: %v", got, want, err)
	}
}

func (f *noticeFixture) underNoticeAccountLock(t *testing.T, account uuid.UUID, statement string, args ...any) {
	t.Helper()
	tx, err := f.owner.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err := pglock.LockAccount(f.ctx, tx, account); err != nil {
		t.Fatal(err)
	}
	noticeExec(f.ctx, t, tx, statement, args...)
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityNoticeSQLMaintenancePreservesHoldsAndChargesIntegration(t *testing.T) {
	f := newNoticeFixtureWithSettle(t, 1)
	const heldMailbox, expiredMailbox, erasedMailbox = "held@example.test", "expired@example.test", "erased@example.test"
	account := f.user(t, heldMailbox, "")
	marked := f.recordSQL(t, f.writer, account, "queued")
	attempt := f.startSQL(t, f.email, f.claimOneSQL(t, f.email, f.mailRoute, marked.ID), true)
	hold, operator := uuid.New(), uuid.New()
	f.underNoticeAccountLock(t, account, `INSERT INTO public.legal_holds(id,account_ref,applied_by,details_encrypted)
		VALUES ($1,$2,$3,$4)`, hold, account, operator, []byte{1})
	heldPastErase := f.seedAgedSQL(t, account, heldMailbox, 8*24*time.Hour)
	expired := f.seedAgedSQL(t, f.user(t, expiredMailbox, ""), expiredMailbox, 2*time.Hour)
	erased := f.seedAgedSQL(t, f.user(t, erasedMailbox, ""), erasedMailbox, 8*24*time.Hour)
	noticeExec(f.ctx, t, f.owner, `INSERT INTO public.security_notice_charges(channel,marked_at)
		VALUES ('email',clock_timestamp()-interval '86401 seconds')`)
	// Wait for the database's own marker deadline, not the test process clock.
	noticeExec(f.ctx, t, f.owner, `SELECT pg_sleep(GREATEST(0,extract(epoch FROM outcome_due_at-clock_timestamp()))::double precision)
		FROM public.security_notices WHERE id=$1`, marked.ID)
	if noticeValue[bool](f.ctx, t, f.email, finishNoticeSQL, marked.ID, attempt, "accepted", nil) {
		t.Fatal("the ordinary settlement deadline was bypassed")
	}
	if noticeValue[int](f.ctx, t, f.email, `SELECT count(*) FROM public.claim_security_notices($1,50)`, f.mailRoute) != 0 {
		t.Fatal("expired queue or unresolved marker could be claimed")
	}
	f.maintainSQL(t, noticeMaintenanceCounts{suppressed: 3, unknown: 1, scrubbed: 1, erased: 1, held: 2, chargesErased: 1})
	if !noticeValue[bool](f.ctx, t, f.owner, `SELECT count(*)=1 FROM public.security_notices WHERE id=$1
		AND state='suppressed' AND reason='send_window_elapsed' AND payload_encrypted IS NULL
		AND evidence_sha256 IS NULL AND payload_scrubbed_at IS NOT NULL AND attempt_id IS NULL`, expired) ||
		!noticeValue[bool](f.ctx, t, f.owner, `SELECT NOT EXISTS (SELECT FROM public.security_notices WHERE id=$1)`, erased) ||
		!noticeValue[bool](f.ctx, t, f.owner, `SELECT count(*)=2 FROM public.security_notices WHERE payload_encrypted IS NOT NULL
		AND evidence_sha256 IS NOT NULL AND payload_scrubbed_at IS NULL AND
		((id=$1 AND state='unknown' AND reason='outcome_not_recorded' AND attempt_id=$2) OR
		(id=$3 AND state='suppressed' AND reason='send_window_elapsed' AND erase_due_at<clock_timestamp()))`, marked.ID, attempt, heldPastErase) {
		t.Fatal("expiry or hold preservation did not distinguish queued work from marked ambiguity")
	}
	if noticeValue[bool](f.ctx, t, f.email, finishNoticeSQL, marked.ID, attempt, "accepted", nil) {
		t.Fatal("late ordinary finish rewrote an unresolved outcome")
	}
	f.underNoticeAccountLock(t, account, `UPDATE public.legal_holds SET is_active=false,released_at=clock_timestamp(),released_by=$2 WHERE id=$1`, hold, operator)
	f.maintainSQL(t, noticeMaintenanceCounts{scrubbed: 1, erased: 1})
	if !noticeValue[bool](f.ctx, t, f.owner, `SELECT count(*)=1 FROM public.security_notices WHERE id=$1
		AND state='unknown' AND attempt_id=$2 AND payload_encrypted IS NULL AND evidence_sha256 IS NULL
		AND payload_scrubbed_at>=state_at AND accepted_at IS NULL AND receipt_encrypted IS NULL`, marked.ID, attempt) ||
		!noticeValue[bool](f.ctx, t, f.owner, `SELECT NOT EXISTS (SELECT FROM public.security_notices WHERE id=$1)`, heldPastErase) {
		t.Fatal("hold release did not resume scrub and absolute erasure without rewriting the outcome")
	}
	f.underNoticeAccountLock(t, account, `DELETE FROM public.users WHERE id=$1`, account)
	if !noticeValue[bool](f.ctx, t, f.owner, `SELECT NOT EXISTS (SELECT FROM public.security_notices WHERE account_id=$1)`, account) ||
		!noticeValue[bool](f.ctx, t, f.owner, `SELECT count(*)=1 AND bool_and(channel='email' AND marked_at>clock_timestamp()-interval '86400 seconds')
		FROM public.security_notice_charges`) {
		t.Fatal("account erasure left linkable notice material or refunded an unexpired channel charge")
	}
}
