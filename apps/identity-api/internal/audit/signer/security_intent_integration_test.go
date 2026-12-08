//go:build integration

package signer_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit/securityintent"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit/signer"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/natsjs"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privacy"
)

func TestSecurityIntentAdmissionAndAtomicityIntegration(t *testing.T) {
	ctx, pool := signerFixture(t)
	q := db.New(pool)
	user, err := q.CreateUser(ctx, db.CreateUserParams{Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "UPDATE public.users SET display_name='transaction-only' WHERE id=$1", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := audit.EnqueueSecurityChangeTx(ctx, tx, "identity.audit.logs", user.ID, user.ID, "password", 0, map[string]string{"operation": "added"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM public.event_outbox WHERE security_change").Scan(&count); err != nil || count != 0 {
		t.Fatalf("rolled-back intent escaped: %d %v", count, err)
	}
	current, err := q.GetUserByID(ctx, user.ID)
	if err != nil || current.DisplayName != "" {
		t.Fatal("rolled-back mutation escaped")
	}
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.EnqueueSecurityChangeTx(ctx, tx, "identity.audit.logs", user.ID, user.ID, "password", 0, map[string]string{"operation": "added"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var raw string
	var at time.Time
	var id uuid.UUID
	if err := pool.QueryRow(ctx, "SELECT id,payload,created_at FROM public.event_outbox WHERE security_change").Scan(&id, &raw, &at); err != nil {
		t.Fatal(err)
	}
	env, err := audit.DecodeEnvelope([]byte(raw))
	if err != nil || env.EventID != id || !env.OccurredAt.Equal(at) || env.SubjectID != user.ID.String() || env.Security != nil {
		t.Fatal("transaction identity lost")
	}
	// Same account revision can carry multiple independent committed facts.
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.EnqueueSecurityChangeTx(ctx, tx, "identity.audit.logs", user.ID, user.ID, "contact", 0, map[string]string{"operation": "verified", "channel": "mobile"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// Replay with the original identity fails visibly, never replaces its bytes.
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.EnqueueSecurityEnvelopeTx(ctx, tx, "identity.audit.logs", env, []byte(raw)); !errors.Is(err, audit.ErrSecurityIntent) {
		t.Fatal("duplicate identity silently accepted")
	}
	_ = tx.Rollback(ctx)
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM public.event_outbox WHERE security_change").Scan(&count); err != nil || count != 2 {
		t.Fatal("distinct same-revision facts lost")
	}
	// The database rejects immutable body changes even by its owner.
	if _, err := pool.Exec(ctx, "UPDATE public.event_outbox SET payload='{}' WHERE id=$1", id); err == nil {
		t.Fatal("immutable envelope rewritten")
	}
	// Independent SQL admission must agree with reserved Go schemas, including duplicates.
	withPayload := func(payload string) string {
		candidate := env
		candidate.Payload = payload
		encoded, err := json.Marshal(candidate)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	for _, bad := range []string{
		strings.Replace(raw, `"schema_version":2`, `"schema_version":3`, 1),
		withPayload(`{"operation":"added","operation":"added","revision":"0"}`),
		withPayload(`{"operation":"added","revision":"00"}`),
		withPayload(`{"operation":"added","revision":"0","email":"private@example.test"}`),
		strings.Replace(raw, `"client_ip":""`, `"client_ip":"192.0.2.1"`, 1),
	} {
		var admitted bool
		if err := pool.QueryRow(ctx, "SELECT public.valid_security_change_intent($1,$2,$3,$4)", id, "identity.audit.logs", bad, at).Scan(&admitted); err != nil || admitted {
			t.Fatal("SQL boundary admitted forbidden metadata")
		}
	}
	// No email was fabricated for the SQL-NULL account.
	current, err = q.GetUserByID(ctx, user.ID)
	if err != nil || current.Email != nil {
		t.Fatal("mandatory intent changed absent identity")
	}
}

func TestSecurityIntentRuntimeLaneIsolationIntegration(t *testing.T) {
	ctx, pool := signerFixture(t)
	role := "security_intent_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	identifier := pgx.Identifier{role}.Sanitize()
	if _, err := pool.Exec(ctx, "CREATE ROLE "+identifier+" NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := pool.Exec(cleanup, "DELETE FROM public.security_intent_access WHERE role_name=$1", role); err != nil {
			t.Error(err)
		}
		if _, err := pool.Exec(cleanup, "DROP OWNED BY "+identifier); err != nil {
			t.Error(err)
		}
		if _, err := pool.Exec(cleanup, "DROP ROLE "+identifier); err != nil {
			t.Error(err)
		}
	})
	user, err := db.New(pool).CreateUser(ctx, db.CreateUserParams{Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	at := time.Now().UTC().Truncate(time.Microsecond)
	env, err := audit.NewEnvelope(audit.Event{EventType: "security.change.password", ActionStatus: audit.StatusSuccess, ActorSPIFFEID: audit.APIActorSPIFFEID, ActorID: user.ID, SubjectID: &user.ID, Payload: map[string]any{"operation": "added", "revision": "1"}}, id, at)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	asRole := func(fn func(pgx.Tx) error) error {
		tx, err := pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+identifier); err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	enqueue := func(tx pgx.Tx) error {
		return audit.EnqueueSecurityEnvelopeTx(ctx, tx, "identity.audit.logs", env, raw)
	}
	if err := asRole(enqueue); err == nil {
		t.Fatal("PUBLIC could enqueue mandatory intent")
	}
	if _, err := pool.Exec(ctx, "GRANT EXECUTE ON FUNCTION public.enqueue_security_change(uuid,text,text,timestamptz) TO "+identifier); err != nil {
		t.Fatal(err)
	}
	if err := asRole(enqueue); err == nil {
		t.Fatal("function EXECUTE bypassed subject capability")
	}
	if _, err := pool.Exec(ctx, "INSERT INTO public.security_intent_access(role_name,subject,capability) VALUES($1,'identity.audit.logs','enqueue')", role); err != nil {
		t.Fatal(err)
	}
	if err := asRole(enqueue); err != nil {
		t.Fatal(err)
	}
	// Even deliberately inherited broad table grants cannot cross this lane.
	if _, err := pool.Exec(ctx, "GRANT SELECT,INSERT,UPDATE,DELETE ON public.event_outbox TO "+identifier); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		"INSERT INTO public.event_outbox(subject,payload,security_change) VALUES('identity.audit.logs','{}',true)",
		"UPDATE public.event_outbox SET published_at=clock_timestamp() WHERE security_change",
		"DELETE FROM public.event_outbox WHERE security_change",
		"SELECT public.claim_security_changes('identity.audit.logs',1)",
		"SELECT public.cleanup_security_change('" + id.String() + "','identity.audit.logs',NULL,1)",
	} {
		if err := asRole(func(tx pgx.Tx) error { _, err := tx.Exec(ctx, query); return err }); err == nil {
			t.Fatal("runtime crossed security lane capability")
		}
	}
}

func originalSecurityLeaf(t *testing.T, env audit.Envelope) audit.Digest {
	t.Helper()
	leaf, err := audit.LeafAudit(audit.AuditRecord{ID: env.EventID.String(), ActorID: env.ActorID, ActorSPIFFEID: env.ActorSPIFFEID, EventType: env.EventType, ActionStatus: env.ActionStatus, ClientIP: env.ClientIP, UserAgent: env.UserAgent, Payload: env.Payload, Timestamp: env.OccurredAt})
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func enqueueSecurityFixture(ctx context.Context, t *testing.T, pool *pgxpool.Pool, user uuid.UUID, operation string) audit.Envelope {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if err := audit.EnqueueSecurityChangeTx(ctx, tx, "identity.audit.logs", user, user, "password", 1, map[string]string{"operation": operation}); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := tx.QueryRow(ctx, "SELECT payload FROM public.event_outbox WHERE security_change ORDER BY created_at DESC,id DESC LIMIT 1").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	env, err := audit.DecodeEnvelope([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return env
}

func TestSecurityIntentExactInclusionAndGuardedCleanupIntegration(t *testing.T) {
	ctx, pool := signerFixture(t)
	q := db.New(pool)
	user, err := q.CreateUser(ctx, db.CreateUserParams{Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	first := enqueueSecurityFixture(ctx, t, pool, user.ID, "added")
	second := enqueueSecurityFixture(ctx, t, pool, user.ID, "changed")
	leaf := originalSecurityLeaf(t, first)
	inspect := func() string {
		t.Helper()
		state, err := q.InspectSecurityChange(ctx, db.InspectSecurityChangeParams{ID: first.EventID, Subject: "identity.audit.logs", ExpectedLeaf: leaf.Bytes()})
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	clean := func() string {
		t.Helper()
		state, err := cleanupSecurityFixture(ctx, t, pool, db.CleanupSecurityChangeParams{ID: first.EventID, Subject: "identity.audit.logs", ExpectedLeaf: leaf.Bytes(), ProofLimit: 1})
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	if inspect() != "inclusion_pending" || clean() != "inclusion_pending" {
		t.Fatal("pending intent falsely proved signer inclusion")
	}
	if err := runSignerFixture(t, ctx, pool, first, second); err != nil {
		t.Fatal(err)
	}
	if inspect() != "signer_included" {
		t.Fatal("matching wire/content receipt unavailable")
	}
	hold := uuid.New()
	if _, err := pool.Exec(ctx, "INSERT INTO public.legal_holds(id,account_ref,applied_by,details_encrypted) VALUES($1,$2,$2,$3)", hold, user.ID, []byte("synthetic encrypted hold fixture")); err != nil {
		t.Fatal(err)
	}
	if clean() != "held" {
		t.Fatal("held delivery copy removed")
	}
	if _, err := pool.Exec(ctx, "UPDATE public.legal_holds SET is_active=false,released_at=clock_timestamp() WHERE id=$1", hold); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM public.users WHERE id=$1", user.ID); err != nil {
		t.Fatal(err)
	}
	if clean() != "proof_pending" {
		t.Fatal("bounded proof falsely certified complete chain")
	}
	if clean() != "verified_removed" {
		t.Fatal("completed exact proof did not retire its own delivery copy")
	}
	if n := countSigner(t, ctx, pool, "SELECT count(*) FROM public.event_outbox WHERE security_change"); n != 1 {
		t.Fatal("cleanup touched unrelated delivery copy")
	}
	if n := countSigner(t, ctx, pool, "SELECT count(*) FROM public.audit_log_chain"); n != 2 {
		t.Fatal("cleanup changed signed evidence")
	}
}

func TestSecurityIntentSubjectConflictSurvivesPurgeAndReplayIntegration(t *testing.T) {
	ctx, pool := signerFixture(t)
	q := db.New(pool)
	subject, err := q.CreateUser(ctx, db.CreateUserParams{Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := q.CreateUser(ctx, db.CreateUserParams{Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	original := enqueueSecurityFixture(ctx, t, pool, subject.ID, "added")
	conflicting := original
	conflicting.SubjectID = other.ID.String()
	// Only the intentionally unsigned nullable subject differs. The immutable
	// signer-observed wire receipt must distinguish these even after both FKs vanish.
	if originalSecurityLeaf(t, original) != originalSecurityLeaf(t, conflicting) {
		t.Fatal("nullable FK entered canonical bytes")
	}
	runSecurityEnvelopeThroughBroker(ctx, t, pool, conflicting)
	if _, err := pool.Exec(ctx, "DELETE FROM public.users WHERE id=ANY($1::uuid[])", []uuid.UUID{subject.ID, other.ID}); err != nil {
		t.Fatal(err)
	}
	runSecurityEnvelopeThroughBroker(ctx, t, pool, original)
	leaf := originalSecurityLeaf(t, original)
	state, err := q.InspectSecurityChange(ctx, db.InspectSecurityChangeParams{ID: original.EventID, Subject: "identity.audit.logs", ExpectedLeaf: leaf.Bytes()})
	if err != nil || state != "content_conflict" {
		t.Fatal("subject conflict falsely reconciled after purge/replay")
	}
	state, err = cleanupSecurityFixture(ctx, t, pool, db.CleanupSecurityChangeParams{ID: original.EventID, Subject: "identity.audit.logs", ExpectedLeaf: leaf.Bytes(), ProofLimit: 1000})
	if err != nil || state != "content_conflict" {
		t.Fatal("conflicting immutable fact was deleted")
	}
	if n := countSigner(t, ctx, pool, "SELECT count(*) FROM public.audit_log_chain"); n != 1 {
		t.Fatal("replay manufactured a new signed fact")
	}
	if n := countSigner(t, ctx, pool, "SELECT count(*) FROM public.event_outbox WHERE security_change"); n != 1 {
		t.Fatal("conflicting pending obligation was lost")
	}
}

func cleanupSecurityFixture(ctx context.Context, t *testing.T, pool *pgxpool.Pool, arg db.CleanupSecurityChangeParams) (string, error) {
	t.Helper()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	state, err := db.New(tx).CleanupSecurityChange(ctx, arg)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return state, nil
}

func restrictedSecurityLogin(ctx context.Context, t *testing.T, admin *pgxpool.Pool, subject, kind string) *pgxpool.Pool {
	t.Helper()
	names := map[string]string{"enqueue": "api_role", "publisher": "publisher_role", "cleanup": "cleanup_role", "signer": "signer_role"}
	variable, ok := names[kind]
	if !ok {
		t.Fatal("invalid fixture capability")
	}
	role := "intent_" + kind + "_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	var secretBytes [32]byte
	if _, err := rand.Read(secretBytes[:]); err != nil {
		t.Fatal("fixture entropy unavailable")
	}
	secret := base64.RawURLEncoding.EncodeToString(secretBytes[:])
	clear(secretBytes[:])
	identifier := pgx.Identifier{role}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE ROLE "+identifier+" LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+secret+"'"); err != nil {
		t.Fatal("fixture role unavailable")
	}
	var loginPool *pgxpool.Pool
	t.Cleanup(func() {
		if loginPool != nil {
			loginPool.Close()
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.Exec(cleanup, "DELETE FROM public.security_intent_access WHERE role_name=$1", role); err != nil {
			t.Error("fixture capability cleanup failed")
		}
		if _, err := admin.Exec(cleanup, "DROP OWNED BY "+identifier); err != nil {
			t.Error("fixture grants cleanup failed")
		}
		if _, err := admin.Exec(cleanup, "DROP ROLE "+identifier); err != nil {
			t.Error("fixture role cleanup failed")
		}
	})
	var script []byte
	var err error
	switch kind {
	case "enqueue":
		script, err = os.ReadFile("../../../db/roles/security_intent_enqueue.sql")
	case "publisher":
		script, err = os.ReadFile("../../../db/roles/security_intent_publisher.sql")
	case "cleanup":
		script, err = os.ReadFile("../../../db/roles/security_intent_cleanup.sql")
	case "signer":
		script, err = os.ReadFile("../../../db/roles/security_intent_signer.sql")
	}
	if err != nil {
		t.Fatal(err)
	}
	sql := strings.NewReplacer(`:"`+variable+`"`, identifier, `:'`+variable+`'`, "'"+role+"'", `:'audit_subject'`, "'"+strings.ReplaceAll(subject, "'", "''")+"'").Replace(string(script))
	if _, err := admin.Exec(ctx, sql); err != nil {
		t.Fatal("fixture capability installation failed")
	}
	if kind == "signer" {
		for _, grant := range []string{
			"GRANT USAGE ON SCHEMA public TO ",
			"GRANT SELECT,INSERT ON public.audit_log_chain,public.security_ledger_chain,public.mvp_audit_logs,public.security_event_ledger TO ",
			"GRANT SELECT ON public.audit_log_head,public.security_ledger_head,public.security_ledger_erasures,public.users TO ",
			"GRANT UPDATE(id) ON public.users TO ",
			"GRANT USAGE ON SEQUENCE public.audit_log_chain_seq,public.security_ledger_chain_seq TO ",
			"GRANT EXECUTE ON FUNCTION public.advance_chain_head(text,bigint,bigint,bigint,bigint) TO ",
		} {
			if _, err := admin.Exec(ctx, grant+identifier); err != nil {
				t.Fatal("fixture signer grants unavailable")
			}
		}
	}
	cfg := admin.Config().Copy()
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = secret
	cfg.MaxConns = 3
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("fixture login unavailable")
	}
	loginPool = pool

	if err := pool.Ping(ctx); err != nil {
		t.Fatal("fixture authentication failed")
	}
	return pool
}

type lostSecurityAck struct{ next securityintent.Transport }

func (f lostSecurityAck) PublishMsg(ctx context.Context, msg *nats.Msg, opts ...jetstream.PublishOpt) (*jetstream.PubAck, error) {
	if _, err := f.next.PublishMsg(ctx, msg, opts...); err != nil {
		return nil, err
	}
	return nil, errors.New("test: acknowledgement lost after real broker acceptance")
}

func TestSecurityIntentRealBrokerSignerAndCleanupIntegration(t *testing.T) {
	ctx, pool := signerFixture(t)
	url := os.Getenv("NATS_URL")
	if url == "" {
		t.Fatal("owned NATS_URL is required")
	}
	nc, js, err := natsjs.Connect(ctx, url, "security-intent-test-controller", nil)
	if err != nil {
		t.Fatal("owned broker unavailable")
	}
	t.Cleanup(nc.Close)
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")
	subject := "identity.audit.intent_" + suffix
	streamName := "INTENT_" + suffix
	stream, err := natsjs.EnsureStream(ctx, js, natsjs.StreamOptions{Name: streamName, Subjects: []string{subject}, MaxBytes: 1024 * 1024, Duplicates: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := js.DeleteStream(cleanup, streamName); err != nil {
			t.Error("fixture stream cleanup failed")
		}
	})
	consumer, err := natsjs.EnsureConsumer(ctx, js, streamName, natsjs.ConsumerOptions{Durable: "ordinary_signer", FilterSubject: subject, AckWait: 45 * time.Second, MaxAckPending: 100, MaxDeliver: 5})
	if err != nil {
		t.Fatal(err)
	}
	api := restrictedSecurityLogin(ctx, t, pool, subject, "enqueue")
	publisherDB := restrictedSecurityLogin(ctx, t, pool, subject, "publisher")
	cleanupDB := restrictedSecurityLogin(ctx, t, pool, subject, "cleanup")
	signerDB := restrictedSecurityLogin(ctx, t, pool, subject, "signer")
	if err := securityintent.Probe(ctx, publisherDB, subject, "publish"); err != nil {
		t.Fatal("restricted publisher refused")
	}
	if err := securityintent.Probe(ctx, cleanupDB, subject, "cleanup"); err != nil {
		t.Fatal("restricted cleanup refused")
	}
	if err := signer.ProbePrivileges(ctx, signerDB); err != nil {
		t.Fatal("restricted signer refused")
	}
	if err := securityintent.Probe(ctx, publisherDB, subject+"_other", "publish"); err == nil {
		t.Fatal("publisher escaped configured subject")
	}
	if err := securityintent.Probe(ctx, publisherDB, subject, "cleanup"); err == nil {
		t.Fatal("publisher acquired cleanup capability")
	}
	user, err := db.New(pool).CreateUser(ctx, db.CreateUserParams{Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := api.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.EnqueueSecurityChangeTx(ctx, tx, subject, user.ID, user.ID, "password", 1, map[string]string{"operation": "added"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var id uuid.UUID
	var raw string
	if err := pool.QueryRow(ctx, "SELECT id,payload FROM public.event_outbox WHERE security_change").Scan(&id, &raw); err != nil {
		t.Fatal(err)
	}
	env, err := audit.DecodeEnvelope([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	leaf := originalSecurityLeaf(t, env)
	options := securityintent.Options{Subject: subject, Stream: streamName, BatchSize: 10, ProofLimit: 1, ReconcileDelay: time.Second}
	lost, err := securityintent.New(publisherDB, lostSecurityAck{next: js}, options)
	if err != nil {
		t.Fatal(err)
	}
	result, err := lost.PublishOnce(ctx)
	if err != nil || result.Failures != 1 || result.BrokerAccepted != 0 {
		t.Fatal("lost PubAck fabricated broker acknowledgement")
	}
	info, err := stream.Info(ctx)
	if err != nil || info.State.Msgs != 1 || info.Config.Duplicates != 100*time.Millisecond {
		t.Fatal("real broker did not accept original event")
	}
	var accepted bool
	if err := pool.QueryRow(ctx, "SELECT published_at IS NOT NULL FROM public.event_outbox WHERE id=$1", id).Scan(&accepted); err != nil || accepted {
		t.Fatal("unknown PubAck was stored as accepted")
	}
	due := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, "UPDATE public.event_outbox SET next_attempt_at=clock_timestamp() WHERE security_change"); err != nil {
			t.Fatal(err)
		}
	}
	restartSecurityBroker(ctx, t)
	// A fresh controller connection does not imply this original connection has
	// finished its independently jittered reconnect. Buffering stays disabled.
	reconnected := time.Now().Add(10 * time.Second)
	for {
		probe, stop := context.WithTimeout(ctx, time.Second)
		_, probeErr := stream.Info(probe)
		stop()
		if nc.IsConnected() && probeErr == nil {
			break
		}
		if time.Now().After(reconnected) {
			t.Fatal("original broker connection did not recover")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// A restarted publisher has no in-memory event identity. Actual broker history
	// survives beyond its duplicate window; the original bytes/ID are reused.
	time.Sleep(info.Config.Duplicates + 25*time.Millisecond)
	due()
	worker, err := securityintent.New(publisherDB, js, options)
	if err != nil {
		t.Fatal(err)
	}
	result, err = worker.PublishOnce(ctx)
	if err != nil || result.BrokerAccepted != 1 || result.SignerIncluded != 0 {
		t.Fatal("publisher confused acceptance with signing")
	}
	info, err = stream.Info(ctx)
	if err != nil || info.State.Msgs != 2 {
		t.Fatal("duplicate-window expiry fixture did not deliver twice")
	}
	for _, seq := range []uint64{info.State.FirstSeq, info.State.LastSeq} {
		msg, err := stream.GetMsg(ctx, seq)
		if err != nil || string(msg.Data) != raw || msg.Header.Get(jetstream.MsgIDHeader) != id.String() {
			t.Fatal("retry changed immutable identity/envelope")
		}
	}
	if n := countSigner(t, ctx, pool, "SELECT count(*) FROM public.audit_log_chain"); n != 0 {
		t.Fatal("PubAck falsely established signer completion")
	}
	cleaner, err := securityintent.New(cleanupDB, nil, options)
	if err != nil {
		t.Fatal(err)
	}
	due()
	result, err = cleaner.CleanupOnce(ctx)
	if err != nil || result.VerifiedRemoved != 0 || result.InclusionPending != 1 {
		t.Fatal("unsigned delivery copy was cleaned")
	}
	store, err := signer.NewPoolStore(signerDB)
	if err != nil {
		t.Fatal(err)
	}
	opener, err := signer.NewPgBatchTxOpener(signerDB)
	if err != nil {
		t.Fatal(err)
	}
	locker, err := pglock.NewPgAdvisoryLocker(signerDB, pglock.AuditSignerKey)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := signer.New(signer.Config{BatchSize: 10, FlushInterval: 20 * time.Millisecond, LedgerRetention: 180 * 24 * time.Hour}, store, opener, consumer, signer.WithAdvisoryLocker(locker))
	if err != nil {
		t.Fatal(err)
	}
	workerCtx, cancelWorker := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- signing.RunUntilDone(workerCtx) }()
	t.Cleanup(func() {
		cancelWorker()
		select {
		case err := <-done:
			if err != nil {
				t.Error("signer did not stop cleanly")
			}
		case <-time.After(5 * time.Second):
			t.Error("signer shutdown unavailable")
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		state, err := db.New(pool).InspectSecurityChange(ctx, db.InspectSecurityChangeParams{ID: id, Subject: subject, ExpectedLeaf: leaf.Bytes()})
		if err != nil {
			t.Fatal(err)
		}
		if state == "signer_included" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("real signer inclusion unavailable")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := countSigner(t, ctx, pool, "SELECT count(*) FROM public.audit_log_chain"); n != 1 {
		t.Fatal("duplicate deliveries created distinct signed facts")
	}
	// Delivery bookkeeping can be absent after a lost commit acknowledgement;
	// the original immutable intent and signer receipt remain authoritative.
	if _, err := pool.Exec(ctx, "UPDATE event_outbox SET published_at=NULL,last_error=NULL WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	due()
	result, err = worker.PublishOnce(ctx)
	if err != nil || result.SignerIncluded != 1 || result.BrokerAccepted != 0 {
		t.Fatal("read-only inclusion reconciliation republished a signed fact")
	}
	due()
	result, err = worker.PublishOnce(ctx)
	if err != nil || result.Inspected != 0 {
		t.Fatal("publisher postponed delivery-copy cleanup after signer observation", err)
	}
	backlog, err := db.New(cleanupDB).SecurityChangeBacklog(ctx, subject)
	if err != nil || backlog.ObservedIncluded != 1 || backlog.OldestAccepted.Valid {
		t.Fatal("signed delivery copy was reported as missing signer inclusion", err)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM public.users WHERE id=$1", user.ID); err != nil {
		t.Fatal(err)
	}
	due()
	result, err = cleaner.CleanupOnce(ctx)
	if err != nil || result.VerifiedRemoved != 1 {
		t.Fatal("exact wire/canonical/chain proof did not authorize delivery-copy cleanup")
	}
	if n := countSigner(t, ctx, pool, "SELECT count(*) FROM public.event_outbox WHERE security_change"); n != 0 {
		t.Fatal("verified delivery copy retained unexpectedly")
	}
	if n := countSigner(t, ctx, pool, "SELECT count(*) FROM public.audit_log_chain"); n != 1 {
		t.Fatal("cleanup removed signed chain evidence")
	}
}

// A broker credential authenticates a workload and scopes its subject. Labels in
// the shared audit envelope still do not independently authenticate event types.
func TestSecurityIntentAuthenticatedBrokerBoundaryIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	restrictedURL := os.Getenv("SECURITY_INTENT_TEST_NATS_URL")
	if restrictedURL == "" {
		t.Fatal("owned authenticated broker fixture required")
	}
	controller, js, err := natsjs.Connect(ctx, os.Getenv("NATS_URL"), "intent-acl-controller", nil)
	if err != nil {
		t.Fatal("owned controller unavailable")
	}
	t.Cleanup(controller.Close)
	name := "INTENTACL_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, err = natsjs.EnsureStream(ctx, js, natsjs.StreamOptions{Name: name, Subjects: []string{"identity.audit.logs"}, MaxBytes: 1024 * 1024})
	if err != nil {
		t.Fatal("ACL stream unavailable")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := js.DeleteStream(cleanup, name); err != nil {
			t.Error("ACL stream teardown failed")
		}
	})
	violations := make(chan error, 8)
	publisher, err := nats.Connect(restrictedURL, nats.Name("ordinary-security-publisher-test"), nats.NoReconnect(), nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) { violations <- err }))
	if err != nil {
		t.Fatal("restricted broker login unavailable")
	}
	defer publisher.Close()
	transport, err := jetstream.New(publisher)
	if err != nil {
		t.Fatal("restricted transport unavailable")
	}
	ack, err := transport.Publish(ctx, "identity.audit.logs", []byte("synthetic broker ACL probe"))
	if err != nil || ack == nil || ack.Stream != name || ack.Sequence != 1 {
		t.Fatal("restricted publication was not accepted")
	}
	for _, subject := range []string{"identity.lifecycle.created", "identity.audit.other", "$JS.API.STREAM.DELETE." + name} {
		if err := publisher.Publish(subject, []byte("synthetic denied probe")); err != nil {
			t.Fatal("negative probe did not reach broker")
		}
		if err := publisher.FlushWithContext(ctx); err != nil {
			t.Fatal("negative probe flush unavailable")
		}
		select {
		case err := <-violations:
			if !errors.Is(err, nats.ErrPermissionViolation) {
				t.Fatal("negative probe lacked explicit permission rejection")
			}
		case <-ctx.Done():
			t.Fatal("broker did not enforce workload publication scope")
		}
	}
	info, err := js.Stream(ctx, name)
	if err != nil {
		t.Fatal("unauthorized topology mutation escaped broker boundary")
	}
	state, err := info.Info(ctx)
	if err != nil || state.State.Msgs != 1 {
		t.Fatal("denied publication changed owned stream")
	}
}

func TestSecurityIntentCleanupWaitsForCommittedHoldIntegration(t *testing.T) {
	ctx, pool := signerFixture(t)
	user, err := db.New(pool).CreateUser(ctx, db.CreateUserParams{Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	env := enqueueSecurityFixture(ctx, t, pool, user.ID, "added")
	if err := runSignerFixture(t, ctx, pool, env); err != nil {
		t.Fatal(err)
	}
	arg := db.CleanupSecurityChangeParams{ID: env.EventID, Subject: "identity.audit.logs", ExpectedLeaf: originalSecurityLeaf(t, env).Bytes(), ProofLimit: 10}
	// Repeatable-read callers cannot reuse a pre-wait preservation snapshot.
	stale, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.New(stale).CleanupSecurityChange(ctx, arg); err == nil {
		t.Fatal("cleanup accepted stale-snapshot isolation")
	}
	_ = stale.Rollback(ctx)
	holding, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holding.Rollback(context.WithoutCancel(ctx)) }()
	if err := pglock.LockAccount(ctx, holding, user.ID); err != nil {
		t.Fatal(err)
	}
	cleaning, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cleaning.Rollback(context.WithoutCancel(ctx)) }()
	pid := cleaning.Conn().PgConn().PID()
	type result struct {
		state string
		err   error
	}
	done := make(chan result, 1)
	go func() { state, err := db.New(cleaning).CleanupSecurityChange(ctx, arg); done <- result{state, err} }()
	// Observe the actual database lock wait, without assuming goroutine timing.
	deadline := time.Now().Add(time.Second)
	for {
		var blocked bool
		if err := pool.QueryRow(ctx, "SELECT cardinality(pg_blocking_pids($1))>0", pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("cleanup did not join account preservation serialization")
		}
		time.Sleep(time.Millisecond)
	}
	hold := uuid.New()
	if _, err := holding.Exec(ctx, "INSERT INTO legal_holds(id,account_ref,applied_by,details_encrypted) VALUES($1,$2,$2,$3)", hold, user.ID, []byte("synthetic encrypted hold")); err != nil {
		t.Fatal(err)
	}
	if err := holding.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	observed := <-done
	if observed.err != nil || observed.state != "held" {
		t.Fatal("cleanup missed newly committed preservation decision", observed.err)
	}
	if err := cleaning.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if n := countSigner(t, ctx, pool, "SELECT count(*) FROM event_outbox WHERE security_change"); n != 1 {
		t.Fatal("hold race erased delivery copy")
	}
}

func TestSecurityIntentConcurrentWritersSigningAndCleanupIntegration(t *testing.T) {
	ctx, pool := signerFixture(t)
	user, err := db.New(pool).CreateUser(ctx, db.CreateUserParams{Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	const writers = 8
	done := make(chan error, writers)
	for range writers {
		go func() {
			tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				done <- err
				return
			}
			defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
			if err := pglock.LockAccount(ctx, tx, user.ID); err != nil {
				done <- err
				return
			}
			var revision int64
			if err := tx.QueryRow(ctx, "UPDATE users SET auth_version=auth_version+1 WHERE id=$1 RETURNING auth_version", user.ID).Scan(&revision); err != nil {
				done <- err
				return
			}
			if err := audit.EnqueueSecurityChangeTx(ctx, tx, "identity.audit.logs", user.ID, user.ID, "password", revision, map[string]string{"operation": "changed"}); err != nil {
				done <- err
				return
			}
			done <- tx.Commit(ctx)
		}()
	}
	for range writers {
		if err := <-done; err != nil {
			t.Fatal("concurrent transaction failed", err)
		}
	}
	rows, err := pool.Query(ctx, "SELECT payload FROM event_outbox WHERE security_change ORDER BY created_at,id")
	if err != nil {
		t.Fatal(err)
	}
	var envs []audit.Envelope
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		env, err := audit.DecodeEnvelope([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		envs = append(envs, env)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(envs) != writers {
		t.Fatal("concurrent committed intent lost", err)
	}
	// The signer and cleanup use independent connections and contend on the
	// existing ledger coordination lock; neither reverses the account lock order.
	signed := make(chan error, 1)
	go func() { signed <- runSignerFixture(t, ctx, pool, envs...) }()
	for _, env := range envs {
		arg := db.CleanupSecurityChangeParams{ID: env.EventID, Subject: "identity.audit.logs", ExpectedLeaf: originalSecurityLeaf(t, env).Bytes(), ProofLimit: 100}
		state, err := cleanupSecurityFixture(ctx, t, pool, arg)
		if err != nil || (state != "inclusion_pending" && state != "verified_removed") {
			t.Fatal("concurrent cleanup violated serialization", err)
		}
	}
	if err := <-signed; err != nil {
		t.Fatal("concurrent signing failed", err)
	}
	for _, env := range envs {
		arg := db.CleanupSecurityChangeParams{ID: env.EventID, Subject: "identity.audit.logs", ExpectedLeaf: originalSecurityLeaf(t, env).Bytes(), ProofLimit: 100}
		state, err := cleanupSecurityFixture(ctx, t, pool, arg)
		if err != nil || (state != "unavailable" && state != "verified_removed") {
			t.Fatal("exact inclusion could not be reconciled", err)
		}
	}
	if n := countSigner(t, ctx, pool, "SELECT count(*) FROM event_outbox WHERE security_change"); n != 0 {
		t.Fatal("verified delivery copies remain")
	}
	if n := countSigner(t, ctx, pool, "SELECT count(*) FROM audit_log_chain"); n != writers {
		t.Fatal("concurrent signing lost or duplicated a committed fact")
	}
}

// Only the explicitly named, labeled harness-owned broker may be restarted.
func restartSecurityBroker(ctx context.Context, t *testing.T) {
	t.Helper()
	if os.Getenv("LIFECYCLE_TEST_NATS_CONTAINER") != "admin-test-nats" {
		t.Fatal("owned restartable broker required")
	}
	raw, err := exec.CommandContext(ctx, "docker", "inspect", "--type", "container", "admin-test-nats").Output()
	if err != nil {
		t.Fatal("owned broker inspection unavailable")
	}
	var state []struct {
		Name   string
		Config struct{ Labels map[string]string }
	}
	if json.Unmarshal(raw, &state) != nil || len(state) != 1 || state[0].Name != "/admin-test-nats" || state[0].Config.Labels["ldp.task"] != "6.3" || len(state[0].Config.Labels["ldp.run"]) != 32 {
		t.Fatal("refusing restart outside disposable ownership")
	}
	restart, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := exec.CommandContext(restart, "docker", "restart", "admin-test-nats").Run(); err != nil {
		t.Fatal("owned broker restart failed")
	}
	// A new independently connected controller verifies durable broker recovery.
	deadline := time.Now().Add(10 * time.Second)
	for {
		nc, err := nats.Connect(os.Getenv("NATS_URL"), nats.Timeout(time.Second), nats.NoReconnect())
		if err == nil {
			nc.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("owned broker recovery unavailable")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

type securityPurgeBarrier struct {
	inner   privacy.SubjectTxOpener
	locked  chan struct{}
	release <-chan struct{}
}

func (b securityPurgeBarrier) BeginSubject(ctx context.Context) (privacy.SubjectTx, error) {
	tx, err := b.inner.BeginSubject(ctx)
	if err != nil {
		return nil, err
	}
	return securityPurgeSubject{SubjectTx: tx, locked: b.locked, release: b.release}, nil
}

type securityPurgeSubject struct {
	privacy.SubjectTx
	locked  chan struct{}
	release <-chan struct{}
}

func (b securityPurgeSubject) LockAccount(ctx context.Context, id uuid.UUID) error {
	if err := b.SubjectTx.LockAccount(ctx, id); err != nil {
		return err
	}
	close(b.locked)
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type securityPurgeAudit struct{}

func (securityPurgeAudit) Record(context.Context, audit.Event) error { return nil }

func TestSecurityIntentCleanupSerializedWithRealPurgeIntegration(t *testing.T) {
	ctx, pool := signerFixture(t)
	q := db.New(pool)
	user, err := q.CreateUser(ctx, db.CreateUserParams{Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	env := enqueueSecurityFixture(ctx, t, pool, user.ID, "added")
	if err := runSignerFixture(t, ctx, pool, env); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE users SET status='pending_deletion',deleted_at=clock_timestamp()-interval '48 hours' WHERE id=$1", user.ID); err != nil {
		t.Fatal(err)
	}
	opener, err := privacy.NewPgSubjectTxOpener(pool)
	if err != nil {
		t.Fatal(err)
	}
	locked, release := make(chan struct{}), make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	purger, err := privacy.NewPurger(privacy.PurgeConfig{GracePeriod: time.Hour, BatchSize: 1}, q, securityPurgeBarrier{inner: opener, locked: locked, release: release}, securityPurgeAudit{}, privacy.WithPurgeLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		t.Fatal(err)
	}
	type purgeResult struct {
		stats privacy.PurgeStats
		err   error
	}
	purged := make(chan purgeResult, 1)
	go func() { stats, err := purger.RunOnce(ctx); purged <- purgeResult{stats, err} }()
	select {
	case <-locked:
	case <-ctx.Done():
		t.Fatal("real purge did not reach account serialization")
	}
	cleaning, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cleaning.Rollback(context.WithoutCancel(ctx)) }()
	pid := cleaning.Conn().PgConn().PID()
	type cleanupResult struct {
		state string
		err   error
	}
	cleaned := make(chan cleanupResult, 1)
	leaf := originalSecurityLeaf(t, env)
	go func() {
		state, err := db.New(cleaning).CleanupSecurityChange(ctx, db.CleanupSecurityChangeParams{ID: env.EventID, Subject: "identity.audit.logs", ExpectedLeaf: leaf.Bytes(), ProofLimit: 100})
		cleaned <- cleanupResult{state, err}
	}()
	deadline := time.Now().Add(time.Second)
	for {
		var blocked bool
		if err := pool.QueryRow(ctx, "SELECT cardinality(pg_blocking_pids($1))>0", pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("cleanup bypassed in-flight physical purge")
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	released = true
	result := <-purged
	if result.err != nil || result.stats.Purged != 1 || result.stats.Failed != 0 {
		t.Fatal("real purge failed", result.err)
	}
	cleanup := <-cleaned
	if cleanup.err != nil || cleanup.state != "verified_removed" {
		t.Fatal("cleanup could not verify history after concurrent purge", cleanup.err)
	}
	if err := cleaning.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var nullable bool
	if err := pool.QueryRow(ctx, "SELECT user_id IS NULL FROM mvp_audit_logs WHERE seq=(SELECT seq FROM audit_log_chain WHERE event_id=$1)", env.EventID).Scan(&nullable); err != nil || !nullable {
		t.Fatal("purge did not preserve truthful nullable audit attribution", err)
	}
	var terminal int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM event_outbox WHERE NOT security_change AND subject='identity.user.deleted' AND lifecycle_user_id=$1", user.ID).Scan(&terminal); err != nil || terminal != 1 {
		t.Fatal("cleanup changed terminal lifecycle obligation", err)
	}
	if n := countSigner(t, ctx, pool, "SELECT count(*) FROM audit_log_chain"); n != 1 {
		t.Fatal("purge or cleanup rewrote signed history")
	}
}

// This negative transport fixture uses the actual authenticated audit-subject
// publisher, JetStream durable consumer and signer. Each invocation has a fresh
// stream to force both deliveries through the signer; window expiry is tested separately.
func runSecurityEnvelopeThroughBroker(ctx context.Context, t *testing.T, pool *pgxpool.Pool, env audit.Envelope) {
	t.Helper()
	controller, js, err := natsjs.Connect(ctx, os.Getenv("NATS_URL"), "wire-conflict-controller", nil)
	if err != nil {
		t.Fatal("owned conflict broker unavailable")
	}
	defer controller.Close()
	name := "CONFLICT_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, err = natsjs.EnsureStream(ctx, js, natsjs.StreamOptions{Name: name, Subjects: []string{"identity.audit.logs"}, MaxBytes: 1024 * 1024, Duplicates: 100 * time.Millisecond})
	if err != nil {
		t.Fatal("owned conflict stream unavailable")
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := js.DeleteStream(cleanup, name); err != nil {
			t.Error("owned conflict stream teardown failed")
		}
	}()
	consumer, err := natsjs.EnsureConsumer(ctx, js, name, natsjs.ConsumerOptions{Durable: "wire_conflict", FilterSubject: "identity.audit.logs", AckWait: 45 * time.Second, MaxAckPending: 10, MaxDeliver: 5})
	if err != nil {
		t.Fatal("owned conflict consumer unavailable")
	}
	publisherURL := os.Getenv("SECURITY_INTENT_TEST_NATS_URL")
	if publisherURL == "" {
		t.Fatal("authenticated conflict publisher required")
	}
	publisher, transport, err := natsjs.Connect(ctx, publisherURL, "wire-conflict-publisher", nil)
	if err != nil {
		t.Fatal("authenticated conflict publisher unavailable")
	}
	defer publisher.Close()
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal("conflict fixture serialization failed")
	}
	msg := &nats.Msg{Subject: "identity.audit.logs", Data: raw, Header: nats.Header{}}
	msg.Header.Set(jetstream.MsgIDHeader, env.EventID.String())
	msg.Header.Set(jetstream.ExpectedStreamHeader, name)
	ack, err := transport.PublishMsg(ctx, msg)
	if err != nil || ack == nil || ack.Stream != name || ack.Sequence == 0 {
		t.Fatal("conflict fixture lacked broker acceptance")
	}
	store, err := signer.NewPoolStore(pool)
	if err != nil {
		t.Fatal("conflict signer store unavailable")
	}
	opener, err := signer.NewPgBatchTxOpener(pool)
	if err != nil {
		t.Fatal("conflict signer transaction unavailable")
	}
	locker, err := pglock.NewPgAdvisoryLocker(pool, pglock.AuditSignerKey)
	if err != nil {
		t.Fatal("conflict signer lock unavailable")
	}
	signing, err := signer.New(signer.Config{BatchSize: 10, FlushInterval: 10 * time.Millisecond, LedgerRetention: 180 * 24 * time.Hour}, store, opener, consumer, signer.WithAdvisoryLocker(locker))
	if err != nil {
		t.Fatal("conflict signer configuration unavailable")
	}
	running, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- signing.RunUntilDone(running) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("conflict signer did not stop cleanly")
			}
		case <-time.After(5 * time.Second):
			t.Error("conflict signer shutdown unavailable")
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		observed, err := consumer.Info(ctx)
		if err != nil {
			t.Fatal("conflict delivery observation unavailable")
		}
		if observed.NumPending == 0 && observed.NumAckPending == 0 && observed.AckFloor.Stream >= ack.Sequence {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("conflicting envelope did not reach a committed signer acknowledgement")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
