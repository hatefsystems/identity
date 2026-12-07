//go:build integration

package signer_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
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
		copy := env
		copy.Payload = payload
		encoded, err := json.Marshal(copy)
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

func enqueueSecurityFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, user uuid.UUID, operation string) audit.Envelope {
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
	first := enqueueSecurityFixture(t, ctx, pool, user.ID, "added")
	second := enqueueSecurityFixture(t, ctx, pool, user.ID, "changed")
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
		state, err := cleanupSecurityFixture(t, ctx, pool, db.CleanupSecurityChangeParams{ID: first.EventID, Subject: "identity.audit.logs", ExpectedLeaf: leaf.Bytes(), ProofLimit: 1})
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
	original := enqueueSecurityFixture(t, ctx, pool, subject.ID, "added")
	conflicting := original
	conflicting.SubjectID = other.ID.String()
	// Only the intentionally unsigned nullable subject differs. The immutable
	// signer-observed wire receipt must distinguish these even after both FKs vanish.
	if originalSecurityLeaf(t, original) != originalSecurityLeaf(t, conflicting) {
		t.Fatal("nullable FK entered canonical bytes")
	}
	if err := runSignerFixture(t, ctx, pool, conflicting); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM public.users WHERE id=ANY($1::uuid[])", []uuid.UUID{subject.ID, other.ID}); err != nil {
		t.Fatal(err)
	}
	if err := runSignerFixture(t, ctx, pool, original); err != nil {
		t.Fatal(err)
	}
	leaf := originalSecurityLeaf(t, original)
	state, err := q.InspectSecurityChange(ctx, db.InspectSecurityChangeParams{ID: original.EventID, Subject: "identity.audit.logs", ExpectedLeaf: leaf.Bytes()})
	if err != nil || state != "content_conflict" {
		t.Fatal("subject conflict falsely reconciled after purge/replay")
	}
	state, err = cleanupSecurityFixture(t, ctx, pool, db.CleanupSecurityChangeParams{ID: original.EventID, Subject: "identity.audit.logs", ExpectedLeaf: leaf.Bytes(), ProofLimit: 1000})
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

func cleanupSecurityFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, arg db.CleanupSecurityChangeParams) (string, error) {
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

func restrictedSecurityLogin(t *testing.T, ctx context.Context, admin *pgxpool.Pool, subject, kind string) *pgxpool.Pool {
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
	script, err := os.ReadFile("../../../db/roles/security_intent_" + kind + ".sql")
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
	api := restrictedSecurityLogin(t, ctx, pool, subject, "enqueue")
	publisherDB := restrictedSecurityLogin(t, ctx, pool, subject, "publisher")
	cleanupDB := restrictedSecurityLogin(t, ctx, pool, subject, "cleanup")
	signerDB := restrictedSecurityLogin(t, ctx, pool, subject, "signer")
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
	due()
	result, err = worker.PublishOnce(ctx)
	if err != nil || result.SignerIncluded != 1 || result.BrokerAccepted != 0 {
		t.Fatal("read-only inclusion reconciliation republished a signed fact")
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
