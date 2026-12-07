//go:build integration

package signer_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit/signer"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/blindindex"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/migrate"
	"github.com/hatefsystems/identity/apps/identity-api/internal/natsjs"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
)

func TestAuditSignerEndToEndIntegration(t *testing.T) {
	for _, absent := range []bool{false, true} {
		for _, deleteBefore := range []bool{false, true} {
			t.Run(fmt.Sprintf("null_email=%t/delete_before_signing=%t", absent, deleteBefore), func(t *testing.T) {
				auditSignerEndToEnd(t, absent, deleteBefore)
			})
		}
	}
}

func auditSignerEndToEnd(t *testing.T, absent, deleteBefore bool) {
	t.Helper()
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		if os.Getenv("REQUIRE_ADMIN_AUDIT_INTEGRATION") == "1" {
			t.Fatal("DATABASE_URL is required")
		}
		t.Skip("DATABASE_URL is not set; skipping integration test")
	}
	dbURL = isolatedSignerDatabase(t, dbURL)
	natsURL := os.Getenv("NATS_URL")
	if natsURL == "" {
		if os.Getenv("REQUIRE_ADMIN_AUDIT_INTEGRATION") == "1" {
			t.Fatal("NATS_URL is required")
		}
		natsURL = "nats://127.0.0.1:4222"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Ensure DB migrations are applied.
	sqldb, err := migrate.Open(ctx, dbURL)
	if err != nil {
		t.Fatalf("migrate.Open: %v", err)
	}
	defer func() { _ = sqldb.Close() }()
	if err := migrate.Up(ctx, sqldb); err != nil {
		t.Fatalf("migrate.Up: %v", err)
	}

	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	defer pool.Close()
	provisionSignerFixture(t, ctx, pool)

	// Connect to NATS.
	nc, js, err := natsjs.Connect(ctx, natsURL, "audit-e2e-test", nil)
	if err != nil {
		if os.Getenv("NATS_URL") != "" || os.Getenv("REQUIRE_ADMIN_AUDIT_INTEGRATION") == "1" {
			t.Fatalf("required NATS unavailable: %v", err)
		}
		t.Skipf("cannot connect to NATS at %s: %v; skipping", natsURL, err)
	}
	defer nc.Close()

	// Unique stream and subject names for isolation.
	uid := strings.ReplaceAll(uuid.New().String(), "-", "")[:12]
	streamName := fmt.Sprintf("TEST_STREAM_%s", uid)
	subject := fmt.Sprintf("test.audit.%s", uid)
	consumerName := fmt.Sprintf("signer-%s", uid)

	_, err = natsjs.EnsureStream(ctx, js, natsjs.StreamOptions{
		Name:     streamName,
		Subjects: []string{subject},
		MaxBytes: 10 * 1024 * 1024,
	})
	if err != nil {
		t.Fatalf("EnsureStream: %v", err)
	}
	t.Cleanup(func() {
		_ = js.DeleteStream(context.Background(), streamName)
	})

	consumer, err := natsjs.EnsureConsumer(ctx, js, streamName, natsjs.ConsumerOptions{
		Durable:       consumerName,
		FilterSubject: subject,
		AckWait:       10 * time.Second,
		MaxAckPending: 100,
		MaxDeliver:    5,
	})
	if err != nil {
		t.Fatalf("EnsureConsumer: %v", err)
	}

	// Create a test user in DB for blind index resolution.
	queries := db.New(pool)
	auditAfter, err := queries.GetAuditLogHighWaterSeq(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ledgerAfter, err := queries.GetSecurityEventHighWaterSeq(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Both chains are bootstrapped here, because v2 refuses to treat an
	// uninitialized head as genesis.
	if _, err := pool.Exec(ctx,
		`INSERT INTO public.audit_log_head(singleton,seq,chain_hash) VALUES (true,0,$1)
		 ON CONFLICT (singleton) DO NOTHING`, audit.Genesis().Bytes()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO public.security_ledger_head(singleton,seq,chain_hash) VALUES (true,0,$1)
		 ON CONFLICT (singleton) DO NOTHING`, audit.LedgerGenesis().Bytes()); err != nil {
		t.Fatal(err)
	}
	readTip := func(get func(context.Context) ([]byte, error)) audit.Digest {
		raw, err := get(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return audit.LedgerGenesis()
		}
		if err != nil {
			t.Fatal(err)
		}
		tip, err := audit.DecodeDigest(raw)
		if err != nil {
			t.Fatal(err)
		}
		return tip
	}
	auditTip := readTip(func(c context.Context) ([]byte, error) {
		head, err := queries.GetAuditLogHead(c)
		return head.ChainHash, err
	})
	ledgerTip := readTip(func(c context.Context) ([]byte, error) {
		head, err := queries.GetSecurityLedgerHead(c)
		return head.ChainHash, err
	})
	// Allocate unused sequence values. Hash linkage, not numeric contiguity,
	// must remain sufficient to verify the new segment.
	if _, err := pool.Exec(ctx, "SELECT nextval('public.audit_log_chain_seq'), nextval('public.security_ledger_chain_seq')"); err != nil {
		t.Fatal(err)
	}
	testEmail := fmt.Sprintf("audit-user-%s@test.local", uid)
	email := &testEmail
	if absent {
		email = nil
	}
	testUser, err := queries.CreateUser(ctx, db.CreateUserParams{
		Email:  email,
		Status: "active",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	pepper := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	indexer, err := blindindex.New(pepper, 7)
	if err != nil {
		t.Fatalf("blindindex.New: %v", err)
	}

	store, err := signer.NewPoolStore(pool)
	if err != nil {
		t.Fatalf("NewPoolStore: %v", err)
	}
	opener, err := signer.NewPgBatchTxOpener(pool)
	if err != nil {
		t.Fatalf("NewPgBatchTxOpener: %v", err)
	}
	locker, err := pglock.NewPgAdvisoryLocker(pool, pglock.AuditSignerKey)
	if err != nil {
		t.Fatalf("NewPgAdvisoryLocker: %v", err)
	}

	cfg := signer.Config{
		BatchSize:       10,
		FlushInterval:   100 * time.Millisecond,
		LedgerRetention: 180*24*time.Hour + 789*time.Nanosecond,
	}
	var signerLogs bytes.Buffer

	signingWorker, err := signer.New(cfg, store, opener, consumer,
		signer.WithAdvisoryLocker(locker),
		signer.WithBlindIndexer(indexer),
		signer.WithClock(func() time.Time { return time.Now().Truncate(time.Second).Add(123456789 * time.Nanosecond) }),
		signer.WithLogger(slog.New(slog.NewTextHandler(&signerLogs, nil))),
	)
	if err != nil {
		t.Fatalf("signer.New: %v", err)
	}

	// 1. Publish events using JetStreamRecorder.
	recorder, err := audit.NewJetStreamRecorder(js, subject, 10, nil)
	if err != nil {
		t.Fatalf("NewJetStreamRecorder: %v", err)
	}

	event1ID := uuid.New()
	event1 := audit.Event{
		EventType:     audit.EventSessionLoggedOut,
		ActionStatus:  audit.StatusSuccess,
		ActorID:       testUser.ID,
		ActorSPIFFEID: audit.APIActorSPIFFEID,
		ClientIP:      "192.0.2.55",
		UserAgent:     "Go-Test-Agent",
		Payload:       map[string]any{"reason": "user_action"},
	}

	event2ID := uuid.New()
	event2 := audit.Event{
		EventType:     audit.EventLoginSucceeded,
		ActionStatus:  audit.StatusSuccess,
		ActorID:       testUser.ID,
		ActorSPIFFEID: audit.APIActorSPIFFEID,
		SubjectID:     &testUser.ID,
		ClientIP:      "192.0.2.55",
		UserAgent:     "Go-Test-Agent",
		Payload:       map[string]any{"method": "webauthn"},
		Security: &audit.SecurityContext{
			AccountRef:        testUser.ID,
			ClientID:          "test-client-e2e",
			Scope:             "openid profile",
			DeviceFingerprint: "device-xyz",
		},
	}

	// Helper recorder that assigns predictable IDs
	rec1, err := audit.NewJetStreamRecorder(js, subject, 10, nil,
		audit.WithRecorderIDs(func() uuid.UUID { return event1ID }),
		audit.WithRecorderClock(func() time.Time { return time.Now().Truncate(time.Second).Add(987654321 * time.Nanosecond) }),
	)
	if err != nil {
		t.Fatalf("rec1: %v", err)
	}
	if err := rec1.Record(ctx, event1); err != nil {
		t.Fatalf("rec1.Record: %v", err)
	}
	if err := rec1.Close(ctx); err != nil {
		t.Fatalf("rec1.Close: %v", err)
	}

	rec2, err := audit.NewJetStreamRecorder(js, subject, 10, nil,
		audit.WithRecorderIDs(func() uuid.UUID { return event2ID }),
		audit.WithRecorderClock(func() time.Time { return time.Now().Truncate(time.Second).Add(123456789 * time.Nanosecond) }),
	)
	if err != nil {
		t.Fatalf("rec2: %v", err)
	}
	capturingRecorder, err := audit.NewIndexingRecorder(rec2, queries, indexer, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := capturingRecorder.Record(ctx, event2); err != nil {
		t.Fatalf("rec2.Record: %v", err)
	}
	if err := rec2.Close(ctx); err != nil {
		t.Fatalf("rec2.Close: %v", err)
	}
	// Simulate the producer/signing race: identity and its FK disappear after
	// publish but before the signer resolves the event.
	if deleteBefore {
		if _, err := pool.Exec(ctx, "DELETE FROM users WHERE id=$1", testUser.ID); err != nil {
			t.Fatal(err)
		}
	}
	event3ID := uuid.New()
	index := indexer.Compute(testEmail)
	// A current-version envelope: this case is about a Class C event type carrying
	// an injected Security context, which must not produce a ledger row. A v1
	// envelope would instead be quarantined (see TestSignerQuarantinesV1Envelope),
	// which would not exercise the allowlist at all.
	injected := audit.Envelope{SchemaVersion: audit.EnvelopeSchemaVersion, EventID: event3ID, ActorID: uuid.Nil.String(), SubjectID: testUser.ID.String(), OccurredAt: time.Now().Truncate(time.Second).Add(456789123 * time.Nanosecond), EventType: audit.EventLegalHoldApplied, Payload: "{}", Security: &audit.EnvelopeSecurity{AccountRef: testUser.ID.String(), IdentityBlindIndex: &index}}
	raw, err := json.Marshal(injected)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := js.Publish(ctx, subject, raw, jetstream.WithMsgID(event3ID.String())); err != nil {
		t.Fatal(err)
	}
	sensitiveSentinel := "private@example.test-secret-token"
	if _, err := js.Publish(ctx, subject, []byte(`{"occurred_at":"`+sensitiveSentinel+`"}`)); err != nil {
		t.Fatal(err)
	}
	// Replay a valid change under a different broker message ID, then deliver an
	// older revision. The audit chain tracks facts, not authority or a projection.
	changePayloads := map[uuid.UUID]string{}
	changeIDs := []uuid.UUID{uuid.New(), uuid.New()}
	for i, id := range changeIDs {
		change := audit.Envelope{SchemaVersion: audit.EnvelopeSchemaVersion, EventID: id, ActorID: testUser.ID.String(),
			ActorSPIFFEID: audit.APIActorSPIFFEID, SubjectID: testUser.ID.String(), OccurredAt: time.Now().UTC(),
			EventType: "security.change.authority", ActionStatus: audit.StatusSuccess,
			Payload: fmt.Sprintf(`{ "revision": "%d", "operation": "issued" }`, 9-i*2)}
		changePayloads[id] = change.Payload
		data, err := json.Marshal(change)
		if err != nil {
			t.Fatal(err)
		}
		for _, msgID := range []string{id.String(), uuid.NewString()} {
			if _, err := js.Publish(ctx, subject, data, jetstream.WithMsgID(msgID)); err != nil {
				t.Fatal(err)
			}
		}
		if i == 0 {
			change.EventID = uuid.New()
			change.Payload = `{"revision":"9","operation":"issued","proof":"` + sensitiveSentinel + `"}`
			data, err := json.Marshal(change)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := js.Publish(ctx, subject, data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if existing, err := store.FilterExistingAuditLogIDs(ctx, changeIDs); err != nil || len(existing) != 0 {
		t.Fatalf("publication without signer unexpectedly proved chain inclusion: %v", err)
	}

	// Clean up recorder
	_ = recorder.Close(ctx)

	// Run signing worker in background and cancel context after processing.
	workerCtx, cancelWorker := context.WithCancel(ctx)
	workerDone := make(chan error, 1)
	go func() {
		workerDone <- signingWorker.RunUntilDone(workerCtx)
	}()

	// Wait until the events are processed and written to the database.
	allIDs := append([]uuid.UUID{event1ID, event2ID, event3ID}, changeIDs...)
	for i := 0; i < 50; i++ {
		time.Sleep(100 * time.Millisecond)
		existing, filterErr := store.FilterExistingAuditLogIDs(ctx, allIDs)
		if filterErr == nil && len(existing) == len(allIDs) {
			break
		}
	}

	// Stop the worker cleanly.
	cancelWorker()
	if err := <-workerDone; err != nil {
		t.Fatalf("signing worker error: %v", err)
	}
	if strings.Contains(signerLogs.String(), sensitiveSentinel) {
		t.Fatal("sensitive parser input leaked to signer logs")
	}

	// When deletion follows signing, prove SET NULL changes only the live FK.
	if !deleteBefore {
		before, err := queries.ListAuditLogChainForVerification(ctx, db.ListAuditLogChainForVerificationParams{AfterSeq: auditAfter, ThroughSeq: 9223372036854775807, PageLimit: 20})
		if err != nil {
			t.Fatal(err)
		}
		attached := false
		for i := range before {
			attached = attached || before[i].UserID.Valid
			before[i].UserID = uuid.NullUUID{}
		}
		if !attached {
			t.Fatal("fixture did not attach a live account before deletion")
		}
		if _, err := pool.Exec(ctx, "DELETE FROM users WHERE id=$1", testUser.ID); err != nil {
			t.Fatal(err)
		}
		after, err := queries.ListAuditLogChainForVerification(ctx, db.ListAuditLogChainForVerificationParams{AfterSeq: auditAfter, ThroughSeq: 9223372036854775807, PageLimit: 20})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(before, after) {
			t.Fatal("account deletion changed signed history beyond nullable user_id")
		}
	}

	// Verify records in mvp_audit_logs.
	existingAudit, err := store.FilterExistingAuditLogIDs(ctx, allIDs)
	if err != nil {
		t.Fatalf("FilterExistingAuditLogIDs: %v", err)
	}
	if len(existingAudit) != len(allIDs) {
		t.Fatalf("expected %d published audit records persisted, got %d", len(allIDs), len(existingAudit))
	}

	// Verify records in security_event_ledger.
	// Only event2 is a ledger event.
	existingLedger, err := store.FilterExistingSecurityEventIDs(ctx, allIDs)
	if err != nil {
		t.Fatalf("FilterExistingSecurityEventIDs: %v", err)
	}
	if len(existingLedger) != 1 {
		t.Fatalf("expected 1 security event persisted, got %d", len(existingLedger))
	}
	if existingLedger[0] != event2ID {
		t.Fatal("injected Class C context produced ledger row")
	}

	auditThrough, err := queries.GetAuditLogHighWaterSeq(ctx)
	if err != nil {
		t.Fatal(err)
	}
	persistedAudit, err := queries.ListAuditLogChainForVerification(ctx, db.ListAuditLogChainForVerificationParams{AfterSeq: auditAfter, ThroughSeq: auditThrough, PageLimit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(persistedAudit) != len(allIDs)+2 {
		t.Fatalf("got %d audit rows, want %d distinct events and two quarantine records", len(persistedAudit), len(allIDs))
	}
	for _, row := range persistedAudit {
		if !row.PayloadPresent {
			t.Fatalf("audit seq %d has no payload", row.Seq)
		}
		record := audit.AuditRecord{ID: row.EventID.String(), ActorID: row.ActorID.UUID.String(),
			ActorSPIFFEID: derefString(row.ActorSpiffeID), EventType: derefString(row.EventType),
			ActionStatus: derefString(row.ActionStatus), ClientIP: derefString(row.ClientIp),
			UserAgent: derefString(row.UserAgent), Payload: derefString(row.Payload),
			Timestamp: row.Timestamp.Time}
		leaf, leafErr := audit.LeafAudit(record)
		if leafErr != nil {
			t.Fatal(leafErr)
		}
		if got, stored := leaf.Bytes(), row.LeafHash; !bytes.Equal(got, stored) {
			t.Fatalf("persisted audit seq %d leaf mismatch: got %x stored %x", row.Seq, got, stored)
		}
		auditTip = audit.ChainAudit(auditTip, leaf)
		if !bytes.Equal(auditTip.Bytes(), row.ChainHash) {
			t.Fatalf("persisted audit seq %d chain mismatch: got %s stored %x", row.Seq, auditTip.Hex(), row.ChainHash)
		}
		if row.UserID.Valid {
			t.Fatal("late subject attached a missing FK")
		}
		if payload := derefString(row.Payload); strings.Contains(payload, testEmail) || strings.Contains(payload, index) || strings.Contains(payload, sensitiveSentinel) {
			t.Fatal("raw identity/index leaked to Class C payload")
		}
		if want, ok := changePayloads[row.EventID]; ok && derefString(row.Payload) != want {
			t.Fatal("signer rewrote the original security-change payload")
		}
	}
	if persistedAudit[0].Seq <= auditAfter+1 {
		t.Fatal("sequence-hole fixture was not exercised")
	}
	ledgerThrough, err := queries.GetSecurityEventHighWaterSeq(ctx)
	if err != nil {
		t.Fatal(err)
	}
	persistedLedger, err := queries.ListSecurityLedgerChainForVerification(ctx, db.ListSecurityLedgerChainForVerificationParams{AfterSeq: ledgerAfter, ThroughSeq: ledgerThrough, PageLimit: 20})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range persistedLedger {
		if row.AccountRef.UUID != testUser.ID || (absent && row.IdentityBlindIndex != nil) {
			t.Fatal("stable account or NULL index lost after deletion")
		}
		if !row.PayloadPresent {
			t.Fatalf("ledger seq %d has no payload", row.Seq)
		}
		record := audit.LedgerRecord{ID: row.EventID.String(), AccountRef: row.AccountRef.UUID.String(),
			IdentityBlindIndex: row.IdentityBlindIndex, EventType: derefString(row.EventType),
			ClientIP: row.ClientIp, IPSubnet: row.IpSubnet, UserAgent: row.UserAgent,
			DeviceFingerprint: row.DeviceFingerprint, ClientID: row.ClientID, Scope: row.Scope,
			Timestamp: row.Timestamp.Time, RetainUntil: row.RetainUntil.Time}
		if row.BlindIndexVersion != nil {
			record.BlindIndexVersion = *row.BlindIndexVersion
		}
		leaf, leafErr := audit.LeafLedger(record)
		if leafErr != nil {
			t.Fatal(leafErr)
		}
		if !bytes.Equal(leaf.Bytes(), row.LeafHash) {
			t.Fatalf("persisted ledger seq %d leaf mismatch", row.Seq)
		}
		ledgerTip = audit.ChainLedger(ledgerTip, leaf)
		if !bytes.Equal(ledgerTip.Bytes(), row.ChainHash) {
			t.Fatalf("persisted ledger seq %d chain mismatch: got %s stored %x", row.Seq, ledgerTip.Hex(), row.ChainHash)
		}
	}

	// Verify blind index attribution lookup.
	expectedBlindIndex := indexer.Compute(testEmail)
	ledgerRows, err := queries.FindSecurityEventsByBlindIndex(ctx, db.FindSecurityEventsByBlindIndexParams{
		IdentityBlindIndex: &expectedBlindIndex,
		PageLimit:          10,
		PageOffset:         0,
	})
	if err != nil {
		t.Fatalf("FindSecurityEventsByBlindIndex: %v", err)
	}
	if absent {
		if len(ledgerRows) != 0 {
			t.Fatal("NULL email fabricated attribution lookup")
		}
	} else if len(ledgerRows) != 1 {
		t.Fatal("expected exactly one security event by blind index")
	}
	accountRows, err := queries.FindSecurityEventsByAccountRef(ctx, db.FindSecurityEventsByAccountRefParams{AccountRef: testUser.ID, PageLimit: 10})
	if err != nil || len(accountRows) != 1 {
		t.Fatalf("stable account lookup lost event: %v", err)
	}
	row := accountRows[0]
	wantVersion := int16(7)
	if absent {
		wantVersion = 0
	}
	if row.BlindIndexVersion != wantVersion {
		t.Fatalf("captured generation = %d, want %d", row.BlindIndexVersion, wantVersion)
	}
	if row.AccountRef != testUser.ID {
		t.Errorf("ledger row AccountRef = %v, want %v", row.AccountRef, testUser.ID)
	}
	if row.EventType != audit.EventLoginSucceeded {
		t.Errorf("ledger row EventType = %q, want %q", row.EventType, audit.EventLoginSucceeded)
	}
	if row.ClientID == nil || *row.ClientID != "test-client-e2e" {
		t.Errorf("ledger row ClientID = %v, want test-client-e2e", row.ClientID)
	}
	if row.Scope == nil || *row.Scope != "openid profile" {
		t.Errorf("ledger row Scope = %v, want 'openid profile'", row.Scope)
	}
	if row.DeviceFingerprint == nil || *row.DeviceFingerprint != "device-xyz" {
		t.Errorf("ledger row DeviceFingerprint = %v, want 'device-xyz'", row.DeviceFingerprint)
	}
	if row.EventID == uuid.Nil {
		t.Error("attribution lookup did not surface the chain node's event id")
	}

	// Verify retain_until is ~180 days in future relative to timestamp.
	expectedRetain := row.Timestamp.Time.Add(cfg.LedgerRetention)
	diff := row.RetainUntil.Time.Sub(expectedRetain)
	if diff < -time.Second || diff > time.Second {
		t.Errorf("ledger retain_until %v differs from expected %v by %v", row.RetainUntil.Time, expectedRetain, diff)
	}
}

func TestSignerCanonicalStorageAdmissionIntegration(t *testing.T) {
	ctx, pool := signerFixture(t)
	actor := uuid.MustParse("abcdefab-1234-4321-8123-123456789012")
	sentinel := "sensitive@example.test-secret-token"
	valid := audit.Envelope{SchemaVersion: audit.EnvelopeSchemaVersion, EventID: uuid.New(), ActorID: actor.String(), ActorSPIFFEID: audit.APIActorSPIFFEID, OccurredAt: time.Now(), EventType: audit.EventSessionLoggedOut, ActionStatus: audit.StatusSuccess, Payload: "{}"}
	zero := valid
	zero.EventID, zero.ActorID = uuid.New(), uuid.Nil.String()
	envs := []audit.Envelope{valid, zero}
	var rejected []uuid.UUID
	for _, change := range []func(*audit.Envelope){
		func(e *audit.Envelope) { e.ActorID = "" },
		func(e *audit.Envelope) { e.ActorID = strings.ToUpper(actor.String()) },
		func(e *audit.Envelope) { e.ActorID = sentinel },
		func(e *audit.Envelope) { e.Payload = sentinel + "\x00" },
		func(e *audit.Envelope) { e.EventType = strings.Repeat("x", 101) },
		func(e *audit.Envelope) {
			e.Security = &audit.EnvelopeSecurity{AccountRef: actor.String(), BlindIndexVersion: -1}
		},
	} {
		env := valid
		env.EventID = uuid.New()
		change(&env)
		envs = append(envs, env)
		rejected = append(rejected, env.EventID)
	}
	// The same rejected bytes must produce one durable incident on redelivery.
	envs = append(envs, envs[2])
	if err := runSignerFixture(t, ctx, pool, envs...); err != nil {
		t.Fatal(err)
	}
	q := db.New(pool)
	if ids, err := q.FilterExistingAuditLogIDs(ctx, rejected); err != nil || len(ids) != 0 {
		t.Fatalf("rejected event IDs signed: %v %v", ids, err)
	}
	through, err := q.GetAuditLogHighWaterSeq(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := q.ListAuditLogChainForVerification(ctx, db.ListAuditLogChainForVerificationParams{ThroughSeq: through, PageLimit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 8 {
		t.Fatalf("got %d rows, want two accepted actors and six quarantine incidents", len(rows))
	}
	tip := audit.Genesis()
	quarantined, accepted := 0, 0
	for _, row := range rows {
		record := audit.AuditRecord{ID: row.EventID.String(), ActorID: row.ActorID.UUID.String(), ActorSPIFFEID: derefString(row.ActorSpiffeID), EventType: derefString(row.EventType), ActionStatus: derefString(row.ActionStatus), ClientIP: derefString(row.ClientIp), UserAgent: derefString(row.UserAgent), Payload: derefString(row.Payload), Timestamp: row.Timestamp.Time}
		leaf, err := audit.LeafAudit(record)
		if err != nil || !bytes.Equal(leaf.Bytes(), row.LeafHash) {
			t.Fatalf("PostgreSQL canonical actor leaf mismatch at %d: %v", row.Seq, err)
		}
		tip = audit.ChainAudit(tip, leaf)
		if !bytes.Equal(tip.Bytes(), row.ChainHash) {
			t.Fatal("stored chain mismatch")
		}
		if strings.Contains(record.Payload, sentinel) {
			t.Fatal("rejected sensitive metadata leaked to quarantine")
		}
		if record.EventType == audit.EventPipelineUndecodable {
			quarantined++
		} else {
			accepted++
			if row.EventID == valid.EventID && row.ActorID.UUID != actor {
				t.Fatal("nonzero actor changed in storage")
			}
			if row.EventID == zero.EventID && row.ActorID.UUID != uuid.Nil {
				t.Fatal("permitted zero actor changed in storage")
			}
		}
	}
	if quarantined != 6 || accepted != 2 {
		t.Fatal("invalid batch blocked valid actor progress")
	}
}

// derefString reads an optional column that the verification projection returns
// as a pointer because the payload may be absent.
func derefString(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}
