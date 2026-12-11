//go:build integration

package securitynotice

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification"
)

type workerTestProvider func(context.Context, Delivery) Outcome

func (fn workerTestProvider) Submit(ctx context.Context, d Delivery) Outcome { return fn(ctx, d) }

func recordWorkerChange(t *testing.T, f *noticeFixture, user uuid.UUID) Decision {
	t.Helper()
	tx, err := f.producer.Begin(f.ctx)
	if err != nil {
		t.Fatal("origin transaction unavailable")
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	d, err := f.writer.Record(f.ctx, tx, Change{Subject: user, Actor: user, Category: "password",
		Revision: 1, Metadata: map[string]string{"operation": "changed"}, Locale: notification.English})
	if err != nil || d.State != "queued" || tx.Commit(f.ctx) != nil {
		t.Fatalf("record and commit: %s, %v", d.State, err)
	}
	return d
}

func testWorkerRoute(t *testing.T, f *noticeFixture, channel Channel) WorkerRoute {
	t.Helper()
	route := WorkerRoute{Channel: channel}
	if channel == Email {
		route.ID, route.Sender = f.mailRoute, smtpSinkSender
	} else {
		route.ID = f.smsRoute
	}
	if err := f.owner.QueryRow(f.ctx, `SELECT profile FROM public.security_notice_routes WHERE id=$1`, route.ID).Scan(&route.Profile); err != nil {
		t.Fatal("owned route unavailable")
	}
	return route
}

func assertNoticeState(t *testing.T, f *noticeFixture, id uuid.UUID, state string) {
	t.Helper()
	var actual string
	if err := f.owner.QueryRow(f.ctx, `SELECT state::text FROM public.security_notices WHERE id=$1`, id).Scan(&actual); err != nil || actual != state {
		t.Fatalf("want notice state %s, got %s: %v", state, actual, err)
	}
}

func openStored(t *testing.T, f *noticeFixture, id uuid.UUID, route WorkerRoute, key contactproof.Cipher) Delivery {
	t.Helper()
	binding := Binding{ID: id, Profile: route.Profile}
	var payload []byte
	if err := f.owner.QueryRow(f.ctx, `SELECT source_event_id,account_id,route_id,channel::text,kind,locale,
		policy_revision,template_revision,created_at,send_until,evidence_sha256,payload_encrypted
		FROM public.security_notices WHERE id=$1`, id).Scan(&binding.EventID, &binding.AccountID, &binding.RouteID,
		&binding.Channel, &binding.Kind, &binding.Locale, &binding.PolicyRevision, &binding.TemplateRevision,
		&binding.CreatedAt, &binding.SendUntil, &binding.EvidenceSHA256, &payload); err != nil {
		t.Fatal("owned notice unavailable")
	}
	d, err := Open(f.ctx, key, binding, payload, route.Sender)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestNoticeWorkerUsesFrozenSelectedChannelsIntegration(t *testing.T) {
	f := newNoticeFixture(t)
	mailbox := "primary@example.test"
	phone := "+999555000001"
	mail := recordWorkerChange(t, f, f.user(t, mailbox, phone))
	sms := recordWorkerChange(t, f, f.user(t, "", phone))
	mailRoute, smsRoute := testWorkerRoute(t, f, Email), testWorkerRoute(t, f, SMS)
	frozenMail := openStored(t, f, mail.ID, mailRoute, f.mailKey)
	frozenSMS := openStored(t, f, sms.ID, smsRoute, f.smsKey)
	if frozenMail.Recipient != mailbox || frozenSMS.Recipient != phone {
		t.Fatal("incorrect selected contact")
	}
	transport, observations := startSMTPSink(t, "250 accepted\r\n")
	provider, err := NewSMTP(transport, mailRoute.Profile, mailRoute.Sender)
	if err != nil {
		t.Fatal(err)
	}
	mailWorker, err := NewWorker(f.email, mailRoute, f.mailKey, provider)
	if err != nil {
		t.Fatal(err)
	}
	if stats, err := mailWorker.Poll(f.ctx); err != nil || stats != (PollStats{Claimed: 1, Accepted: 1}) {
		t.Fatalf("mail poll: %+v %v", stats, err)
	}
	got := captureSMTPSink(t, observations)
	if got.recipient != mailbox || got.sender != mailRoute.Sender || !bytes.Equal(got.body, frozenMail.Body) {
		t.Fatal("SMTP sink did not receive the exact sealed work")
	}
	assertNoticeState(t, f, mail.ID, "accepted")
	assertNoticeState(t, f, sms.ID, "queued")
	var calls atomic.Int32
	smsWorker, err := NewWorker(f.sms, smsRoute, f.smsKey, workerTestProvider(func(_ context.Context, d Delivery) Outcome {
		calls.Add(1)
		if d.Channel != SMS || d.Recipient != phone || d.Sender != "" || !bytes.Equal(d.Body, frozenSMS.Body) {
			return ProviderRejected
		}
		return Accepted
	}))
	if err != nil {
		t.Fatal(err)
	}
	if stats, err := smsWorker.Poll(f.ctx); err != nil || stats != (PollStats{Claimed: 1, Accepted: 1}) || calls.Load() != 1 {
		t.Fatalf("SMS poll: %+v %v", stats, err)
	}
	assertNoticeState(t, f, sms.ID, "accepted")
	var auditCount int
	if err := f.owner.QueryRow(f.ctx, `SELECT count(*) FROM public.event_outbox WHERE security_change AND id IN ($1,$2)
		AND strpos(payload, $3)=0 AND strpos(payload,$4)=0`, mail.EventID, sms.EventID, mailbox, phone).Scan(&auditCount); err != nil || auditCount != 2 {
		t.Fatal("source audit missing or contains private delivery data")
	}
}

func TestNoticeWorkerLostSMTPAckIsNotRetriedIntegration(t *testing.T) {
	f := newNoticeFixture(t)
	d := recordWorkerChange(t, f, f.user(t, "lost@example.test", ""))
	route := testWorkerRoute(t, f, Email)
	transport, observations := startSMTPSink(t, "")
	provider, err := NewSMTP(transport, route.Profile, route.Sender)
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewWorker(f.email, route, f.mailKey, provider)
	if err != nil {
		t.Fatal(err)
	}
	if stats, err := w.Poll(f.ctx); err != nil || stats != (PollStats{Claimed: 1, Unknown: 1}) {
		t.Fatalf("lost ack: %+v %v", stats, err)
	}
	_ = captureSMTPSink(t, observations)
	assertNoticeState(t, f, d.ID, "unknown")
	assertNoRestartSubmission(t, f, route)
}

func assertNoRestartSubmission(t *testing.T, f *noticeFixture, route WorkerRoute) {
	t.Helper()
	var calls atomic.Int32
	w, err := NewWorker(f.email, route, f.mailKey, workerTestProvider(func(context.Context, Delivery) Outcome {
		calls.Add(1)
		return Accepted
	}))
	if err != nil {
		t.Fatal(err)
	}
	if stats, err := w.Poll(f.ctx); err != nil || stats.Claimed != 0 || calls.Load() != 0 {
		t.Fatalf("restart reissued work: %+v %v", stats, err)
	}
}

type commitFaultStarter struct {
	txStarter
	n      atomic.Int32
	failAt int32
	fault  commitDisconnect
	fired  atomic.Bool
}

func (p *commitFaultStarter) BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	n := p.n.Add(1)
	tx, err := p.txStarter.BeginTx(ctx, opts)
	if err == nil && n == p.failAt {
		return disconnectOnCommit{Tx: tx, fault: p.fault, fired: &p.fired}, nil
	}
	return tx, err
}

type commitDisconnect int32

const (
	disconnectBeforeCommit commitDisconnect = iota + 1
	disconnectBeforeCommitReply
)

type disconnectOnCommit struct {
	pgx.Tx
	fault commitDisconnect
	fired *atomic.Bool
}

func (tx disconnectOnCommit) Commit(ctx context.Context) error {
	conn, ok := tx.Conn().PgConn().Conn().(*noticeCommitConn)
	if !ok {
		return errors.New("disposable commit fault socket unavailable")
	}
	conn.armed.Store(int32(tx.fault))
	err := tx.Tx.Commit(ctx)
	if conn.armed.Load() != 0 || err == nil {
		return errors.New("disposable commit disconnect was not observed")
	}
	tx.fired.Store(true)
	return err
}

type noticeCommitConn struct {
	net.Conn
	commit   []byte
	armed    atomic.Int32
	dropRead atomic.Bool
}

func (c *noticeCommitConn) Write(message []byte) (int, error) {
	if bytes.Equal(message, c.commit) {
		switch commitDisconnect(c.armed.Swap(0)) {
		case disconnectBeforeCommit:
			_ = c.Close()
			return 0, net.ErrClosed
		case disconnectBeforeCommitReply:
			c.dropRead.Store(true)
		}
	}
	return c.Conn.Write(message)
}

func (c *noticeCommitConn) Read(message []byte) (int, error) {
	n, err := c.Conn.Read(message)
	if n > 0 && c.dropRead.Load() {
		_ = c.Close()
		return 0, io.EOF
	}
	return n, err
}

func noticeCommitFaultPool(t *testing.T, f *noticeFixture, origin *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	config := origin.Config()
	if config.ConnConfig.Host != "127.0.0.1" || config.ConnConfig.TLSConfig != nil || len(config.ConnConfig.Fallbacks) != 0 {
		t.Fatal("commit fault requires the owned loopback PostgreSQL pool")
	}
	commit, err := (&pgproto3.Query{String: "commit"}).Encode(nil)
	if err != nil {
		t.Fatal("cannot encode disposable commit message")
	}
	dial := config.ConnConfig.DialFunc
	config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &noticeCommitConn{Conn: conn, commit: commit}, nil
	}
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal("cannot initialize scoped commit fault pool")
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestNoticeWorkerCommittedMarkerAndResultAckLossIntegration(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		failAt      int32
		calls       int32
		fault       commitDisconnect
	}{
		{"marker_rolled_back", "queued", 2, 0, disconnectBeforeCommit},
		{"marker_ack_loss", "submitting", 2, 0, disconnectBeforeCommitReply},
		{"result_rolled_back", "submitting", 3, 1, disconnectBeforeCommit},
		{"result_ack_loss", "accepted", 3, 1, disconnectBeforeCommitReply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newNoticeFixture(t)
			d := recordWorkerChange(t, f, f.user(t, "commit@example.test", ""))
			route := testWorkerRoute(t, f, Email)
			var calls atomic.Int32
			faults := &commitFaultStarter{txStarter: noticeCommitFaultPool(t, f, f.email), failAt: tc.failAt, fault: tc.fault}
			w, err := NewWorker(faults, route, f.mailKey, workerTestProvider(func(context.Context, Delivery) Outcome {
				calls.Add(1)
				return Accepted
			}))
			if err != nil {
				t.Fatal(err)
			}
			stats, err := w.Poll(f.ctx)
			if !faults.fired.Load() || tc.state == "accepted" && (err != nil || stats.Accepted != 1) ||
				tc.state != "accepted" && (!errors.Is(err, ErrDeliveryStore) || stats.Accepted != 0) || calls.Load() != tc.calls {
				t.Fatalf("fault bookkeeping: %+v %v, calls=%d", stats, err, calls.Load())
			}
			assertNoticeState(t, f, d.ID, tc.state)
			if tc.state == "queued" && !noticeValue[bool](f.ctx, t, f.owner, `SELECT attempt_id IS NULL AND lease_id IS NOT NULL
				AND NOT EXISTS (SELECT FROM public.security_notice_charges) FROM public.security_notices WHERE id=$1`, d.ID) {
				t.Fatal("a failed marker commit left a partial charge or authorization")
			}
			assertNoRestartSubmission(t, f, route)
		})
	}
}

func TestNoticeOriginCommitDisconnectPreservesAtomicIntentIntegration(t *testing.T) {
	for _, tc := range []struct {
		name      string
		fault     commitDisconnect
		committed bool
	}{
		{"before_commit", disconnectBeforeCommit, false},
		{"before_reply", disconnectBeforeCommitReply, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newNoticeFixture(t)
			account := f.user(t, "origin-fault@example.test", "")
			writer := pgx.Identifier{f.producer.Config().ConnConfig.User}.Sanitize()
			noticeExec(f.ctx, t, f.owner, "GRANT UPDATE(display_name) ON public.users TO "+writer)
			pool := noticeCommitFaultPool(t, f, f.producer)
			tx, err := pool.Begin(f.ctx)
			if err != nil {
				t.Fatal("origin commit fault transaction unavailable")
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			noticeExec(f.ctx, t, tx, `UPDATE public.users SET display_name='fixture change' WHERE id=$1`, account)
			d, err := f.writer.Record(f.ctx, tx, noticeSQLChange(account))
			if err != nil || d.State != "queued" {
				t.Fatal("could not stage origin mutation and both intents")
			}
			var fired atomic.Bool
			if err := (disconnectOnCommit{Tx: tx, fault: tc.fault, fired: &fired}).Commit(f.ctx); err == nil || !fired.Load() {
				t.Fatal("origin transaction did not lose its actual commit result")
			}
			if !noticeValue[bool](f.ctx, t, f.owner, `SELECT
				((SELECT display_name='fixture change' FROM public.users WHERE id=$1) IS TRUE) = $4
				AND EXISTS (SELECT FROM public.security_notices WHERE id=$2 AND source_event_id=$3 AND account_id=$1) = $4
				AND EXISTS (SELECT FROM public.event_outbox WHERE id=$3 AND security_change) = $4`, account, d.ID, d.EventID, tc.committed) {
				t.Fatal("independent SQL witness observed a partial commit")
			}
		})
	}
}

func TestOperatorRoleNoticeCommitDisconnectIntegration(t *testing.T) {
	for _, tc := range []struct {
		name      string
		fault     commitDisconnect
		committed bool
	}{
		{"before_commit", disconnectBeforeCommit, false},
		{"before_reply", disconnectBeforeCommitReply, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newNoticeFixtureWithOperator(t, 120, true)
			account, actor := f.user(t, "", ""), uuid.New()
			const identity = "spiffe://identity.test/operators/role-provisioner"
			noticeExec(f.ctx, t, f.owner, `INSERT INTO public.operator_role_notice_binding(login,actor_id,actor_spiffe_id,audit_subject)
				VALUES($1,$2,$3,$4)`, f.operator.Config().ConnConfig.User, actor, identity, fixtureAuditLane)
			version := noticeValue[int64](f.ctx, t, f.owner, `SELECT auth_version FROM public.users WHERE id=$1`, account)
			pool := noticeCommitFaultPool(t, f, f.operator)
			tx, err := pool.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			d, err := f.writer.Record(f.ctx, tx, Change{Subject: account, Actor: actor, Category: "role", Revision: version + 1,
				Metadata: map[string]string{"operation": "granted"},
				Operator: &OperatorRole{EventID: uuid.New(), SPIFFEID: identity, Role: "support"}})
			if err != nil || d.State != "suppressed" {
				t.Fatalf("known absence did not stage a suppressed role notice: %v", err)
			}
			noticeExec(f.ctx, t, tx, `INSERT INTO public.admin_action_contexts (action_id,account_ref,details_encrypted,created_at,retain_until)
				VALUES($1,$2,$3,$4,$4::timestamptz+interval '1 hour')`, d.EventID, account, []byte{1}, d.OccurredAt)
			var fired atomic.Bool
			if err := (disconnectOnCommit{Tx: tx, fault: tc.fault, fired: &fired}).Commit(f.ctx); err == nil || !fired.Load() {
				t.Fatal("operator transaction did not lose its actual commit result")
			}
			if known := noticeValue[bool](f.ctx, t, f.operator, `SELECT public.inspect_operator_role_notice_v1($1,$2)`, d.EventID, d.ID); known != tc.committed {
				t.Fatalf("operator read-back returned %t after lost acknowledgement", known)
			}
			if !noticeValue[bool](f.ctx, t, f.owner, `SELECT
				((SELECT auth_version=$5+1 FROM public.users WHERE id=$1) IS TRUE) = $4
				AND EXISTS (SELECT FROM public.user_roles WHERE user_id=$1 AND role_id='support') = $4
				AND EXISTS (SELECT FROM public.security_notices WHERE id=$2 AND source_event_id=$3 AND reason='no_verified_contact') = $4
				AND EXISTS (SELECT FROM public.event_outbox WHERE id=$3 AND security_change) = $4`,
				account, d.ID, d.EventID, tc.committed, version) {
				t.Fatal("independent SQL witness observed a partial role commit")
			}
		})
	}
}

func TestNoticeOriginIgnoresConfiguredBackupAndUsesUnchangedContactIntegration(t *testing.T) {
	f := newNoticeFixture(t)
	backupOnly := f.user(t, "", "")
	backup, err := f.contactKey.Encrypt(f.ctx, []byte("backup@example.test"))
	if err != nil {
		t.Fatal("synthetic encryption failed")
	}
	if _, err := f.owner.Exec(f.ctx, `UPDATE public.users SET backup_email_encrypted=$1 WHERE id=$2`, backup, backupOnly); err != nil {
		t.Fatal("owned backup fixture update failed")
	}
	tx, err := f.producer.Begin(f.ctx)
	if err != nil {
		t.Fatal("origin transaction unavailable")
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	none, err := f.writer.Record(f.ctx, tx, Change{Subject: backupOnly, Actor: backupOnly, Category: "password",
		Revision: 1, Metadata: map[string]string{"operation": "changed"}})
	if err != nil || none.State != "suppressed" || tx.Commit(f.ctx) != nil {
		t.Fatalf("configured backup was not durably ineligible: %v", err)
	}
	var absent bool
	if err := f.owner.QueryRow(f.ctx, `SELECT channel IS NULL AND payload_encrypted IS NULL AND reason='no_verified_contact'
		FROM public.security_notices WHERE id=$1`, none.ID).Scan(&absent); err != nil || !absent {
		t.Fatal("no-recipient outcome carried delivery work")
	}

	phone := "+999555000002"
	account := f.user(t, "old@example.test", phone)
	producer := pgx.Identifier{f.producer.Config().ConnConfig.User}.Sanitize()
	if _, err := f.owner.Exec(f.ctx, "GRANT UPDATE(email) ON public.users TO "+producer); err != nil {
		t.Fatal("grant synthetic deciding operation")
	}
	if _, err := f.owner.Exec(f.ctx, "GRANT INSERT, DELETE ON public.contact_verification_evidence TO "+producer); err != nil {
		t.Fatal("grant synthetic deciding proof update")
	}
	contactTx, err := f.producer.Begin(f.ctx)
	if err != nil {
		t.Fatal("contact transaction unavailable")
	}
	defer func() { _ = contactTx.Rollback(f.ctx) }()
	before, err := f.writer.CaptureContactChange(f.ctx, contactTx, account, Email)
	if err != nil {
		t.Fatal(err)
	}
	const newAddress = "replacement@example.test"
	if _, err := contactTx.Exec(f.ctx, `UPDATE public.users SET email=$1 WHERE id=$2`, newAddress, account); err != nil {
		t.Fatal("synthetic contact mutation failed")
	}
	proof, err := contactproof.Seal(f.ctx, f.contactKey, account, contactproof.Email, newAddress, contactproof.EmailOTP,
		time.Now().Add(-time.Second), contactproof.OriginMaintenance)
	if err != nil {
		t.Fatal("synthetic proof sealing failed")
	}
	if _, err := contactTx.Exec(f.ctx, `INSERT INTO public.contact_verification_evidence VALUES ($1,'email',$2)`, account, proof); err != nil {
		t.Fatal("synthetic contact evidence update failed")
	}
	d, err := f.writer.Record(f.ctx, contactTx, Change{Subject: account, Actor: account, Category: "contact", Before: before,
		Revision: 1, Metadata: map[string]string{"operation": "replaced", "channel": "email"}})
	if err != nil || d.State != "queued" || contactTx.Commit(f.ctx) != nil {
		t.Fatalf("contact-change notice unavailable: %v", err)
	}
	got := openStored(t, f, d.ID, testWorkerRoute(t, f, SMS), f.smsKey)
	if got.Channel != SMS || got.Recipient != phone {
		t.Fatal("changed contact was used instead of the unchanged verified alternate")
	}
}

func TestNoticeWorkerSuppressesChangedAssociationIntegration(t *testing.T) {
	f := newNoticeFixture(t)
	account := f.user(t, "previous@example.test", "")
	d := recordWorkerChange(t, f, account)
	var before, after []byte
	if err := f.owner.QueryRow(f.ctx, `SELECT payload_encrypted FROM public.security_notices WHERE id=$1`, d.ID).Scan(&before); err != nil {
		t.Fatal("encrypted snapshot missing")
	}
	if _, err := f.owner.Exec(f.ctx, `UPDATE public.users SET email='changed@example.test' WHERE id=$1`, account); err != nil {
		t.Fatal("owned association update failed")
	}
	route := testWorkerRoute(t, f, Email)
	w, err := NewWorker(f.email, route, f.mailKey, workerTestProvider(func(context.Context, Delivery) Outcome {
		t.Error("obsolete destination submitted")
		return SubmissionUnconfirmed
	}))
	if err != nil {
		t.Fatal(err)
	}
	if stats, err := w.Poll(f.ctx); err != nil || stats != (PollStats{Claimed: 1}) {
		t.Fatalf("obsolete work: %+v %v", stats, err)
	}
	assertNoticeState(t, f, d.ID, "suppressed")
	if err := f.owner.QueryRow(f.ctx, `SELECT payload_encrypted FROM public.security_notices WHERE id=$1`, d.ID).Scan(&after); err != nil || !bytes.Equal(before, after) {
		t.Fatal("queued snapshot rewritten")
	}
}
