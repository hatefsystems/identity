//go:build integration

package contactmanager

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/redis/go-redis/v9"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/actionproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactadmission"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactcode"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/blindindex"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/password"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/lifecycle"
	"github.com/hatefsystems/identity/apps/identity-api/internal/migrate"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification/securitynotice"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/smsotp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/testaccount"
)

// Only EVAL keys belonging to this fixture are rewritten. Production scripts,
// quotas, capacity and single-use decisions are unchanged; no Redis flush occurs.
type ownedKeys struct{ prefix string }

func (h ownedKeys) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) { return next(ctx, network, addr) }
}
func (h ownedKeys) rewrite(cmd redis.Cmder) {
	if cmd.Name() != "eval" && cmd.Name() != "evalsha" {
		return
	}
	args := cmd.Args()
	count, ok := args[2].(int)
	if !ok {
		return
	}
	for i := range count {
		key := args[3+i].(string)
		if !strings.HasPrefix(key, "identity:session:v1:") {
			args[3+i] = h.prefix + key
		}
	}
}
func (h ownedKeys) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error { h.rewrite(cmd); return next(ctx, cmd) }
}
func (h ownedKeys) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		for _, cmd := range cmds {
			h.rewrite(cmd)
		}
		return next(ctx, cmds)
	}
}

type delivery struct {
	mu    sync.Mutex
	codes map[string]string
	calls int
	hook  func(context.Context) error
	err   error
}

func (d *delivery) send(ctx context.Context, destination, code string) error {
	d.mu.Lock()
	d.calls++
	d.codes[destination] = code
	hook, err := d.hook, d.err
	d.mu.Unlock()
	if hook != nil {
		if err := hook(ctx); err != nil {
			return err
		}
	}
	return err
}
func (d *delivery) SendCode(ctx context.Context, destination, code string, _ time.Time) error {
	return d.send(ctx, destination, code)
}
func (d *delivery) code(destination string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.codes[destination]
}
func (d *delivery) count() int { d.mu.Lock(); defer d.mu.Unlock(); return d.calls }

type smsDelivery struct{ d *delivery }

func (s smsDelivery) SendCode(ctx context.Context, phone, code string) error {
	return s.d.send(ctx, phone, code)
}

type managerFixture struct {
	ctx       context.Context
	pool      *pgxpool.Pool
	redis     *redis.Client
	service   *Service
	store     *contactcode.SQLStore
	admission *contactadmission.Store
	sessions  *session.RedisStore
	manager   *session.Manager
	delivery  *delivery
	user      db.User
	sess      session.Session
}

func realManager(t *testing.T, emailPresent bool) managerFixture {
	t.Helper()
	dsn, redisURL := strings.TrimSpace(os.Getenv("DATABASE_URL")), strings.TrimSpace(os.Getenv("REDIS_URL"))
	if dsn == "" || redisURL == "" {
		if os.Getenv("REQUIRE_PORTAL_INTEGRATION") == "1" || os.Getenv("REQUIRE_CONTACTMANAGER_INTEGRATION") == "1" {
			t.Fatal("run-owned PostgreSQL and Redis required by mandatory contactmanager integration")
		}
		t.Skip("run-owned PostgreSQL and Redis not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal("invalid fixture PostgreSQL configuration")
	}
	t.Cleanup(admin.Close)
	if err := admin.Ping(ctx); err != nil {
		t.Fatal("configured fixture PostgreSQL unavailable")
	}
	name := "contactmanager_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()+" TEMPLATE template0"); err != nil {
		t.Fatal("create run-owned contactmanager database failed")
	}
	t.Logf("run-owned contactmanager database: %s", name)
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Minute)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
			t.Error("run-owned contactmanager database teardown failed")
		}
	})
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid fixture PostgreSQL configuration")
	}
	cfg.ConnConfig.Database = name
	cfg.ConnConfig.RuntimeParams["search_path"] = "public"
	cfg.MaxConns = 12
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	sqlDB := stdlib.OpenDB(*cfg.ConnConfig)
	err = migrate.Up(ctx, sqlDB)
	_ = sqlDB.Close()
	if err != nil {
		t.Fatal("run-owned contactmanager migration failed", err)
	}
	opts, err := redis.ParseURL(redisURL)
	if err != nil {
		t.Fatal("invalid fixture Redis configuration")
	}
	opts.MaxRetries = -1
	client := redis.NewClient(opts)
	t.Cleanup(func() { _ = client.Close() })
	if err := client.Ping(ctx).Err(); err != nil {
		t.Fatal("configured fixture Redis unavailable")
	}
	prefix := "contactmanager_test:" + uuid.NewString() + ":"
	client.AddHook(ownedKeys{prefix})
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		var cursor uint64
		for {
			keys, next, err := client.Scan(cleanup, cursor, prefix+"*", 100).Result()
			if err != nil {
				t.Error("run-owned Redis scan failed")
				return
			}
			if len(keys) > 0 {
				if err := client.Del(cleanup, keys...).Err(); err != nil {
					t.Error("run-owned Redis cleanup failed")
					return
				}
			}
			cursor = next
			if cursor == 0 {
				break
			}
		}
		keys, _, err := client.Scan(cleanup, 0, prefix+"*", 100).Result()
		if err != nil || len(keys) != 0 {
			t.Error("run-owned Redis teardown incomplete")
		}
	})
	cipher := testCipher(t)
	indexer, err := blindindex.New(bytes.Repeat([]byte{8}, 32), 0)
	if err != nil {
		t.Fatal(err)
	}
	q := db.New(pool)
	var email *string
	if emailPresent {
		email = new(uuid.NewString() + "@contactmanager.invalid")
	}
	u, err := q.CreateUser(ctx, db.CreateUserParams{Email: email, Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	policy := testaccount.Policy(ctx, t, pool, cipher)
	testaccount.AssignUsername(ctx, t, pool, policy, u)
	testaccount.CreatePasskey(ctx, t, q, u.ID)
	if email != nil {
		proof, err := contactproof.Seal(ctx, cipher, u.ID, "email", *email, contactproof.EmailLink, time.Now().Add(-time.Minute), contactproof.OriginRegistration)
		if err != nil {
			t.Fatal(err)
		}
		if err := q.PutContactVerificationEvidence(ctx, db.PutContactVerificationEvidenceParams{UserID: u.ID, Channel: "email", EvidenceEncrypted: proof}); err != nil {
			t.Fatal(err)
		}
	}
	stores, err := session.NewRedisStore(client)
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookieCodec(session.CookieConfig{Name: session.DefaultCookieName, Secure: true, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewManager(stores, cookie, session.ManagerConfig{AbsoluteTTL: time.Hour, IdleTTL: time.Hour, AccountState: session.NewDBAccountState(pool)})
	if err != nil {
		t.Fatal(err)
	}
	d := &delivery{codes: map[string]string{}}
	limiter, err := ratelimit.NewRedisLimiter(client)
	if err != nil {
		t.Fatal(err)
	}
	otps, err := smsotp.NewRedisOTPStore(client)
	if err != nil {
		t.Fatal(err)
	}
	users, err := smsotp.NewUserStore(pool, cipher)
	if err != nil {
		t.Fatal(err)
	}
	sms, err := smsotp.New(smsotp.Config{HashPepper: bytes.Repeat([]byte{9}, 32), GlobalPerDay: 10000}, users, cipher, indexer, limiter, otps, smsDelivery{d})
	if err != nil {
		t.Fatal(err)
	}
	admission, err := contactadmission.New(session.PrimaryDB{Pool: pool}, bytes.Repeat([]byte{14}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := contactcode.NewSQLStore(admission)
	if err != nil {
		t.Fatal(err)
	}
	codes, err := contactcode.New(contactcode.Config{HashKey: bytes.Repeat([]byte{10}, 32), ContactOwnershipEmail: d}, store, sms)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO public.security_notice_policies(revision,admit_new) VALUES(1,true)"); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Deps{DB: pool, Queries: q, Sessions: sessions, Cipher: cipher, Indexer: indexer, Codes: codes, Policy: policy,
		Notices: &securitynotice.Writer{PolicyRevision: 1, ContactKey: cipher}})
	if err != nil {
		t.Fatal(err)
	}
	f := managerFixture{ctx: ctx, pool: pool, redis: client, service: svc, store: store, admission: admission, sessions: stores, manager: sessions, delivery: d, user: u}
	f.sess = f.freshSession(t)
	return f
}
func (f managerFixture) freshSession(t *testing.T) session.Session {
	t.Helper()
	u := f.load(t)
	now := time.Now().UTC()
	sess := session.Session{UserID: u.ID.String(), ID: uuid.NewString(), DPoPJKT: capability(1), AuthVersion: u.AuthVersion, AuthVersionSet: true, Kind: session.KindAuthenticated, CreatedAt: now, LastSeenAt: now, IdleExpiry: now.Add(time.Hour), AbsoluteExpiry: now.Add(time.Hour)}
	_, hash, err := session.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.sessions.Create(f.ctx, hash, sess); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := f.sessions.DeleteAllForUser(cleanup, sess.UserID); err != nil {
			t.Error("run-owned session cleanup failed")
		}
		user := fmt.Sprintf("%d:%s", len(sess.UserID), sess.UserID)
		if err := f.redis.Del(cleanup, "identity:session:v1:token:"+hash, "identity:session:v1:user:"+user, "identity:session:v1:id:"+user+":"+sess.ID).Err(); err != nil {
			t.Error("run-owned session marker cleanup failed")
		}
	})
	return sess
}
func (f managerFixture) load(t *testing.T) db.User {
	t.Helper()
	u, err := db.New(f.pool).GetUserByID(f.ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
func (f managerFixture) grant(sess session.Session) Authorization {
	return Authorization{Grant: &StrongAuthorization{UserID: sess.UserID, SessionID: sess.ID, DPoPJKT: sess.DPoPJKT, AuthVersion: sess.AuthVersion, Method: "webauthn_uv", ExpiresAt: time.Now().UTC().Add(2 * time.Minute)}}
}
func randomPhone() string {
	raw := uuid.New()
	return fmt.Sprintf("+989%09d", binary.BigEndian.Uint32(raw[:4])%1000000000)
}
func (f managerFixture) start(t *testing.T, target, destination string) StartResult {
	t.Helper()
	result, err := f.service.Start(f.ctx, f.sess, target, destination, f.grant(f.sess), "203.0.113.8")
	if err != nil || !validHandle(result.VerificationID) {
		t.Fatal("real manager start failed", err)
	}
	return result
}
func (f managerFixture) intentCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM event_outbox WHERE lifecycle_user_id=$1", f.user.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestContactManagerRealOwnershipSnapshotAndOneWinnerIntegration(t *testing.T) {
	for _, target := range []string{"email", "phone"} {
		t.Run(target, func(t *testing.T) {
			f := realManager(t, true)
			destination := uuid.NewString() + "@new-contact.invalid"
			if target == "phone" {
				destination = randomPhone()
			}
			before := f.load(t)
			started := f.start(t, target, destination)
			if after := f.load(t); !reflect.DeepEqual(before, after) || f.intentCount(t) != 0 {
				t.Fatal("pending start mutated contact/security/lifecycle")
			}
			for _, foreign := range []session.Session{func() session.Session { v := f.sess; v.ID = "foreign"; return v }(), func() session.Session { v := f.sess; v.DPoPJKT = capability(8); return v }(), func() session.Session { v := f.sess; v.UserID = uuid.NewString(); return v }()} {
				if _, err := f.service.Finish(f.ctx, foreign, target, started.VerificationID, f.delivery.code(destination)); err == nil {
					t.Fatal("foreign ownership binding admitted")
				}
			}
			digest := sha256.Sum256([]byte("contact\x00" + started.VerificationID))
			var attempts int
			var payload []byte
			if err := f.pool.QueryRow(f.ctx, `SELECT attempts,binding FROM session_auth.contact_code WHERE domain='contact' AND digest=$1`, digest[:]).Scan(&attempts, &payload); err != nil || attempts != 0 {
				t.Fatal("foreign request burned legitimate attempts")
			}
			if bytes.Contains(payload, []byte(destination)) || bytes.Contains(payload, []byte(f.delivery.code(destination))) {
				t.Fatal("ownership record leaked pending destination/code")
			}
			begin, results := make(chan struct{}), make(chan error, 2)
			for range 2 {
				go func() {
					<-begin
					_, err := f.service.Finish(f.ctx, f.sess, target, started.VerificationID, f.delivery.code(destination))
					results <- err
				}()
			}
			close(begin)
			wins := 0
			for range 2 {
				err := <-results
				if err == nil {
					wins++
				} else if !errors.Is(err, ErrExpired) && !errors.Is(err, ErrUnauthorized) {
					t.Fatal("unexpected concurrent finish result", err)
				}
			}
			if wins != 1 {
				t.Fatal("ownership completion did not have exactly one winner")
			}
			after := f.load(t)
			if after.AuthVersion != before.AuthVersion+1 || after.AuthEpoch <= before.AuthEpoch {
				t.Fatal("security version/epoch did not advance exactly once")
			}
			proof, err := contactproof.Read(f.ctx, db.New(f.pool), f.service.deps.Cipher, f.user.ID, target)
			if err != nil || proof == nil || proof.Destination != destination || proof.VerifiedAt.Before(started.ExpiresAt.Add(-3*time.Minute)) || proof.VerifiedAt.After(time.Now()) {
				t.Fatal("exact truthful ownership evidence missing")
			}
			wantMethod := contactproof.EmailOTP
			if target == "phone" {
				wantMethod = contactproof.SMSOTP
				plain, err := f.service.deps.Cipher.Decrypt(f.ctx, after.PhoneEncrypted)
				if err != nil || string(plain) != destination || after.PhoneBlindIndex == nil || *after.PhoneBlindIndex != f.service.deps.Indexer.Compute(destination) {
					t.Fatal("canonical encrypted phone and index differ")
				}
				clear(plain)
			}
			if proof.Method != wantMethod {
				t.Fatal("ownership method relabelled")
			}
			wantRevision, wantEvents := before.LifecycleRevision, 0
			if target == "email" {
				wantRevision++
				wantEvents++
			}
			if after.LifecycleRevision != wantRevision || f.intentCount(t) != wantEvents {
				t.Fatal("contact changed unrelated lifecycle metadata")
			}
			if _, err := f.service.Read(f.ctx, f.sess); !errors.Is(err, ErrUnauthorized) {
				t.Fatal("old session survived contact version change")
			}
			current, err := f.service.Read(f.ctx, f.freshSession(t))
			if err != nil {
				t.Fatal(err)
			}
			value := current.Email
			if target == "phone" {
				value = current.Phone
			}
			if value == nil || value.Value != destination || !value.Verified || value.VerifiedAt == nil || !value.VerifiedAt.Equal(proof.VerifiedAt) {
				t.Fatal("current snapshot lost exact proof")
			}
			if target == "email" {
				var payload string
				if err := f.pool.QueryRow(f.ctx, "SELECT payload FROM event_outbox WHERE lifecycle_user_id=$1", f.user.ID).Scan(&payload); err != nil {
					t.Fatal(err)
				}
				event, err := lifecycle.UnmarshalEvent([]byte(payload))
				if err != nil || event.SchemaVersion != 1 || len(event.ChangedFields) != 1 || event.ChangedFields[0] != "email" || strings.Contains(payload, destination) || strings.Contains(payload, *before.Email) {
					t.Fatal("email intent includes PII or changed contract")
				}
			}
		})
	}
}

// Faults execute the real write first, then deny its acknowledgement. Rollback is
// PostgreSQL's actual transaction rollback, not a fake restoration implementation.
type faultDB struct {
	pool         *pgxpool.Pool
	statement    string
	commitLost   bool
	beforeCommit func(context.Context, uint32) error
}

func (d faultDB) BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	tx, err := d.pool.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &faultTx{Tx: tx, statement: d.statement, commitLost: d.commitLost, beforeCommit: d.beforeCommit}, nil
}

type faultTx struct {
	pgx.Tx
	statement    string
	commitLost   bool
	beforeCommit func(context.Context, uint32) error
}

func (tx faultTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tag, err := tx.Tx.Exec(ctx, sql, args...)
	if err == nil && tx.statement != "" && strings.Contains(sql, tx.statement) {
		return tag, errors.New("private destination in lost write acknowledgement")
	}
	return tag, err
}
func (tx faultTx) Commit(ctx context.Context) error {
	if tx.beforeCommit != nil {
		if err := tx.beforeCommit(ctx, tx.Conn().PgConn().PID()); err != nil {
			return err
		}
	}
	if err := tx.Tx.Commit(ctx); err != nil {
		return err
	}
	if tx.commitLost {
		return errors.New("private commit acknowledgement lost after actual commit")
	}
	return nil
}

func TestContactManagerRealRollbackAfterEveryWriteAndSpentOwnershipIntegration(t *testing.T) {
	for _, statement := range []string{"SetUserEmailIfAuthorized", "PutContactVerificationEvidence", "RevokeUserCredentials", "InsertLifecycleEvent", "ConsumeContactChangeAttempt", "EnqueueSecurityChange"} {
		t.Run(statement, func(t *testing.T) {
			f := realManager(t, true)
			destination := uuid.NewString() + "@rollback.invalid"
			before := f.load(t)
			started := f.start(t, "email", destination)
			proofBefore, err := contactproof.Read(f.ctx, db.New(f.pool), f.service.deps.Cipher, f.user.ID, "email")
			if err != nil {
				t.Fatal(err)
			}
			f.service.deps.DB = faultDB{pool: f.pool, statement: statement}
			if changed, err := f.service.Finish(f.ctx, f.sess, "email", started.VerificationID, f.delivery.code(destination)); changed || !errors.Is(err, ErrUnavailable) {
				t.Fatal("failed SQL write claimed success", err)
			}
			if after := f.load(t); !reflect.DeepEqual(before, after) || f.intentCount(t) != 0 {
				t.Fatal("failed write did not restore user timestamps/versions/lifecycle")
			}
			var intents int
			if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM event_outbox WHERE security_change AND payload::jsonb->>'subject_id'=$1", f.user.ID.String()).Scan(&intents); err != nil || intents != 0 {
				t.Fatal("failed mutation retained audit intent", err)
			}
			if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM security_notices WHERE account_id=$1", f.user.ID).Scan(&intents); err != nil || intents != 0 {
				t.Fatal("failed mutation retained contact notice", err)
			}
			proofAfter, err := contactproof.Read(f.ctx, db.New(f.pool), f.service.deps.Cipher, f.user.ID, "email")
			if err != nil || !reflect.DeepEqual(proofBefore, proofAfter) {
				t.Fatal("rollback lost old exact evidence")
			}
			if _, err := db.New(f.pool).GetContactChangeAttempt(f.ctx, attemptParams(f.sess, "email", started.VerificationID)); err != nil {
				t.Fatal("rollback lost pending SQL authority")
			}
			if _, err := f.store.Get(f.ctx, started.VerificationID); !errors.Is(err, contactcode.ErrNoActiveCode) {
				t.Fatal("rollback refunded claimed ownership")
			}
			digest := sha256.Sum256([]byte("contact\x00" + started.VerificationID))
			var state string
			if err := f.pool.QueryRow(f.ctx, `SELECT state FROM session_auth.contact_code WHERE domain='contact' AND digest=$1`, digest[:]).Scan(&state); err != nil || state != "claimed" {
				t.Fatal("failed contact transaction committed the final spend", err)
			}
		})
	}
}

func TestContactManagerActualCommittedLostAcknowledgementIntegration(t *testing.T) {
	for _, phase := range []string{"start", "finish", "remove", "noop"} {
		t.Run(phase, func(t *testing.T) {
			f := realManager(t, true)
			destination := uuid.NewString() + "@lost-ack.invalid"
			before := f.load(t)
			if phase == "remove" {
				testaccount.MatureEmail(f.ctx, t, f.pool, f.service.deps.Cipher, f.user)
				destination = randomPhone()
				started := f.start(t, "phone", destination)
				if _, err := f.service.Finish(f.ctx, f.sess, "phone", started.VerificationID, f.delivery.code(destination)); err != nil {
					t.Fatal(err)
				}
				f.sess = f.freshSession(t)
				before = f.load(t)
			}
			var started StartResult
			if phase == "finish" {
				started = f.start(t, "email", destination)
			}
			f.service.deps.DB = faultDB{pool: f.pool, commitLost: true}
			if phase == "start" {
				result, err := f.service.Start(f.ctx, f.sess, "email", destination, f.grant(f.sess), "203.0.113.8")
				if result != (StartResult{}) || !errors.Is(err, ErrOutcomeUnknown) || f.delivery.count() != 0 {
					t.Fatal("unknown committed start leaked handle/submitted code")
				}
				var n int
				if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM contact_change_attempts WHERE user_id=$1", f.user.ID).Scan(&n); err != nil || n != 1 {
					t.Fatal("commit-lost wrapper did not actually persist pending")
				}
				if !reflect.DeepEqual(before, f.load(t)) {
					t.Fatal("start changed contact")
				}
				return
			}
			var changed bool
			var err error
			if phase == "finish" {
				changed, err = f.service.Finish(f.ctx, f.sess, "email", started.VerificationID, f.delivery.code(destination))
			} else {
				changed, err = f.service.Remove(f.ctx, f.sess, "phone", f.grant(f.sess))
			}
			if changed || !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatal("unknown commit claimed successful outcome")
			}
			after := f.load(t)
			if phase == "noop" {
				if !reflect.DeepEqual(before, after) || f.intentCount(t) != 0 {
					t.Fatal("actual no-op commit changed state")
				}
				return
			}
			if after.AuthVersion != before.AuthVersion+1 {
				t.Fatal("commit-lost wrapper did not actually persist exactly one security change")
			}
			if phase == "finish" {
				if after.Email == nil || *after.Email != destination || after.LifecycleRevision != before.LifecycleRevision+1 || f.intentCount(t) != 1 {
					t.Fatal("actual commit did not atomically persist email and lifecycle")
				}
				if _, err := db.New(f.pool).GetContactChangeAttempt(f.ctx, attemptParams(f.sess, "email", started.VerificationID)); !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal("actual finish commit retained pending")
				}
			} else if len(after.PhoneEncrypted) != 0 || after.LifecycleRevision != before.LifecycleRevision {
				t.Fatal("actual remove changed wrong state")
			}
		})
	}
}

type admissionStore struct {
	*contactcode.SQLStore
	afterReserve func(context.Context) error
	afterConsume func()
}

func (s *admissionStore) Reserve(ctx context.Context, rec contactcode.Record, budgets []contactcode.Budget, key string, capacity int) error {
	if err := s.SQLStore.Reserve(ctx, rec, budgets, key, capacity); err != nil {
		return err
	}
	if s.afterReserve != nil {
		return s.afterReserve(ctx)
	}
	return nil
}
func (s *admissionStore) Claim(ctx context.Context, rec contactcode.Record, hash, key string) (contactcode.VerifiedContact, error) {
	claim, err := s.SQLStore.Claim(ctx, rec, hash, key)
	if err == nil && s.afterConsume != nil {
		s.afterConsume()
	}
	return claim, err
}
func (f managerFixture) codesWithStore(t *testing.T, store contactcode.Store) *contactcode.Service {
	t.Helper()
	codes, err := contactcode.New(contactcode.Config{HashKey: bytes.Repeat([]byte{10}, 32), ContactOwnershipEmail: f.delivery}, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	return codes
}

func TestContactManagerPostQuotaRevocationAndReplacementSubmitNothingIntegration(t *testing.T) {
	for _, mode := range []string{"revoke", "replace"} {
		t.Run(mode, func(t *testing.T) {
			f := realManager(t, true)
			original := uuid.NewString() + "@not-submitted.invalid"
			replacement := uuid.NewString() + "@replacement.invalid"
			store := &admissionStore{SQLStore: f.store}
			f.service.deps.Codes = f.codesWithStore(t, store)
			store.afterReserve = func(ctx context.Context) error {
				store.afterReserve = nil
				if mode == "replace" {
					result, err := f.service.Start(ctx, f.sess, "email", replacement, f.grant(f.sess), "203.0.113.8")
					if err != nil || !validHandle(result.VerificationID) {
						return ErrUnavailable
					}
					return nil
				}
				tx, err := f.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
				if err != nil {
					return err
				}
				defer rollback(ctx, tx)
				if err := pglock.LockAccount(ctx, tx, f.user.ID); err != nil {
					return err
				}
				if _, err := db.New(tx).GetUserByIDForUpdate(ctx, f.user.ID); err != nil {
					return err
				}
				if err := db.New(tx).RevokeUserCredentials(ctx, f.user.ID); err != nil {
					return err
				}
				return tx.Commit(ctx)
			}
			result, err := f.service.Start(f.ctx, f.sess, "email", original, f.grant(f.sess), "203.0.113.8")
			if result != (StartResult{}) || err == nil || f.delivery.code(original) != "" {
				t.Fatal("failed final pending/live check submitted original code or exposed handle")
			}
			want := 0
			if mode == "replace" {
				want = 1
				if f.delivery.code(replacement) == "" {
					t.Fatal("fresh authorized replacement did not send")
				}
			}
			if f.delivery.count() != want {
				t.Fatal("unexpected provider submissions after quota barrier")
			}
		})
	}
}

func TestContactManagerNoProviderLockAndExpiredLockWaitIntegration(t *testing.T) {
	f := realManager(t, true)
	destination := uuid.NewString() + "@lock.invalid"
	f.delivery.hook = func(ctx context.Context) error {
		ctx, stop := context.WithTimeout(ctx, time.Second)
		defer stop()
		tx, err := f.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			return err
		}
		defer rollback(ctx, tx)
		if err := pglock.LockAccount(ctx, tx, f.user.ID); err != nil {
			return err
		}
		_, err = db.New(tx).GetUserByIDForUpdate(ctx, f.user.ID)
		return err
	}
	auth := f.grant(f.sess)
	auth.Grant.ExpiresAt = time.Now().Add(600 * time.Millisecond)
	started, err := f.service.Start(f.ctx, f.sess, "email", destination, auth, "203.0.113.8")
	if err != nil {
		t.Fatal("provider I/O retained an account lock", err)
	}
	held, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(f.ctx, held)
	if err := pglock.LockAccount(f.ctx, held, f.user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.New(held).GetUserByIDForUpdate(f.ctx, f.user.ID); err != nil {
		t.Fatal(err)
	}
	consumed := make(chan struct{})
	store := &admissionStore{SQLStore: f.store, afterConsume: func() { close(consumed) }}
	f.service.deps.Codes = f.codesWithStore(t, store)
	before := f.load(t)
	result := make(chan error, 1)
	go func() {
		_, err := f.service.Finish(f.ctx, f.sess, "email", started.VerificationID, f.delivery.code(destination))
		result <- err
	}()
	select {
	case <-consumed:
	case <-time.After(5 * time.Second):
		t.Fatal("ownership consume was nested behind SQL lock")
	}
	<-time.After(time.Until(started.ExpiresAt) + 20*time.Millisecond)
	if err := held.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, ErrExpired) {
		t.Fatal("expiry crossed during lock wait was accepted", err)
	}
	if !reflect.DeepEqual(before, f.load(t)) || f.intentCount(t) != 0 {
		t.Fatal("expired lock wait changed contact/security/lifecycle")
	}
	if _, err := f.store.Get(f.ctx, started.VerificationID); !errors.Is(err, contactcode.ErrNoActiveCode) {
		t.Fatal("expired finalization refunded ownership")
	}
}

func TestContactManagerAbsentContactsGatesRepairAndReaderShutdownIntegration(t *testing.T) {
	f := realManager(t, false)
	before := f.load(t)
	for _, target := range []string{"email", "phone"} {
		changed, err := f.service.Remove(f.ctx, f.sess, target, f.grant(f.sess))
		if err != nil || changed {
			t.Fatal("authorized absent contact removal was not a no-op", err)
		}
	}
	if !reflect.DeepEqual(before, f.load(t)) || f.intentCount(t) != 0 {
		t.Fatal("absent no-op changed metadata")
	}
	phone := randomPhone()
	started := f.start(t, "phone", phone)
	if _, err := f.service.Finish(f.ctx, f.sess, "phone", started.VerificationID, f.delivery.code(phone)); err != nil {
		t.Fatal(err)
	}
	f.sess = f.freshSession(t)
	if _, err := f.service.Remove(f.ctx, f.sess, "phone", f.grant(f.sess)); !errors.Is(err, accountpolicy.ErrLastVerifiedContact) {
		t.Fatal("last evidenced primary contact removed")
	}
	email := uuid.NewString() + "@added.invalid"
	started = f.start(t, "email", email)
	// Reader shutdown does not change captured code policy or require a provider.
	f.service.deps.Codes = f.codesWithStore(t, f.store)
	reader, err := contactcode.New(contactcode.Config{HashKey: bytes.Repeat([]byte{10}, 32)}, f.store, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.service.deps.Codes = reader
	if _, err := f.service.Finish(f.ctx, f.sess, "email", started.VerificationID, f.delivery.code(email)); err != nil {
		t.Fatal("disabled provider prevented bounded ownership finish", err)
	}
	f.sess = f.freshSession(t)
	if _, err := f.service.Remove(f.ctx, f.sess, "email", f.grant(f.sess)); !errors.Is(err, ErrEmailRemovalUnavailable) {
		t.Fatal("present email removal gate bypassed by verified phone")
	}
	if n, err := f.service.CleanupExpired(f.ctx, 1000); err != nil || n != 0 {
		t.Fatal("cleanup deleted nonexpired state")
	}
	proof, err := contactproof.Read(f.ctx, db.New(f.pool), f.service.deps.Cipher, f.user.ID, "email")
	if err != nil || proof == nil || proof.Method != contactproof.EmailOTP {
		t.Fatal("durable email OTP reader lost method after sending disabled")
	}
	changed, err := f.service.Remove(f.ctx, f.sess, "phone", f.grant(f.sess))
	if changed || !errors.Is(err, accountpolicy.ErrLastRecoveryContact) {
		t.Fatal("cooling survivor admitted", err)
	}
	testaccount.MatureEmail(f.ctx, t, f.pool, f.service.deps.Cipher, f.load(t))
	changed, err = f.service.Remove(f.ctx, f.sess, "phone", f.grant(f.sess))
	if err != nil || !changed {
		t.Fatal("provider-free evidenced phone removal failed", err)
	}
}

func TestContactManagerPendingConstraintsPrivilegesAndBoundedCleanupIntegration(t *testing.T) {
	f := realManager(t, true)
	role := "contactmanager_role_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := pgx.Identifier{role}.Sanitize()
	if _, err := f.pool.Exec(f.ctx, "CREATE ROLE "+quoted+" NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Minute)
		defer stop()
		if _, err := f.pool.Exec(cleanup, "DROP OWNED BY "+quoted); err != nil {
			t.Error("run-owned restricted grants teardown failed")
		}
		if _, err := f.pool.Exec(cleanup, "DROP ROLE "+quoted); err != nil {
			t.Error("run-owned restricted role teardown failed")
		}
	})
	if _, err := f.pool.Exec(f.ctx, "GRANT USAGE ON SCHEMA public TO "+quoted+"; GRANT SELECT,INSERT,DELETE ON contact_management_action_proofs,contact_change_attempts TO "+quoted); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"contact_management_action_proofs", "contact_change_attempts"} {
		for _, privilege := range []string{"SELECT", "INSERT", "DELETE", "UPDATE", "TRUNCATE", "REFERENCES", "TRIGGER"} {
			var got bool
			if err := f.pool.QueryRow(f.ctx, "SELECT has_table_privilege($1,$2,$3)", role, table, privilege).Scan(&got); err != nil {
				t.Fatal(err)
			}
			want := privilege == "SELECT" || privilege == "INSERT" || privilege == "DELETE"
			if got != want {
				t.Fatal("restricted authority privilege inventory differs", table, privilege)
			}
		}
	}
	destination := uuid.NewString() + "@constraints.invalid"
	started := f.start(t, "email", destination)
	params := attemptParams(f.sess, "email", started.VerificationID)
	row, err := db.New(f.pool).GetContactChangeAttempt(f.ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	for name, sql := range map[string]string{"invalid method": "UPDATE contact_change_attempts SET authorization_method='password' WHERE user_id=$1", "missing proof evidence": "UPDATE contact_change_attempts SET authorization_method='password_contact' WHERE user_id=$1", "strong with evidence": "UPDATE contact_change_attempts SET channel='email',contact_mac=decode(repeat('01',32),'hex') WHERE user_id=$1", "unbounded expiry": "UPDATE contact_change_attempts SET expires_at=created_at+interval '4 minutes' WHERE user_id=$1", "infinite expiry": "UPDATE contact_change_attempts SET authorization_expires_at='infinity' WHERE user_id=$1"} {
		t.Run(name, func(t *testing.T) {
			if _, err := f.pool.Exec(f.ctx, sql, f.user.ID); err == nil {
				t.Fatal("incomplete or unbounded pending record accepted")
			}
		})
	}
	duplicate := bytes.Repeat([]byte{12}, 32)
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO contact_change_attempts SELECT $1,user_id,session_id,dpop_jkt,auth_version,target,authorization_method,authorization_expires_at,channel,contact_mac,original_state_digest,destination_encrypted,created_at,expires_at FROM contact_change_attempts WHERE digest=$2", duplicate, row.Digest); err == nil {
		t.Fatal("two current attempts per account/target admitted")
	}
	// SQL expiry must be reclaimed explicitly.
	if _, err := f.pool.Exec(f.ctx, "UPDATE contact_change_attempts SET created_at=clock_timestamp()-interval '2 minutes',expires_at=clock_timestamp()-interval '1 minute',authorization_expires_at=clock_timestamp()-interval '30 seconds' WHERE digest=$1", row.Digest); err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(f.ctx, tx)
	if _, err := tx.Exec(f.ctx, "SET LOCAL ROLE "+quoted); err != nil {
		t.Fatal(err)
	}
	n, err := db.New(tx).CleanupExpiredContactChangeAttempts(f.ctx, 1)
	if err != nil || n != 1 {
		t.Fatal("restricted bounded cleanup needs generic UPDATE privilege", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := f.service.CleanupExpired(f.ctx, 1); err != nil || n != 0 {
		t.Fatal("cleanup was not finite/idempotent")
	}
	if _, err := f.service.CleanupExpired(f.ctx, 1001); !errors.Is(err, ErrInvalid) {
		t.Fatal("unbounded cleanup accepted")
	}
	digest := sha256.Sum256([]byte("fixture-proof"))
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO contact_management_action_proofs(digest,user_id,session_id,dpop_jkt,auth_version,action,target,channel,contact_mac,expires_at) VALUES($1,$2,$3,$4,$5,'contact_change','backup','email',$6,clock_timestamp()+interval '1 minute')", digest[:], f.user.ID, f.sess.ID, f.sess.DPoPJKT, f.sess.AuthVersion, bytes.Repeat([]byte{1}, 32)); err == nil {
		t.Fatal("generic proof target admitted")
	}
}

func TestContactManagerDecidingEnvelopeRejectsSQLReinsertionIntegration(t *testing.T) {
	for _, field := range []string{"expires_at", "authorization_expires_at", "original_state_digest"} {
		t.Run(field, func(t *testing.T) {
			f := realManager(t, true)
			destination := uuid.NewString() + "@substitution.invalid"
			before := f.load(t)
			started := f.start(t, "email", destination)
			store := &admissionStore{SQLStore: f.store}
			store.afterConsume = func() {
				tx, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
				if err != nil {
					t.Error(err)
					return
				}
				defer rollback(f.ctx, tx)
				q := db.New(tx)
				row, err := q.GetContactChangeAttempt(f.ctx, attemptParams(f.sess, "email", started.VerificationID))
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := q.DeleteCurrentContactChangeAttempt(f.ctx, db.DeleteCurrentContactChangeAttemptParams{UserID: row.UserID, Target: row.Target}); err != nil {
					t.Error(err)
					return
				}
				switch field {
				case "expires_at":
					row.ExpiresAt.Time = row.ExpiresAt.Time.Add(time.Second)
					row.AuthorizationExpiresAt.Time = row.AuthorizationExpiresAt.Time.Add(time.Second)
				case "authorization_expires_at":
					row.AuthorizationExpiresAt.Time = row.AuthorizationExpiresAt.Time.Add(time.Second)
				case "original_state_digest":
					row.OriginalStateDigest = bytes.Repeat([]byte{77}, 32)
				}
				n, err := q.CreateContactChangeAttempt(f.ctx, db.CreateContactChangeAttemptParams{Digest: row.Digest, UserID: row.UserID, SessionID: row.SessionID, DpopJkt: row.DpopJkt, AuthVersion: row.AuthVersion, Target: row.Target, AuthorizationMethod: row.AuthorizationMethod, AuthorizationExpiresAt: row.AuthorizationExpiresAt, Channel: row.Channel, ContactMac: row.ContactMac, OriginalStateDigest: row.OriginalStateDigest, DestinationEncrypted: row.DestinationEncrypted, ExpiresAt: row.ExpiresAt})
				if err != nil || n != 1 {
					t.Error("permitted DELETE/INSERT substitution fixture failed", err)
					return
				}
				if err := tx.Commit(f.ctx); err != nil {
					t.Error(err)
				}
			}
			f.service.deps.Codes = f.codesWithStore(t, store)
			if changed, err := f.service.Finish(f.ctx, f.sess, "email", started.VerificationID, f.delivery.code(destination)); changed || !errors.Is(err, ErrUnauthorized) {
				t.Fatal("deciding transaction trusted substituted frozen columns", err)
			}
			if !reflect.DeepEqual(before, f.load(t)) || f.intentCount(t) != 0 {
				t.Fatal("substituted authority changed contacts/security/lifecycle")
			}
			if _, err := f.store.Get(f.ctx, started.VerificationID); !errors.Is(err, contactcode.ErrNoActiveCode) {
				t.Fatal("substitution rejection refunded claimed ownership")
			}
		})
	}
}

type delayedCipher struct {
	contactproof.Cipher
	beforeDecrypt func()
}

func (c delayedCipher) Decrypt(ctx context.Context, blob []byte) ([]byte, error) {
	if c.beforeDecrypt != nil {
		c.beforeDecrypt()
	}
	return c.Cipher.Decrypt(ctx, blob)
}

func TestContactManagerRemoveCannotOutliveSessionDuringEvidenceWorkIntegration(t *testing.T) {
	f := realManager(t, true)
	testaccount.MatureEmail(f.ctx, t, f.pool, f.service.deps.Cipher, f.user)
	phone := randomPhone()
	started := f.start(t, "phone", phone)
	if _, err := f.service.Finish(f.ctx, f.sess, "phone", started.VerificationID, f.delivery.code(phone)); err != nil {
		t.Fatal(err)
	}
	sess := f.freshSession(t)
	sess.ID = uuid.NewString()
	sess.CreatedAt = time.Now().UTC()
	sess.LastSeenAt = sess.CreatedAt
	sess.IdleExpiry = sess.CreatedAt.Add(250 * time.Millisecond)
	_, hash, err := session.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.sessions.Create(f.ctx, hash, sess); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = f.sessions.DeleteAllForUser(cleanup, sess.UserID)
		user := fmt.Sprintf("%d:%s", len(sess.UserID), sess.UserID)
		if err := f.redis.Del(cleanup, "identity:session:v1:token:"+hash, "identity:session:v1:user:"+user, "identity:session:v1:id:"+user+":"+sess.ID).Err(); err != nil {
			t.Error("expired session marker teardown failed")
		}
	})
	before := f.load(t)
	baseCipher := f.service.deps.Cipher
	once := sync.Once{}
	f.service.deps.Cipher = delayedCipher{Cipher: baseCipher, beforeDecrypt: func() { once.Do(func() { <-time.After(time.Until(sess.IdleExpiry) + 20*time.Millisecond) }) }}
	changed, err := f.service.Remove(f.ctx, sess, "phone", f.grant(sess))
	if changed || !errors.Is(err, ErrUnauthorized) && !errors.Is(err, ErrExpired) {
		t.Fatal("contact removal outlived earning session", err)
	}
	if !reflect.DeepEqual(before, f.load(t)) || f.intentCount(t) != 0 {
		t.Fatal("expired session removal changed contact/security/lifecycle")
	}
}

func TestContactManagerStrongRepairAndReverificationAreSecurityChangesIntegration(t *testing.T) {
	f := realManager(t, true)
	original := *f.user.Email
	// Deliberate corruption must never authorize a repair. Exercise a
	// genuinely absent proof here and corruption in the restricted HTTP suite.
	if _, err := f.pool.Exec(f.ctx, "DELETE FROM contact_verification_evidence WHERE user_id=$1 AND channel='email'", f.user.ID); err != nil {
		t.Fatal(err)
	}
	before := f.load(t)
	started := f.start(t, "email", original)
	if _, err := f.service.Finish(f.ctx, f.sess, "email", started.VerificationID, f.delivery.code(original)); err != nil {
		t.Fatal("independent exact-target repair failed", err)
	}
	after := f.load(t)
	proof, err := contactproof.Read(f.ctx, db.New(f.pool), f.service.deps.Cipher, f.user.ID, "email")
	if err != nil || proof == nil || proof.Method != contactproof.EmailOTP || proof.Origin != contactproof.OriginMaintenance || proof.Destination != original || after.AuthVersion != before.AuthVersion+1 || after.LifecycleRevision != before.LifecycleRevision || f.intentCount(t) != 0 {
		t.Fatal("same-value repair invented lifecycle event or lost fresh evidence")
	}
}

func TestContactManagerReverificationPreservesCurrentEvidenceIntegration(t *testing.T) {
	for _, target := range []string{contactproof.Email, contactproof.Phone} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			f := realManager(t, true)
			q := db.New(f.pool)
			destination := uuid.NewString() + "@new-contact.invalid"
			method := contactproof.EmailOTP
			if target == contactproof.Phone {
				destination = randomPhone()
				method = contactproof.SMSOTP
			}
			first := f.start(t, target, destination)
			// Start has already reserved the one-per-minute destination quotas.
			// Wait out the real window; do not reset Redis or change the limits.
			quotaWindow := time.NewTimer(time.Minute + 100*time.Millisecond)
			defer quotaWindow.Stop()
			earliest := time.Now().UTC().Truncate(time.Microsecond)
			if changed, err := f.service.Finish(f.ctx, f.sess, target, first.VerificationID, f.delivery.code(destination)); err != nil || !changed {
				t.Fatal("first ownership verification did not commit", err)
			}
			proof, err := contactproof.Read(f.ctx, q, f.service.deps.Cipher, f.user.ID, target)
			if err != nil || proof == nil || proof.Method != method || proof.Origin != contactproof.OriginMaintenance || proof.Destination != destination || proof.VerifiedAt.Before(earliest) || proof.VerifiedAt.After(time.Now()) {
				t.Fatal("first verification did not persist the exact earned proof", err)
			}
			params := db.GetCurrentContactEvidenceParams{UserID: f.user.ID, Channel: target}
			original, err := q.GetCurrentContactEvidence(f.ctx, params)
			if err != nil || len(original.EvidenceEncrypted) == 0 {
				t.Fatal("no original evidence", err)
			}
			before := f.load(t)
			intents := f.intentCount(t)
			f.sess = f.freshSession(t)
			if target == contactproof.Phone {
				// Preservation is decided by the authenticated current phone, not a lookup index.
				f.service.deps.Indexer, err = blindindex.New(bytes.Repeat([]byte{19}, 32), 0)
				if err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-quotaWindow.C:
			case <-f.ctx.Done():
				t.Fatal("fixture ended before the destination quota window elapsed")
			}
			started := f.start(t, target, destination)
			code := f.delivery.code(destination)
			if !started.ExpiresAt.After(time.Now()) {
				t.Fatal("second ownership was not earned within its deadline")
			}
			if changed, err := f.service.Finish(f.ctx, f.sess, target, started.VerificationID, code); err != nil || !changed {
				t.Fatal("fresh reverification did not commit", err)
			}
			if changed, err := f.service.Finish(f.ctx, f.sess, target, started.VerificationID, code); err == nil || changed {
				t.Fatal("spent reverification changed state")
			}
			current, err := q.GetCurrentContactEvidence(f.ctx, params)
			if err != nil || !bytes.Equal(original.EvidenceEncrypted, current.EvidenceEncrypted) || !bytes.Equal(original.PhoneEncrypted, current.PhoneEncrypted) {
				t.Fatal("same-destination verification rewrote original evidence", err)
			}
			after := f.load(t)
			if after.AuthVersion != before.AuthVersion+1 || after.LifecycleRevision != before.LifecycleRevision || f.intentCount(t) != intents {
				t.Fatal("reverification did not retain the security fence and unchanged lifecycle state")
			}
		})
	}
}

func TestContactManagerCompetingRemovalAndVersionRevocationIntegration(t *testing.T) {
	for _, winner := range []string{"remove", "replace", "suspend", "revoke", "role"} {
		t.Run(winner, func(t *testing.T) {
			f := realManager(t, true)
			testaccount.MatureEmail(f.ctx, t, f.pool, f.service.deps.Cipher, f.user)
			original := randomPhone()
			first := f.start(t, "phone", original)
			if _, err := f.service.Finish(f.ctx, f.sess, "phone", first.VerificationID, f.delivery.code(original)); err != nil {
				t.Fatal(err)
			}
			f.sess = f.freshSession(t)
			replacement := randomPhone()
			started := f.start(t, "phone", replacement)
			before := f.load(t)
			ctx, cancel := context.WithTimeout(f.ctx, 8*time.Second)
			defer cancel()
			committing, release := make(chan uint32, 1), make(chan struct{})
			allowCommit := sync.OnceFunc(func() { close(release) })
			defer allowCommit()
			firstService := *f.service
			firstService.deps.DB = faultDB{pool: f.pool, beforeCommit: func(ctx context.Context, pid uint32) error {
				committing <- pid
				select {
				case <-release:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}}
			finish := func(s *Service) error {
				_, err := s.Finish(ctx, f.sess, "phone", started.VerificationID, f.delivery.code(replacement))
				return err
			}
			remove := func(s *Service) error {
				_, err := s.Remove(ctx, f.sess, "phone", f.grant(f.sess))
				return err
			}
			decide := func() error {
				switch winner {
				case "remove":
					return remove(&firstService)
				case "replace":
					return finish(&firstService)
				}
				tx, err := firstService.deps.DB.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
				if err != nil {
					return err
				}
				defer rollback(ctx, tx)
				if err := pglock.LockAccount(ctx, tx, f.user.ID); err != nil {
					return err
				}
				q := db.New(tx)
				u, err := q.GetUserByIDForUpdate(ctx, f.user.ID)
				if err != nil {
					return err
				}
				if u.AuthVersion != before.AuthVersion {
					return ErrUnauthorized
				}
				switch winner {
				case "role":
					_, err = tx.Exec(ctx, "INSERT INTO user_roles(user_id,role_id) VALUES($1,'support')", f.user.ID)
				case "suspend":
					_, err = tx.Exec(ctx, "UPDATE users SET status='suspended' WHERE id=$1", f.user.ID)
				}
				if err != nil {
					return err
				}
				if winner != "suspend" { // A status change advances the version in the SQL trigger.
					if err := q.RevokeUserCredentials(ctx, f.user.ID); err != nil {
						return err
					}
				}
				return tx.Commit(ctx)
			}
			winnerResult, loserResult := make(chan error, 1), make(chan error, 1)
			go func() { winnerResult <- decide() }()
			var pid uint32
			select {
			case pid = <-committing:
			case err := <-winnerResult:
				t.Fatal("winning transaction did not reach its commit barrier", err)
			case <-ctx.Done():
				t.Fatal("winning transaction exceeded deadline")
			}
			go func() {
				if winner == "replace" {
					loserResult <- remove(f.service)
				} else {
					loserResult <- finish(f.service)
				}
			}()
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				var blocked bool
				if err := f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND wait_event='advisory' AND $1::integer=ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
					t.Fatal("unable to observe the deciding SQL lock", err)
				}
				if blocked {
					break
				}
				select {
				case err := <-loserResult:
					t.Fatal("competitor exited before blocking on PostgreSQL", err)
				case <-ctx.Done():
					t.Fatal("competitor did not block on the winner")
				case <-ticker.C:
				}
			}
			allowCommit()
			if err := <-winnerResult; err != nil {
				t.Fatal("winning transaction did not commit", err)
			}
			if err := <-loserResult; !errors.Is(err, ErrUnauthorized) && !errors.Is(err, ErrExpired) {
				t.Fatal("obsolete contact operation was not rejected after the SQL wait", err)
			}
			after := f.load(t)
			proof, err := contactproof.Read(f.ctx, db.New(f.pool), f.service.deps.Cipher, f.user.ID, contactproof.Phone)
			if err != nil || after.AuthVersion != before.AuthVersion+1 || f.intentCount(t) != 0 {
				t.Fatal("contact/factor authority did not serialize exactly once", err)
			}
			switch winner {
			case "remove":
				if proof != nil || len(after.PhoneEncrypted) != 0 || after.PhoneBlindIndex != nil {
					t.Fatal("winning removal did not invalidate the exact contact and proof")
				}
			case "replace":
				if proof == nil || proof.Destination != replacement || proof.Method != contactproof.SMSOTP || proof.Origin != contactproof.OriginMaintenance {
					t.Fatal("winning replacement did not commit its own exact proof")
				}
			default:
				if proof == nil || proof.Destination != original || !bytes.Equal(after.PhoneEncrypted, before.PhoneEncrypted) || winner == "suspend" && after.Status != "suspended" {
					t.Fatal("obsolete verification changed the winning account state")
				}
			}
		})
	}
}

func (f managerFixture) passwordProofs(t *testing.T) *actionproof.Service {
	t.Helper()
	secret := "Correct contact password 27!"
	hash, err := password.HashContext(f.ctx, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, "DELETE FROM webauthn_credentials WHERE user_id=$1", f.user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, "UPDATE users SET password_hash=$2 WHERE id=$1", f.user.ID, hash); err != nil {
		t.Fatal(err)
	}
	policy := f.service.deps.Policy
	policy.PasswordLoginEnabled = true
	f.service.deps.Policy = policy
	codes, err := contactcode.New(contactcode.Config{HashKey: bytes.Repeat([]byte{10}, 32), ContactChangeEmail: f.delivery, ContactRemovalEmail: f.delivery, ContactOwnershipEmail: f.delivery}, f.store, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.service.deps.Codes = codes
	proofs, err := actionproof.NewContacts(actionproof.Config{BindingKey: bytes.Repeat([]byte{11}, 32), ContactIssuanceEnabled: true}, actionproof.Deps{DB: f.pool, Queries: db.New(f.pool), Cipher: f.service.deps.Cipher, Sessions: f.manager, Codes: codes, Limiter: f.admission})
	if err != nil {
		t.Fatal(err)
	}
	proofs.SetAccountPolicy(policy)
	f.service.deps.Proofs = proofs
	return proofs
}

func TestContactManagerSingleUseSQLProofRollbackStartAndFrozenFinishIntegration(t *testing.T) {
	for _, fault := range []string{"none", "CreateContactChangeAttempt", "commitLost", "concurrent"} {
		t.Run(fault, func(t *testing.T) {
			f := realManager(t, true)
			proofs := f.passwordProofs(t)
			secret := "Correct contact password 27!"
			destination := uuid.NewString() + "@proof-owned.invalid"
			challenge, deadline, err := proofs.ContactChallenge(f.ctx, f.sess, secret, "email", "contact_change", "email", "203.0.113.8")
			if err != nil {
				t.Fatal("actual password/contact challenge failed", err)
			}
			proof, expires, err := proofs.ContactVerify(f.ctx, f.sess, challenge, f.delivery.code(*f.user.Email), "contact_change")
			if err != nil || !expires.Equal(deadline) {
				t.Fatal("actual contact proof failed", err)
			}
			digest := sha256.Sum256([]byte(proof))
			before := f.load(t)
			if fault == "concurrent" {
				begin, results := make(chan struct{}), make(chan error, 2)
				for _, value := range []string{destination, uuid.NewString() + "@other-proof-owned.invalid"} {
					go func(value string) {
						<-begin
						_, err := f.service.Start(f.ctx, f.sess, "email", value, Authorization{Proof: proof}, "203.0.113.8")
						results <- err
					}(value)
				}
				close(begin)
				wins := 0
				for range 2 {
					err := <-results
					if err == nil {
						wins++
					} else if !errors.Is(err, ErrUnauthorized) {
						t.Fatal("unexpected concurrent proof consumer result", err)
					}
				}
				var unused, pending int
				if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM contact_management_action_proofs WHERE digest=$1", digest[:]).Scan(&unused); err != nil {
					t.Fatal(err)
				}
				if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM contact_change_attempts WHERE user_id=$1", f.user.ID).Scan(&pending); err != nil {
					t.Fatal(err)
				}
				if wins != 1 || unused != 0 || pending != 1 || !reflect.DeepEqual(before, f.load(t)) || f.delivery.count() != 2 {
					t.Fatal("same proof start did not have one SQL+delivery winner")
				}
				return
			}
			if fault != "none" {
				f.service.deps.DB = faultDB{pool: f.pool, statement: map[string]string{"CreateContactChangeAttempt": "CreateContactChangeAttempt"}[fault], commitLost: fault == "commitLost"}
			}
			result, err := f.service.Start(f.ctx, f.sess, "email", destination, Authorization{Proof: proof}, "203.0.113.8")
			var unused int
			if scanErr := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM contact_management_action_proofs WHERE digest=$1", digest[:]).Scan(&unused); scanErr != nil {
				t.Fatal(scanErr)
			}
			if fault == "CreateContactChangeAttempt" {
				if result != (StartResult{}) || !errors.Is(err, ErrUnavailable) || unused != 1 || !reflect.DeepEqual(before, f.load(t)) {
					t.Fatal("SQL rollback did not restore start proof/account")
				}
				return
			}
			if fault == "commitLost" {
				if result != (StartResult{}) || !errors.Is(err, ErrOutcomeUnknown) || unused != 0 || f.delivery.code(destination) != "" {
					t.Fatal("actual committed start proof was refunded or uncertain handle escaped")
				}
				return
			}
			if err != nil || unused != 0 || !result.ExpiresAt.Equal(expires) {
				t.Fatal("start did not freeze/spend exact original proof", err)
			}
			if _, err := f.service.Start(f.ctx, f.sess, "email", uuid.NewString()+"@replay.invalid", Authorization{Proof: proof}, "203.0.113.8"); !errors.Is(err, ErrUnauthorized) {
				t.Fatal("spent start proof replayed", err)
			}
			if changed, err := f.service.Finish(f.ctx, f.sess, "email", result.VerificationID, f.delivery.code(destination)); err != nil || !changed {
				t.Fatal("finish replayed spent start proof instead of read-only authorization", err)
			}
			if f.load(t).AuthVersion != before.AuthVersion+1 || f.intentCount(t) != 1 {
				t.Fatal("proof-authorized contact changed auth/lifecycle more than once")
			}
		})
	}
}

func TestT23CompetingEmailAndPhoneRemovalPreservesVerifiedContactIntegration(t *testing.T) {
	f := realManager(t, true)
	testaccount.MatureEmail(f.ctx, t, f.pool, f.service.deps.Cipher, f.user)
	destination := randomPhone()
	started := f.start(t, contactproof.Phone, destination)
	if _, err := f.service.Finish(f.ctx, f.sess, contactproof.Phone, started.VerificationID, f.delivery.code(destination)); err != nil {
		t.Fatal(err)
	}
	current := f.freshSession(t)
	independent := f
	q := db.New(f.pool)
	account, err := q.CreateUser(f.ctx, db.CreateUserParams{Email: new(uuid.NewString() + "@contactmanager.invalid"), Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	testaccount.AssignUsername(f.ctx, t, f.pool, f.service.deps.Policy, account)
	testaccount.MatureEmail(f.ctx, t, f.pool, f.service.deps.Cipher, account)
	testaccount.CreatePasskey(f.ctx, t, q, account.ID)
	independent.user = account
	independent.sess = independent.freshSession(t)
	otherPhone := randomPhone()
	pending := independent.start(t, contactproof.Phone, otherPhone)
	if _, err := f.service.Finish(f.ctx, independent.sess, contactproof.Phone, pending.VerificationID, f.delivery.code(otherPhone)); err != nil {
		t.Fatal(err)
	}
	otherSession := independent.freshSession(t)
	ctx, cancel := context.WithTimeout(f.ctx, 8*time.Second)
	defer cancel()
	otherPool, err := pgxpool.NewWithConfig(ctx, f.pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(otherPool.Close)
	otherDeps := f.service.deps
	otherDeps.DB, otherDeps.Queries = otherPool, db.New(otherPool)
	other, err := New(otherDeps)
	if err != nil {
		t.Fatal(err)
	}
	blocker, err := f.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(ctx, blocker)
	if err := pglock.LockAccount(ctx, blocker, f.user.ID); err != nil {
		t.Fatal(err)
	}
	pid := blocker.Conn().PgConn().PID()
	phoneResult, emailResult := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := f.service.Remove(ctx, current, contactproof.Phone, f.grant(current))
		phoneResult <- err
	}()
	go func() {
		_, err := other.Remove(ctx, current, contactproof.Email, f.grant(current))
		emailResult <- err
	}()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var queued int
		err := otherPool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname=current_database() AND wait_event='advisory' AND $1::integer=ANY(pg_blocking_pids(pid))`, pid).Scan(&queued)
		if err != nil {
			t.Fatal(err)
		}
		if queued == 2 {
			break
		}
		select {
		case err := <-phoneResult:
			t.Fatal("phone removal did not wait on the account mutex", err)
		case err := <-emailResult:
			t.Fatal("email removal did not wait on the account mutex", err)
		case <-ctx.Done():
			t.Fatal("competing removals did not enter PostgreSQL contention")
		case <-ticker.C:
		}
	}
	changed, err := other.Remove(ctx, otherSession, contactproof.Phone, f.grant(otherSession))
	if err != nil || !changed {
		t.Fatal("the concurrently locked account blocked an unrelated safe write", err)
	}
	unrelated, err := db.New(otherPool).GetUserByID(ctx, account.ID)
	if err != nil || len(unrelated.PhoneEncrypted) != 0 || unrelated.AuthVersion != otherSession.AuthVersion+1 {
		t.Fatal("unrelated account write did not commit independently", err)
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-phoneResult; err != nil {
		t.Fatal("safe removal must commit", err)
	}
	if err := <-emailResult; !errors.Is(err, ErrEmailRemovalUnavailable) && !errors.Is(err, ErrUnauthorized) {
		t.Fatal("competing email removal escaped the T27 gate or version fence", err)
	}
	q = db.New(otherPool)
	user, err := q.GetUserByID(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := contactproof.Read(ctx, q, f.service.deps.Cipher, user.ID, contactproof.Email)
	if err != nil || proof == nil || user.Email == nil || proof.Destination != *user.Email ||
		len(user.PhoneEncrypted) != 0 || user.AuthVersion != current.AuthVersion+1 {
		t.Fatal("competing requests did not preserve the retained verified contact and version", err)
	}
}
