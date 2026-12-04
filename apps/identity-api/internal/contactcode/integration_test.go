//go:build integration

package contactcode

import (
	"bytes"
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/redis/go-redis/v9"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactadmission"
	"github.com/hatefsystems/identity/apps/identity-api/internal/migrate"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/smsotp"
)

func contactSQLFixture(t *testing.T) (*pgxpool.Pool, *contactadmission.Store) {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		if os.Getenv("REQUIRE_CONTACTCODE_INTEGRATION") == "1" || os.Getenv("REQUIRE_PORTAL_INTEGRATION") == "1" {
			t.Fatal("DATABASE_URL required for mandatory contactcode integration")
		}
		t.Skip("run-owned PostgreSQL fixture not configured")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal("invalid fixture PostgreSQL configuration")
	}
	t.Cleanup(admin.Close)
	name := "contactcode_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted+" TEMPLATE template0"); err != nil {
		t.Fatal("create run-owned contactcode database failed")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("run-owned contactcode database teardown failed")
		}
	})
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid fixture PostgreSQL configuration")
	}
	cfg.ConnConfig.Database = name
	cfg.ConnConfig.RuntimeParams["search_path"] = "public"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("run-owned contactcode database connection failed")
	}
	t.Cleanup(pool.Close)
	sqlDB := stdlib.OpenDB(*cfg.ConnConfig)
	err = migrate.Up(ctx, sqlDB)
	_ = sqlDB.Close()
	if err != nil {
		t.Fatal("run-owned contactcode migration failed", err)
	}
	admission, err := contactadmission.New(session.PrimaryDB{Pool: pool}, bytes.Repeat([]byte{14}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return pool, admission
}

func TestContactSMSSharesSignupSpendAndStrictSQLPolicyIntegration(t *testing.T) {
	for _, purpose := range []string{PurposePasswordChange, PurposeAccountDeletion} {
		for _, signupFirst := range []bool{false, true} {
			order := "contact-first"
			if signupFirst {
				order = "signup-first"
			}
			t.Run(purpose+"/"+order, func(t *testing.T) {
				pool, admission := contactSQLFixture(t)
				password := &captureSender{}
				f := newDeletionFixture(t, Config{}, &smsotp.Config{CodeTTL: time.Minute, MaxAttempts: 1, LockoutTTL: 30 * time.Minute, SignupEnabled: true, SignupStore: admission, GlobalPerDay: 2, MaxPendingSignup: 2, PasswordChangeSender: smsSender{password}})
				store, err := NewSQLStore(admission)
				if err != nil {
					t.Fatal(err)
				}
				f.svc.store = store
				request := func(channel, destination string) (string, time.Time, error) {
					if purpose == PurposeAccountDeletion {
						return f.svc.RequestDeletion(t.Context(), f.binding, channel, destination, f.evidence, "198.51.100.8")
					}
					return f.requestPassword(channel, destination, "198.51.100.8")
				}
				verify := func(handle, code string) error {
					if purpose == PurposeAccountDeletion {
						_, err := f.svc.VerifyDeletion(t.Context(), f.binding, handle, code)
						return err
					}
					_, err := f.verifyPassword(handle, code)
					return err
				}
				const phone = "+989123456789"
				signup := func() (string, error) {
					return f.phones.SendSignupCode(t.Context(), uuid.New(), f.jkt, phone, "203.0.113.8", time.Now().Add(time.Minute), func(context.Context, string) error { return nil }, func(ctx context.Context, id string) error {
						return admission.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
							return f.phones.ActivateSignupCodeTx(ctx, tx, id)
						})
					})
				}
				if signupFirst {
					id, err := signup()
					if err != nil {
						t.Fatal(err)
					}
					if _, _, err := request(ChannelSMS, phone); err != ErrRateLimited || verify(id, f.sms.last().code) != ErrNoActiveCode {
						t.Fatal("contact issuance did not share signup spend or isolate purpose", err)
					}
					if _, _, err := request(ChannelSMS, "+989123456780"); err != nil {
						t.Fatal(err)
					}
					if _, _, err := request(ChannelSMS, "+989123456781"); err != ErrRateLimited {
						t.Fatal("global SMS spend did not include signup and contact issuance", err)
					}
					if _, _, err := request(ChannelEmail, "owner@example.test"); err != nil {
						t.Fatal("email depended on SMS spend", err)
					}
					return
				}
				handle, expires, err := request(ChannelSMS, phone)
				if err != nil {
					t.Fatal(err)
				}
				rec, err := store.Get(t.Context(), handle)
				if err != nil || rec.MaxAttempts != 1 || rec.LockoutTTL != 30*time.Minute || time.Until(expires) > time.Minute {
					t.Fatal("contact issuance loosened its frozen SMS policy", err)
				}
				wantDeletion, wantPassword := 1, 0
				if purpose == PurposePasswordChange {
					wantDeletion, wantPassword = 0, 1
				}
				if f.sms.calls() != 0 || f.text.calls() != wantDeletion || password.calls() != wantPassword {
					t.Fatal("contact proof used another purpose's sender")
				}
				if _, err := signup(); err != smsotp.ErrRateLimited {
					t.Fatal("signup did not share contact destination spend", err)
				}
				if err := verify(handle, "invalid"); err != ErrLockedOut {
					t.Fatal("contact failed to establish shared lockout", err)
				}
				var seconds int
				if err := pool.QueryRow(t.Context(), `SELECT extract(epoch FROM expires-charged)::int FROM session_auth.admission_charge WHERE budget='contact-lockout'`).Scan(&seconds); err != nil || seconds != 1800 {
					t.Fatal("shared SQL lockout lost the captured duration", err)
				}
				if _, _, err := f.requestPassword(ChannelSMS, phone, "198.51.100.8"); err != ErrLockedOut {
					t.Fatal("password change did not share the lockout", err)
				}
				if _, _, err := f.svc.RequestDeletion(t.Context(), f.binding, ChannelSMS, phone, f.evidence, "198.51.100.8"); err != ErrLockedOut {
					t.Fatal("deletion did not share the lockout", err)
				}
				if _, err := signup(); err != smsotp.ErrLockedOut {
					t.Fatal("signup did not share the lockout", err)
				}
			})
		}
	}
}

// Namespace only this fixture's EVAL keys; production key/budget semantics and
// real Redis Lua execution are unchanged. Never flush an inherited Redis DB.
type namespacedRedis struct {
	redis.Cmdable
	prefix string
}

func (c namespacedRedis) Eval(ctx context.Context, script string, keys []string, args ...any) *redis.Cmd {
	owned := make([]string, len(keys))
	for i, key := range keys {
		owned[i] = c.prefix + key
	}
	return c.Cmdable.Eval(ctx, script, owned, args...)
}

func realRedisFixture(t *testing.T, cfg Config) (fixture, string) {
	t.Helper()
	redisURL := os.Getenv("REDIS_URL")
	if redisURL == "" {
		if os.Getenv("REQUIRE_CONTACTCODE_INTEGRATION") == "1" || os.Getenv("REQUIRE_PORTAL_INTEGRATION") == "1" || os.Getenv("REQUIRE_SMS_INTEGRATION") == "1" {
			t.Fatal("REDIS_URL required for mandatory contactcode integration")
		}
		t.Skip("run-owned Redis fixture not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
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
	prefix := "contactcode_test:" + uuid.NewString() + ":"
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		var cursor uint64
		for {
			keys, next, err := client.Scan(cleanup, cursor, prefix+"*", 100).Result()
			if err != nil {
				t.Error("run-owned contactcode fixture scan failed")
				return
			}
			if len(keys) > 0 {
				if err := client.Del(cleanup, keys...).Err(); err != nil {
					t.Error("run-owned contactcode fixture cleanup failed")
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
			t.Error("contactcode fixture teardown incomplete")
		}
	})
	store, err := NewRedisStore(client)
	if err != nil {
		t.Fatal(err)
	}
	store.client = namespacedRedis{client, prefix}
	email := &captureSender{}
	cfg.PasswordChangeEmail = email
	cfg.HashKey = []byte(strings.Repeat("k", 32))
	svc, err := New(cfg, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{ctx: ctx, client: client, store: store, svc: svc, email: email, id: uuid.New(), jkt: capability(1)}, prefix
}

func TestContactPasswordChangeRealRedisBoundSnapshotAndOneWinnerIntegration(t *testing.T) {
	f, prefix := realRedisFixture(t, Config{})
	handle, expires := f.request(t, ChannelEmail, "owner@example.test")
	code := f.email.last().code
	rec, err := f.store.Get(f.ctx, handle)
	if err != nil || !rec.ExpiresAt.Equal(expires) {
		t.Fatal("stored expiry differs from original response")
	}
	foreign := f.passwordBinding()
	foreign.JKT = capability(2)
	if _, err := f.svc.VerifyPasswordChange(f.ctx, foreign, handle, code); err != ErrNoActiveCode {
		t.Fatal("foreign browser accepted")
	}
	for _, purpose := range []string{"signup", "enrollment"} {
		other := rec
		other.Purpose = purpose
		if err := f.client.HSet(f.ctx, prefix+challengePrefix+handle, "payload", recordPayload(other)).Err(); err != nil {
			t.Fatal(err)
		}
		if _, err := f.verifyPassword(handle, code); err != ErrNoActiveCode {
			t.Fatal("foreign proof purpose accepted")
		}
	}
	if err := f.client.HSet(f.ctx, prefix+challengePrefix+handle, "payload", recordPayload(rec)).Err(); err != nil {
		t.Fatal(err)
	}
	other := rec
	other.AccountID, other.Destination = uuid.New(), "other@example.test"
	if err := f.store.Consume(f.ctx, other, rec.CodeHash, "test:lock"); err != ErrNoActiveCode {
		t.Fatal("foreign account/destination snapshot consumed proof")
	}
	if f.client.HGet(f.ctx, prefix+challengePrefix+handle, "attempts").Val() != "0" {
		t.Fatal("purpose/browser/destination mismatch burned an attempt")
	}
	results := make(chan error, 20)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			result, err := f.verifyPassword(handle, code)
			if err == nil && result != rec {
				err = ErrInvalid
			}
			results <- err
		})
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else if err != ErrNoActiveCode {
			t.Fatal(err)
		}
	}
	if winners != 1 || f.client.Exists(f.ctx, prefix+challengePrefix+handle).Val() != 0 || f.client.ZCard(f.ctx, prefix+capacityKey).Val() != 0 {
		t.Fatal("real Redis completion did not have one atomic winner")
	}
}

func TestContactPasswordChangeRealRedisOriginalExpiryAndAttemptLimitIntegration(t *testing.T) {
	f, prefix := realRedisFixture(t, Config{CodeTTL: time.Second})
	handle, expires := f.request(t, ChannelEmail, "owner@example.test")
	if err := f.client.PExpire(f.ctx, prefix+challengePrefix+handle, 3*time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(expires) + 10*time.Millisecond)
	if _, err := f.verifyPassword(handle, f.email.last().code); err != ErrNoActiveCode {
		t.Fatal("extended Redis TTL bypassed original deadline")
	}
	f, prefix = realRedisFixture(t, Config{})
	handle, _ = f.request(t, ChannelEmail, "owner@example.test")
	before := f.client.PTTL(f.ctx, prefix+challengePrefix+handle).Val()
	for i := range 3 {
		want := ErrInvalidCode
		if i == 2 {
			want = ErrLockedOut
		}
		if _, err := f.verifyPassword(handle, "invalid"); err != want {
			t.Fatal("real Redis failed bounded attempt accounting")
		}
		if i < 2 && f.client.PTTL(f.ctx, prefix+challengePrefix+handle).Val() > before {
			t.Fatal("failed attempt extended expiry")
		}
	}
	if _, err := f.verifyPassword(handle, f.email.last().code); err != ErrNoActiveCode {
		t.Fatal("exhausted challenge authenticated")
	}
}

func TestContactPasswordChangeRealRedisAtomicQuotasAndCapacityIntegration(t *testing.T) {
	f, prefix := realRedisFixture(t, Config{MaxPending: 2, PerDestinationPerMinute: 2, PerSourcePerHour: 100})
	results := make(chan error, 15)
	var wg sync.WaitGroup
	for range 15 {
		wg.Go(func() {
			_, _, err := f.requestPassword(ChannelEmail, "owner@example.test", "203.0.113.8")
			results <- err
		})
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else if err != ErrRateLimited {
			t.Fatal(err)
		}
	}
	if winners != 2 || f.email.calls() != 2 || f.client.ZCard(f.ctx, prefix+capacityKey).Val() != 2 || f.client.ZCard(f.ctx, prefix+"contact:login:global:1d").Val() != 2 {
		t.Fatal("real Redis quota/capacity admission was not atomic")
	}
}

func TestContactPasswordChangeRealRedisUnknownCommittedConsumeIntegration(t *testing.T) {
	f, prefix := realRedisFixture(t, Config{})
	handle, _ := f.request(t, ChannelEmail, "owner@example.test")
	client := &uncertainRedis{Cmdable: f.store.client, script: consumeScript}
	f.store.client = client
	result, err := f.verifyPassword(handle, f.email.last().code)
	if err != ErrOutcomeUnknown || result != (Record{}) || client.calls != 1 || f.client.Exists(f.ctx, prefix+challengePrefix+handle).Val() != 0 {
		t.Fatal("unknown committed consume retried, restored proof or granted authority")
	}
}

func realDeletionFixture(t *testing.T, cfg Config) (deletionFixture, string) {
	t.Helper()
	sender := &captureSender{}
	cfg.DeletionEmail = sender
	f, prefix := realRedisFixture(t, cfg)
	return deletionFixture{fixture: f, mail: sender, binding: DeletionBinding{f.id, 9, uuid.NewString(), f.jkt}, evidence: strings.Repeat("a", 64)}, prefix
}

func TestContactDeletionRealRedisBoundSnapshotAndOneWinnerIntegration(t *testing.T) {
	f, prefix := realDeletionFixture(t, Config{PerDestinationPerMinute: 2})
	f.binding = f.passwordBinding()
	password, _ := f.request(t, ChannelEmail, "owner@example.test")
	passwordCode := f.email.last().code
	handle, expires := f.requestDeletion(t, ChannelEmail, "owner@example.test")
	code := f.mail.last().code
	rec, err := f.store.Get(f.ctx, handle)
	if err != nil || !rec.ExpiresAt.Equal(expires) || rec.ContactBinding != f.evidence || rec.SessionID != f.binding.SessionID {
		t.Fatal("deletion record did not freeze exact original bindings/deadline")
	}
	if _, err := f.verifyPassword(handle, code); err != ErrNoActiveCode {
		t.Fatal("deletion record authorized password change")
	}
	if _, err := f.svc.VerifyDeletion(f.ctx, f.binding, password, passwordCode); err != ErrNoActiveCode {
		t.Fatal("password-change record authorized deletion")
	}
	for _, field := range []string{"account", "version", "session", "jkt"} {
		binding := f.binding
		switch field {
		case "account":
			binding.AccountID = uuid.New()
		case "version":
			binding.AuthVersion++
		case "session":
			binding.SessionID = uuid.NewString()
		case "jkt":
			binding.JKT = capability(2)
		}
		if _, err := f.svc.VerifyDeletion(f.ctx, binding, handle, code); err != ErrNoActiveCode {
			t.Fatalf("foreign %s accepted deletion", field)
		}
	}
	for _, field := range []string{"session", "contact"} {
		other := rec
		if field == "session" {
			other.SessionID = uuid.NewString()
		} else {
			other.ContactBinding = strings.Repeat("b", 64)
		}
		if err := f.store.Consume(f.ctx, other, rec.CodeHash, "test:lock"); err != ErrNoActiveCode {
			t.Fatal("changed deletion snapshot spent an attempt")
		}
	}
	for _, purpose := range []string{PurposeLogin, "signup", "enrollment"} {
		other := rec
		other.Purpose = purpose
		if err := f.client.HSet(f.ctx, prefix+challengePrefix+handle, "payload", recordPayload(other)).Err(); err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.VerifyDeletion(f.ctx, f.binding, handle, code); err != ErrNoActiveCode {
			t.Fatal("foreign purpose authorized deletion")
		}
	}
	if err := f.client.HSet(f.ctx, prefix+challengePrefix+handle, "payload", recordPayload(rec)).Err(); err != nil {
		t.Fatal(err)
	}
	if f.client.HGet(f.ctx, prefix+challengePrefix+handle, "attempts").Val() != "0" || f.client.HGet(f.ctx, prefix+challengePrefix+password, "attempts").Val() != "0" {
		t.Fatal("foreign binding/purpose spent an attempt")
	}
	results := make(chan error, 20)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			result, err := f.svc.VerifyDeletion(f.ctx, f.binding, handle, code)
			if err == nil && result != rec {
				err = ErrInvalid
			}
			results <- err
		})
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else if err != ErrNoActiveCode {
			t.Fatal(err)
		}
	}
	if _, err := f.verifyPassword(password, passwordCode); err != nil {
		t.Fatal("deletion consumption affected independent password change")
	}
	if winners != 1 || f.client.Exists(f.ctx, prefix+challengePrefix+handle).Val() != 0 || f.client.ZCard(f.ctx, prefix+capacityKey).Val() != 0 {
		t.Fatal("real Redis deletion completion did not have one atomic winner")
	}
}

func TestContactDeletionRealRedisConcurrentAttemptsAndSharedLockoutIntegration(t *testing.T) {
	f, prefix := realDeletionFixture(t, Config{})
	handle, _ := f.requestDeletion(t, ChannelEmail, "owner@example.test")
	results := make(chan error, 20)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			_, err := f.svc.VerifyDeletion(f.ctx, f.binding, handle, "invalid")
			results <- err
		})
	}
	wg.Wait()
	close(results)
	wrong, exhausted := 0, 0
	for err := range results {
		switch err {
		case ErrInvalidCode:
			wrong++
		case ErrLockedOut:
			exhausted++
		case ErrNoActiveCode:
		default:
			t.Fatal(err)
		}
	}
	if wrong != 2 || exhausted != 1 || f.client.Exists(f.ctx, prefix+challengePrefix+handle).Val() != 0 || f.client.ZCard(f.ctx, prefix+capacityKey).Val() != 0 {
		t.Fatal("real Redis deletion concurrent attempts exceeded captured limit")
	}
	if _, _, err := f.requestPassword(ChannelEmail, "owner@example.test", "198.51.100.8"); err != ErrLockedOut {
		t.Fatal("password change bypassed deletion lockout")
	}
	if _, _, err := f.svc.RequestDeletion(f.ctx, f.binding, ChannelEmail, "owner@example.test", f.evidence, "198.51.100.8"); err != ErrLockedOut {
		t.Fatal("deletion bypassed shared destination lockout")
	}
}

func TestContactDeletionRealRedisMixedPurposeQuotasAndCapacityIntegration(t *testing.T) {
	f, prefix := realDeletionFixture(t, Config{MaxPending: 2, PerDestinationPerMinute: 2, PerSourcePerHour: 100})
	results := make(chan error, 20)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			var err error
			if i%2 == 0 {
				_, _, err = f.requestPassword(ChannelEmail, "owner@example.test", "203.0.113.8")
			} else {
				_, _, err = f.svc.RequestDeletion(f.ctx, f.binding, ChannelEmail, "owner@example.test", f.evidence, "203.0.113.8")
			}
			results <- err
		})
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else if err != ErrRateLimited {
			t.Fatal(err)
		}
	}
	if winners != 2 || f.email.calls()+f.mail.calls() != 2 || f.client.ZCard(f.ctx, prefix+capacityKey).Val() != 2 || f.client.ZCard(f.ctx, prefix+"contact:login:global:1d").Val() != 2 {
		t.Fatal("mixed purpose requests obtained separate Redis quota/capacity")
	}
}

func TestContactDeletionRealRedisOriginalExpiryAndUnknownConsumeIntegration(t *testing.T) {
	f, prefix := realDeletionFixture(t, Config{CodeTTL: time.Second})
	handle, expires := f.requestDeletion(t, ChannelEmail, "owner@example.test")
	if err := f.client.PExpire(f.ctx, prefix+challengePrefix+handle, 3*time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(expires) + 10*time.Millisecond)
	if _, err := f.svc.VerifyDeletion(f.ctx, f.binding, handle, f.mail.last().code); err != ErrNoActiveCode {
		t.Fatal("extended Redis TTL bypassed deletion original deadline")
	}
	f, prefix = realDeletionFixture(t, Config{})
	handle, _ = f.requestDeletion(t, ChannelEmail, "owner@example.test")
	client := &uncertainRedis{Cmdable: f.store.client, script: consumeScript}
	f.store.client = client
	result, err := f.svc.VerifyDeletion(f.ctx, f.binding, handle, f.mail.last().code)
	if err != ErrOutcomeUnknown || result != (Record{}) || client.calls != 1 || f.mail.calls() != 1 || f.client.Exists(f.ctx, prefix+challengePrefix+handle).Val() != 0 {
		t.Fatal("unknown committed deletion consume retried, restored proof or granted authority")
	}
}
