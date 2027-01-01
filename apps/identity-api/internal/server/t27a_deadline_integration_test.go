//go:build integration

package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
	"github.com/hatefsystems/identity/apps/identity-api/internal/recovery"
)

// Delay the actual Redis write relative to the original SQL decision, without
// changing any production time source or choosing a new lifetime in the test.
type delayedRecoveryStore struct {
	*recovery.RedisTransactionStore
	pool *pgxpool.Pool
}

func (s delayedRecoveryStore) Save(ctx context.Context, key string, subject recovery.TransactionSubject, deadline time.Time) error {
	if _, err := s.pool.Exec(ctx, `SELECT pg_sleep_until($1::timestamptz - interval '10 minutes' + interval '50 milliseconds')`, deadline); err != nil {
		return err
	}
	return s.RedisTransactionStore.Save(ctx, key, subject, deadline)
}

func TestT27ARecoveryDeadlineIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	a := f.withoutMFA(t, "dual")
	q := db.New(f.pool)
	codes, err := recovery.New(recovery.Config{}, q, recovery.WithTransacter(f.pool))
	if err != nil {
		t.Fatal(err)
	}
	store, err := recovery.NewRedisTransactionStore(f.sessionClient)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := codes.Generate(f.ctx, a.user.ID, a.user.AuthVersion, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	flow, err := recovery.NewFlowService(codes, q, delayedRecoveryStore{store, f.pool}, 0, contactproof.BindRecoveryEmail(f.cipher))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(f.server.cfg, f.server.logger, Deps{RecoveryFlow: flow, SessionManager: f.manager})
	start := func(email string, eligible bool) (string, string) {
		t.Helper()
		before, err := q.SessionDecisionTime(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		r := t22aServe(srv, loginHTTPRequest(t, f.browser, "/api/v1/auth/recovery/start", loginHTTPBody(t, map[string]string{"email": email})))
		after, err := q.SessionDecisionTime(f.ctx)
		var result recoveryStartResponse
		if err != nil || r.Code != 202 || r.Header().Get("Cache-Control") != "private, no-store" || json.Unmarshal(r.Body.Bytes(), &result) != nil ||
			len(result.TransactionID) != 43 || result.ExpiresAt.Location() != time.UTC || result.ExpiresAt.Nanosecond()%1000 != 0 ||
			result.ExpiresIn < int(result.ExpiresAt.Sub(after.Time)/time.Second) || result.ExpiresIn >= int(recovery.RecoveryTransactionTTL/time.Second) ||
			result.ExpiresAt.Before(before.Time.Add(recovery.RecoveryTransactionTTL)) || result.ExpiresAt.After(after.Time.Add(recovery.RecoveryTransactionTTL)) {
			t.Fatal("start did not return the common UTC primary deadline shape", r.Code)
		}
		digest := sha256.Sum256([]byte(result.TransactionID))
		key := "recovery:transaction:v2:" + base64.RawURLEncoding.EncodeToString(digest[:])
		t.Cleanup(func() { _ = f.sessionClient.Del(f.ctx, key).Err() })
		var persisted *time.Time
		if err := f.pool.QueryRow(f.ctx, `SELECT (SELECT deadline FROM contact_recovery_fences WHERE digest=$1 AND purpose='saved_code')`, digest[:]).Scan(&persisted); err != nil ||
			(persisted != nil) != eligible || eligible && !result.ExpiresAt.Equal(*persisted) {
			t.Fatal("issued and reserved recovery deadlines disagree", err)
		}
		if expiry, err := f.sessionClient.Do(f.ctx, "PEXPIRETIME", key).Int64(); err != nil || expiry != result.ExpiresAt.UnixMilli() {
			t.Fatal("cache expiration not bounded by the issued deadline", err)
		}
		return result.TransactionID, key
	}
	start(*a.user.Email, true)
	start("unknown@example.invalid", false)
	other := f.withoutMFA(t, "dual")
	f.maintenanceHistory(t, other, "email", time.Hour)
	start(*other.user.Email, false)
	operator := f.withoutMFA(t, "dual")
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO user_roles(user_id,role_id) VALUES($1,'support')`, operator.user.ID); err != nil {
		t.Fatal(err)
	}
	start(*operator.user.Email, false)

	// Rebuild every recovery service against the same primary and cache.
	restart := func() *recovery.FlowService {
		t.Helper()
		dbStore := db.New(f.pool)
		verifier, err := recovery.New(recovery.Config{}, dbStore, recovery.WithTransacter(f.pool))
		if err != nil {
			t.Fatal(err)
		}
		cache, err := recovery.NewRedisTransactionStore(f.sessionClient)
		if err != nil {
			t.Fatal(err)
		}
		restarted, err := recovery.NewFlowService(verifier, dbStore, cache, 0, contactproof.BindRecoveryEmail(f.cipher))
		if err != nil {
			t.Fatal(err)
		}
		return restarted
	}
	t.Run("restored_after_expiry", func(t *testing.T) {
		token, key := start(*a.user.Email, true)
		digest := sha256.Sum256([]byte(token))
		// Evict just this fixture's entry. Never flush a shared Redis database.
		raw, err := f.sessionClient.GetDel(f.ctx, key).Result()
		if err != nil {
			t.Fatal(err)
		}
		if tag, err := f.pool.Exec(f.ctx, `UPDATE contact_recovery_fences SET deadline=clock_timestamp() WHERE digest=$1`, digest[:]); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("expire original transaction", err)
		}
		if err := f.sessionClient.Set(f.ctx, key, raw, time.Hour).Err(); err != nil {
			t.Fatal(err)
		}
		if grant, err := restart().VerifyEnrollment(f.ctx, token, batch.Codes[0], "127.0.0.1"); !errors.Is(err, recovery.ErrInvalidCode) || grant != (recovery.Enrollment{}) {
			t.Fatal("cache restored expired authority", err)
		}
	})
	t.Run("expires_waiting_for_account", func(t *testing.T) {
		token, key := start(*a.user.Email, true)
		raw, err := f.sessionClient.Get(f.ctx, key).Result()
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte(token))
		ctx, cancel := context.WithTimeout(f.ctx, 6*time.Second)
		defer cancel()
		hold, err := f.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = hold.Rollback(f.ctx) }()
		if err := pglock.LockAccount(ctx, hold, a.user.ID); err != nil {
			t.Fatal(err)
		}
		var deadline time.Time
		if err := f.pool.QueryRow(ctx, `UPDATE contact_recovery_fences SET deadline=clock_timestamp()+interval '1 second' WHERE digest=$1 RETURNING deadline`, digest[:]).Scan(&deadline); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() {
			grant, err := flow.VerifyEnrollment(ctx, token, batch.Codes[0], "127.0.0.1")
			if grant != (recovery.Enrollment{}) {
				err = errors.New("unexpected authority")
			}
			result <- err
		}()
		// The one-use SQL claim has already committed before this wait. Prove
		// that the same backend spans expiry, not merely a slow client response.
		var pid int
		for pid == 0 {
			err := hold.QueryRow(ctx, `SELECT coalesce(max(pid),0) FROM pg_locks WHERE NOT granted
				AND waitstart < $1 AND pg_backend_pid()=ANY(pg_blocking_pids(pid))`, deadline).Scan(&pid)
			if err != nil {
				t.Fatal("account wait missing", err)
			}
			select {
			case err := <-result:
				t.Fatal("decision before wait", err)
			case <-time.After(time.Millisecond):
			}
		}
		if _, err := hold.Exec(ctx, `SELECT pg_sleep_until($1)`, deadline); err != nil {
			t.Fatal(err)
		}
		var blocked bool
		err = hold.QueryRow(ctx, `SELECT clock_timestamp()>=$1 AND pg_backend_pid()=ANY(pg_blocking_pids($2))
			AND NOT EXISTS(SELECT FROM contact_recovery_fences WHERE digest=$3)`, deadline, pid, digest[:]).Scan(&blocked)
		if err != nil || !blocked {
			t.Fatal("claim or deadline witness missing", err)
		}
		if err := hold.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-result; !errors.Is(err, recovery.ErrInvalidCode) {
			t.Fatal("expiry during account wait", err)
		}
		if err := f.sessionClient.Set(f.ctx, key, raw, time.Hour).Err(); err != nil {
			t.Fatal(err)
		}
		if grant, err := restart().VerifyEnrollment(f.ctx, token, batch.Codes[0], "127.0.0.1"); !errors.Is(err, recovery.ErrInvalidCode) || grant != (recovery.Enrollment{}) {
			t.Fatal("rollback restored the independent claim", err)
		}
		var intact bool
		err = f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM recovery_codes WHERE user_id=$1)=$2 AND NOT EXISTS
			(SELECT FROM contact_recovery_fences JOIN contact_associations USING(association_id) WHERE user_id=$1 AND purpose='restricted_enrollment')`, a.user.ID, batch.Count).Scan(&intact)
		if err != nil || !intact {
			t.Fatal("rollback did not preserve saved codes or left enrollment authority", err)
		}
	})
	t.Run("replica_race", func(t *testing.T) {
		token, _ := start(*a.user.Email, true)
		gate := make(chan struct{})
		results := make(chan error, 2)
		for _, replica := range []*recovery.FlowService{flow, restart()} {
			go func() {
				<-gate
				grant, err := replica.VerifyEnrollment(f.ctx, token, batch.Codes[0], "127.0.0.1")
				if err == nil && (grant.UserID != a.user.ID || grant.Deadline.IsZero()) || err != nil && grant != (recovery.Enrollment{}) {
					err = errors.New("inconsistent enrollment result")
				}
				results <- err
			}()
		}
		close(gate)
		one, two := <-results, <-results
		if one != nil {
			one, two = two, one
		}
		status, err := codes.Status(f.ctx, a.user.ID)
		if one != nil || !errors.Is(two, recovery.ErrInvalidCode) || err != nil || status.Remaining != batch.Count-1 {
			t.Fatal("expected one claimant and one code deletion", one, two, err)
		}
	})
}
