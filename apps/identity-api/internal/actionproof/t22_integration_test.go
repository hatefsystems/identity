//go:build integration

package actionproof

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactcode"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
)

func TestT22ClaimSpendRechecksConcurrentSQLLockoutIntegration(t *testing.T) {
	f := newRealProofFixture(t)
	store, _ := realContactProofStore(t, f)
	codes, err := contactcode.New(contactcode.Config{HashKey: bytes.Repeat([]byte{3}, 32), DeletionEmail: f.delivery, PerDestinationPerMinute: 2}, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.service.deps.Codes = codes
	first, deadline := f.challenge(t)
	firstCode := f.delivery.lastCode()
	second, _ := f.challenge(t)
	wrong := "000000"
	if f.delivery.lastCode() == wrong {
		wrong = "000001"
	}
	blocker, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(f.ctx, blocker)
	if err := pglock.LockAccount(f.ctx, blocker, f.user.ID); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		proof, _, err := f.service.Verify(f.ctx, f.sess, first, firstCode)
		if proof != "" {
			err = ErrInvalid
		}
		result <- err
	}()
	waitSQLCondition(t, f, "SELECT EXISTS(SELECT 1 FROM session_auth.contact_code WHERE state='claimed')")
	for attempt := range 3 {
		_, err := codes.VerifyDeletion(f.ctx, contactcode.DeletionBinding{AccountID: f.user.ID, AuthVersion: f.sess.AuthVersion, SessionID: f.sess.ID, JKT: f.sess.DPoPJKT}, second, wrong)
		want := contactcode.ErrInvalidCode
		if attempt == 2 {
			want = contactcode.ErrLockedOut
		}
		if err != want {
			t.Fatal("competing SQL attempt did not establish the authoritative lockout", err)
		}
	}
	if err := blocker.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != contactcode.ErrLockedOut {
		t.Fatal("proof issuance ignored a lockout earned during the account wait", err)
	}
	if proofs, actions := f.counts(t); proofs != 0 || actions != 0 {
		t.Fatal("rejected SQL claim spend left partial authority or mutation")
	}
	if proof, _, err := f.service.Verify(f.ctx, f.sess, first, firstCode); proof != "" || err != contactcode.ErrNoActiveCode {
		t.Fatal("rejected issuance restored irreversible contact authority", err)
	}
	var original time.Time
	if err := f.pool.QueryRow(f.ctx, "SELECT deadline FROM session_auth.contact_code WHERE state='claimed'").Scan(&original); err != nil || !original.Equal(deadline) {
		t.Fatal("failed spend changed original SQL deadline")
	}
}

func TestT22ForgedRedisCannotRestoreSQLContactAuthorityIntegration(t *testing.T) {
	f := newRealProofFixture(t)
	handle, deadline := f.challenge(t)
	code := f.delivery.lastCode()
	store, _ := realContactProofStore(t, f)
	record, err := store.Get(f.ctx, handle)
	if err != nil {
		t.Fatal(err)
	}
	if proof, _, err := f.service.Verify(f.ctx, f.sess, handle, code); proof == "" || err != nil {
		t.Fatal("original SQL authority failed", err)
	}
	payload, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(payload)
	// This exact random fixture handle is owned by this test. Never enumerate or
	// flush a Redis database. Even the original correct HMAC is available here.
	key := "contact:login:challenge:" + handle
	t.Cleanup(func() { _ = f.client.Del(context.Background(), key).Err() })
	if err := f.client.HSet(f.ctx, key, "payload", string(payload), "expires_at", deadline.UnixMilli(), "attempts", "0", "active", "1").Err(); err != nil {
		t.Fatal("owned Redis forgery failed")
	}
	if err := f.client.Expire(f.ctx, key, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	if proof, _, err := f.service.Verify(f.ctx, f.sess, handle, code); proof != "" || err != contactcode.ErrNoActiveCode {
		t.Fatal("forged Redis restored a spent SQL contact claim", err)
	}
	if proofs, actions := f.counts(t); proofs != 1 || actions != 0 {
		t.Fatal("Redis forgery minted additional SQL authority")
	}
}

// A primary-SQL witness observes the actual advisory wait before releasing the
// competing account writer. Timing alone is not evidence of a blocked consumer.
func TestT22ConsumerChecksAfterObservedSQLLockWaitIntegration(t *testing.T) {
	for _, change := range []string{"version", "contact", "lifecycle", "expiry"} {
		t.Run(change, func(t *testing.T) {
			f := newRealProofFixture(t)
			proof := f.issue(t)
			application := "t22_wait_" + uuid.NewString()
			config := f.runtime.Config()
			config.MaxConns = 1
			config.ConnConfig.RuntimeParams["application_name"] = application
			pool, err := pgxpool.NewWithConfig(f.ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pool.Close)
			deps := f.service.deps
			deps.DB, deps.Queries = pool, db.New(pool)
			replica, err := New(Config{BindingKey: f.service.key}, deps)
			if err != nil {
				t.Fatal(err)
			}
			blocker, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer rollback(f.ctx, blocker)
			if err := pglock.LockAccount(f.ctx, blocker, f.user.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := db.New(blocker).GetUserByIDForUpdate(f.ctx, f.user.ID); err != nil {
				t.Fatal(err)
			}
			if change == "expiry" {
				if _, err := f.pool.Exec(f.ctx, "UPDATE account_deletion_action_proofs SET expires_at=clock_timestamp()+interval '1 second'"); err != nil {
					t.Fatal(err)
				}
			}
			result := make(chan error, 1)
			go func() {
				ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
				defer cancel()
				tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
				if err != nil {
					result <- err
					return
				}
				defer rollback(ctx, tx)
				if err = replica.ConsumeTx(ctx, tx, f.sess, proof); err == nil {
					_, err = tx.Exec(ctx, "INSERT INTO proof_test_actions(user_id) VALUES ($1)", f.user.ID)
					if err == nil {
						err = tx.Commit(ctx)
					}
				}
				result <- err
			}()
			waitSQLCondition(t, f, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND wait_event='advisory')`, application)
			switch change {
			case "version":
				_, err = blocker.Exec(f.ctx, "UPDATE users SET auth_version=auth_version+1 WHERE id=$1", f.user.ID)
			case "contact":
				_, err = blocker.Exec(f.ctx, "UPDATE users SET email=$2 WHERE id=$1", f.user.ID, "changed@t22.invalid")
			case "lifecycle":
				_, err = blocker.Exec(f.ctx, "UPDATE users SET status='suspended' WHERE id=$1", f.user.ID)
			case "expiry":
				waitSQLCondition(t, f, "SELECT clock_timestamp() >= expires_at FROM account_deletion_action_proofs")
			}
			if err != nil {
				t.Fatal("competing writer failed")
			}
			if err := blocker.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			want := ErrUnauthorized
			if change == "expiry" {
				want = ErrInvalid
			}
			if err := <-result; err != want {
				t.Fatal("post-wait consumer admitted stale authority", err)
			}
			if proofs, actions := f.counts(t); proofs != 1 || actions != 0 {
				t.Fatal("rejected consumer changed protected state or spent proof")
			}
		})
	}
}

func waitSQLCondition(t *testing.T, f realProofFixture, sql string, args ...any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	for {
		var ready bool
		if err := f.pool.QueryRow(ctx, sql, args...).Scan(&ready); err != nil {
			t.Fatal("independent SQL synchronization witness unavailable")
		}
		if ready {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("SQL synchronization condition was not observed")
		case <-time.After(5 * time.Millisecond):
		}
	}
}
