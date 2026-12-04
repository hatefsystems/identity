//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactadmission"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func TestDurableContactAdmissionAcrossPoolsIntegration(t *testing.T) {
	ctx, firstPool, _ := phoneIntegrationServices(t)
	secondPool, err := pgxpool.NewWithConfig(ctx, firstPool.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secondPool.Close)
	key := bytes.Repeat([]byte{0x55}, 32)
	first, err := contactadmission.New(session.PrimaryDB{Pool: firstPool}, key)
	if err != nil {
		t.Fatal(err)
	}
	second, err := contactadmission.New(session.PrimaryDB{Pool: secondPool}, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("shared_partial_debits", func(t *testing.T) {
		phone := contactadmission.Budget{Key: "rate:otp:phone:fixture:1m", Limit: 1, Window: time.Minute}
		subnet := contactadmission.Budget{Key: "rate:otp:subnet:fixture", Limit: 2, Window: time.Hour}
		if err := first.Charge(ctx, []contactadmission.Budget{phone}); err != nil {
			t.Fatal(err)
		}
		for _, store := range []*contactadmission.Store{second, first} {
			if err := store.Charge(ctx, []contactadmission.Budget{subnet, phone}); !errors.Is(err, contactadmission.ErrLimited) {
				t.Fatal("earlier scope or exhausted phone denied incorrectly", err)
			}
		}
		if err := second.Charge(ctx, []contactadmission.Budget{subnet}); !errors.Is(err, contactadmission.ErrLimited) {
			t.Fatal("earlier debits were refunded", err)
		}
		var n int
		if err := firstPool.QueryRow(ctx, `SELECT count(*) FROM session_auth.admission_charge WHERE budget='contact-hour'`).Scan(&n); err != nil || n != 2 {
			t.Fatalf("committed earlier debits: %d (%v)", n, err)
		}
	})
	t.Run("concurrent_finite_budget", func(t *testing.T) {
		budget := []contactadmission.Budget{{Key: "rate:registration:global:1d", Limit: 3, Window: 24 * time.Hour}}
		start := make(chan struct{})
		results := make(chan error, 8)
		var ready sync.WaitGroup
		for i := range cap(results) {
			store := []*contactadmission.Store{first, second}[i%2]
			ready.Add(1)
			go func() {
				ready.Done()
				<-start
				results <- store.Charge(ctx, budget)
			}()
		}
		ready.Wait()
		close(start)
		accepted := 0
		for range cap(results) {
			err := <-results
			if err == nil {
				accepted++
			} else if !errors.Is(err, contactadmission.ErrLimited) {
				t.Fatal("unexpected concurrent admission result", err)
			}
		}
		var n int
		if err := secondPool.QueryRow(ctx, `SELECT count(*) FROM session_auth.admission_charge WHERE budget='contact-day'`).Scan(&n); err != nil || n != 3 || accepted != n {
			t.Fatalf("durable admission count: accepted=%d committed=%d (%v)", accepted, n, err)
		}
	})
	t.Run("one_winner_and_irreversible_reservation", func(t *testing.T) {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			t.Fatal(err)
		}
		proof := contactadmission.Code{Domain: "contact", Handle: base64.RawURLEncoding.EncodeToString(raw[:]), LockKey: "test:destination",
			Payload: []byte(`fixture binding`), Verifier: bytes.Repeat([]byte{0x66}, 32), Deadline: time.Now().Add(time.Minute), MaxAttempts: 3, Lockout: 15 * time.Minute}
		budget := []contactadmission.Budget{{Key: "contact:login:global:1d", Limit: 10, Window: 24 * time.Hour}}
		if err := first.Reserve(ctx, proof, budget, 100, false); err != nil {
			t.Fatal(err)
		}
		if _, err := second.Get(ctx, proof.Domain, proof.Handle); !errors.Is(err, contactadmission.ErrInactive) {
			t.Fatal("inactive proof became usable", err)
		}
		if err := second.Activate(ctx, proof.Domain, proof.Handle); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		type decision struct {
			claim contactadmission.Claim
			err   error
		}
		results := make(chan decision, 2)
		var ready sync.WaitGroup
		for _, store := range []*contactadmission.Store{first, second} {
			ready.Add(1)
			go func() {
				ready.Done()
				<-start
				claim, err := store.Verify(ctx, proof.Domain, proof.Handle, proof.Payload, proof.Verifier)
				results <- decision{claim, err}
			}()
		}
		ready.Wait()
		close(start)
		var winner contactadmission.Claim
		var wins int
		for range 2 {
			result := <-results
			if result.err == nil {
				winner, wins = result.claim, wins+1
			} else if !errors.Is(result.err, contactadmission.ErrInactive) {
				t.Fatal(result.err)
			}
		}
		if wins != 1 || winner.VerifiedAt.IsZero() || !winner.VerifiedAt.Before(winner.Deadline) {
			t.Fatal("missing bounded one-winner verification")
		}
		refuse := errors.New("fixture rollback")
		if err := first.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
			if err := first.SpendTx(ctx, tx, winner); err != nil {
				return err
			}
			return refuse
		}); !errors.Is(err, refuse) {
			t.Fatal("expected final transaction rollback", err)
		}
		if _, err := second.Verify(ctx, proof.Domain, proof.Handle, proof.Payload, proof.Verifier); !errors.Is(err, contactadmission.ErrInactive) {
			t.Fatal("final rollback reopened the proof", err)
		}
		var state string
		digest := sha256.Sum256([]byte(proof.Domain + "\x00" + proof.Handle))
		if err := secondPool.QueryRow(ctx, `SELECT state FROM session_auth.contact_code WHERE domain=$1 AND digest=$2`, proof.Domain, digest[:]).Scan(&state); err != nil || state != "claimed" {
			t.Fatalf("committed reservation was not retained: %q (%v)", state, err)
		}
	})
	t.Run("expiry_during_observed_row_wait", func(t *testing.T) {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			t.Fatal(err)
		}
		proof := contactadmission.Code{Domain: "contact", Handle: base64.RawURLEncoding.EncodeToString(raw[:]), LockKey: "test:expiry",
			Payload: []byte("bound fixture"), Verifier: bytes.Repeat([]byte{0x77}, 32), Deadline: time.Now().Add(time.Second), MaxAttempts: 3, Lockout: 15 * time.Minute}
		budget := []contactadmission.Budget{{Key: "contact:login:global:1d", Limit: 10, Window: 24 * time.Hour}}
		if err := first.Reserve(ctx, proof, budget, 100, false); err != nil {
			t.Fatal(err)
		}
		if err := first.Activate(ctx, proof.Domain, proof.Handle); err != nil {
			t.Fatal(err)
		}
		hold, err := firstPool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = hold.Rollback(context.WithoutCancel(ctx)) }()
		digest := sha256.Sum256([]byte(proof.Domain + "\x00" + proof.Handle))
		var deadline time.Time
		if err := hold.QueryRow(ctx, `SELECT deadline FROM session_auth.contact_code WHERE domain=$1 AND digest=$2 FOR UPDATE`, proof.Domain, digest[:]).Scan(&deadline); err != nil {
			t.Fatal(err)
		}
		<-time.After(time.Until(deadline) - 80*time.Millisecond)
		result := make(chan error, 1)
		go func() {
			_, err := second.Verify(ctx, proof.Domain, proof.Handle, proof.Payload, proof.Verifier)
			result <- err
		}()
		wait, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		for {
			var blocked bool
			if err := firstPool.QueryRow(wait, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1::int = ANY(pg_blocking_pids(pid)))`, hold.Conn().PgConn().PID()).Scan(&blocked); err != nil {
				t.Fatal("verification did not demonstrably wait before expiry", err)
			}
			if blocked {
				break
			}
			<-time.After(time.Millisecond)
		}
		<-time.After(time.Until(deadline) + 5*time.Millisecond)
		if err := hold.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-result; !errors.Is(err, contactadmission.ErrInactive) {
			t.Fatal("post-lock expiry did not defeat the proof", err)
		}
		var state string
		if err := firstPool.QueryRow(ctx, `SELECT state FROM session_auth.contact_code WHERE domain=$1 AND digest=$2`, proof.Domain, digest[:]).Scan(&state); err != nil || state != "active" {
			t.Fatal("expired code produced a verification claim", err)
		}
	})
}
