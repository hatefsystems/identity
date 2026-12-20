//go:build integration

package server

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
	"github.com/hatefsystems/identity/apps/identity-api/internal/rbac"
)

// T22A-X01 / TEST14. Observe the real CP03 RBAC preamble from a fourth
// connection. Neither ordinary actor has the permission; denial is expected,
// not a deadlock, lock timeout or an error from a competing transaction.
func TestT22AOpposingActorTargetOrder(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	a, b := f.account(t, "passkey_only", false).user, f.account(t, "passkey_only", false).user
	if a.ID.String() > b.ID.String() {
		a, b = b, a
	}
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	var workers sync.WaitGroup
	var opened []pgx.Tx
	defer func() {
		cancel()
		workers.Wait()
		for _, tx := range opened {
			_ = tx.Rollback(f.ctx)
		}
	}()
	begin := func() pgx.Tx {
		tx, err := f.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		opened = append(opened, tx)
		return tx
	}
	for _, reverse := range []bool{false, true} {
		block := begin()
		if _, err := block.Exec(ctx, "SELECT id FROM users WHERE id=$1 FOR UPDATE", a.ID); err != nil {
			_ = block.Rollback(ctx)
			t.Fatal(err)
		}
		first, second := begin(), begin()
		wait := func(pid, blocker uint32) {
			t.Helper()
			for {
				var waiting bool
				err := f.pool.QueryRow(ctx, "SELECT $1::int=ANY(pg_blocking_pids($2::int))",
					blocker, pid).Scan(&waiting)
				if err != nil {
					t.Fatal(err)
				}
				if waiting {
					return
				}
				select {
				case <-ctx.Done():
					t.Fatal("missing observed lock dependency")
				case <-time.After(time.Millisecond):
				}
			}
		}
		run := func(tx pgx.Tx, reversed bool) <-chan error {
			done := make(chan error, 1)
			actor, target := a, b
			if reversed {
				actor, target = target, actor
			}
			workers.Go(func() {
				err := pglock.LockSessionPolicy(ctx, tx)
				if err == nil {
					err = rbac.LockAuthorized(ctx, tx, actor.ID, []uuid.UUID{target.ID}, "users.read", actor.AuthVersion)
				}
				done <- err
			})
			return done
		}
		pid1, pid2 := first.Conn().PgConn().PID(), second.Conn().PgConn().PID()
		one := run(first, reverse)
		wait(pid1, block.Conn().PgConn().PID())
		two := run(second, !reverse)
		wait(pid2, pid1)
		if err := block.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		for _, waiter := range []struct {
			tx   pgx.Tx
			done <-chan error
		}{{first, one}, {second, two}} {
			err := <-waiter.done
			if rollback := waiter.tx.Rollback(ctx); rollback != nil || !errors.Is(err, rbac.ErrForbidden) {
				t.Fatalf("unexpected RBAC outcome: %v, rollback: %v", err, rollback)
			}
		}
	}
}
