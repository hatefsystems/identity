package securitynotice

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
)

const storeBudget = 5 * time.Second

// ErrDeliveryStore conveys neither a provider failure nor the result of an
// uncertain database commit. It deliberately carries no SQL or PII diagnostics.
var ErrDeliveryStore = errors.New("security notice: delivery state unavailable")

type txStarter interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}

// WorkerRoute describes only one channel and one versioned routing profile.
// The database must separately admit this exact route and worker login.
type WorkerRoute struct {
	ID              uuid.UUID
	Channel         Channel
	Profile, Sender string
	Slots           int
	Timeout         time.Duration
}

// Worker claims and submits only work for one database-authorized route.
type Worker struct {
	pool     txStarter
	route    WorkerRoute
	key      contactproof.Cipher
	provider Provider
	busy     sync.Mutex
}

// NewWorker validates lane-local configuration without claiming work or dialing a provider.
func NewWorker(pool txStarter, route WorkerRoute, key contactproof.Cipher, provider Provider) (*Worker, error) {
	var slots int
	var timeout time.Duration
	switch route.Channel {
	case Email:
		slots, timeout = 4, 15*time.Second
	case SMS:
		slots, timeout = 2, 5*time.Second
	default:
		return nil, ErrDeliveryStore
	}
	if pool == nil || key == nil || provider == nil || route.ID == uuid.Nil || !validNoticeProfile(route.Profile) ||
		(route.Channel == SMS) != (route.Sender == "") || route.Slots < 0 || route.Slots > slots ||
		route.Timeout < 0 || route.Timeout > timeout {
		return nil, ErrDeliveryStore
	}
	if route.Slots == 0 {
		route.Slots = slots
	}
	if route.Timeout == 0 {
		route.Timeout = timeout
	}
	return &Worker{pool: pool, route: route, key: key, provider: provider}, nil
}

// PollStats counts only observed, committed outcomes, never inferences from a
// transport timeout or a lost SQL acknowledgement.
type PollStats struct {
	Claimed, Accepted, Failed, Unknown int
}

type claimed struct {
	binding Binding
	lease   uuid.UUID
	sealed  []byte
}

// Poll takes at most one batch of free slots. The caller can schedule it with
// the existing bounded poller pattern; it never reads another channel's work.
func (w *Worker) Poll(ctx context.Context) (PollStats, error) {
	if !w.busy.TryLock() {
		return PollStats{}, ErrDeliveryStore
	}
	defer w.busy.Unlock()
	var work []claimed
	if err := workerTx(ctx, w.pool, func(ctx context.Context, tx pgx.Tx) error {
		var channel Channel
		var profile string
		if err := tx.QueryRow(ctx, `SELECT channel::text, profile
			FROM public.security_notice_worker_route($1)`, w.route.ID).Scan(&channel, &profile); err != nil ||
			channel != w.route.Channel || profile != w.route.Profile {
			return ErrDeliveryStore
		}
		rows, err := tx.Query(ctx, `SELECT id, source_event_id, account_id, route_id, channel::text, kind,
			locale, policy_revision, template_revision, created_at, send_until, evidence_sha256, lease_id, payload_encrypted
			FROM public.claim_security_notices($1, $2)`, w.route.ID, w.route.Slots)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c claimed
			b := &c.binding
			b.Profile = profile
			if err := rows.Scan(&b.ID, &b.EventID, &b.AccountID, &b.RouteID, &b.Channel, &b.Kind,
				&b.Locale, &b.PolicyRevision, &b.TemplateRevision, &b.CreatedAt, &b.SendUntil,
				&b.EvidenceSHA256, &c.lease, &c.sealed); err != nil {
				return err
			}
			if b.RouteID != w.route.ID || b.Channel != w.route.Channel || len(work) >= w.route.Slots {
				return ErrDeliveryStore
			}
			work = append(work, c)
		}
		return rows.Err()
	}); err != nil {
		return PollStats{}, err
	}
	type result struct {
		state string
		err   error
	}
	results := make(chan result, len(work))
	for _, c := range work {
		go func() {
			state, err := w.submit(ctx, c)
			results <- result{state, err}
		}()
	}
	stats := PollStats{Claimed: len(work)}
	var err error
	for range work {
		r := <-results
		if r.err != nil {
			err = r.err
		}
		switch r.state {
		case "accepted":
			stats.Accepted++
		case "failed":
			stats.Failed++
		case "unknown":
			stats.Unknown++
		}
	}
	return stats, err
}

func (w *Worker) submit(ctx context.Context, c claimed) (string, error) {
	defer clear(c.sealed)
	delivery, err := Open(ctx, w.key, c.binding, c.sealed, w.route.Sender)
	if err != nil {
		return "", workerTx(ctx, w.pool, func(ctx context.Context, tx pgx.Tx) error {
			if errors.Is(err, ErrInvalidSnapshot) {
				_, e := tx.Exec(ctx, `SELECT public.suppress_invalid_security_notice($1, $2)`, c.binding.ID, c.lease)
				return e
			}
			_, e := tx.Exec(ctx, `SELECT public.defer_security_notice($1, $2)`, c.binding.ID, c.lease)
			return e
		})
	}
	defer clear(delivery.Body)

	var attempt uuid.UUID
	var budgetUS int64
	started := time.Now()
	if err := workerTx(ctx, w.pool, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT attempt_id, budget_us FROM public.begin_security_notice($1, $2)`,
			c.binding.ID, c.lease).Scan(&attempt, &budgetUS)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // preflight may have deferred or suppressed the row
		}
		return err
	}); err != nil {
		// An unacknowledged marker never authorizes a call, even if it committed.
		return "", err
	}
	if attempt == uuid.Nil {
		return "", nil
	}

	outcome := ProvedNotSubmitted
	if budgetUS > 0 && ctx.Err() == nil {
		// Anchor the database's remaining budget to BEFORE the transaction so
		// lock waits, clock skew and a slow commit cannot extend the send window.
		deadline := started.Add(min(w.route.Timeout, time.Duration(budgetUS)*time.Microsecond))
		if time.Now().Before(deadline) {
			sendCtx, cancel := context.WithDeadline(ctx, deadline)
			outcome = w.provider.Submit(sendCtx, delivery)
			cancel()
		}
	}
	var state string
	switch outcome {
	case Accepted:
		state = "accepted"
	case ProviderRejected, ProvedNotSubmitted:
		state = "failed"
	default:
		outcome, state = SubmissionUnconfirmed, "unknown"
	}
	var recorded bool
	bookkeeping := context.WithoutCancel(ctx)
	if err := workerTx(bookkeeping, w.pool, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT public.finish_security_notice($1, $2, $3, NULL::bytea)`,
			c.binding.ID, attempt, string(outcome)).Scan(&recorded)
	}); err == nil && recorded {
		return state, nil
	}

	// Resolve bookkeeping only. Never resubmit after an ambiguous result write.
	var observed *string
	if err := workerTx(bookkeeping, w.pool, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT public.read_security_notice_attempt($1, $2)`, c.binding.ID, attempt).Scan(&observed)
	}); err != nil || observed == nil || (*observed != "accepted" && *observed != "failed" && *observed != "unknown") {
		return "", ErrDeliveryStore
	}
	return *observed, nil
}

// MaintenanceStats contains non-attributing counts from the cleanup transaction.
type MaintenanceStats struct {
	Suppressed, Unknown, Scrubbed, Erased, Held, ChargesErased int
}

// Maintain uses the cleanup login. It does not take an encryption key or a
// provider and cannot grant, retry, or reconcile a submission.
func Maintain(ctx context.Context, pool txStarter, batch int) (MaintenanceStats, error) {
	if pool == nil || batch < 1 || batch > 50 {
		return MaintenanceStats{}, ErrDeliveryStore
	}
	var stats MaintenanceStats
	if err := workerTx(ctx, pool, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT suppressed, unknown, scrubbed, erased, held, charges_erased
			FROM public.maintain_security_notices($1)`, batch).Scan(&stats.Suppressed, &stats.Unknown,
			&stats.Scrubbed, &stats.Erased, &stats.Held, &stats.ChargesErased)
	}); err != nil {
		return MaintenanceStats{}, err
	}
	return stats, nil
}

func workerTx(ctx context.Context, pool txStarter, run func(context.Context, pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, storeBudget)
	defer cancel()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return ErrDeliveryStore
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('lock_timeout','2s',true), set_config('statement_timeout','5s',true)`); err != nil {
		return ErrDeliveryStore
	}
	if run(ctx, tx) != nil || tx.Commit(ctx) != nil {
		return ErrDeliveryStore
	}
	return nil
}
