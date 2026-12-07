// Package securityintent delivers only committed ordinary-security audit intent.
// It does not grant authority, sign records or change evidence retention.
package securityintent

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/dbprivilege"
)

// ErrUnavailable is privacy-safe and never contains dependency diagnostics.
var ErrUnavailable = errors.New("security intent: unavailable or unknown coverage")

// Beginner opens a caller-owned READ COMMITTED worker transaction.
type Beginner interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}

// Transport requires a checked synchronous JetStream acknowledgement.
type Transport interface {
	PublishMsg(context.Context, *nats.Msg, ...jetstream.PublishOpt) (*jetstream.PubAck, error)
}

// Options bounds work without imposing an evidence retention period.
type Options struct {
	Subject, Stream                              string
	BatchSize                                    int32
	ProofLimit                                   int32
	PublishTimeout, BatchTimeout, ReconcileDelay time.Duration
}

var subjectPattern = regexp.MustCompile(`^identity\.audit\.[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)

func normalize(o Options) (Options, error) {
	if o.BatchSize == 0 {
		o.BatchSize = 50
	}
	if o.ProofLimit == 0 {
		o.ProofLimit = 1000
	}
	if o.PublishTimeout == 0 {
		o.PublishTimeout = 5 * time.Second
	}
	if o.BatchTimeout == 0 {
		o.BatchTimeout = 30 * time.Second
	}
	if o.ReconcileDelay == 0 {
		o.ReconcileDelay = 30 * time.Second
	}
	if !subjectPattern.MatchString(o.Subject) || len(o.Subject) > 100 || o.BatchSize < 1 || o.BatchSize > 200 || o.ProofLimit < 1 || o.ProofLimit > 1000 || o.PublishTimeout < time.Millisecond || o.PublishTimeout > time.Minute || o.BatchTimeout < o.PublishTimeout || o.BatchTimeout > time.Minute || o.ReconcileDelay < time.Second || o.ReconcileDelay > time.Hour {
		return Options{}, ErrUnavailable
	}
	return o, nil
}

// Worker uses separate provisioned instances for publication and cleanup.
type Worker struct {
	database  Beginner
	transport Transport
	options   Options
}

// New validates resource bounds; it never provisions credentials or stream topology.
func New(database Beginner, transport Transport, options Options) (*Worker, error) {
	if database == nil {
		return nil, ErrUnavailable
	}
	o, err := normalize(options)
	if err != nil {
		return nil, err
	}
	if transport != nil && (o.Stream == "" || len(o.Stream) > 100 || regexp.MustCompile(`^[A-Za-z0-9_-]+$`).MatchString(o.Stream) == false) {
		return nil, ErrUnavailable
	}
	return &Worker{database: database, transport: transport, options: o}, nil
}

// Summary contains bounded aggregate observations, never event/account identifiers.
type Summary struct{ Inspected, BrokerAccepted, DuplicateAcks, SignerIncluded, InclusionPending, Conflicting, Poisoned, Held, ProofPending, VerifiedRemoved, Failures int }

func envelope(id uuid.UUID, raw string, at pgtype.Timestamptz) (audit.Envelope, audit.Digest, error) {
	env, err := audit.DecodeEnvelope([]byte(raw))
	if err != nil || env.EventID != id || !at.Valid || at.InfinityModifier != pgtype.Finite || !env.OccurredAt.Equal(at.Time) || len(raw) > 4096 || env.Security != nil || env.ClientIP != "" || env.UserAgent != "" || len(env.EventType) < len("security.change.") || env.EventType[:len("security.change.")] != "security.change." {
		return audit.Envelope{}, audit.Digest{}, ErrUnavailable
	}
	leaf, err := audit.LeafAudit(audit.AuditRecord{ID: env.EventID.String(), ActorID: env.ActorID, ActorSPIFFEID: env.ActorSPIFFEID, EventType: env.EventType, ActionStatus: env.ActionStatus, ClientIP: env.ClientIP, UserAgent: env.UserAgent, Payload: env.Payload, Timestamp: env.OccurredAt.UTC().Truncate(time.Microsecond)})
	if err != nil {
		return audit.Envelope{}, audit.Digest{}, ErrUnavailable
	}
	return env, leaf, nil
}
func rollback(ctx context.Context, tx pgx.Tx) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = tx.Rollback(cleanup)
}
func backoff(attempts int32, minimum time.Duration) time.Duration {
	shift := min(max(attempts, 0), 6)
	return min(time.Hour, max(minimum, time.Second*time.Duration(1<<shift)))
}

// PublishOnce reconciles before retrying exact original bytes. A PubAck is only
// broker acceptance; included means matching signer content, not chain proof.
func (w *Worker) PublishOnce(ctx context.Context) (Summary, error) {
	var out Summary
	if w.transport == nil {
		return out, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, w.options.BatchTimeout)
	defer cancel()
	tx, err := w.database.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return out, ErrUnavailable
	}
	defer rollback(ctx, tx)
	q := db.New(tx)
	rows, err := q.ClaimSecurityChanges(ctx, db.ClaimSecurityChangesParams{Subject: w.options.Subject, BatchSize: w.options.BatchSize})
	if err != nil {
		return out, ErrUnavailable
	}
	deadline, _ := ctx.Deadline()
	for _, row := range rows {
		if time.Until(deadline) < w.options.PublishTimeout+time.Second {
			break
		}
		out.Inspected++
		_, leaf, decodeErr := envelope(row.ID, row.Payload, row.CreatedAt)
		state := "invalid_envelope"
		accepted := false
		if row.Subject != w.options.Subject {
			return Summary{}, ErrUnavailable
		}
		if decodeErr == nil {
			state, err = q.InspectSecurityChange(ctx, db.InspectSecurityChangeParams{ID: row.ID, Subject: row.Subject, ExpectedLeaf: leaf.Bytes()})
			if err != nil {
				return Summary{}, ErrUnavailable
			}
			switch state {
			case "signer_included":
				out.SignerIncluded++
			case "content_conflict":
				out.Conflicting++
			case "inclusion_unproven":
				out.InclusionPending++
			case "invalid_envelope":
				out.Poisoned++
			case "inclusion_pending":
				out.InclusionPending++
				msg := &nats.Msg{Subject: row.Subject, Data: []byte(row.Payload), Header: nats.Header{}}
				msg.Header.Set(jetstream.MsgIDHeader, row.ID.String())
				msg.Header.Set(jetstream.ExpectedStreamHeader, w.options.Stream)
				publish, cancelPublish := context.WithTimeout(ctx, w.options.PublishTimeout)
				ack, publishErr := w.transport.PublishMsg(publish, msg)
				cancelPublish()
				if publishErr == nil && ack != nil && ack.Stream == w.options.Stream && ack.Sequence > 0 {
					accepted = true
					state = "accepted"
					out.BrokerAccepted++
					if ack.Duplicate {
						out.DuplicateAcks++
					}
				} else {
					state = "publish_unacknowledged"
					out.Failures++
				}
			default:
				return Summary{}, ErrUnavailable
			}
		} else {
			out.Poisoned++
		}
		retry := time.Now().UTC().Add(backoff(row.Attempts, w.options.ReconcileDelay)).Truncate(time.Microsecond)
		changed, err := q.UpdateSecurityDelivery(ctx, db.UpdateSecurityDeliveryParams{ID: row.ID, Subject: row.Subject, Accepted: accepted, RetryAt: pgtype.Timestamptz{Time: retry, Valid: true}, Reason: state})
		if err != nil || !changed {
			return Summary{}, ErrUnavailable
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Summary{}, ErrUnavailable
	}
	return out, nil
}

// CleanupOnce uses separate cleanup capabilities. SQL rechecks original content,
// bounded genesis-relative linkage and holds under the approved global lock order.
// A failed or uncertain commit never reports a verified removal.
func (w *Worker) CleanupOnce(ctx context.Context) (Summary, error) {
	var out Summary
	ctx, cancel := context.WithTimeout(ctx, w.options.BatchTimeout)
	defer cancel()
	listing, err := w.database.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		return out, ErrUnavailable
	}
	rows, err := db.New(listing).ListSecurityCopies(ctx, db.ListSecurityCopiesParams{Subject: w.options.Subject, BatchSize: w.options.BatchSize})
	rollback(ctx, listing)
	if err != nil {
		return out, ErrUnavailable
	}
	for _, row := range rows {
		if ctx.Err() != nil {
			return out, ErrUnavailable
		}
		out.Inspected++
		_, leaf, decodeErr := envelope(row.ID, row.Payload, row.CreatedAt)
		tx, err := w.database.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			return out, ErrUnavailable
		}
		state, err := func() (string, error) {
			defer rollback(ctx, tx)
			q := db.New(tx)
			state := "invalid_envelope"
			if decodeErr == nil {
				var err error
				state, err = q.CleanupSecurityChange(ctx, db.CleanupSecurityChangeParams{ID: row.ID, Subject: w.options.Subject, ExpectedLeaf: leaf.Bytes(), ProofLimit: w.options.ProofLimit})
				if err != nil {
					return "", err
				}
			}
			if state != "verified_removed" && state != "unavailable" {
				updated, err := q.DeferSecurityCleanup(ctx, db.DeferSecurityCleanupParams{ID: row.ID, Subject: w.options.Subject, State: state})
				if err != nil || !updated {
					return "", ErrUnavailable
				}
			}
			if err := tx.Commit(ctx); err != nil {
				return "", err
			}
			return state, nil
		}()
		if err != nil {
			return out, ErrUnavailable
		}
		switch state {
		case "verified_removed":
			out.VerifiedRemoved++
		case "held":
			out.Held++
		case "proof_pending":
			out.ProofPending++
		case "invalid_envelope":
			out.Poisoned++
		case "content_conflict":
			out.Conflicting++
		case "inclusion_pending":
			out.InclusionPending++
		default:
			out.Failures++
		}
	}
	return out, nil
}

// Probe validates effective inherited privileges and exact workload routing. It
// rejects table mutation, ownership, broad memberships and cross-lane capabilities.
func Probe(ctx context.Context, q db.DBTX, subject, mode string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	functions := []string{"public.inspect_security_change(uuid,text,bytea)", "public.security_change_backlog(text)"}
	switch mode {
	case "publish":
		functions = append(functions, "public.claim_security_changes(text,integer)", "public.update_security_delivery(uuid,text,boolean,timestamptz,text)")
	case "cleanup":
		functions = append(functions, "public.list_security_copies(text,integer)", "public.cleanup_security_change(uuid,text,bytea,integer)", "public.defer_security_cleanup(uuid,text,text)")
	default:
		return ErrUnavailable
	}
	if err := dbprivilege.Check(ctx, q, dbprivilege.Contract{Functions: functions, Guards: []dbprivilege.Guard{{Table: "public.event_outbox", Name: "security_change_outbox_guard", Function: "public.security_change_outbox_guard()", Type: 31}}}); err != nil {
		return ErrUnavailable
	}
	if _, err := db.New(q).SecurityChangeBacklog(ctx, subject); err != nil {
		return ErrUnavailable
	}
	return nil
}
