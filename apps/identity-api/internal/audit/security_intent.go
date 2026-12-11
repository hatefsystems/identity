package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
)

// ErrSecurityIntent deliberately omits SQL diagnostics, identities and payloads.
var ErrSecurityIntent = errors.New("audit: mandatory security intent unavailable")

// EnqueueSecurityChangeTx persists a committed-change obligation in the caller's
// deciding transaction. The caller must roll back on error, and must not call
// this for a rejected mutation, no-op, replay or uncertain previous commit.
// Subject and actor must come from checked account/authority state, not input.
// No email lookup, nested transaction or external operation is performed.
func EnqueueSecurityChangeTx(ctx context.Context, tx pgx.Tx, destination string, subject, actor uuid.UUID, kind string, revision int64, metadata map[string]string) error {
	env, raw, err := PrepareSecurityChangeTx(ctx, tx, subject, actor, kind, revision, metadata)
	if err != nil {
		return err
	}
	return EnqueueSecurityEnvelopeTx(ctx, tx, destination, env, raw)
}

// PrepareSecurityChangeTx allocates the original database-timed audit identity
// without writing it. A deciding transaction with another mandatory intent can
// persist the same canonical bytes with both obligations through its scoped helper.
func PrepareSecurityChangeTx(ctx context.Context, tx pgx.Tx, subject, actor uuid.UUID, kind string, revision int64, metadata map[string]string) (Envelope, []byte, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return Envelope{}, nil, ErrSecurityIntent
	}
	return prepareSecurityChangeTx(ctx, tx, id, subject, actor, APIActorSPIFFEID, kind, revision, metadata)
}

// PrepareOperatorRoleChangeTx uses the original operator operation identity.
// The originating role-notice SQL capability authenticates the workload binding.
func PrepareOperatorRoleChangeTx(ctx context.Context, tx pgx.Tx, id, subject, actor uuid.UUID, spiffe string, revision int64, metadata map[string]string) (Envelope, []byte, error) {
	if spiffe == APIActorSPIFFEID {
		return Envelope{}, nil, ErrSecurityIntent
	}
	return prepareSecurityChangeTx(ctx, tx, id, subject, actor, spiffe, "role", revision, metadata)
}

func prepareSecurityChangeTx(ctx context.Context, tx pgx.Tx, id, subject, actor uuid.UUID, spiffe, kind string, revision int64, metadata map[string]string) (Envelope, []byte, error) {
	if tx == nil || id == uuid.Nil || subject == uuid.Nil || actor == uuid.Nil || revision < 0 {
		return Envelope{}, nil, ErrSecurityIntent
	}
	payload := make(map[string]any, len(metadata)+1)
	for key, value := range metadata {
		if key == "revision" {
			return Envelope{}, nil, ErrSecurityIntent
		}
		payload[key] = value
	}
	payload["revision"] = strconv.FormatInt(revision, 10)
	var at time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&at); err != nil {
		return Envelope{}, nil, ErrSecurityIntent
	}
	at = at.UTC().Truncate(time.Microsecond)
	env, err := NewEnvelope(Event{EventType: "security.change." + kind, ActionStatus: StatusSuccess, SubjectID: &subject, ActorID: actor, ActorSPIFFEID: spiffe, Payload: payload}, id, at)
	if err != nil || env.Validate() != nil {
		return Envelope{}, nil, ErrSecurityIntent
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return Envelope{}, nil, ErrSecurityIntent
	}
	return env, raw, nil
}

// EnqueueSecurityEnvelopeTx persists an already allocated original intent. It is
// useful for transaction-owned distinct facts and explicit installation subjects;
// it never regenerates identity/time or silently treats a conflict as success.
func EnqueueSecurityEnvelopeTx(ctx context.Context, tx pgx.Tx, destination string, env Envelope, raw []byte) error {
	if tx == nil {
		return ErrSecurityIntent
	}
	expected, encodeErr := json.Marshal(env)
	if encodeErr != nil || !bytes.Equal(expected, raw) {
		return ErrSecurityIntent
	}
	decoded, err := DecodeEnvelope(raw)
	if err != nil || decoded.EventID != env.EventID || decoded.SubjectID != env.SubjectID || !decoded.OccurredAt.Equal(env.OccurredAt) || !decoded.validSecurityChange() {
		return ErrSecurityIntent
	}
	if err := db.New(tx).EnqueueSecurityChange(ctx, db.EnqueueSecurityChangeParams{ID: env.EventID, Subject: destination, Payload: string(raw), OccurredAt: pgtype.Timestamptz{Time: env.OccurredAt, Valid: true}}); err != nil {
		return ErrSecurityIntent
	}
	return nil
}

type securityIntentSubjectKey struct{}

// WithSecurityIntentSubject binds checked installation routing, never authority.
// HTTP composition supplies it before domain calls; independent consumers must
// use the same installation subject explicitly. No request field is consulted.
func WithSecurityIntentSubject(ctx context.Context, subject string) context.Context {
	return context.WithValue(ctx, securityIntentSubjectKey{}, subject)
}

// SecurityIntentSubject returns the configured existing audit subject. The
// default matches the installation's existing AUDIT_SUBJECT default.
func SecurityIntentSubject(ctx context.Context) string {
	if subject, ok := ctx.Value(securityIntentSubjectKey{}).(string); ok {
		return subject
	}
	return "identity.audit.logs"
}
