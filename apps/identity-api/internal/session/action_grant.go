package session

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The two ordinary strong-factor methods retain their actual earned assurance.
const (
	ActionGrantUV   = "webauthn_uv"
	ActionGrantTOTP = "totp"
)

// ActionGrant is an immutable reference to spent SQL Step-up evidence. It is
// persisted only as part of a server-owned pending operation. It contains no
// raw grant capability, and cannot authorize a different operation by itself.
// The consumer rechecks it against the primary ledger and its own exact row.
type ActionGrant struct {
	Method                        string
	Parent, Source                uuid.UUID
	Evidence, Contact, Credential [32]byte
	Generation                    int64
	Accepted, Expires, Deadline   time.Time
}

// ActionGrantAuthority is the transaction-only contract used by maintenance
// packages which cannot import the Step-up implementation.
type ActionGrantAuthority struct {
	Consume  func(context.Context, pgx.Tx, Session, string) (ActionGrant, error)
	Validate func(context.Context, pgx.Tx, Session, ActionGrant) error
}
