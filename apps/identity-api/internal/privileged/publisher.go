package privileged

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// PublishMetadata writes a verified snapshot using the independently
// provisioned publisher role on the checked primary. A successful publish
// does not admit profiles or change ordinary authentication policy.
func PublishMetadata(ctx context.Context, primary session.PrimaryDB, snapshot Snapshot) error {
	if !snapshot.productionSignature || !snapshot.current(time.Now()) || snapshot.digest == [32]byte{} {
		return ErrDenied
	}
	return primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		published, err := db.New(tx).PublishPrivilegedMetadata(ctx, db.PublishPrivilegedMetadataParams{
			RevisionNumber: snapshot.number, Digest: snapshot.digest[:],
			ValidatedAt: asTimestamp(snapshot.validated), SignedNextUpdate: asTimestamp(snapshot.nextUpdate),
			ExpiresAt: asTimestamp(snapshot.validUntil),
		})
		if err != nil {
			return err
		}
		if !published {
			return ErrDenied
		}
		return nil
	})
}

func asTimestamp(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC().Truncate(time.Microsecond), Valid: true}
}
