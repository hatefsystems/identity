package privileged

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// ContainHardware commits a denial under the restricted operator login. An
// unknown commit is never retried here. Consult the original receipt instead.
func ContainHardware(ctx context.Context, primary session.PrimaryDB, operation, account, device uuid.UUID) error {
	if operation == uuid.Nil || account == uuid.Nil || device == uuid.Nil {
		return ErrDenied
	}
	return primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		ok, err := db.New(tx).ContainPrivilegedHardware(ctx, db.ContainPrivilegedHardwareParams{
			OperationID: operation, Account: account, Device: device,
		})
		if err != nil {
			return err
		}
		if !ok {
			return ErrDenied
		}
		return nil
	})
}

// ConfirmContainment is a read-only check of the original operator's receipt.
// A false result does not establish that an unknown commit rolled back.
func ConfirmContainment(ctx context.Context, primary session.PrimaryDB, operation, account, device uuid.UUID) (bool, error) {
	if primary.Pool == nil || operation == uuid.Nil || account == uuid.Nil || device == uuid.Nil {
		return false, ErrDenied
	}
	return db.New(primary.Pool).ConfirmPrivilegedContainment(ctx, db.ConfirmPrivilegedContainmentParams{
		OperationID: operation, Account: account, Device: device,
	})
}
