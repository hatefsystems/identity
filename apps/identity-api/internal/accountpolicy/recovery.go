package accountpolicy

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
)

// ErrLastRecoveryContact is distinct from T23's last ownership proof.
var ErrLastRecoveryContact = errors.New("accountpolicy: another recovery-eligible contact is required")

// CheckContactTransitionTx follows CheckResulting and authorization. A
// replacement cannot spend the last eligible association. Removal always
// requires a surviving eligible alternative, even when neither was eligible.
func CheckContactTransitionTx(ctx context.Context, tx pgx.Tx, cipher contactproof.Cipher, user db.User, target, operation string) (time.Time, error) {
	// Missing evidence can earn fresh ownership. An unreadable envelope
	// cannot be silently overwritten as though it were absent.
	if _, err := contactproof.Read(ctx, db.New(tx), cipher, user.ID, target); err != nil {
		return time.Time{}, err
	}
	if operation != "removed" && operation != "replaced" {
		return time.Time{}, nil
	}
	alternate := contactproof.Email
	if target == contactproof.Email {
		alternate = contactproof.Phone
	}
	if _, err := contactproof.Read(ctx, db.New(tx), cipher, user.ID, alternate); err != nil {
		return time.Time{}, err
	}
	survivor, err := contactproof.RecoveryTx(ctx, tx, cipher, user, alternate)
	if err != nil {
		return time.Time{}, err
	}
	if survivor.Eligible {
		return time.Time{}, nil
	}
	if operation == "replaced" {
		current, err := contactproof.RecoveryTx(ctx, tx, cipher, user, target)
		if err != nil {
			return time.Time{}, err
		}
		if !current.Eligible {
			// If the sole cooling association matures during a later write
			// wait, the final clock check must roll the replacement back.
			return current.EligibleAt, nil
		}
	}
	return time.Time{}, ErrLastRecoveryContact
}
