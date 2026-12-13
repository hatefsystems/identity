package privileged

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// ActionScope identifies an admitted administrative operation and its exact target.
type ActionScope struct {
	Purpose string
	Target  uuid.UUID
}

// Hardware-bound action purposes use the same IDs as their required permission.
const (
	ActionUserStatusWrite = "admin.users.status.write"
	ActionUserReadPII     = "admin.users.read.pii"
)

func (s ActionScope) valid() bool {
	return s.Target != uuid.Nil && (s.Purpose == ActionUserStatusWrite || s.Purpose == ActionUserReadPII)
}

// ConsumeActionProofTx consumes the proof in the transaction that executes the
// protected operation. Callers with additional account locks acquire the SQL
// policy guard first and take the account locks in UUID order.
func (l HardwareLogin) ConsumeActionProofTx(ctx context.Context, tx pgx.Tx, account, sid, source uuid.UUID, cookie string, scope ActionScope) error {
	if !scope.valid() || tx == nil || source == uuid.Nil {
		return ErrDenied
	}
	key, cookieHash, err := l.reauthenticationBinding(ctx, account, sid, cookie)
	if err != nil {
		return err
	}
	if _, err := session.LockSQLAccountTx(ctx, tx, account, false); err != nil {
		return err
	}
	if err := l.Authority.VerifyContact(ctx, db.New(tx), account); err != nil {
		return err
	}
	return enrollmentDecision(ctx, tx, `SELECT privileged_auth.consume_action_assertion_v1($1,$2,$3,$4,$5,$6,$7)`,
		source, account, sid, cookieHash, key, scope.Purpose, scope.Target)
}

// PresentedActor resolves the account and revision behind the cookie and browser
// proof. The deciding operation must independently revalidate live authority.
func (l HardwareLogin) PresentedActor(ctx context.Context, sid uuid.UUID, cookie string) (uuid.UUID, int64, error) {
	proof := dpop.ProofFromContext(ctx)
	if proof == nil || sid == uuid.Nil {
		return uuid.Nil, 0, ErrDenied
	}
	key, err := session.DecodeThumbprint(proof.JKT)
	if err != nil {
		return uuid.Nil, 0, ErrDenied
	}
	digest, err := session.CapabilityDigest(cookie)
	if err != nil {
		return uuid.Nil, 0, ErrDenied
	}
	var account uuid.UUID
	var version int64
	err = l.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT s.account,p.version FROM session_auth.browser_session s
			JOIN session_auth.primary_evidence p ON p.attempt_id=s.attempt_id AND p.account=s.account
			WHERE s.sid=$1 AND s.cookie_hash=$2 AND p.key=$3 AND p.category='privileged'
			  AND privileged_auth.fresh_parent_v1(s.account,s.sid,s.cookie_hash,p.key)`,
			sid, digest, key).Scan(&account, &version)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDenied
		}
		return err
	})
	if err != nil {
		return uuid.Nil, 0, err
	}
	return account, version, nil
}

// AuthorizeParentTx checks live authority and verified contact in the caller's
// transaction. This also keeps the SQL policy and account guards through commit.
func (l HardwareLogin) AuthorizeParentTx(ctx context.Context, tx pgx.Tx, account, sid uuid.UUID, cookie string) error {
	key, digest, err := l.reauthenticationBinding(ctx, account, sid, cookie)
	if err != nil {
		return err
	}
	if _, err := session.LockSQLAccountTx(ctx, tx, account, false); err != nil {
		return err
	}
	if err := l.Authority.VerifyContact(ctx, db.New(tx), account); err != nil {
		return err
	}
	return enrollmentDecision(ctx, tx, `SELECT privileged_auth.fresh_parent_v1($1,$2,$3,$4)`, account, sid, digest, key)
}
