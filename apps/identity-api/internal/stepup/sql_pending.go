package stepup

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// ValidateSQLGrantTx rechecks an acknowledged pending operation's original
// authority. The caller holds the parent and pending-row locks and must include
// the returned binding's Deadline in the final post-intent deadline check.
func ValidateSQLGrantTx(ctx context.Context, tx pgx.Tx, sess session.Session, grant session.ActionGrant) error {
	if tx == nil || grant.Parent == uuid.Nil || grant.Parent != sess.SQLSource() || grant.Source == uuid.Nil ||
		grant.Evidence == ([32]byte{}) || grant.Contact == ([32]byte{}) || grant.Deadline.After(grant.Expires) ||
		grant.Accepted.Before(sess.CreatedAt) || grant.Expires.After(grant.Accepted.Add(maxTokenTTL)) {
		return ErrInvalidGrant
	}
	account, err := uuid.Parse(sess.UserID)
	if err != nil {
		return ErrInvalidGrant
	}
	key, err := session.DecodeThumbprint(sess.DPoPJKT)
	if err != nil {
		return ErrInvalidGrant
	}
	q := db.New(tx)
	contact, err := contactBinding(ctx, q, account)
	if err != nil || contact != grant.Contact {
		return ErrInvalidGrant
	}
	var spent time.Time
	if err := tx.QueryRow(ctx, `SELECT accepted FROM session_auth.proof_use WHERE realm=$1 AND key=$2 AND jti_hash=$3 AND valid_through=$4`,
		sqlSpendRealm, key, grant.Evidence[:], grant.Expires).Scan(&spent); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidGrant
		}
		return err
	}
	if spent.Before(grant.Accepted) || !spent.Before(grant.Deadline) {
		return ErrInvalidGrant
	}
	switch grant.Method {
	case session.ActionGrantTOTP:
		if !sess.Evidence.TOTP || grant.Credential != ([32]byte{}) || grant.Evidence != sha256.Sum256(grant.Source[:]) {
			return ErrInvalidGrant
		}
		generation, err := q.CurrentTOTPGeneration(ctx, account)
		if err != nil || generation != grant.Generation {
			return ErrInvalidGrant
		}
		var step int64
		var accepted, until time.Time
		err = tx.QueryRow(ctx, `SELECT f.step,f.accepted,f.valid_through FROM session_auth.accepted_step f
			JOIN public.users u ON u.id=f.account WHERE f.purpose='stepup' AND f.source_id=$1 AND f.account=$2 AND f.generation=$3
			AND u.is_mfa_enabled AND octet_length(u.mfa_totp_secret_encrypted)>0`, grant.Source, account, generation).Scan(&step, &accepted, &until)
		if err != nil || !accepted.Equal(grant.Accepted) || !validSQLStep(sess.CreatedAt, accepted, step, until, grant.Expires, spent) {
			return ErrInvalidGrant
		}
	case session.ActionGrantUV:
		if grant.Generation != 0 || grant.Credential == ([32]byte{}) {
			return ErrInvalidGrant
		}
		var ok bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM session_auth.proof_use p JOIN session_auth.attempt a ON a.attempt_id=$4
			WHERE p.realm=$1 AND p.key=$2 AND p.jti_hash=$3 AND a.flow='ordinary_stepup' AND a.account=$5
			AND a.key=p.key AND a.version=$6 AND a.policy_revision=$7 AND a.state='verifying' AND a.reserved IS NOT NULL
			AND p.accepted=$8 AND p.valid_through=$9 AND p.accepted>=a.opened AND p.valid_through<=a.deadline)`,
			sqlUVEarnRealm, key, grant.Evidence[:], grant.Source, account, sess.AuthVersion, session.SQLPolicyRevision, grant.Accepted, grant.Expires).Scan(&ok)
		if err != nil || !ok {
			return ErrInvalidGrant
		}
		if _, err := q.LockWebauthnCredentialsByUser(ctx, account); err != nil {
			return err
		}
		rows, err := q.ListWebauthnCredentialsByUser(ctx, account)
		if err != nil {
			return err
		}
		found := false
		for _, row := range rows {
			found = found || uvCredentialDigest(row) == grant.Credential
		}
		if !found {
			return ErrInvalidGrant
		}
	default:
		return ErrInvalidGrant
	}
	if err := session.RecheckActionTx(ctx, tx, sess); err != nil {
		return err
	}
	liveContact, err := contactBinding(ctx, q, account)
	if err != nil || liveContact != grant.Contact {
		return ErrInvalidGrant
	}
	now, err := q.SessionDecisionTime(ctx)
	if err != nil || !now.Time.Before(session.ActionDeadline(sess, grant.Deadline)) {
		return ErrInvalidGrant
	}
	return nil
}
