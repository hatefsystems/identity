package webauthn

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// recoveryContact checks the existing restricted SID. Its SQL fence was
// created with the destructive code use. Only credential commit consumes it.
func (s *Service) recoveryContact(ctx context.Context, users UserStore, user db.User, sid string, consume bool) (time.Time, error) {
	current, ok := session.FromContext(ctx)
	q, sql := users.(*db.Queries)
	if !sql || !ok || current.Kind != session.KindRecoveryEnrollment || current.ID != sid ||
		current.UserID != user.ID.String() || !current.AuthVersionSet || current.AuthVersion != user.AuthVersion {
		return time.Time{}, ErrRegistrationUnauthorized
	}
	binding, err := contactproof.BindRecoveryEmail(s.policy.ContactCipher)(ctx, q, user)
	if err != nil || binding == "" {
		return time.Time{}, ErrRegistrationUnauthorized
	}
	handle := sha256.Sum256([]byte(sid))
	basis := sha256.Sum256([]byte(binding))
	deadline, err := q.TakeRecoveryFence(ctx, db.TakeRecoveryFenceParams{Handle: handle[:], UserID: user.ID, Basis: basis[:], Enrollment: true, Consume: consume})
	if err != nil || !deadline.Valid {
		return time.Time{}, ErrRegistrationUnauthorized
	}
	return session.ActionDeadline(current, deadline.Time), nil
}

func lockRecoveryContact(ctx context.Context, tx pgx.Tx, user db.User) error {
	if err := session.RequireRepairBarrierClearTx(ctx, tx, user.ID); err != nil {
		return err
	}
	return session.LockActionContactEvidenceTx(ctx, tx, user.ID)
}
