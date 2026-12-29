package webauthn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

const ordinaryStepUpFlow = "ordinary_stepup"

type actionChallenge struct {
	Parent  uuid.UUID        `json:"parent"`
	Pending PendingChallenge `json:"pending"`
}

// lockAction establishes the ordinary management authority before touching an
// action ceremony. The parent is always the request's original admission.
func (s *SQLChallenges) lockAction(ctx context.Context, tx pgx.Tx, sess session.Session) (db.User, error) {
	if s.Authority == nil || sess.SQLSource() == uuid.Nil {
		return db.User{}, session.ErrNoSession
	}
	if err := s.Authority.GuardIdentifierSourceTx(ctx, tx, sess.SQLSource()); err != nil {
		return db.User{}, err
	}
	u, err := session.LockActionTx(ctx, tx, sess)
	if err != nil {
		return db.User{}, err
	}
	if err := session.LockActionContactEvidenceTx(ctx, tx, u.ID); err != nil {
		return db.User{}, err
	}
	return u, s.Authority.CheckOrdinaryEligibility(ctx, db.New(tx), u, sess.AuthVersion)
}

func (s *SQLChallenges) saveStepUp(ctx context.Context, challenge string, pc PendingChallenge) error {
	sess, ok := session.FromContext(ctx)
	proof := dpop.ProofFromContext(ctx)
	if !ok || proof == nil || s.Admission == nil || sess.SQLSource() == uuid.Nil ||
		pc.SessionID != sess.ID || pc.UserRef.String() != sess.UserID || pc.AuthVersion != sess.AuthVersion ||
		pc.DPoPJKT != sess.DPoPJKT || proof.JKT != sess.DPoPJKT || pc.Session.RelyingPartyID != s.RPID ||
		pc.Session.UserVerification != protocol.VerificationRequired {
		return ErrInvalidChallenge
	}
	key, err := session.DecodeThumbprint(sess.DPoPJKT)
	if err != nil {
		return ErrInvalidChallenge
	}
	digest, err := challengeDigest(challenge)
	if err != nil {
		return err
	}
	if _, _, err := encodePendingChallenge(challenge, pc, time.Now()); err != nil {
		return err
	}
	return s.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		u, err := s.lockAction(ctx, tx, sess)
		if err != nil {
			return err
		}
		if !bytes.Equal(pc.Session.UserID, u.WebauthnUserHandle) {
			return ErrInvalidChallenge
		}
		q := db.New(tx)
		at, err := q.SessionDecisionTime(ctx)
		if err != nil {
			return err
		}
		deadline := session.ActionDeadline(sess, pc.Expires, at.Time.Add(5*time.Minute))
		if !pc.Session.Expires.IsZero() {
			deadline = session.ActionDeadline(sess, deadline, pc.Session.Expires)
		}
		pc.Expires = deadline.UTC().Truncate(time.Microsecond)
		pc.Session.Expires = pc.Expires
		binding, err := json.Marshal(actionChallenge{Parent: sess.SQLSource(), Pending: pc})
		if err != nil || len(binding) > maxChallengeBytes || !at.Time.Before(pc.Expires) {
			return ErrChallengeExpired
		}
		if err := q.BeginSessionAttempt(ctx, db.BeginSessionAttemptParams{
			AttemptID: uuid.New(), RequestHash: session.RequestDigest(s.Admission.Realm, "POST /api/v1/auth/stepup/challenge", key, proof.JTI),
			ChallengeHash: digest, Flow: ordinaryStepUpFlow, Account: uuid.NullUUID{UUID: u.ID, Valid: true}, Version: &sess.AuthVersion,
			PolicyRevision: session.SQLPolicyRevision, Key: key, Binding: binding, Opened: at,
			Deadline: pgtype.Timestamptz{Time: pc.Expires, Valid: true},
		}); err != nil {
			return err
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, pc.Expires)
	})
}

func readActionChallenge(src db.SessionAuthAttempt, sess session.Session, challenge string, flow Flow, purpose string) (PendingChallenge, error) {
	var binding actionChallenge
	pc := &binding.Pending
	if json.Unmarshal(src.Binding, &binding) != nil || binding.Parent != sess.SQLSource() ||
		pc.Flow != flow || pc.Purpose != purpose || pc.SessionID != sess.ID || pc.UserRef.String() != sess.UserID || pc.DPoPJKT != sess.DPoPJKT ||
		pc.AuthVersion != sess.AuthVersion || src.Account.UUID != pc.UserRef || !src.Account.Valid ||
		src.Version == nil || *src.Version != sess.AuthVersion || src.PolicyRevision != session.SQLPolicyRevision ||
		!src.Deadline.Valid || !pc.Expires.Equal(src.Deadline.Time) || validatePendingChallenge(challenge, *pc) != nil {
		return PendingChallenge{}, ErrInvalidChallenge
	}
	return *pc, nil
}

// FinishSQLStepUp commits a one-use native UV assertion. earn stages the
// immutable grant evidence in the same transaction as the counter update.
// A reservation is independently durable before expensive native verification.
func (s *Service) FinishSQLStepUp(ctx context.Context, sess session.Session, body []byte, purpose string,
	earn func(context.Context, pgx.Tx, uuid.UUID, db.WebauthnCredential, time.Time, time.Time) (time.Time, error)) error {
	store, ok := s.challenges.(*SQLChallenges)
	if !ok || store.Admission == nil || earn == nil || sess.SQLSource() == uuid.Nil || challengeDPoPJKT(ctx) != sess.DPoPJKT {
		return ErrChallengeStoreUnavailable
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return ErrInvalidResponse
	}
	challenge := parsed.Response.CollectedClientData.Challenge
	digest, err := challengeDigest(challenge)
	if err != nil {
		return err
	}
	key, err := session.DecodeThumbprint(sess.DPoPJKT)
	if err != nil {
		return ErrInvalidChallenge
	}
	owner := uuid.New()
	var source db.SessionAuthAttempt
	var pending PendingChallenge
	err = store.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		u, err := store.lockAction(ctx, tx, sess)
		if err != nil {
			return err
		}
		var id uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT attempt_id FROM session_auth.attempt WHERE flow='ordinary_stepup'
			AND account=$1 AND challenge_hash=$2 AND key=$3 AND state='open'`, u.ID, digest, key).Scan(&id); err != nil {
			return err
		}
		q := db.New(tx)
		locked, err := q.LockSessionAttempt(ctx, id)
		if err != nil {
			return err
		}
		pending, err = readActionChallenge(locked, sess, challenge, FlowStepUp, purpose)
		if err != nil || locked.Flow != ordinaryStepUpFlow || !bytes.Equal(locked.Key, key) ||
			pending.Session.RelyingPartyID != store.RPID || pending.Session.UserVerification != protocol.VerificationRequired {
			return ErrInvalidChallenge
		}
		source, err = q.ReserveSessionAttempt(ctx, db.ReserveSessionAttemptParams{ID: id, Owner: owner, Jkt: key, Revision: session.SQLPolicyRevision})
		if err != nil {
			return err
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, session.ActionDeadline(sess, source.Deadline.Time))
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrChallengeNotFound
	}
	if err != nil {
		return err
	}
	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return ErrUserVerificationRequired
	}
	u, err := s.users.GetUserByID(ctx, pending.UserRef)
	if err != nil || !bytes.Equal(u.WebauthnUserHandle, pending.Session.UserID) || u.AuthVersion != sess.AuthVersion {
		return ErrAccountNotActive
	}
	rows, err := s.creds.ListWebauthnCredentialsByUser(ctx, u.ID)
	if err != nil {
		return err
	}
	cred, err := s.wa.ValidateLogin(newUserAdapter(u, pending.Session.UserID, dbToCredentials(rows)), pending.Session, parsed)
	if err != nil {
		return ErrVerification
	}
	if !cred.Flags.UserVerified {
		return ErrUserVerificationRequired
	}
	if cred.Authenticator.CloneWarning {
		return ErrCredentialCloned
	}
	verified := time.Now().UTC().Truncate(time.Microsecond)
	var target db.WebauthnCredential
	for _, row := range rows {
		if bytes.Equal(row.ID, cred.ID) && bytes.Equal(row.PublicKey, cred.PublicKey) {
			target = row
			break
		}
	}
	if target.UserID != u.ID || !target.CreatedAt.Valid {
		return ErrVerification
	}
	return store.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		live, err := store.lockAction(ctx, tx, sess)
		if err != nil {
			return err
		}
		q := db.New(tx)
		locked, err := q.LockSessionAttempt(ctx, source.AttemptID)
		if err != nil {
			return err
		}
		if locked.Flow != ordinaryStepUpFlow || locked.State != "verifying" || locked.Reserved != (uuid.NullUUID{UUID: owner, Valid: true}) ||
			!bytes.Equal(locked.Binding, source.Binding) || !bytes.Equal(live.WebauthnUserHandle, pending.Session.UserID) ||
			verified.Before(locked.Opened.Time) || !verified.Before(locked.Deadline.Time) {
			return ErrInvalidChallenge
		}
		// Stage the grant's immutable evidence before acquiring credential rows.
		// Any subsequent credential mismatch rolls this insertion back.
		deadline, err := earn(ctx, tx, source.AttemptID, target, verified, locked.Deadline.Time)
		if err != nil {
			return err
		}
		if _, err := lockSQLKey(ctx, q, target); err != nil {
			return err
		}
		current, err := q.GetWebauthnCredential(ctx, target.ID)
		if err != nil {
			return err
		}
		if !sameKeyGeneration(target, current) || current.BackupEligible != cred.Flags.BackupEligible ||
			(int64(cred.Authenticator.SignCount) <= current.SignCount && (cred.Authenticator.SignCount != 0 || current.SignCount != 0)) {
			return ErrCredentialCloned
		}
		n, err := q.UpdateWebauthnSignCount(ctx, db.UpdateWebauthnSignCountParams{ID: current.ID, SignCount: int64(cred.Authenticator.SignCount)})
		if err != nil || n != 1 {
			return ErrVerification
		}
		if err := session.RecheckActionTx(ctx, tx, sess); err != nil {
			return err
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, session.ActionDeadline(sess, deadline, locked.Deadline.Time))
	})
}
