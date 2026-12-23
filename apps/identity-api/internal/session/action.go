package session

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
)

// The attempt identifies both immutable evidence rows. Retain the admission
// bounds separately from the public session fields: even a concurrent,
// legitimate touch must not extend a request already in flight.
type actionParent struct {
	account, sid, source    uuid.UUID
	cookie, key, credential [32]byte
	version, policy, factor int64
	issued, idle, absolute  time.Time
	evidence                Evidence
}

// SQLSource is an evidence identity, not an authenticator.
func (s Session) SQLSource() uuid.UUID { return s.sql.source }

// ActionDeadline takes required bounds only. A missing bound expires closed.
func ActionDeadline(s Session, limits ...time.Time) time.Time {
	d := earlier(s.IdleExpiry, s.AbsoluteExpiry)
	if s.sql.source != uuid.Nil {
		d = earlier(d, earlier(s.sql.idle, s.sql.absolute))
	}
	for _, t := range limits {
		d = earlier(d, t)
	}
	return d
}

func (p actionParent) session() Session {
	return Session{
		ID: p.sid.String(), UserID: p.account.String(), Kind: KindAuthenticated,
		AuthVersionSet: true, AuthVersion: p.version, Evidence: p.evidence,
		DPoPJKT:   base64.RawURLEncoding.EncodeToString(p.key[:]),
		CreatedAt: p.issued, IdleExpiry: p.idle, AbsoluteExpiry: p.absolute, sql: p,
	}
}

func actionSession(r db.LookupNormalSessionRow) (Session, error) {
	if r.Account == uuid.Nil || r.Sid == uuid.Nil || r.AttemptID == uuid.Nil ||
		r.Revoked.Valid || r.Category != "ordinary" || r.PolicyRevision != SQLPolicyRevision ||
		r.Version < 0 || r.CredentialGeneration != r.Version || len(r.CookieHash) != 32 || len(r.Key) != 32 ||
		!r.Verified.Valid || !r.Completed.Valid || !r.Issued.Valid || !r.LastSeen.Valid ||
		!r.IdleUntil.Valid || !r.AbsoluteUntil.Valid {
		return Session{}, ErrNoSession
	}
	p := actionParent{
		account: r.Account, sid: r.Sid, source: r.AttemptID, version: r.Version, policy: r.PolicyRevision,
		cookie: [32]byte(r.CookieHash), key: [32]byte(r.Key),
		issued: r.Issued.Time.UTC(), idle: r.IdleUntil.Time.UTC(), absolute: r.AbsoluteUntil.Time.UTC(),
	}
	switch {
	case r.Method == MethodPassword && !r.Uv && r.CredentialRef == nil:
		p.evidence = PrimaryEvidence(MethodPassword, UVNotApplicable, "password", r.Verified.Time)
	case r.Method == MethodPasskey && r.Uv && len(r.CredentialRef) == 32:
		p.credential = [32]byte(r.CredentialRef)
		p.evidence = PrimaryEvidence(MethodPasskey, UVVerified, base64.RawURLEncoding.EncodeToString(r.CredentialRef), r.Verified.Time)
	default:
		return Session{}, ErrNoSession
	}
	p.evidence.Earned.Profile = ProfileNormal
	p.evidence.Earned.CompletedAt = r.Completed.Time.UTC()
	switch {
	case r.Mechanism == "none" && !r.RequiresMfa && r.FactorGeneration == nil && r.Step == nil && !r.FactorAt.Valid:
	case r.Mechanism == "totp" && r.RequiresMfa && r.FactorGeneration != nil && *r.FactorGeneration > 0 && r.Step != nil && r.FactorAt.Valid:
		p.factor = *r.FactorGeneration
		p.evidence.TOTP = true
		p.evidence.Earned.TOTPStep = *r.Step
		p.evidence.Earned.TOTPVerifiedAt = r.FactorAt.Time.UTC()
	default:
		return Session{}, ErrNoSession
	}
	s := p.session()
	s.LastSeenAt = r.LastSeen.Time.UTC()
	if !validSession(s) || !s.Evidence.Admits(ProfileNormal, r.RequiresMfa, false) {
		return Session{}, ErrNoSession
	}
	return s, nil
}

// ResolveActionTx captures the exact parent before DPoP, hashing and other
// expensive work. This read does not touch activity or authorize a write.
func ResolveActionTx(ctx context.Context, tx pgx.Tx, cookie []byte) (Session, error) {
	if len(cookie) != 32 {
		return Session{}, ErrNoSession
	}
	row, err := ResolveNormalTx(ctx, tx, cookie, uuid.Nil, uuid.Nil, nil, time.Time{})
	if err != nil {
		return Session{}, err
	}
	return actionSession(row)
}

// LockActionTx is for one ordinary self-service actor only. Acquire any
// username guard first. Multi-subject CP03 operations use their own sorted
// preamble; iterating this function would invert account and user locks.
func LockActionTx(ctx context.Context, tx pgx.Tx, s Session) (db.User, error) {
	p := s.sql
	if tx == nil || p.source == uuid.Nil || !validSession(s) {
		return db.User{}, ErrNoSession
	}
	u, err := LockSQLAccountTx(ctx, tx, p.account, false)
	if err != nil {
		return db.User{}, err
	}
	q := db.New(tx)
	if _, err = q.LockNormalSID(ctx, db.LockNormalSIDParams{Sid: p.sid, Account: p.account}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return db.User{}, ErrNoSession
		}
		return db.User{}, err
	}
	if err = RecheckActionTx(ctx, tx, s); err != nil {
		return db.User{}, err
	}
	if u.ID != p.account || u.AuthVersion != p.version || u.PrivilegedGoverned ||
		u.Status != "active" || u.DeletedAt.Valid || len(u.UsernameKey) != 32 {
		return db.User{}, ErrAccountIneligible
	}
	if s.Evidence.PrimaryMethod == MethodPassword {
		if u.PasswordHash == nil || *u.PasswordHash == "" {
			return db.User{}, ErrAccountIneligible
		}
		return u, nil
	}
	// Credential writers serialize on the same owner. This is a fresh read,
	// not a class-9 row lock ahead of contact and proof rows.
	keys, err := q.ListWebauthnCredentialsByUser(ctx, u.ID)
	if err != nil {
		return db.User{}, err
	}
	for _, key := range keys {
		if key.UserID == u.ID && sha256.Sum256(key.ID) == p.credential && len(key.PublicKey) != 0 {
			return u, nil
		}
	}
	return db.User{}, ErrAccountIneligible
}

// RecheckActionTx runs in a new statement under the original locks. Call
// before the authorized mutation invalidates its own parent. After staging
// writes and intents, CheckDecisionDeadlineTx must be the final operation.
func RecheckActionTx(ctx context.Context, tx pgx.Tx, s Session) error {
	p := s.sql
	expected := p.session()
	expected.LastSeenAt = s.LastSeenAt
	if p.source == uuid.Nil || s != expected || !validSession(s) {
		return ErrNoSession
	}
	row, err := ResolveNormalTx(ctx, tx, p.cookie[:], p.account, p.sid, p.key[:], ActionDeadline(s))
	if err != nil {
		return err
	}
	live, err := actionSession(row)
	if err != nil || live.IdleExpiry.Before(p.idle) || live.LastSeenAt.Before(s.LastSeenAt) {
		return ErrNoSession
	}
	live.sql.idle = p.idle
	if live.sql != p {
		return ErrNoSession
	}
	return nil
}

// LockActionContactEvidenceTx pins the two current associations in stable
// channel order for contact and factor-maintenance writers. Call after SID
// admission, before contact-code, pending-operation or credential locks.
func LockActionContactEvidenceTx(ctx context.Context, tx pgx.Tx, account uuid.UUID) error {
	rows, err := tx.Query(ctx, "SELECT channel FROM public.contact_verification_evidence WHERE user_id=$1 ORDER BY channel FOR UPDATE", account)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
	}
	return rows.Err()
}
