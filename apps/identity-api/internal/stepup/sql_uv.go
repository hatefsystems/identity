package stepup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/webauthn"
)

const (
	sqlUVBytes     = sqlTokenBytes + 16 + 32
	sqlUVEarnRealm = "session_auth/stepup/webauthn/earned/v1"
)

// The digest pins the exact registration, excluding the mutable sign counter
// and cosmetic name. Re-registering an identifier cannot substitute evidence.
func uvCredentialDigest(c db.WebauthnCredential) [32]byte {
	if c.UserID == uuid.Nil || len(c.ID) == 0 || len(c.PublicKey) == 0 || !c.CreatedAt.Valid {
		return [32]byte{}
	}
	return [32]byte(session.RequestDigest("session_auth/stepup/credential/v1", c.UserID.String(), c.ID,
		base64.RawURLEncoding.EncodeToString(c.PublicKey)+":"+c.CreatedAt.Time.UTC().Format(time.RFC3339Nano)))
}

func uvGrantHash(token string, sess session.Session, contact [32]byte, purpose string) [32]byte {
	// The first component pins the same immutable CP02 parent and policy as
	// TOTP. The token itself includes the ceremony and credential commitment.
	source := sqlSourceDigest(token, sess, sess.SQLSource(), sess.AuthVersion, contact, purpose)
	return sha256.Sum256(append([]byte("session_auth/stepup/webauthn/v1\x00"), source[:]...))
}

func (s *SQL) verifyUV(ctx context.Context, sess session.Session, p VerifyParams) (string, time.Time, error) {
	if s.Passkeys == nil || p.Code != "" || len(p.Assertion) == 0 {
		return "", time.Time{}, ErrUnsupportedMethod
	}
	if err := s.charge(ctx, p.UserID, p.ClientIP); err != nil {
		return "", time.Time{}, err
	}
	var token string
	var expiry time.Time
	err := s.Passkeys.FinishSQLStepUp(ctx, sess, p.Assertion, p.Purpose, func(ctx context.Context, tx pgx.Tx, ceremony uuid.UUID, credential db.WebauthnCredential, verified, ceremonyDeadline time.Time) (time.Time, error) {
		expiry = session.ActionDeadline(sess, verified.Add(s.TTL), ceremonyDeadline).Truncate(time.Microsecond)
		if !verified.Before(expiry) {
			return time.Time{}, ErrInvalidCredentials
		}
		base, err := newSQLToken(expiry)
		if err != nil {
			return time.Time{}, err
		}
		raw, err := base64.RawURLEncoding.DecodeString(base)
		if err != nil {
			return time.Time{}, err
		}
		credentialDigest := uvCredentialDigest(credential)
		if credentialDigest == ([32]byte{}) || ceremony == uuid.Nil || credential.UserID != p.UserID {
			return time.Time{}, ErrInvalidCredentials
		}
		raw = append(raw, ceremony[:]...)
		raw = append(raw, credentialDigest[:]...)
		token = base64.RawURLEncoding.EncodeToString(raw)
		clear(raw)
		key, err := session.DecodeThumbprint(sess.DPoPJKT)
		if err != nil {
			return time.Time{}, ErrInvalidCredentials
		}
		q := db.New(tx)
		contact, err := contactBinding(ctx, q, p.UserID)
		if err != nil {
			return time.Time{}, err
		}
		now, err := q.SessionDecisionTime(ctx)
		if err != nil || verified.Before(sess.CreatedAt) || verified.After(now.Time) || !now.Time.Before(expiry) {
			return time.Time{}, ErrInvalidCredentials
		}
		tag := uvGrantHash(token, sess, contact, p.Purpose)
		n, err := q.InsertBrowserProof(ctx, db.InsertBrowserProofParams{Realm: sqlUVEarnRealm, Key: key, JtiHash: tag[:],
			Accepted: pgtype.Timestamptz{Time: verified, Valid: true}, ValidThrough: pgtype.Timestamptz{Time: expiry, Valid: true}})
		if err != nil {
			return time.Time{}, err
		}
		if n != 1 {
			return time.Time{}, ErrInvalidCredentials
		}
		return expiry, nil
	})
	if err != nil {
		switch {
		case errors.Is(err, webauthn.ErrUserVerificationRequired):
			err = ErrUserVerificationRequired
		case errors.Is(err, webauthn.ErrInvalidResponse), errors.Is(err, webauthn.ErrVerification), errors.Is(err, webauthn.ErrInvalidChallenge),
			errors.Is(err, webauthn.ErrChallengeNotFound), errors.Is(err, webauthn.ErrChallengeExpired), errors.Is(err, webauthn.ErrCredentialCloned),
			errors.Is(err, webauthn.ErrAccountNotActive), errors.Is(err, webauthn.ErrCredentialNotFound):
			err = ErrInvalidCredentials
		}
		return "", time.Time{}, err
	}
	if !time.Now().Before(expiry) {
		return "", time.Time{}, ErrInvalidCredentials
	}
	return token, expiry, nil
}

func consumeUVTx(ctx context.Context, tx pgx.Tx, sess session.Session, token, purpose string, grant *session.ActionGrant) (time.Time, error) {
	if tx == nil || sess.SQLSource() == uuid.Nil {
		return time.Time{}, ErrInvalidGrant
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != sqlUVBytes || base64.RawURLEncoding.EncodeToString(raw) != token {
		return time.Time{}, ErrInvalidGrant
	}
	expiry, err := sqlExpiry(base64.RawURLEncoding.EncodeToString(raw[:sqlTokenBytes]))
	if err != nil {
		return time.Time{}, err
	}
	ceremony := uuid.UUID(raw[sqlTokenBytes : sqlTokenBytes+16])
	credential := [32]byte(raw[sqlTokenBytes+16:])
	if ceremony == uuid.Nil || credential == ([32]byte{}) {
		return time.Time{}, ErrInvalidGrant
	}
	account, err := uuid.Parse(sess.UserID)
	if err != nil {
		return time.Time{}, ErrInvalidGrant
	}
	key, err := session.DecodeThumbprint(sess.DPoPJKT)
	if err != nil {
		return time.Time{}, ErrInvalidGrant
	}
	q := db.New(tx)
	contact, err := contactBinding(ctx, q, account)
	if err != nil {
		return time.Time{}, err
	}
	tag := uvGrantHash(token, sess, contact, purpose)
	var accepted, expires, ceremonyDeadline time.Time
	err = tx.QueryRow(ctx, `SELECT p.accepted,p.valid_through,a.deadline FROM session_auth.proof_use p
		JOIN session_auth.attempt a ON a.attempt_id=$4
		WHERE p.realm=$1 AND p.key=$2 AND p.jti_hash=$3 AND a.flow='ordinary_stepup'
		AND a.account=$5 AND a.key=p.key AND a.version=$6 AND a.policy_revision=$7 AND a.state='verifying' AND a.reserved IS NOT NULL
		AND p.accepted>=a.opened AND p.accepted<a.deadline`, sqlUVEarnRealm, key, tag[:], ceremony, account, sess.AuthVersion, session.SQLPolicyRevision).Scan(&accepted, &expires, &ceremonyDeadline)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, ErrInvalidGrant
	}
	if err != nil {
		return time.Time{}, err
	}
	now, err := q.SessionDecisionTime(ctx)
	if err != nil {
		return time.Time{}, err
	}
	deadline := session.ActionDeadline(sess, expiry, ceremonyDeadline)
	if !expiry.Equal(expires) || accepted.Before(sess.CreatedAt) || accepted.After(now.Time) ||
		expiry.After(accepted.Add(maxTokenTTL)) || !now.Time.Before(deadline) {
		return time.Time{}, ErrInvalidGrant
	}
	n, err := q.InsertBrowserProof(ctx, db.InsertBrowserProofParams{Realm: sqlSpendRealm, Key: key, JtiHash: tag[:], Accepted: now,
		ValidThrough: pgtype.Timestamptz{Time: expiry, Valid: true}})
	if err != nil {
		return time.Time{}, err
	}
	if n != 1 {
		return time.Time{}, ErrGrantConsumed
	}
	// Acquire all credential locks in stable byte order. A later target lock
	// is already held, so an assertion from a different key cannot invert it.
	if _, err := q.LockWebauthnCredentialsByUser(ctx, account); err != nil {
		return time.Time{}, err
	}
	rows, err := q.ListWebauthnCredentialsByUser(ctx, account)
	if err != nil {
		return time.Time{}, err
	}
	found := false
	for _, row := range rows {
		found = found || uvCredentialDigest(row) == credential
	}
	if !found {
		return time.Time{}, ErrInvalidGrant
	}
	liveContact, err := contactBinding(ctx, q, account)
	if err != nil || !bytes.Equal(contact[:], liveContact[:]) {
		return time.Time{}, ErrInvalidGrant
	}
	if err := session.RecheckActionTx(ctx, tx, sess); err != nil {
		return time.Time{}, err
	}
	now, err = q.SessionDecisionTime(ctx)
	if err != nil || !now.Time.Before(deadline) {
		return time.Time{}, ErrInvalidGrant
	}
	*grant = session.ActionGrant{Method: session.ActionGrantUV, Parent: sess.SQLSource(), Source: ceremony,
		Evidence: tag, Contact: contact, Credential: credential, Accepted: accepted, Expires: expiry, Deadline: deadline}
	return deadline, nil
}
