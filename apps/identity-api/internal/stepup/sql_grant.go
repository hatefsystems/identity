package stepup

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

const (
	sqlTokenBytes = 32 + 8
	sqlSpendRealm = "session_auth/stepup/spend/v1"
)

func newSQLToken(expiry time.Time) (string, error) {
	var raw [sqlTokenBytes]byte
	if expiry.UnixMicro() <= 0 {
		return "", ErrInvalidGrant
	}
	if _, err := rand.Read(raw[:32]); err != nil {
		return "", session.ErrStoreUnavailable
	}
	binary.BigEndian.PutUint64(raw[32:], uint64(expiry.UnixMicro())) // #nosec G115 -- positive above.
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func sqlExpiry(token string) (time.Time, error) {
	if token == "" {
		return time.Time{}, ErrNoGrant
	}
	if len(token) != base64.RawURLEncoding.EncodedLen(sqlTokenBytes) {
		return time.Time{}, ErrInvalidGrant
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != sqlTokenBytes || base64.RawURLEncoding.EncodeToString(raw) != token {
		return time.Time{}, ErrInvalidGrant
	}
	us := binary.BigEndian.Uint64(raw[32:])
	if us == 0 || us > math.MaxInt64 {
		return time.Time{}, ErrInvalidGrant
	}
	return time.UnixMicro(int64(us)).UTC(), nil
}

// The source is a commitment to the canonical token (including the exact
// original deadline), the immutable parent, current factor and policy. No
// secret or mutable activity timestamp is stored as part of the lookup key.
func sqlSourceID(token string, sess session.Session, attempt uuid.UUID, generation int64, contact [32]byte, purpose string) uuid.UUID {
	digest := sqlSourceDigest(token, sess, attempt, generation, contact, purpose)
	return uuid.UUID(digest[:16])
}

func sqlSourceDigest(token string, sess session.Session, attempt uuid.UUID, generation int64, contact [32]byte, purpose string) [32]byte {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "session_auth/stepup/totp/v1\x00%s\x00%s\x00%s\x00%s\x00%s\x00%d\x00%d\x00%d",
		token, sess.UserID, sess.ID, attempt, sess.DPoPJKT, sess.AuthVersion, generation, session.SQLPolicyRevision)
	policy := session.AuthorityDigest()
	_, _ = h.Write(policy[:])
	_, _ = h.Write(contact[:])
	if purpose != "" {
		_, _ = fmt.Fprintf(h, "\x00password_action\x00%s", purpose)
	}
	return [32]byte(h.Sum(nil))
}

// PasswordPurpose is the closed set shared by earning and the exact consumer.
func PasswordPurpose(operation string) string {
	switch operation {
	case "add", "change", "remove":
		return "password_" + operation
	default:
		return ""
	}
}

// ValidPasswordPurpose reports whether a value identifies one password action.
func ValidPasswordPurpose(purpose string) bool {
	return purpose == "password_add" || purpose == "password_change" || purpose == "password_remove"
}

// The earning authority verifies current contact evidence. Commit to those
// exact associations and sealed bytes so the caller's transaction can reject
// any substitution without reconstructing a verifier or contacting a provider.
func contactBinding(ctx context.Context, q *db.Queries, subject uuid.UUID) ([32]byte, error) {
	var parts [4][32]byte
	found := false
	for i, channel := range []string{contactproof.Email, contactproof.Phone} {
		r, err := q.GetCurrentContactEvidence(ctx, db.GetCurrentContactEvidenceParams{UserID: subject, Channel: channel})
		if err != nil {
			return [32]byte{}, err
		}
		if r.ID != subject {
			return [32]byte{}, session.ErrAccountIneligible
		}
		if channel == contactproof.Email {
			if r.Email != nil {
				parts[i*2] = sha256.Sum256([]byte(*r.Email))
			}
		} else {
			parts[i*2] = sha256.Sum256(r.PhoneEncrypted)
		}
		parts[i*2+1] = sha256.Sum256(r.EvidenceEncrypted)
		found = found || len(r.EvidenceEncrypted) != 0
	}
	if !found {
		return [32]byte{}, session.ErrAccountIneligible
	}
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write(p[:])
	}
	return [32]byte(h.Sum(nil)), nil
}

func validSQLStep(issued, accepted time.Time, step int64, until, expiry, now time.Time) bool {
	matched := accepted.Unix() / 30
	return !issued.IsZero() && !accepted.Before(issued) && !accepted.After(now) &&
		step >= 0 && step >= matched-1 && step <= matched+1 && until.Equal(totp.StepExpiry(step, 1)) &&
		!expiry.After(until) && !expiry.After(accepted.Add(maxTokenTTL)) && now.Before(expiry)
}

// ConsumeSQLTx stages one generic ordinary Step-up spend only. The caller
// already holds LockActionTx's locks and must roll back on any error, commit
// the matching operation in this transaction and include the returned bound
// in its final CheckDecisionDeadlineTx. This is not UV or a scoped proof.
func ConsumeSQLTx(ctx context.Context, tx pgx.Tx, sess session.Session, token string) (time.Time, error) {
	grant, err := ConsumeSQLGrantTx(ctx, tx, sess, token)
	return grant.Deadline, err
}

// ConsumeSQLGrantTx returns a reference to the exact spent evidence for a
// caller-owned pending operation. Persist the binding in the same transaction.
func ConsumeSQLGrantTx(ctx context.Context, tx pgx.Tx, sess session.Session, token string) (session.ActionGrant, error) {
	return consumeSQLGrantTx(ctx, tx, sess, token, "")
}

// ConsumePasswordGrantTx spends only evidence earned for this operation.
func ConsumePasswordGrantTx(ctx context.Context, tx pgx.Tx, sess session.Session, token, operation string) (session.ActionGrant, error) {
	purpose := PasswordPurpose(operation)
	if purpose == "" {
		return session.ActionGrant{}, ErrInvalidGrant
	}
	return consumeSQLGrantTx(ctx, tx, sess, token, purpose)
}

func consumeSQLGrantTx(ctx context.Context, tx pgx.Tx, sess session.Session, token, purpose string) (session.ActionGrant, error) {
	var grant session.ActionGrant
	_, err := consumeSQLTx(ctx, tx, sess, token, purpose, &grant)
	if err != nil {
		return session.ActionGrant{}, err
	}
	return grant, nil
}

func consumeSQLTx(ctx context.Context, tx pgx.Tx, sess session.Session, token, purpose string, grant *session.ActionGrant) (time.Time, error) {
	if len(token) == base64.RawURLEncoding.EncodedLen(sqlUVBytes) {
		return consumeUVTx(ctx, tx, sess, token, purpose, grant)
	}
	expiry, err := sqlExpiry(token)
	if err != nil {
		return time.Time{}, err
	}
	if tx == nil || sess.SQLSource() == uuid.Nil || !sess.Evidence.TOTP {
		return time.Time{}, ErrInvalidGrant
	}
	subject, err := uuid.Parse(sess.UserID)
	if err != nil || subject == uuid.Nil {
		return time.Time{}, ErrInvalidGrant
	}
	key, err := session.DecodeThumbprint(sess.DPoPJKT)
	if err != nil {
		return time.Time{}, ErrInvalidGrant
	}
	q := db.New(tx)
	contact, err := contactBinding(ctx, q, subject)
	if err != nil {
		return time.Time{}, err
	}
	generation, err := q.CurrentTOTPGeneration(ctx, subject)
	if err != nil {
		return time.Time{}, err
	}
	source := sqlSourceID(token, sess, sess.SQLSource(), generation, contact, purpose)
	var step int64
	var accepted, until time.Time
	err = tx.QueryRow(ctx, `SELECT f.step,f.accepted,f.valid_through
		FROM session_auth.accepted_step f JOIN public.users u ON u.id=f.account
		WHERE f.purpose='stepup' AND f.source_id=$1 AND f.account=$2 AND f.generation=$3
		AND u.is_mfa_enabled AND octet_length(u.mfa_totp_secret_encrypted)>0`,
		source, subject, generation).Scan(&step, &accepted, &until)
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
	deadline := session.ActionDeadline(sess, expiry, until)
	if !validSQLStep(sess.CreatedAt, accepted, step, until, expiry, now.Time) || !now.Time.Before(deadline) {
		return time.Time{}, ErrInvalidGrant
	}
	tag := sha256.Sum256(source[:])
	n, err := q.InsertBrowserProof(ctx, db.InsertBrowserProofParams{
		Realm: sqlSpendRealm, Key: key, JtiHash: tag[:], Accepted: now,
		ValidThrough: pgtype.Timestamptz{Time: expiry, Valid: true},
	})
	if err != nil {
		return time.Time{}, err
	}
	if n != 1 {
		return time.Time{}, ErrGrantConsumed
	}
	if err := session.RecheckActionTx(ctx, tx, sess); err != nil {
		return time.Time{}, err
	}
	now, err = q.SessionDecisionTime(ctx)
	if err != nil {
		return time.Time{}, err
	}
	if !validSQLStep(sess.CreatedAt, accepted, step, until, expiry, now.Time) || !now.Time.Before(deadline) {
		return time.Time{}, ErrInvalidGrant
	}
	*grant = session.ActionGrant{Method: session.ActionGrantTOTP, Parent: sess.SQLSource(), Source: source,
		Evidence: tag, Contact: contact, Generation: generation, Accepted: accepted, Expires: expiry, Deadline: deadline}
	return deadline, nil
}
