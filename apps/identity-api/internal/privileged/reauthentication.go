package privileged

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func (l HardwareLogin) reauthenticationBinding(ctx context.Context, account, sid uuid.UUID, cookie string) (key, cookieHash []byte, err error) {
	proof := dpop.ProofFromContext(ctx)
	if proof == nil || l.Authority == nil || l.Authority.VerifyContact == nil || account == uuid.Nil || sid == uuid.Nil {
		return nil, nil, ErrDenied
	}
	key, err = session.DecodeThumbprint(proof.JKT)
	if err != nil {
		return nil, nil, ErrDenied
	}
	cookieHash, err = session.CapabilityDigest(cookie)
	if err != nil {
		return nil, nil, ErrDenied
	}
	return key, cookieHash, nil
}

// BeginReauthentication is available to an exact, still-live parent. The
// challenge may restore freshness after the login proof has aged out.
func (l HardwareLogin) BeginReauthentication(ctx context.Context, account, sid uuid.UUID, cookie string) (LoginOptions, error) {
	return l.beginAssertion(ctx, account, sid, cookie, ActionScope{})
}

// BeginActionProof binds the signed assertion to one administrative purpose and target.
func (l HardwareLogin) BeginActionProof(ctx context.Context, account, sid uuid.UUID, cookie string, scope ActionScope) (LoginOptions, error) {
	if !scope.valid() {
		return LoginOptions{}, ErrDenied
	}
	return l.beginAssertion(ctx, account, sid, cookie, scope)
}

func (l HardwareLogin) beginAssertion(ctx context.Context, account, sid uuid.UUID, cookie string, scope ActionScope) (LoginOptions, error) {
	key, cookieHash, err := l.reauthenticationBinding(ctx, account, sid, cookie)
	if err != nil {
		return LoginOptions{}, err
	}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return LoginOptions{}, err
	}
	digest := sha256.Sum256(challenge[:])
	options := LoginOptions{Attempt: uuid.New()}
	var opened time.Time
	var credential []byte
	err = l.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		query := `SELECT * FROM privileged_auth.begin_reauthentication_v1($1,$2,$3,$4,$5,$6)`
		args := []any{options.Attempt, account, sid, cookieHash, key, digest[:]}
		if scope.valid() {
			query = `SELECT * FROM privileged_auth.begin_action_assertion_v1($1,$2,$3,$4,$5,$6,$7,$8)`
			args = append(args, scope.Purpose, scope.Target)
		}
		err := tx.QueryRow(ctx, query, args...).Scan(&opened, &options.Deadline, &credential)
		if err != nil {
			return err
		}
		return l.Authority.VerifyContact(ctx, db.New(tx), account)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return LoginOptions{}, ErrDenied
	}
	if err != nil {
		return LoginOptions{}, err
	}
	timeout := min(options.Deadline.Sub(opened), time.Until(options.Deadline))
	if timeout < time.Millisecond || timeout > ceremonyLifetime {
		return LoginOptions{}, ErrDenied
	}
	options.Assertion = protocol.PublicKeyCredentialRequestOptions{
		Challenge: challenge[:], RelyingPartyID: l.RPID, Timeout: int(timeout / time.Millisecond),
		UserVerification:   protocol.VerificationRequired,
		AllowedCredentials: []protocol.CredentialDescriptor{{Type: protocol.PublicKeyCredentialType, CredentialID: credential}},
	}
	return options, nil
}

// FinishReauthentication records fresh hardware UV for that parent only.
// It issues no cookie, session, token or general Step-up proof.
func (l HardwareLogin) FinishReauthentication(ctx context.Context, account, sid, source uuid.UUID, cookie string, body []byte) error {
	return l.finishAssertion(ctx, account, sid, source, cookie, body, ActionScope{})
}

// FinishActionProof records verified hardware for the original scope only.
func (l HardwareLogin) FinishActionProof(ctx context.Context, account, sid, source uuid.UUID, cookie string, body []byte, scope ActionScope) error {
	if !scope.valid() {
		return ErrDenied
	}
	return l.finishAssertion(ctx, account, sid, source, cookie, body, scope)
}

func (l HardwareLogin) finishAssertion(ctx context.Context, account, sid, source uuid.UUID, cookie string, body []byte, scope ActionScope) error {
	key, cookieHash, err := l.reauthenticationBinding(ctx, account, sid, cookie)
	if err != nil || len(body) > maxResponseBytes || !uniqueJSON(body) {
		return ErrDenied
	}
	response, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return ErrDenied
	}
	wire := response.Response.CollectedClientData.Challenge
	challenge, err := base64.RawURLEncoding.Strict().DecodeString(wire)
	if err != nil || len(challenge) != 32 {
		return ErrDenied
	}
	digest := sha256.Sum256(challenge)
	attempt := enrollmentAttempt{Ceremony: Ceremony{Challenge: wire, RPID: l.RPID, Origin: l.Origin}, reservation: uuid.New()}
	err = l.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		query := `SELECT * FROM privileged_auth.reserve_reauthentication_v1($1,$2,$3,$4,$5,$6,$7)`
		args := []any{source, account, sid, cookieHash, key, digest[:], attempt.reservation}
		if scope.valid() {
			query = `SELECT * FROM privileged_auth.reserve_action_assertion_v1($1,$2,$3,$4,$5,$6,$7,$8,$9)`
			args = append(args, scope.Purpose, scope.Target)
		}
		return tx.QueryRow(ctx, query, args...).Scan(&attempt.Opened, &attempt.Deadline, &attempt.credential, &attempt.key)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return err
	}
	assertion, err := VerifyAssertion(body, attempt.Ceremony, attempt.credential, attempt.key, account[:], time.Now().UTC())
	if err != nil {
		return err
	}
	return l.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := session.LockSQLAccountTx(ctx, tx, account, false); err != nil {
			return err
		}
		if err := l.Authority.VerifyContact(ctx, db.New(tx), account); err != nil {
			return err
		}
		query := `SELECT privileged_auth.complete_reauthentication_v1($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`
		args := []any{source, account, sid, cookieHash, key, attempt.reservation, assertion.verified,
			assertion.credentialDigest[:], assertion.keyDigest[:], int64(assertion.counter)}
		if scope.valid() {
			query = `SELECT privileged_auth.complete_action_assertion_v1($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`
			args = append(args, scope.Purpose, scope.Target)
		}
		if err := enrollmentDecision(ctx, tx, query, args...); err != nil {
			return err
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, attempt.Deadline)
	})
}
