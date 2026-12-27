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

// HardwareLogin uses the CP02 session login and an already admitted browser
// proof. Its device reference is scoped to an exact account and live pair.
type HardwareLogin struct {
	Primary      session.PrimaryDB
	Authority    *session.SQLAuthority
	RPID, Origin string
}

// LoginOptions carries a stored assertion challenge and its original deadline.
type LoginOptions struct {
	Attempt   uuid.UUID                                  `json:"attempt"`
	Assertion protocol.PublicKeyCredentialRequestOptions `json:"assertion"`
	Deadline  time.Time                                  `json:"deadline"`
}

// Begin pins the selected authenticator and its live independent pair.
func (l HardwareLogin) Begin(ctx context.Context, account, device uuid.UUID) (LoginOptions, error) {
	proof := dpop.ProofFromContext(ctx)
	if proof == nil || proof.JTI == "" || account == uuid.Nil || device == uuid.Nil || l.RPID == "" || l.Origin == "" {
		return LoginOptions{}, ErrDenied
	}
	key, err := session.DecodeThumbprint(proof.JKT)
	if err != nil {
		return LoginOptions{}, ErrDenied
	}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return LoginOptions{}, err
	}
	digest := sha256.Sum256(challenge[:])
	request := session.RequestDigest("browser:"+l.Origin, "privileged-login", key, proof.JTI)
	out := LoginOptions{Attempt: uuid.New()}
	var opened time.Time
	var credential []byte
	err = l.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT * FROM privileged_auth.begin_login_v1($1,$2,$3,$4,$5,$6)`,
			out.Attempt, account, device, key, digest[:], request).Scan(&opened, &out.Deadline, &credential)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return LoginOptions{}, ErrDenied
	}
	if err != nil {
		return LoginOptions{}, err
	}
	timeout := min(out.Deadline.Sub(opened), time.Until(out.Deadline))
	if timeout < time.Millisecond || timeout > ceremonyLifetime {
		return LoginOptions{}, ErrDenied
	}
	out.Assertion = protocol.PublicKeyCredentialRequestOptions{
		Challenge: challenge[:], RelyingPartyID: l.RPID, Timeout: int(timeout / time.Millisecond),
		UserVerification:   protocol.VerificationRequired,
		AllowedCredentials: []protocol.CredentialDescriptor{{Type: protocol.PublicKeyCredentialType, CredentialID: credential}},
	}
	return out, nil
}

// Finish reserves and verifies the assertion before deciding CP02 completion.
func (l HardwareLogin) Finish(ctx context.Context, account, source uuid.UUID, body []byte, metadata session.Metadata) (session.SQLDelivery, error) {
	proof := dpop.ProofFromContext(ctx)
	if proof == nil || l.Authority == nil || len(body) > maxResponseBytes || !uniqueJSON(body) {
		return session.SQLDelivery{}, ErrDenied
	}
	key, err := session.DecodeThumbprint(proof.JKT)
	if err != nil {
		return session.SQLDelivery{}, ErrDenied
	}
	response, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return session.SQLDelivery{}, ErrDenied
	}
	wire := response.Response.CollectedClientData.Challenge
	challenge, err := base64.RawURLEncoding.Strict().DecodeString(wire)
	if err != nil || len(challenge) != 32 {
		return session.SQLDelivery{}, ErrDenied
	}
	digest := sha256.Sum256(challenge)
	attempt := enrollmentAttempt{Ceremony: Ceremony{Challenge: wire, RPID: l.RPID, Origin: l.Origin}, reservation: uuid.New()}
	err = l.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT * FROM privileged_auth.reserve_login_v1($1,$2,$3,$4,$5)`,
			source, account, key, digest[:], attempt.reservation).Scan(&attempt.Opened, &attempt.Deadline, &attempt.credential, &attempt.key)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return session.SQLDelivery{}, ErrDenied
	}
	if err != nil {
		return session.SQLDelivery{}, err
	}
	assertion, err := VerifyAssertion(body, attempt.Ceremony, attempt.credential, attempt.key, account[:], time.Now().UTC())
	if err != nil {
		return session.SQLDelivery{}, err
	}

	var result session.SQLDelivery
	err = l.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		q := db.New(tx)
		snapshot, err := q.GetUserByID(ctx, account)
		if err != nil {
			return err
		}
		u, err := session.LockSQLAccountTx(ctx, tx, account, snapshot.IsMfaEnabled)
		if err != nil {
			return err
		}
		if u.IsMfaEnabled != snapshot.IsMfaEnabled {
			return ErrDenied
		}
		if err := enrollmentDecision(ctx, tx, `SELECT privileged_auth.record_login_assertion_v1($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			source, account, attempt.reservation, key, digest[:], assertion.verified, assertion.credentialDigest[:],
			assertion.keyDigest[:], int64(assertion.counter)); err != nil {
			return err
		}
		src, err := q.LockSessionAttempt(ctx, source)
		if err != nil {
			return err
		}
		result, err = l.Authority.DecidePrivilegedPrimaryTx(ctx, tx, session.PrimaryDecision{
			Source: source, Reservation: attempt.reservation, Subject: account, Key: key, SourceBinding: src.Binding,
			Version: u.AuthVersion, RequiresMFA: u.IsMfaEnabled, Verified: assertion.verified, Method: session.MethodPasskey,
			CredentialID: attempt.credential, UV: true, Metadata: metadata,
		})
		if err != nil {
			return err
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, result.DecisionUntil)
	})
	if err != nil {
		return session.SQLDelivery{}, err
	}
	return result, nil
}

// Parent is the private projection of one currently usable privileged
// browser session. It preserves original authentication and absolute expiry.
type Parent struct {
	Account, SID                 uuid.UUID
	Credential                   [32]byte
	Authenticated, AbsoluteUntil time.Time
}

// Parent checks one cookie, session ID and browser key against live SQL authority.
func (l HardwareLogin) Parent(ctx context.Context, account, sid uuid.UUID, cookie string) (Parent, error) {
	proof := dpop.ProofFromContext(ctx)
	if proof == nil || l.Authority == nil || l.Authority.VerifyContact == nil || account == uuid.Nil || sid == uuid.Nil {
		return Parent{}, ErrDenied
	}
	key, err := session.DecodeThumbprint(proof.JKT)
	if err != nil {
		return Parent{}, ErrDenied
	}
	digest, err := session.CapabilityDigest(cookie)
	if err != nil {
		return Parent{}, ErrDenied
	}
	var parent Parent
	err = l.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := session.LockSQLAccountTx(ctx, tx, account, false); err != nil {
			return err
		}
		if err := session.RequireRepairBarrierClearTx(ctx, tx, account); err != nil {
			return err
		}
		var ref []byte
		policy := session.AuthorityDigest()
		err := tx.QueryRow(ctx, `SELECT s.account,s.sid,p.credential_ref,p.verified,s.absolute_until
		    FROM session_auth.browser_session s
		    JOIN session_auth.primary_evidence p USING (attempt_id,account)
		    JOIN session_auth.completion c USING (attempt_id,account)
		    JOIN session_auth.policy pol ON pol.singleton=1 AND pol.revision=p.policy_revision AND pol.rules_hash=$5
		    JOIN public.users u ON u.id=s.account AND u.auth_version=p.version
		    WHERE s.account=$1 AND s.sid=$2 AND s.cookie_hash=$3 AND p.key=$4 AND p.category='privileged' AND p.uv
		      AND u.privileged_governed AND u.status='active' AND u.deleted_at IS NULL AND u.is_mfa_enabled=p.requires_mfa
		      AND s.revoked IS NULL AND clock_timestamp()<least(s.idle_until,s.absolute_until)
		      AND ((NOT p.requires_mfa AND c.mechanism='none') OR (p.requires_mfa AND c.mechanism='totp' AND EXISTS (
		        SELECT FROM session_auth.factor_generation f WHERE f.account=u.id AND f.enabled AND f.generation=c.factor_generation)))
		      AND privileged_auth.fresh_parent_v1(s.account,s.sid,s.cookie_hash,p.key)`,
			account, sid, digest, key, policy[:]).Scan(&parent.Account, &parent.SID, &ref, &parent.Authenticated, &parent.AbsoluteUntil)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDenied
		}
		if err != nil {
			return err
		}
		if len(ref) != len(parent.Credential) {
			return ErrDenied
		}
		copy(parent.Credential[:], ref)
		return l.Authority.VerifyContact(ctx, db.New(tx), account)
	})
	if err != nil {
		return Parent{}, err
	}
	return parent, nil
}
