package webauthn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	lib "github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// SQLChallenges accepts only primary login ceremonies on the canonical portal
// origin. The verifier is built with exactly that RP origin and policy revision.
type SQLChallenges struct {
	Admission *session.SQLAdmission
	RPID      string
}

func challengeDigest(challenge string) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	if err != nil || len(b) < 16 || len(b) > maxChallengeKeyBytes || base64.RawURLEncoding.EncodeToString(b) != challenge {
		return nil, ErrInvalidChallenge
	}
	h := sha256.Sum256(b)
	return h[:], nil
}

// Save persists the verifier context before returning options.
func (s *SQLChallenges) Save(ctx context.Context, challenge string, pc PendingChallenge) error {
	proof := dpop.ProofFromContext(ctx)
	if s.Admission == nil || proof == nil || proof.JKT != pc.DPoPJKT ||
		pc.Session.RelyingPartyID != s.RPID || pc.Session.UserVerification != protocol.VerificationRequired {
		return ErrInvalidChallenge
	}
	binding, _, err := encodePendingChallenge(challenge, pc, time.Now())
	if err != nil {
		return err
	}
	key, err := session.DecodeThumbprint(pc.DPoPJKT)
	if err != nil {
		return ErrInvalidChallenge
	}
	digest, err := challengeDigest(challenge)
	if err != nil {
		return err
	}
	src := db.BeginSessionAttemptParams{AttemptID: uuid.New(), Key: key, ChallengeHash: digest, PolicyRevision: session.SQLPolicyRevision, Binding: binding,
		RequestHash: session.RequestDigest(s.Admission.Realm, "POST /api/v1/auth/webauthn/login/generate-options", key, proof.JTI)}
	switch pc.Flow {
	case FlowLoginNamed:
		src.Flow = "named"
		src.Account = uuid.NullUUID{UUID: pc.UserRef, Valid: true}
		src.Version = &pc.AuthVersion
	case FlowLoginDiscoverable:
		if pc.AuthEpoch <= 0 {
			return ErrInvalidChallenge
		}
		src.Flow = "discoverable"
		src.BeginEpoch = &pc.AuthEpoch
	case FlowLoginMock:
		src.Flow = "decoy"
	default:
		return ErrChallengeFlowMismatch
	}
	return s.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		u, e := session.LockSQLSourceScopeTx(ctx, tx, src.Account)
		if errors.Is(e, pgx.ErrNoRows) {
			return ErrAccountNotActive
		}
		if e != nil {
			return e
		}
		q := db.New(tx)
		if src.Account.Valid {
			if u.Status != "active" || u.DeletedAt.Valid || u.PrivilegedGoverned || u.AuthVersion != pc.AuthVersion {
				return ErrAccountNotActive
			}
			privileged, e := q.UserHasPrivilegedRole(ctx, u.ID)
			if e != nil {
				return e
			}
			if privileged {
				return ErrAccountNotActive
			}
		}
		opened, e := q.SessionDecisionTime(ctx)
		if e != nil {
			return e
		}
		deadline := pc.Expires
		if !pc.Session.Expires.IsZero() && pc.Session.Expires.Before(deadline) {
			deadline = pc.Session.Expires
		}
		if ceiling := opened.Time.Add(5 * time.Minute); deadline.After(ceiling) {
			deadline = ceiling
		}
		src.Opened = opened
		src.Deadline = pgtype.Timestamptz{Time: deadline.UTC().Truncate(time.Microsecond), Valid: true}
		if !opened.Time.Before(src.Deadline.Time) {
			return ErrChallengeExpired
		}
		if e := q.BeginSessionAttempt(ctx, src); e != nil {
			return e
		}
		e = session.CheckDecisionDeadlineTx(ctx, tx, src.Deadline.Time)
		if errors.Is(e, session.ErrAccountIneligible) {
			return ErrChallengeExpired
		}
		return e
	})
}

// Take refuses the legacy counter-only session path.
func (*SQLChallenges) Take(context.Context, string, ChallengeBinding) (PendingChallenge, error) {
	return PendingChallenge{}, ErrChallengeFlowMismatch
}

// FinishSQLLogin reserves the source before verifying the assertion and committing its disposition.
func (s *Service) FinishSQLLogin(ctx context.Context, body []byte, a *session.SQLAuthority, meta session.Metadata) (session.SQLDelivery, error) {
	store, ok := s.challenges.(*SQLChallenges)
	if !ok || store.Admission == nil || a == nil {
		return session.SQLDelivery{}, ErrChallengeStoreUnavailable
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return session.SQLDelivery{}, ErrInvalidResponse
	}
	jkt := challengeDPoPJKT(ctx)
	key, err := session.DecodeThumbprint(jkt)
	if err != nil {
		return session.SQLDelivery{}, ErrDPoPBindingRequired
	}
	challenge := parsed.Response.CollectedClientData.Challenge
	digest, err := challengeDigest(challenge)
	if err != nil {
		return session.SQLDelivery{}, ErrChallengeNotFound
	}
	var source uuid.UUID
	var account uuid.NullUUID
	var pending PendingChallenge
	var sourceBinding []byte
	owner := uuid.New()
	err = store.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		// The unlocked lookup supplies only the lock keys. Recheck the source
		// once the policy and any account guards are held.
		if e := tx.QueryRow(ctx, "SELECT attempt_id, account FROM session_auth.attempt WHERE challenge_hash=$1 AND key=$2 AND state='open'", digest, key).Scan(&source, &account); e != nil {
			return e
		}
		if _, e := session.LockSQLSourceScopeTx(ctx, tx, account); e != nil {
			return e
		}
		q := db.New(tx)
		locked, e := q.LockSessionAttempt(ctx, source)
		if e != nil {
			return e
		}
		if locked.Account != account || locked.State != "open" || !bytes.Equal(locked.ChallengeHash, digest) || !bytes.Equal(locked.Key, key) {
			return ErrChallengeNotFound
		}
		row, e := q.ReserveSessionAttempt(ctx, db.ReserveSessionAttemptParams{ID: source, Owner: owner, Jkt: key, Revision: session.SQLPolicyRevision})
		if e != nil {
			return e
		}
		sourceBinding = row.Binding
		pending, e = decodePendingChallenge(challenge, row.Binding)
		if e != nil {
			return e
		}
		if !bytes.Equal(row.ChallengeHash, digest) || pending.DPoPJKT != jkt || !isLoginFlow(pending.Flow) ||
			pending.Session.RelyingPartyID != store.RPID || pending.Session.UserVerification != protocol.VerificationRequired {
			return ErrInvalidChallenge
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, row.Deadline.Time)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return session.SQLDelivery{}, ErrChallengeNotFound
	}
	if errors.Is(err, session.ErrAccountIneligible) {
		return session.SQLDelivery{}, ErrChallengeExpired
	}
	if err != nil {
		return session.SQLDelivery{}, err
	}
	var delivery session.SQLDelivery
	_, err = s.verifyReservedLogin(ctx, pending, parsed, func(ctx context.Context, u db.User, cred *lib.Credential, emailBinding string) (LoginResult, error) {
		verified := time.Now().UTC().Truncate(time.Microsecond)
		if cred.Authenticator.CloneWarning {
			return LoginResult{}, ErrCredentialCloned
		}
		p := session.PrimaryDecision{Source: source, Reservation: owner, Subject: u.ID, Key: key, Version: u.AuthVersion, Method: session.MethodPasskey, RequiresMFA: u.IsMfaEnabled, Verified: verified,
			SourceBinding: sourceBinding, UV: cred.Flags.UserVerified, CredentialID: cred.ID, PublicKey: cred.PublicKey,
			UserHandle: u.WebauthnUserHandle, BackupEligible: cred.Flags.BackupEligible, Counter: cred.Authenticator.SignCount, Metadata: meta}
		// Verify the exact named contact binding under the same account lock.
		authority := *a
		if emailBinding != "" {
			authority.VerifyContact = func(ctx context.Context, q *db.Queries, id uuid.UUID) error {
				if s.bindEmail == nil || a.VerifyContact == nil {
					return ErrVerification
				}
				current, e := q.GetUserByID(ctx, id)
				if e != nil {
					return e
				}
				binding, e := s.bindEmail(ctx, q, current)
				if e != nil {
					return e
				}
				if binding != emailBinding {
					return ErrVerification
				}
				return a.VerifyContact(ctx, q, id)
			}
		}
		err := store.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
			var e error
			delivery, e = authority.DecidePrimaryTx(ctx, tx, p)
			if e != nil {
				return e
			}
			return session.CheckDecisionDeadlineTx(ctx, tx, delivery.DecisionUntil)
		})
		return LoginResult{}, err
	})
	if err != nil {
		switch {
		case errors.Is(err, session.ErrSQLCredentialCloned):
			err = ErrCredentialCloned
		case errors.Is(err, session.ErrAccountIneligible), errors.Is(err, pgx.ErrNoRows):
			err = ErrAccountNotActive
		}
		if isDomainError(err) || errors.Is(err, ErrCredentialCloned) || errors.Is(err, ErrMockChallenge) {
			if rejectErr := session.RejectSQLSource(ctx, store.Admission.Primary, account, source, owner); rejectErr != nil {
				return session.SQLDelivery{}, rejectErr
			}
		}
		return session.SQLDelivery{}, err
	}
	return delivery, nil
}
