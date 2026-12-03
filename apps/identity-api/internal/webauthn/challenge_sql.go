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
	if err != nil || len(b) < 16 || len(b) > maxChallengeKeyBytes {
		return nil, ErrInvalidChallenge
	}
	h := sha256.Sum256(b)
	return h[:], nil
}

// Save persists the verifier context before returning options.
func (s *SQLChallenges) Save(ctx context.Context, challenge string, pc PendingChallenge) error {
	proof := dpop.ProofFromContext(ctx)
	if s.Admission == nil || proof == nil || proof.JKT != pc.DPoPJKT || pc.Session.RelyingPartyID != s.RPID {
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
	src := db.BeginSessionAttemptParams{AttemptID: uuid.New(), Key: key, ChallengeHash: digest, PolicyRevision: 1, Binding: binding,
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
		q := db.New(tx)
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
		return q.BeginSessionAttempt(ctx, src)
	})
}

// Take refuses the legacy counter-only session path.
func (*SQLChallenges) Take(context.Context, string, ChallengeBinding) (PendingChallenge, error) {
	return PendingChallenge{}, ErrChallengeFlowMismatch
}

// FinishSQLLogin reserves the source before verifying the assertion and committing its disposition.
func (s *Service) FinishSQLLogin(ctx context.Context, body []byte, a *session.SQLAuthority, meta session.Metadata) (session.SQLDelivery, error) {
	store, ok := s.challenges.(*SQLChallenges)
	if !ok || a == nil {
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
		return session.SQLDelivery{}, err
	}
	var source uuid.UUID
	var pending PendingChallenge
	var sourceBinding []byte
	owner := uuid.New()
	err = store.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		q := db.New(tx)
		var e error
		source, e = q.SessionAttemptByChallenge(ctx, digest)
		if e != nil {
			return e
		}
		row, e := q.ReserveSessionAttempt(ctx, db.ReserveSessionAttemptParams{ID: source, Owner: owner, Jkt: key, Revision: 1})
		if e != nil {
			return e
		}
		sourceBinding = row.Binding
		pending, e = decodePendingChallenge(challenge, row.Binding)
		if e != nil {
			return e
		}
		if !bytes.Equal(row.ChallengeHash, digest) || pending.DPoPJKT != jkt || !isLoginFlow(pending.Flow) || pending.Session.RelyingPartyID != store.RPID {
			return ErrInvalidChallenge
		}
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return session.SQLDelivery{}, ErrChallengeNotFound
	}
	if err != nil {
		return session.SQLDelivery{}, err
	}
	var delivery session.SQLDelivery
	_, err = s.verifyReservedLogin(ctx, pending, parsed, func(ctx context.Context, u db.User, cred *lib.Credential, emailBinding string) (LoginResult, error) {
		verified := time.Now().UTC().Truncate(time.Microsecond)
		if cred.Authenticator.CloneWarning || !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
			return LoginResult{}, ErrVerification
		}
		p := session.PrimaryDecision{Source: source, Reservation: owner, Subject: u.ID, Key: key, Version: u.AuthVersion, Method: session.MethodPasskey, RequiresMFA: u.IsMfaEnabled, Verified: verified,
			SourceBinding: sourceBinding, UV: true, CredentialID: cred.ID, PublicKey: cred.PublicKey, Counter: cred.Authenticator.SignCount, Metadata: meta}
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
		if isDomainError(err) || errors.Is(err, session.ErrAccountIneligible) {
			e := store.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
				_, e := db.New(tx).RejectSessionAttempt(ctx, db.RejectSessionAttemptParams{AttemptID: source, Reserved: uuid.NullUUID{UUID: owner, Valid: true}})
				return e
			})
			if e != nil {
				return session.SQLDelivery{}, e
			}
		}
		return session.SQLDelivery{}, err
	}
	return delivery, nil
}
