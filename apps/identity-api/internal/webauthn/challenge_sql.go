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
	"github.com/hatefsystems/identity/apps/identity-api/internal/identification"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// SQLChallenges accepts only primary login ceremonies on the canonical portal
// origin. The verifier is built with exactly that RP origin and policy revision.
type SQLChallenges struct {
	Admission *session.SQLAdmission
	RPID      string
	Authority *session.SQLAuthority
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
	if pc.Flow == FlowStepUp {
		return s.saveStepUp(ctx, challenge, pc)
	}
	return s.save(ctx, challenge, pc, nil)
}

func (s *SQLChallenges) save(ctx context.Context, challenge string, pc PendingChallenge, selection *identification.Selection) error {
	if selection != nil && pc.Flow != FlowLoginMock {
		return ErrInvalidChallenge
	}
	proof := dpop.ProofFromContext(ctx)
	if s.Admission == nil || proof == nil || proof.JKT != pc.DPoPJKT ||
		pc.Session.RelyingPartyID != s.RPID || pc.Session.UserVerification != protocol.VerificationRequired {
		return ErrInvalidChallenge
	}
	key, err := session.DecodeThumbprint(pc.DPoPJKT)
	if err != nil {
		return ErrInvalidChallenge
	}
	digest, err := challengeDigest(challenge)
	if err != nil {
		return err
	}
	src := db.BeginSessionAttemptParams{AttemptID: uuid.New(), Key: key, ChallengeHash: digest, PolicyRevision: session.SQLPolicyRevision,
		RequestHash: session.RequestDigest(s.Admission.Realm, "POST /api/v1/auth/webauthn/login/generate-options", key, proof.JTI)}
	switch pc.Flow {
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
		if selection != nil {
			if e := s.bindNamedTx(ctx, tx, *selection, &pc, &src); e != nil {
				return e
			}
		} else if _, e := session.LockSQLSourceScopeTx(ctx, tx, uuid.NullUUID{}); e != nil {
			return e
		}
		q := db.New(tx)
		binding, _, e := encodePendingChallenge(challenge, pc, time.Now())
		if e != nil {
			return e
		}
		src.Binding = binding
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

// bindNamedTx selects a candidate, then checks its live association under
// the established username policy/session policy/account lock order.
// A source only becomes named after every selection check succeeds.
func (s *SQLChallenges) bindNamedTx(ctx context.Context, tx pgx.Tx, selection identification.Selection, pc *PendingChallenge, src *db.BeginSessionAttemptParams) error {
	if s.Authority == nil {
		return ErrChallengeStoreUnavailable
	}
	subject, err := selection.LookupTx(ctx, tx, s.Authority.Usernames)
	if err != nil {
		return err
	}
	user, err := session.LockSQLSourceScopeTx(ctx, tx, uuid.NullUUID{UUID: subject, Valid: subject != uuid.Nil})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := s.Authority.CheckOrdinaryEligibility(ctx, db.New(tx), user, user.AuthVersion); err != nil {
		if errors.Is(err, session.ErrAccountIneligible) {
			return nil
		}
		return err
	}
	association, err := selection.BindTx(ctx, tx, user, s.Authority.Usernames, s.Authority.BindEmail)
	if err != nil || !association.Valid() {
		return err
	}
	pc.Flow = FlowLoginNamed
	pc.UserRef = user.ID
	pc.AuthVersion = user.AuthVersion
	pc.Session.UserID = user.WebauthnUserHandle
	pc.IdentifierBinding = &association
	src.Flow = "named"
	src.Account = uuid.NullUUID{UUID: user.ID, Valid: true}
	src.Version = &pc.AuthVersion
	return nil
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
		if e := tx.QueryRow(ctx, "SELECT attempt_id, account FROM session_auth.attempt WHERE challenge_hash=$1 AND key=$2 AND state='open' AND flow IN ('named','discoverable','decoy')", digest, key).Scan(&source, &account); e != nil {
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
	_, err = s.verifyReservedLogin(ctx, pending, parsed, func(ctx context.Context, u db.User, cred *lib.Credential, _ string) (LoginResult, error) {
		verified := time.Now().UTC().Truncate(time.Microsecond)
		if cred.Authenticator.CloneWarning {
			return LoginResult{}, ErrCredentialCloned
		}
		p := session.PrimaryDecision{Source: source, Reservation: owner, Subject: u.ID, Key: key, Version: u.AuthVersion, Method: session.MethodPasskey, RequiresMFA: u.IsMfaEnabled, Verified: verified,
			SourceBinding: sourceBinding, UV: cred.Flags.UserVerified, CredentialID: cred.ID, PublicKey: cred.PublicKey,
			UserHandle: u.WebauthnUserHandle, BackupEligible: cred.Flags.BackupEligible, Counter: cred.Authenticator.SignCount, Metadata: meta}
		err := store.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
			if pending.Flow == FlowLoginNamed {
				if err := a.GuardIdentifierSourceTx(ctx, tx, source); err != nil {
					return err
				}
			}

			var e error
			delivery, e = a.DecidePrimaryTx(ctx, tx, p)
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
