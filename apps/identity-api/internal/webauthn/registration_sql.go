package webauthn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	lib "github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/actionproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/profile"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

const ordinaryRegistrationFlow = "ordinary_registration"

// SetSQLRegistrationGrants installs the ordinary SQL action transaction contract.
func (s *Service) SetSQLRegistrationGrants(grants session.ActionGrantAuthority) {
	s.sqlGrants = grants
}

type sqlRegistrationBinding struct {
	actionChallenge
	First bool
	Grant *session.ActionGrant
	Proof *actionproof.FirstPasskeyAuthorization
}

func sqlRegistrationError(err error) error {
	switch {
	case errors.Is(err, session.ErrSQLCommitUnknown):
		return ErrRegistrationOutcomeUnknown
	case errors.Is(err, session.ErrNoSession), errors.Is(err, session.ErrAccountIneligible):
		return ErrRegistrationUnauthorized
	default:
		return err
	}
}

// BeginSQLRegistration commits the original proof/grant spend with the exact
// durable attestation ceremony, including its exclusive original deadline.
func (s *Service) BeginSQLRegistration(ctx context.Context, sess session.Session, name string, auth RegistrationAuthorization) (*protocol.CredentialCreation, time.Time, error) {
	store, ok := s.challenges.(*SQLChallenges)
	proof := dpop.ProofFromContext(ctx)
	if !ok || store.Admission == nil || proof == nil || s.sqlGrants.Consume == nil || s.sqlGrants.Validate == nil ||
		sess.SQLSource() == uuid.Nil || proof.JKT != sess.DPoPJKT || (auth.SQLToken == "") == (auth.Proof == "") || auth.Proof != "" && s.firstProofs == nil {
		return nil, time.Time{}, ErrRegistrationUnauthorized
	}
	name, err := profile.NormalizeName(name)
	if err != nil {
		return nil, time.Time{}, err
	}
	key, err := session.DecodeThumbprint(sess.DPoPJKT)
	if err != nil {
		return nil, time.Time{}, ErrRegistrationUnauthorized
	}
	account, err := uuid.Parse(sess.UserID)
	if err != nil {
		return nil, time.Time{}, ErrRegistrationUnauthorized
	}
	var creation *protocol.CredentialCreation
	var deadline time.Time
	err = store.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		guard, err := s.policy.ManagementGuard(ctx, tx)
		if err != nil {
			return err
		}
		u, err := store.lockAction(ctx, tx, sess)
		if err != nil {
			return err
		}
		q := db.New(tx)
		state, err := s.policy.ReadManagement(ctx, tx, u, guard)
		if err != nil {
			return err
		}
		if err := state.CheckResulting(); err != nil {
			return err
		}
		rows, err := q.ListWebauthnCredentialsByUser(ctx, account)
		if err != nil {
			return err
		}
		first := len(rows) == 0
		if first {
			// Account serialization makes this check a single live first-key slot.
			var pending bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM session_auth.attempt WHERE account=$1 AND flow='ordinary_registration'
				AND state IN ('open','verifying') AND version=$2 AND deadline>clock_timestamp())`, account, sess.AuthVersion).Scan(&pending); err != nil {
				return err
			}
			if pending {
				return ErrEnrollmentInProgress
			}
		}
		binding := sqlRegistrationBinding{First: first}
		binding.Parent = sess.SQLSource()
		deadline = session.ActionDeadline(sess, s.now().Add(s.challengeTTL), s.now().Add(5*time.Minute))
		if auth.Proof != "" {
			if !first {
				return ErrRegistrationUnauthorized
			}
			spent, err := s.firstProofs.ConsumeFirstPasskeyStartTx(ctx, tx, sess, auth.Proof)
			if err != nil {
				return err
			}
			binding.Proof = &spent
			deadline = session.ActionDeadline(sess, deadline, spent.ExpiresAt)
		} else {
			grant, err := s.sqlGrants.Consume(ctx, tx, sess, auth.SQLToken)
			if err != nil {
				return err
			}
			binding.Grant = &grant
			deadline = session.ActionDeadline(sess, deadline, grant.Deadline)
		}
		handle := u.WebauthnUserHandle
		if len(handle) == 0 && first {
			handle, err = newUserHandle()
			if err != nil {
				return err
			}
		}
		if len(handle) != userHandleByteLen {
			return ErrRegistrationUnauthorized
		}
		adapter := newUserAdapter(u, handle, dbToCredentials(rows))
		adapter.name = state.Username
		var provider *lib.SessionData
		creation, provider, err = s.wa.BeginRegistration(adapter,
			lib.WithExclusions(lib.Credentials(dbToCredentials(rows)).CredentialDescriptors()),
			lib.WithResidentKeyRequirement(s.residentKey), lib.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
				RequireResidentKey: new(s.residentKey == protocol.ResidentKeyRequirementRequired), ResidentKey: s.residentKey, UserVerification: protocol.VerificationRequired}))
		if err != nil {
			return err
		}
		if !provider.Expires.IsZero() {
			deadline = session.ActionDeadline(sess, deadline, provider.Expires)
		}
		deadline = deadline.UTC().Truncate(time.Microsecond)
		provider.Expires = deadline
		binding.Pending = PendingChallenge{AuthVersion: u.AuthVersion, Session: *provider, UserRef: account, SessionID: sess.ID,
			Flow: FlowRegistration, DPoPJKT: sess.DPoPJKT, Name: name, Expires: deadline}
		if _, _, err := encodePendingChallenge(provider.Challenge, binding.Pending, s.now()); err != nil {
			return err
		}
		encoded, err := json.Marshal(binding)
		if err != nil || len(encoded) > maxChallengeBytes {
			return ErrInvalidChallenge
		}
		digest, err := challengeDigest(provider.Challenge)
		if err != nil {
			return err
		}
		at, err := q.SessionDecisionTime(ctx)
		if err != nil {
			return err
		}
		if !at.Time.Before(deadline) {
			return ErrChallengeExpired
		}
		if err := q.BeginSessionAttempt(ctx, db.BeginSessionAttemptParams{AttemptID: uuid.New(),
			RequestHash:   session.RequestDigest(store.Admission.Realm, "POST /api/v1/auth/webauthn/register/generate-options", key, proof.JTI),
			ChallengeHash: digest, Flow: ordinaryRegistrationFlow, Account: uuid.NullUUID{UUID: account, Valid: true}, Version: &sess.AuthVersion,
			PolicyRevision: session.SQLPolicyRevision, Key: key, Binding: encoded, Opened: at, Deadline: pgtype.Timestamptz{Time: deadline, Valid: true}}); err != nil {
			return err
		}
		if err := session.RecheckActionTx(ctx, tx, sess); err != nil {
			return err
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, deadline)
	})
	if err != nil {
		return nil, time.Time{}, sqlRegistrationError(err)
	}
	remaining := deadline.Sub(s.now())
	if remaining < time.Millisecond {
		return nil, time.Time{}, ErrChallengeExpired
	}
	creation.Response.Timeout = int(remaining.Milliseconds())
	return creation, deadline, nil
}

func (s *Service) registrationBinding(ctx context.Context, tx pgx.Tx, sess session.Session, src db.SessionAuthAttempt, challenge string) (sqlRegistrationBinding, error) {
	var binding sqlRegistrationBinding
	if src.Flow != ordinaryRegistrationFlow || json.Unmarshal(src.Binding, &binding) != nil || (binding.Grant == nil) == (binding.Proof == nil) {
		return binding, ErrRegistrationUnauthorized
	}
	pc, err := readActionChallenge(src, sess, challenge, FlowRegistration, "")
	if err != nil || pc.Session.UserVerification != protocol.VerificationRequired || !pc.Session.Expires.Equal(pc.Expires) {
		return binding, ErrRegistrationUnauthorized
	}
	if binding.Grant != nil {
		if pc.Expires.After(binding.Grant.Deadline) {
			return binding, ErrRegistrationUnauthorized
		}
		return binding, s.sqlGrants.Validate(ctx, tx, sess, *binding.Grant)
	}
	if !binding.First || s.firstProofs == nil || pc.Expires.After(binding.Proof.ExpiresAt) {
		return binding, ErrRegistrationUnauthorized
	}
	return binding, s.firstProofs.ValidateFirstPasskeyTx(ctx, tx, sess, *binding.Proof)
}

// FinishSQLRegistration reserves, verifies and commits the exact pending attestation.
func (s *Service) FinishSQLRegistration(ctx context.Context, sess session.Session, body []byte) (db.WebauthnCredential, error) {
	store, ok := s.challenges.(*SQLChallenges)
	if !ok || store.Admission == nil || s.sqlGrants.Validate == nil || sess.SQLSource() == uuid.Nil || challengeDPoPJKT(ctx) != sess.DPoPJKT {
		return db.WebauthnCredential{}, ErrRegistrationUnauthorized
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return db.WebauthnCredential{}, ErrInvalidResponse
	}
	challenge := parsed.Response.CollectedClientData.Challenge
	digest, err := challengeDigest(challenge)
	if err != nil {
		return db.WebauthnCredential{}, err
	}
	key, err := session.DecodeThumbprint(sess.DPoPJKT)
	if err != nil {
		return db.WebauthnCredential{}, ErrRegistrationUnauthorized
	}
	owner := uuid.New()
	var source db.SessionAuthAttempt
	var binding sqlRegistrationBinding
	err = store.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := s.policy.ManagementGuard(ctx, tx); err != nil {
			return err
		}
		u, err := store.lockAction(ctx, tx, sess)
		if err != nil {
			return err
		}
		var id uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT attempt_id FROM session_auth.attempt WHERE flow='ordinary_registration' AND account=$1 AND challenge_hash=$2 AND key=$3 AND state='open'`, u.ID, digest, key).Scan(&id); err != nil {
			return err
		}
		q := db.New(tx)
		locked, err := q.LockSessionAttempt(ctx, id)
		if err != nil {
			return err
		}
		binding, err = s.registrationBinding(ctx, tx, sess, locked, challenge)
		if err != nil {
			return err
		}
		source, err = q.ReserveSessionAttempt(ctx, db.ReserveSessionAttemptParams{ID: id, Owner: owner, Jkt: key, Revision: session.SQLPolicyRevision})
		if err != nil {
			return err
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, session.ActionDeadline(sess, source.Deadline.Time))
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return db.WebauthnCredential{}, ErrChallengeNotFound
	}
	if err != nil {
		return db.WebauthnCredential{}, sqlRegistrationError(err)
	}
	pc := binding.Pending
	u, err := s.users.GetUserByID(ctx, pc.UserRef)
	if err != nil || u.AuthVersion != sess.AuthVersion {
		return db.WebauthnCredential{}, ErrAccountNotActive
	}
	rows, err := s.creds.ListWebauthnCredentialsByUser(ctx, u.ID)
	if err != nil {
		return db.WebauthnCredential{}, err
	}
	cred, err := s.wa.CreateCredential(newUserAdapter(u, pc.Session.UserID, dbToCredentials(rows)), pc.Session, parsed)
	if err != nil {
		return db.WebauthnCredential{}, ErrVerification
	}
	if !cred.Flags.UserVerified || !cred.Flags.UserPresent || !accountpolicy.EligiblePasskey(pc.Session.UserID, cred.ID, cred.PublicKey) {
		return db.WebauthnCredential{}, ErrUserVerificationRequired
	}
	verified := s.now()
	var registered db.WebauthnCredential
	err = store.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		guard, err := s.policy.ManagementGuard(ctx, tx)
		if err != nil {
			return err
		}
		live, err := store.lockAction(ctx, tx, sess)
		if err != nil {
			return err
		}
		q := db.New(tx)
		locked, err := q.LockSessionAttempt(ctx, source.AttemptID)
		if err != nil {
			return err
		}
		if locked.State != "verifying" || locked.Reserved != (uuid.NullUUID{UUID: owner, Valid: true}) || !bytes.Equal(locked.Binding, source.Binding) ||
			verified.Before(locked.Opened.Time) || !verified.Before(locked.Deadline.Time) {
			return ErrRegistrationUnauthorized
		}
		if _, err := s.registrationBinding(ctx, tx, sess, locked, challenge); err != nil {
			return err
		}
		state, err := s.policy.ReadManagement(ctx, tx, live, guard)
		if err != nil {
			return err
		}
		if binding.First != (state.StoredKeys == 0) {
			return ErrRegistrationUnauthorized
		}
		state.Passkeys++
		if err := state.CheckResulting(); err != nil {
			return err
		}
		if len(live.WebauthnUserHandle) == 0 && binding.First {
			if n, err := q.SetWebauthnUserHandle(ctx, db.SetWebauthnUserHandleParams{ID: live.ID, WebauthnUserHandle: pc.Session.UserID}); err != nil || n != 1 {
				return ErrRegistrationUnauthorized
			}
		} else if !bytes.Equal(live.WebauthnUserHandle, pc.Session.UserID) {
			return ErrRegistrationUnauthorized
		}
		params := credentialToCreateParams(live.ID, cred)
		params.Name = pc.Name
		registered, err = q.CreateWebauthnCredential(ctx, params)
		if err != nil {
			return err
		}
		if err := q.RevokeUserCredentials(ctx, live.ID); err != nil {
			return err
		}
		updated, err := q.GetUserByID(ctx, live.ID)
		if err != nil {
			return err
		}
		if updated.AuthVersion != live.AuthVersion+1 || updated.LifecycleRevision != live.LifecycleRevision {
			return audit.ErrSecurityIntent
		}
		if err := audit.EnqueueSecurityChangeTx(ctx, tx, audit.SecurityIntentSubject(ctx), live.ID, live.ID, "passkey", updated.AuthVersion, map[string]string{"operation": "added"}); err != nil {
			return err
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, session.ActionDeadline(sess, locked.Deadline.Time))
	})
	if err != nil {
		return db.WebauthnCredential{}, sqlRegistrationError(err)
	}
	return registered, nil
}
