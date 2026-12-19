package login

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/identification"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

// SQLLogin composes admitted requests and the existing password verifier.
// SQL-mode routes never accept a result from the Redis session manager.
type SQLLogin struct {
	Admission *session.SQLAdmission
	Authority *session.SQLAuthority
	Usernames *username.Store
	MFA       *SQLMFA
}

// Password reserves an admitted explicit identifier attempt before verifying the password.
func (s *SQLLogin) Password(ctx context.Context, selection identification.Selection, secret, ip string, proof *dpop.Proof, meta session.Metadata) (session.SQLDelivery, error) {
	if s == nil || s.Admission == nil || s.Authority == nil || s.Authority.VerifyContact == nil || !selection.Kind.Valid() || proof == nil || proof.HTM != "POST" {
		return session.SQLDelivery{}, ErrUnavailable
	}
	key, err := session.DecodeThumbprint(proof.JKT)
	if err != nil {
		return session.SQLDelivery{}, ErrInvalidCredentials
	}
	canon := selection.BudgetValue(s.Usernames)
	allowed, err := s.Admission.Charge(ctx, session.BudgetScope{Budget: "login-subnet", Value: ratelimit.Subnet(ip)}, session.BudgetScope{Budget: "login-identifier", Value: canon})
	if err != nil {
		return session.SQLDelivery{}, ErrUnavailable
	}
	if !allowed {
		return session.SQLDelivery{}, ErrRateLimited
	}
	id, reservation := uuid.New(), uuid.New()
	hash := session.RequestDigest(s.Admission.Realm, "POST /api/v1/auth/login", key, proof.JTI)
	var user db.User
	var account uuid.NullUUID
	var sourceBinding []byte
	var association identification.Binding
	err = s.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		subject, err := selection.LookupTx(ctx, tx, s.Usernames)
		if err != nil {
			return err
		}
		user, err = session.LockSQLSourceScopeTx(ctx, tx, uuid.NullUUID{UUID: subject, Valid: subject != uuid.Nil})
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		q := db.New(tx)
		p := db.BeginSessionAttemptParams{AttemptID: id, RequestHash: hash, Flow: "decoy", PolicyRevision: session.SQLPolicyRevision, Key: key, Binding: hash}
		if secret != "" && user.PasswordHash != nil {
			eligibility := s.Authority.CheckOrdinaryEligibility(ctx, q, user, user.AuthVersion)
			if eligibility != nil && !errors.Is(eligibility, session.ErrAccountIneligible) {
				return eligibility
			}
			if eligibility == nil {
				association, err = selection.BindTx(ctx, tx, user, s.Usernames, s.Authority.BindEmail)
				if err != nil {
					return err
				}
				if association.Valid() {
					p.Flow = "password"
					account = uuid.NullUUID{UUID: user.ID, Valid: true}
					p.Account = account
					p.Version = &user.AuthVersion
					sourceBinding, err = json.Marshal(association)
					if err != nil {
						return err
					}
					p.Binding = sourceBinding
				}
			}
		}
		p.Opened, err = q.SessionDecisionTime(ctx)
		if err != nil {
			return err
		}
		p.Deadline = pgtype.Timestamptz{Time: p.Opened.Time.Add(5 * time.Minute), Valid: true}
		if err = q.BeginSessionAttempt(ctx, p); err != nil {
			return err
		}
		if _, err = q.ReserveSessionAttempt(ctx, db.ReserveSessionAttemptParams{ID: id, Owner: reservation, Jkt: key, Revision: session.SQLPolicyRevision}); err != nil {
			return err
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, p.Deadline.Time)
	})
	if err != nil {
		return session.SQLDelivery{}, sqlLoginError(err)
	}
	var stored *string
	if account.Valid {
		stored = user.PasswordHash
	}
	matched, err := verifyLoginPassword(ctx, secret, stored)
	verified := time.Now().UTC().Truncate(time.Microsecond)
	if err != nil {
		return session.SQLDelivery{}, ErrUnavailable
	}
	if !matched {
		if err := session.RejectSQLSource(ctx, s.Admission.Primary, account, id, reservation); err != nil {
			return session.SQLDelivery{}, sqlLoginError(err)
		}
		return session.SQLDelivery{}, ErrInvalidCredentials
	}
	decision := session.PrimaryDecision{Source: id, Reservation: reservation, Subject: user.ID, Key: key, Version: user.AuthVersion,
		RequiresMFA: user.IsMfaEnabled, Verified: verified, Method: session.MethodPassword, SourceBinding: sourceBinding, PasswordHash: *user.PasswordHash, Metadata: meta}
	var delivery session.SQLDelivery
	err = s.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if selection.Kind == identification.Username {
			owner, err := selection.LookupTx(ctx, tx, s.Usernames)
			if err != nil {
				return err
			}
			if owner != user.ID {
				return ErrInvalidCredentials
			}
			if err := s.Authority.GuardIdentifierSourceTx(ctx, tx, id); err != nil {
				return err
			}
		}
		var err error
		delivery, err = s.Authority.DecidePrimaryTx(ctx, tx, decision)
		if err != nil {
			return err
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, delivery.DecisionUntil)
	})
	if err != nil {
		if errors.Is(sqlLoginError(err), ErrInvalidCredentials) {
			if rejectErr := session.RejectSQLSource(ctx, s.Admission.Primary, account, id, reservation); rejectErr != nil {
				return session.SQLDelivery{}, sqlLoginError(rejectErr)
			}
		}
		return session.SQLDelivery{}, sqlLoginError(err)
	}
	return delivery, nil
}

func sqlLoginError(err error) error {
	if errors.Is(err, session.ErrSQLCommitUnknown) {
		return ErrOutcomeUnknown
	}
	if errors.Is(err, session.ErrAccountIneligible) || errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrInvalidCredentials) {
		return ErrInvalidCredentials
	}
	return ErrUnavailable
}
