package rbac

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/adminaction"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/legalpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification/securitynotice"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
)

// ProvisionRole is exclusively for a trusted operator process with separately
// provisioned database credentials. Operator identity is attested by that
// process's launcher, never accepted from HTTP. Both grants and revocations
// serialize with moderation and commit their durable audit intent atomically.
// Without an explicit password-login policy, grants require a passkey.
func ProvisionRole(ctx context.Context, actions *adminaction.Service, operator uuid.UUID, identity string, target uuid.UUID, role string, revoke bool, environment string, policies ...accountpolicy.Policy) error {
	return provisionRole(ctx, actions, operator, identity, target, role, revoke, environment, nil, uuid.Nil, policies...)
}

// OperatorNotices is supplied by the disposable operator command only. The SQL
// capabilities pin a dedicated login to the original operator and audit route.
type OperatorNotices struct {
	Writer  securitynotice.Writer
	Primary db.DBTX
}

// ProvisionRole applies the scoped disposable role and notice transaction.
func (n OperatorNotices) ProvisionRole(ctx context.Context, actions *adminaction.Service, operator uuid.UUID, identity string, target uuid.UUID, role string, revoke bool, environment string, policy accountpolicy.Policy) error {
	if environment != "test" || n.Primary == nil {
		return errors.New("rbac: operator notices require a disposable test installation")
	}
	return provisionRole(ctx, actions, operator, identity, target, role, revoke, environment, &n, uuid.Nil, policy)
}

// AdmitEnrollment consumes the exact approved enrollment inside the existing
// role grant, account revision, audit and notification transaction.
func (n OperatorNotices) AdmitEnrollment(ctx context.Context, actions *adminaction.Service, operator uuid.UUID, identity string, target uuid.UUID, role, environment string, enrollment uuid.UUID, policy accountpolicy.Policy) error {
	if environment != "test" || n.Primary == nil || enrollment == uuid.Nil {
		return ErrForbidden
	}
	return provisionRole(ctx, actions, operator, identity, target, role, false, environment, &n, enrollment, policy)
}

func provisionRole(ctx context.Context, actions *adminaction.Service, operator uuid.UUID, identity string, target uuid.UUID, role string, revoke bool, environment string, notices *OperatorNotices, enrollment uuid.UUID, policies ...accountpolicy.Policy) error {
	if len(policies) > 1 {
		return errors.New("rbac: at most one account policy required")
	}
	u, err := url.Parse(identity)
	if actions == nil || operator == uuid.Nil || target == uuid.Nil || err != nil || u.Scheme != "spiffe" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(identity) > 255 || strings.ContainsAny(identity, " \t\r\n") {
		return errors.New("rbac: trusted operator identity and target required")
	}
	switch role {
	case "super_admin", "moderator", "support", "dpo":
	default:
		return errors.New("rbac: unsupported role")
	}
	op, err := actions.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = op.Rollback(context.WithoutCancel(ctx)) }()
	baseline, err := legalpolicy.LoadBaseline(ctx, op.Tx, uuid.Nil, environment)
	if err != nil {
		return err
	}
	if baseline.ContextRetention() != actions.ContextRetention() {
		return legalpolicy.ErrMismatch
	}
	if notices != nil && !baseline.Fixture {
		return errors.New("rbac: operator notices require an installed fixture policy")
	}
	policy := accountpolicy.Policy{}
	if !revoke && len(policies) != 0 {
		policy = policies[0]
	}
	authority, err := policy.Guard(ctx, op.Tx)
	if err != nil {
		return err
	}
	if err := pglock.LockSessionPolicy(ctx, op.Tx); err != nil {
		return err
	}
	if err := pglock.LockAccount(ctx, op.Tx, target); err != nil {
		return err
	}
	user, had, grantedState, err := loadRoleTarget(ctx, op, target, operator, identity, role, policy, notices)
	if err != nil {
		return err
	}
	changed := had == revoke
	if enrollment != uuid.Nil {
		if !changed {
			return ErrForbidden
		}
		var prepared bool
		err := op.Tx.QueryRow(ctx, "SELECT privileged_auth.prepare_role_admission_v1($1,$2,$3,$4)", enrollment, op.ID, target, role).Scan(&prepared)
		if err != nil {
			return err
		}
		if !prepared {
			return ErrForbidden
		}
	} else if changed && !revoke {
		if environment == "production" {
			return errors.New("rbac: production role grants require T17A privileged admission")
		}
		if user.Status != "active" || user.DeletedAt.Valid {
			return errors.New("rbac: grants require an active account")
		}
		var err error
		if notices == nil {
			grantedState, err = policy.Read(ctx, op.Tx, user, authority)
		} else {
			grantedState.Password, err = policy.PasswordEligible(ctx, op.Tx, user, authority)
		}
		if err != nil {
			return err
		}
		grantedState.Privileged = true
		if err := grantedState.Check(); err != nil {
			return err
		}
	}
	eventType := "admin.role.granted"
	if revoke {
		eventType = "admin.role.revoked"
	}
	if !changed && notices != nil {
		eventType = "admin.role.requested"
	}
	if changed && notices != nil {
		return notices.commitChange(ctx, op, user, operator, identity, role, revoke)
	}
	if changed {
		if revoke {
			removed, err := op.Queries.RemoveRoleFromUser(ctx, db.RemoveRoleFromUserParams{UserID: target, RoleID: role})
			if err != nil {
				return err
			}
			if removed != 1 {
				return errors.New("rbac: role removal did not affect exactly one membership")
			}
		} else if err := op.Queries.AssignRoleToUser(ctx, db.AssignRoleToUserParams{UserID: target, RoleID: role}); err != nil {
			return err
		}
		if err := op.Queries.RevokeUserCredentials(ctx, target); err != nil {
			return err
		}
	}
	// The operator request is auditable even if it had no membership effect.
	op.Event = audit.Event{EventType: eventType, ActorID: operator, ActorSPIFFEID: identity,
		ActionStatus: audit.StatusSuccess, SubjectID: &target,
		Payload: map[string]any{"role_id": role, "noop": !changed}}
	ctx = adminaction.WithContext(ctx, op)
	if err := adminaction.SetDetails(ctx, struct {
		Target uuid.UUID `json:"target"`
	}{target}); err != nil {
		return err
	}
	return op.Commit(ctx)
}

func loadRoleTarget(ctx context.Context, op *adminaction.Operation, target, actor uuid.UUID, identity, role string, policy accountpolicy.Policy, notices *OperatorNotices) (db.User, bool, accountpolicy.State, error) {
	if notices != nil {
		user := db.User{ID: target}
		var state accountpolicy.State
		var had bool
		err := op.Tx.QueryRow(ctx, `SELECT version,status,deleted_at,password_hash,passkeys,totp,held
			FROM public.lock_operator_role_target_v1($1,$2,$3,$4,$5,$6)`, notices.Writer.AuditSubject,
			actor, identity, target, role, policy.PasswordLoginEnabled).Scan(
			&user.AuthVersion, &user.Status, &user.DeletedAt, &user.PasswordHash, &state.Passkeys, &state.TOTP, &had)
		if err != nil {
			return db.User{}, false, accountpolicy.State{}, ErrForbidden
		}
		return user, had, state, nil
	}
	user, err := op.Queries.GetUserForUpdateIncludingDeleted(ctx, target)
	if err != nil {
		return db.User{}, false, accountpolicy.State{}, err
	}
	had, err := op.Queries.UserHasRole(ctx, db.UserHasRoleParams{UserID: target, RoleID: role})
	return user, had, accountpolicy.State{}, err
}

func (n OperatorNotices) commitChange(ctx context.Context, op *adminaction.Operation, user db.User, actor uuid.UUID, identity, role string, revoke bool) error {
	operation := "granted"
	if revoke {
		operation = "revoked"
	}
	decision, err := n.Writer.Record(ctx, op.Tx, securitynotice.Change{
		Subject: user.ID, Actor: actor, Category: "role", Revision: user.AuthVersion + 1,
		Metadata: map[string]string{"operation": operation},
		Operator: &securitynotice.OperatorRole{EventID: op.ID, SPIFFEID: identity, Role: role},
	})
	if err != nil {
		return err
	}
	if err := adminaction.SetDetails(adminaction.WithContext(ctx, op), struct {
		Target uuid.UUID `json:"target"`
		Role   string    `json:"role"`
	}{user.ID, role}); err != nil {
		return err
	}
	err = op.CommitRecordedSecurityChange(ctx, user.ID, decision.OccurredAt)
	if !errors.Is(err, adminaction.ErrCommitUnknown) {
		return err
	}
	inspect, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	var committed bool
	if err := n.Primary.QueryRow(inspect, `SELECT public.inspect_operator_role_notice_v1($1,$2)`, decision.EventID, decision.ID).Scan(&committed); err == nil && committed {
		return nil
	}
	return fmt.Errorf("%w for role event %s and notice %s", adminaction.ErrCommitUnknown, decision.EventID, decision.ID)
}
