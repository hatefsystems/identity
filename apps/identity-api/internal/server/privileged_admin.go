package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/adminaction"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privileged"
	"github.com/hatefsystems/identity/apps/identity-api/internal/rbac"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

const privilegedActionHeader = "X-Privileged-Action-Proof"

type privilegedAdminContextKey struct{}

type privilegedAdminActor struct {
	hardware *privileged.HardwareLogin
	account  uuid.UUID
	sid      uuid.UUID
	cookie   string
	version  int64
}

func (s *Server) privilegedAdminEnabled() bool {
	b := s.deps.SQLSessions
	return s.cfg.Environment == "test" && s.cfg.Admin.Enabled && !s.cfg.Admin.WorkflowEnabled &&
		b != nil && b.PrivilegedLogin != nil && b.PrivilegedLogin.Origin == s.cfg.PortalOrigin &&
		s.deps.AdminActions != nil && s.deps.AdminLimiter != nil
}

func (s *Server) registerPrivilegedAdminRoutes() {
	if !s.privilegedAdminEnabled() {
		return
	}
	s.router.Route("/api/v1/admin", func(r chi.Router) {
		r.Use(s.adminTransaction, s.browserLogin, s.privilegedAdminSession)
		r.Get("/users/{user_id}", s.handleAdminGetUser())
		r.Patch("/users/{user_id}/status", s.handleAdminUpdateUserStatus())
	})
}

func (s *Server) privilegedAdminSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if unsafeBrowserMethod(r.Method) {
			origins := r.Header.Values("Origin")
			if len(origins) != 1 || origins[0] != s.cfg.PortalOrigin {
				s.writeAdminError(w, http.StatusForbidden, "forbidden_origin")
				return
			}
		}
		b := s.deps.SQLSessions
		sid, raw, err := privilegedCookie(r, b.Cookie)
		if err != nil {
			s.writeAdminError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		hardware := b.PrivilegedLogin
		account, version, err := hardware.PresentedActor(r.Context(), sid, raw)
		if err != nil {
			s.writePrivilegedAdminFailure(w, err)
			return
		}
		op, ok := adminaction.FromContext(r.Context())
		if !ok {
			s.writeAdminError(w, http.StatusServiceUnavailable, "audit_unavailable")
			return
		}
		if err := pglock.LockSessionPolicy(r.Context(), op.Tx); err != nil {
			s.writePrivilegedAdminFailure(w, err)
			return
		}
		op.Event.ActorID = account
		if !s.adminRateAllowed(w, r, "actor:"+account.String(), s.cfg.Admin.PerActorPerMinute) {
			return
		}
		actor := privilegedAdminActor{hardware: hardware, account: account, sid: sid, cookie: raw, version: version}
		ctx := context.WithValue(rbac.WithActor(r.Context(), account), privilegedAdminContextKey{}, actor)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) writePrivilegedAdminFailure(w http.ResponseWriter, err error) {
	if errors.Is(err, privileged.ErrDenied) || errors.Is(err, rbac.ErrForbidden) ||
		errors.Is(err, session.ErrAccountIneligible) || errors.Is(err, session.ErrNoSession) {
		s.writeAdminError(w, http.StatusForbidden, "forbidden")
		return
	}
	s.writeAdminError(w, http.StatusServiceUnavailable, "service_unavailable")
}

func (a privilegedAdminActor) consume(r *http.Request, op *adminaction.Operation, target uuid.UUID, purpose string) error {
	values := r.Header.Values(privilegedActionHeader)
	if len(values) != 1 {
		return privileged.ErrDenied
	}
	id, err := uuid.Parse(values[0])
	if err != nil || id.String() != values[0] {
		return privileged.ErrDenied
	}
	return a.hardware.ConsumeActionProofTx(r.Context(), op.Tx, a.account, a.sid, id, a.cookie,
		privileged.ActionScope{Purpose: purpose, Target: target})
}

func (s *Server) authorizeSQLAdminRead(w http.ResponseWriter, r *http.Request, target uuid.UUID, includePII bool) bool {
	actor, guarded := r.Context().Value(privilegedAdminContextKey{}).(privilegedAdminActor)
	if !guarded {
		return true
	}
	op, ok := adminaction.FromContext(r.Context())
	if !ok {
		s.writeAdminError(w, http.StatusServiceUnavailable, "audit_unavailable")
		return false
	}
	if !includePII && len(r.Header.Values(privilegedActionHeader)) != 0 {
		s.writePrivilegedAdminFailure(w, privileged.ErrDenied)
		return false
	}
	err := rbac.LockAuthorized(r.Context(), op.Tx, actor.account, []uuid.UUID{target}, permAdminUsersRead, actor.version)
	if err == nil {
		if includePII {
			err = actor.consume(r, op, target, privileged.ActionUserReadPII)
		} else {
			err = actor.hardware.AuthorizeParentTx(r.Context(), op.Tx, actor.account, actor.sid, actor.cookie)
			if err == nil {
				browserProof := dpop.ProofFromContext(r.Context())
				op.BeforeCommit = func(ctx context.Context) error {
					return actor.hardware.AuthorizeParentTx(dpop.WithProof(ctx, browserProof), op.Tx, actor.account, actor.sid, actor.cookie)
				}
			}
		}
	}
	if err != nil {
		s.writePrivilegedAdminFailure(w, err)
		return false
	}
	return true
}
