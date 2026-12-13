package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/adminaction"
	"github.com/hatefsystems/identity/apps/identity-api/internal/legalhold"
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
	if s.cfg.Environment != "test" || !s.cfg.Admin.Enabled ||
		b == nil || b.PrivilegedLogin == nil || b.PrivilegedLogin.Origin != s.cfg.PortalOrigin ||
		s.deps.AdminActions == nil || s.deps.AdminLimiter == nil {
		return false
	}
	if s.cfg.Admin.WorkflowEnabled && (s.deps.LegalWorkflow == nil || s.deps.LegalReports == nil) {
		return false
	}
	return true
}

func (s *Server) registerPrivilegedAdminRoutes() {
	if !s.privilegedAdminEnabled() {
		return
	}
	s.router.Route("/api/v1/admin", func(r chi.Router) {
		r.Use(s.adminTransaction, s.browserLogin, s.privilegedAdminSession)

		var available adminCapabilities
		r.Get("/users", s.handleAdminListUsers())
		r.Get("/users/{user_id}", s.handleAdminGetUser())
		r.Post("/users/lookup", s.handleAdminLookupUser())
		r.Patch("/users/{user_id}/status", s.handleAdminUpdateUserStatus())
		available.UsersRead = true
		available.UsersLookup = true
		available.UsersStatusWrite = true

		r.Get("/audit-logs", s.handleAdminListAuditLogs())
		r.Get("/audit-logs/verify", s.handleAdminVerifyAuditChain())
		r.Get("/ledger/verify", s.handleAdminVerifyLedgerChain())
		available.AuditLogsRead = true
		available.AuditChainVerify = s.deps.LedgerProofDB != nil
		available.LedgerVerify = s.deps.LedgerProofDB != nil

		if s.deps.LegalHold != nil {
			r.With(s.legalBodyPreflight).Post("/legal-holds", s.handleAdminApplyLegalHold())
			r.Get("/legal-holds", s.handleAdminListLegalHolds())
			r.With(s.legalBodyPreflight).Delete("/legal-holds/{hold_id}", s.handleAdminReleaseLegalHold())
			r.With(s.legalBodyPreflight).Post("/preservation-requests", s.handleAdminPreservationRequest())
			available.LegalHoldsApply = true
			available.LegalHoldsRead = true
			available.LegalHoldsRelease = true
			available.PreservationRequestsCreate = true
			if s.deps.LegalHold.LookupEnabled() {
				r.With(s.legalBodyPreflight).Post("/legal-inquiry/lookup", s.handleAdminLegalInquiryLookup())
				available.LegalInquiryLookup = true
			}
		}
		if s.cfg.Admin.WorkflowEnabled && s.deps.LegalWorkflow != nil && s.deps.LegalReports != nil {
			r.With(s.legalBodyPreflight).Post("/legal-cases", s.handleCreateLegalCase())
			r.Get("/legal-cases", s.handleListLegalCases(false))
			r.Get("/legal-cases/{case_id}", s.handleGetLegalCase())
			r.With(s.legalBodyPreflight).Post("/legal-cases/{case_id}/revisions", s.handleReviseLegalCase())
			r.With(s.legalBodyPreflight).Post("/legal-cases/{case_id}/reviews", s.handleReviewLegalCase())
			r.With(s.legalBodyPreflight).Post("/legal-cases/{case_id}/close", s.handleCloseLegalCase())
			r.With(s.legalBodyPreflight).Post("/legal-cases/{case_id}/response", s.handlePrepareLegalResponse())
			r.With(s.legalBodyPreflight).Post("/legal-cases/{case_id}/response/approve", s.handleApproveLegalResponse())
			r.With(s.legalBodyPreflight).Post("/legal-cases/{case_id}/response/delivery", s.handleDeliverLegalResponse())
			r.Get("/legal-reviews", s.handleListLegalCases(true))
			r.With(s.legalBodyPreflight).Post("/legal-holds/{hold_id}/reviews", s.handleReviewExistingHold())
			r.Get("/legal-holds/{hold_id}/reviews", s.handleGetHoldReviews())
			r.Get("/legal-transparency/monthly", s.handleMonthlyLegalTransparency())
			r.With(s.legalBodyPreflight).Post("/legal-transparency/reports", s.handleLegalReport("prepare"))
			r.Get("/legal-transparency/reports/{report_id}", s.handleLegalReport("get"))
			r.With(s.legalBodyPreflight).Post("/legal-transparency/reports/{report_id}/approve", s.handleLegalReport("approve"))
			r.With(s.legalBodyPreflight).Post("/legal-transparency/reports/{report_id}/download", s.handleLegalReport("download"))
		}
		r.Get("/capabilities", s.handleAdminCapabilities(available))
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
		// Enforce Redis actor rate limits before acquiring the global SQL policy
		// lock so Redis I/O cannot stall policy or metadata publication.
		if !s.adminRateAllowed(w, r, "actor:"+account.String(), s.cfg.Admin.PerActorPerMinute) {
			return
		}
		if err := pglock.LockSessionPolicy(r.Context(), op.Tx); err != nil {
			s.writePrivilegedAdminFailure(w, err)
			return
		}
		op.Event.ActorID = account
		actor := privilegedAdminActor{hardware: hardware, account: account, sid: sid, cookie: raw, version: version}
		ctx := context.WithValue(rbac.WithActor(r.Context(), account), privilegedAdminContextKey{}, actor)
		ctx = legalhold.WithActorVersion(ctx, account, version)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) privilegedActor(r *http.Request) (privilegedAdminActor, bool) {
	actor, ok := r.Context().Value(privilegedAdminContextKey{}).(privilegedAdminActor)
	return actor, ok
}

func (s *Server) writePrivilegedAdminFailure(w http.ResponseWriter, err error) {
	if errors.Is(err, privileged.ErrDenied) || errors.Is(err, rbac.ErrForbidden) ||
		errors.Is(err, session.ErrAccountIneligible) || errors.Is(err, session.ErrNoSession) {
		s.writeAdminError(w, http.StatusForbidden, "forbidden")
		return
	}
	s.writeAdminError(w, http.StatusServiceUnavailable, "service_unavailable")
}

func parsePrivilegedActionHeader(r *http.Request) (uuid.UUID, bool) {
	values := r.Header.Values(privilegedActionHeader)
	if len(values) != 1 {
		return uuid.Nil, false
	}
	id, err := uuid.Parse(values[0])
	if err != nil || id == uuid.Nil || id.String() != values[0] {
		return uuid.Nil, false
	}
	return id, true
}

func (a privilegedAdminActor) consume(r *http.Request, op *adminaction.Operation, target uuid.UUID, purpose string) error {
	id, ok := parsePrivilegedActionHeader(r)
	if !ok {
		return privileged.ErrDenied
	}
	return a.hardware.ConsumeActionProofTx(r.Context(), op.Tx, a.account, a.sid, id, a.cookie,
		privileged.ActionScope{Purpose: purpose, Target: target})
}

// requirePrivilegedActionHeader fails fast before handler writes when a
// mutation or sensitive disclosure omits or malforms X-Privileged-Action-Proof.
func (s *Server) requirePrivilegedActionHeader(w http.ResponseWriter, r *http.Request) bool {
	if _, ok := s.privilegedActor(r); !ok {
		return true
	}
	if _, valid := parsePrivilegedActionHeader(r); !valid {
		s.writePrivilegedAdminFailure(w, privileged.ErrDenied)
		return false
	}
	return true
}

// rejectUnexpectedPrivilegedActionHeader refuses action-proof headers sent to
// read-only endpoints that rely solely on fresh parent session authority.
func (s *Server) rejectUnexpectedPrivilegedActionHeader(w http.ResponseWriter, r *http.Request) bool {
	if _, ok := s.privilegedActor(r); !ok {
		return true
	}
	if len(r.Header.Values(privilegedActionHeader)) != 0 {
		s.writePrivilegedAdminFailure(w, privileged.ErrDenied)
		return false
	}
	return true
}

// authorizeSQLAdminReadOnly locks the actor under permission and requires a
// live <=5m hardware parent session without consuming an action proof.
func (s *Server) authorizeSQLAdminReadOnly(w http.ResponseWriter, r *http.Request, permission string) bool {
	actor, ok := s.privilegedActor(r)
	if !ok {
		return true
	}
	if !s.rejectUnexpectedPrivilegedActionHeader(w, r) {
		return false
	}
	op, ok := adminaction.FromContext(r.Context())
	if !ok {
		s.writeAdminError(w, http.StatusServiceUnavailable, "audit_unavailable")
		return false
	}
	if err := rbac.LockAuthorized(r.Context(), op.Tx, actor.account, nil, permission, actor.version); err != nil {
		s.writePrivilegedAdminFailure(w, err)
		return false
	}
	return s.finalizeSQLAdminParent(w, r)
}

// finalizeSQLAdminParent verifies parent freshness and attaches a pre-commit
// freshness recheck after the route's service has already acquired sorted
// account locks via rbac.LockAuthorized.
func (s *Server) finalizeSQLAdminParent(w http.ResponseWriter, r *http.Request) bool {
	actor, ok := s.privilegedActor(r)
	if !ok {
		return true
	}
	if !s.rejectUnexpectedPrivilegedActionHeader(w, r) {
		return false
	}
	op, ok := adminaction.FromContext(r.Context())
	if !ok {
		s.writeAdminError(w, http.StatusServiceUnavailable, "audit_unavailable")
		return false
	}
	if err := actor.hardware.AuthorizeParentTx(r.Context(), op.Tx, actor.account, actor.sid, actor.cookie); err != nil {
		s.writePrivilegedAdminFailure(w, err)
		return false
	}
	browserProof := dpop.ProofFromContext(r.Context())
	op.BeforeCommit = func(ctx context.Context) error {
		return actor.hardware.AuthorizeParentTx(dpop.WithProof(ctx, browserProof), op.Tx, actor.account, actor.sid, actor.cookie)
	}
	return true
}

// consumeSQLAdminAction atomically consumes the one-use action proof inside
// op.Tx after sorted account locks have been acquired, preserving global lock
// order while ensuring any denial rolls back the entire transaction.
func (s *Server) consumeSQLAdminAction(w http.ResponseWriter, r *http.Request, target uuid.UUID, purpose string) bool {
	actor, ok := s.privilegedActor(r)
	if !ok {
		return true
	}
	op, ok := adminaction.FromContext(r.Context())
	if !ok {
		s.writeAdminError(w, http.StatusServiceUnavailable, "audit_unavailable")
		return false
	}
	if err := actor.consume(r, op, target, purpose); err != nil {
		s.writePrivilegedAdminFailure(w, err)
		return false
	}
	return true
}

// authorizeSQLAdminScopedRead acquires sorted account locks under permission
// and atomically consumes a one-use action proof for sensitive disclosures.
func (s *Server) authorizeSQLAdminScopedRead(w http.ResponseWriter, r *http.Request, targets []uuid.UUID, permission string, proofTarget uuid.UUID, purpose string) bool {
	actor, ok := s.privilegedActor(r)
	if !ok {
		return true
	}
	if !s.requirePrivilegedActionHeader(w, r) {
		return false
	}
	op, ok := adminaction.FromContext(r.Context())
	if !ok {
		s.writeAdminError(w, http.StatusServiceUnavailable, "audit_unavailable")
		return false
	}
	if err := rbac.LockAuthorized(r.Context(), op.Tx, actor.account, targets, permission, actor.version); err != nil {
		s.writePrivilegedAdminFailure(w, err)
		return false
	}
	if err := actor.consume(r, op, proofTarget, purpose); err != nil {
		s.writePrivilegedAdminFailure(w, err)
		return false
	}
	return true
}

func (s *Server) authorizeSQLAdminUserAccess(w http.ResponseWriter, r *http.Request, targets []uuid.UUID, piiTarget uuid.UUID, piiPurpose string) (bool, bool) {
	actor, ok := s.privilegedActor(r)
	if !ok {
		actorID, ok := s.adminActor(w, r)
		if !ok {
			return false, false
		}
		includePII, err := s.callerHasPII(r, actorID)
		if err != nil {
			s.writeAdminError(w, http.StatusServiceUnavailable, "service_unavailable")
			return false, false
		}
		return includePII, true
	}
	op, ok := adminaction.FromContext(r.Context())
	if !ok {
		s.writeAdminError(w, http.StatusServiceUnavailable, "audit_unavailable")
		return false, false
	}
	// Lock actor and target(s) in sorted UUID order before evaluating PII
	// permissions so concurrent user_roles changes cannot race includePII.
	if err := rbac.LockAuthorized(r.Context(), op.Tx, actor.account, targets, permAdminUsersRead, actor.version); err != nil {
		s.writePrivilegedAdminFailure(w, err)
		return false, false
	}
	includePII, err := s.callerHasPII(r, actor.account)
	if err != nil {
		s.writeAdminError(w, http.StatusServiceUnavailable, "service_unavailable")
		return false, false
	}
	if includePII {
		if err := actor.consume(r, op, piiTarget, piiPurpose); err != nil {
			s.writePrivilegedAdminFailure(w, err)
			return false, false
		}
		return true, true
	}
	if !s.finalizeSQLAdminParent(w, r) {
		return false, false
	}
	return false, true
}
