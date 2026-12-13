package server

import (
	"net/http"

	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/adminaction"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
)

type adminCapabilities struct {
	UsersRead                  bool `json:"users_read"`
	UsersPII                   bool `json:"users_pii"`
	UsersLookup                bool `json:"users_lookup"`
	UsersStatusWrite           bool `json:"users_status_write"`
	AuditLogsRead              bool `json:"audit_logs_read"`
	AuditChainVerify           bool `json:"audit_chain_verify"`
	LedgerVerify               bool `json:"ledger_verify"`
	LegalHoldsRead             bool `json:"legal_holds_read"`
	LegalHoldsApply            bool `json:"legal_holds_apply"`
	LegalHoldsRelease          bool `json:"legal_holds_release"`
	PreservationRequestsCreate bool `json:"preservation_requests_create"`
	LegalInquiryLookup         bool `json:"legal_inquiry_lookup"`
}

type adminCapabilitiesResponse struct {
	Capabilities adminCapabilities `json:"capabilities"`
	Limits       struct {
		PageSizeDefault       int32   `json:"page_size_default"`
		PageSizeMax           int32   `json:"page_size_max"`
		AuditMaxWindowSeconds float64 `json:"audit_max_window_seconds"`
		ChainVerifyMaxLimit   int32   `json:"chain_verify_max_limit"`
	} `json:"limits"`
}

func (s *Server) handleAdminCapabilities(available adminCapabilities) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !validAdminQuery(r) {
			s.writeAdminError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		op, ok := adminaction.FromContext(r.Context())
		if !ok || op.Queries == nil {
			s.writeAdminError(w, http.StatusServiceUnavailable, "audit_unavailable")
			return
		}
		var actor uuid.UUID
		if hardware, ok := s.privilegedActor(r); ok {
			if !s.rejectUnexpectedPrivilegedActionHeader(w, r) {
				return
			}
			if err := pglock.LockAccount(r.Context(), op.Tx, hardware.account); err != nil {
				s.writeAdminError(w, http.StatusServiceUnavailable, "service_unavailable")
				return
			}
			var active bool
			if err := op.Tx.QueryRow(r.Context(),
				`SELECT status = 'active' AND deleted_at IS NULL AND privileged_governed AND auth_version = $2 FROM public.users WHERE id = $1`,
				hardware.account, hardware.version).Scan(&active); err != nil {
				s.writeAdminError(w, http.StatusServiceUnavailable, "service_unavailable")
				return
			}
			if !active {
				s.writeAdminError(w, http.StatusForbidden, "forbidden")
				return
			}
			if !s.finalizeSQLAdminParent(w, r) {
				return
			}
			actor = hardware.account
		} else {
			current, id, ok := profileSession(w, r)
			if !ok {
				return
			}
			if !current.Evidence.AdminEligible() {
				s.writeAdminError(w, http.StatusForbidden, "forbidden")
				return
			}
			actor = id
		}
		// Resolve a fixed set on the primary transaction, never a cache or role
		// label. This is presentation metadata, not authority for later requests.
		grants := make(map[string]bool, 8)
		for _, permission := range []string{
			permAdminUsersRead, permAdminUsersReadPII, permAdminUsersStatusWrit,
			permAdminAuditLogsRead, permAdminAuditLogsVerify,
			permLegalHoldsRead, permLegalHoldsWrite, permLegalInquiryLookup,
		} {
			allowed, err := op.Queries.UserHasPermission(r.Context(), db.UserHasPermissionParams{
				UserID: actor, PermissionID: permission,
			})
			if err != nil {
				s.writeAdminError(w, http.StatusServiceUnavailable, "service_unavailable")
				return
			}
			grants[permission] = allowed
		}
		caps := adminCapabilities{
			UsersRead:                  available.UsersRead && grants[permAdminUsersRead],
			UsersStatusWrite:           available.UsersStatusWrite && grants[permAdminUsersStatusWrit],
			AuditLogsRead:              available.AuditLogsRead && grants[permAdminAuditLogsRead],
			AuditChainVerify:           available.AuditChainVerify && grants[permAdminAuditLogsVerify],
			LedgerVerify:               available.LedgerVerify && grants[permAdminAuditLogsVerify],
			LegalHoldsRead:             available.LegalHoldsRead && grants[permLegalHoldsRead],
			LegalHoldsApply:            available.LegalHoldsApply && grants[permLegalHoldsWrite],
			LegalHoldsRelease:          available.LegalHoldsRelease && grants[permLegalHoldsWrite],
			PreservationRequestsCreate: available.PreservationRequestsCreate && grants[permLegalHoldsWrite],
			LegalInquiryLookup:         available.LegalInquiryLookup && grants[permLegalInquiryLookup],
		}
		caps.UsersPII = caps.UsersRead && grants[permAdminUsersReadPII]
		caps.UsersLookup = available.UsersLookup && caps.UsersPII
		if !caps.UsersRead && !caps.UsersStatusWrite && !caps.AuditLogsRead && !caps.AuditChainVerify && !caps.LedgerVerify &&
			!caps.LegalHoldsRead && !caps.LegalHoldsApply && !caps.LegalHoldsRelease && !caps.PreservationRequestsCreate && !caps.LegalInquiryLookup {
			s.writeAdminError(w, http.StatusForbidden, "forbidden")
			return
		}
		var response adminCapabilitiesResponse
		response.Capabilities = caps
		response.Limits.PageSizeDefault = s.cfg.Admin.PageSizeDefault
		response.Limits.PageSizeMax = s.cfg.Admin.PageSizeMax
		response.Limits.AuditMaxWindowSeconds = s.cfg.Admin.AuditMaxWindow.Seconds()
		response.Limits.ChainVerifyMaxLimit = s.cfg.Admin.ChainVerifyMaxLimit
		adminaction.SetEvent(r.Context(), audit.Event{
			EventType: "admin.capabilities.read", ActorID: actor, ActionStatus: audit.StatusSuccess,
		})
		s.writeAdminJSON(w, http.StatusOK, response)
	}
}
