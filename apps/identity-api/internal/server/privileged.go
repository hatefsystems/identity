package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privileged"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

const privilegedPath = "/api/v1/auth/privileged"

type privilegedRequest struct {
	Account       uuid.UUID                    `json:"account"`
	Operation     uuid.UUID                    `json:"operation"`
	Device        uuid.UUID                    `json:"device"`
	Profile       uuid.UUID                    `json:"profile"`
	Target        uuid.UUID                    `json:"target"`
	Slot          privileged.EnrollmentSlot    `json:"slot"`
	Purpose       privileged.EnrollmentPurpose `json:"purpose"`
	Authorization string                       `json:"authorization"`
	Response      json.RawMessage              `json:"response"`
}

func (r privilegedRequest) scope() privileged.EnrollmentScope {
	return privileged.EnrollmentScope{Operation: r.Operation, Account: r.Account}
}

type privilegedHandler func(http.ResponseWriter, *http.Request, privilegedRequest) error

func (s *Server) privilegedRequest(handler privilegedHandler, required ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.sqlCharge(w, r, "webauthn-subnet") {
			return
		}
		s.browserLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.RawQuery != "" || r.URL.ForceQuery || r.Body == nil {
				writeJSON(w, http.StatusBadRequest, sessionErrorResponse{Error: "invalid_request"})
				return
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64*1024))
			if err != nil {
				writeJSON(w, http.StatusBadRequest, sessionErrorResponse{Error: "invalid_request"})
				return
			}
			var input privilegedRequest
			if !privileged.UniqueJSON(body) {
				writeJSON(w, http.StatusBadRequest, sessionErrorResponse{Error: "invalid_request"})
				return
			}
			if _, ok := exactObject(body, required, nil); !ok || json.Unmarshal(body, &input) != nil || input.Account == uuid.Nil {
				writeJSON(w, http.StatusBadRequest, sessionErrorResponse{Error: "invalid_request"})
				return
			}
			if err := handler(w, r, input); err != nil {
				switch {
				case errors.Is(err, privileged.ErrDenied), errors.Is(err, session.ErrAccountIneligible), errors.Is(err, session.ErrNoSession):
					writeJSON(w, http.StatusForbidden, sessionErrorResponse{Error: "privileged_authority_denied"})
				case errors.Is(err, session.ErrSQLCommitUnknown):
					s.writeLoginError(w, login.ErrOutcomeUnknown)
				default:
					writeJSON(w, http.StatusServiceUnavailable, sessionErrorResponse{Error: "temporarily_unavailable"})
				}
			}
		})).ServeHTTP(w, r)
	}
}

func (s *Server) registerPrivilegedRoutes(r chi.Router) {
	if s.cfg.Environment != "test" {
		return
	}
	b := s.deps.SQLSessions
	if h := b.PrivilegedLogin; h != nil && h.Origin == s.cfg.PortalOrigin {
		r.Post(privilegedPath+"/login/options", s.privilegedRequest(func(w http.ResponseWriter, r *http.Request, input privilegedRequest) error {
			options, err := h.Begin(r.Context(), input.Account, input.Device)
			if err == nil {
				writeJSON(w, http.StatusOK, options)
			}
			return err
		}, "account", "device"))
		r.Post(privilegedPath+"/login/verify", s.privilegedRequest(func(w http.ResponseWriter, r *http.Request, input privilegedRequest) error {
			result, err := h.Finish(r.Context(), input.Account, input.Operation, input.Response, metadata(r))
			if err == nil {
				s.deliverSQLLogin(w, r, result, session.MethodPasskey)
			}
			return err
		}, "account", "operation", "response"))
		r.Post(privilegedPath+"/session", s.privilegedRequest(func(w http.ResponseWriter, r *http.Request, input privilegedRequest) error {
			sid, raw, err := privilegedCookie(r, b.Cookie)
			if err != nil {
				return err
			}
			parent, err := h.Parent(r.Context(), input.Account, sid, raw)
			if err == nil {
				writeJSON(w, http.StatusOK, struct {
					SessionID     uuid.UUID `json:"session_id"`
					Authenticated time.Time `json:"authenticated_at"`
					Expires       time.Time `json:"expires_at"`
				}{parent.SID, parent.Authenticated, parent.AbsoluteUntil})
			}
			return err
		}, "account"))
		r.Post(privilegedPath+"/reauthentication/options", s.privilegedRequest(func(w http.ResponseWriter, r *http.Request, input privilegedRequest) error {
			sid, raw, err := privilegedCookie(r, b.Cookie)
			if err != nil {
				return err
			}
			options, err := h.BeginReauthentication(r.Context(), input.Account, sid, raw)
			if err == nil {
				writeJSON(w, http.StatusOK, options)
			}
			return err
		}, "account"))
		r.Post(privilegedPath+"/reauthentication/verify", s.privilegedRequest(func(w http.ResponseWriter, r *http.Request, input privilegedRequest) error {
			sid, raw, err := privilegedCookie(r, b.Cookie)
			if err != nil {
				return err
			}
			if err := h.FinishReauthentication(r.Context(), input.Account, sid, input.Operation, raw, input.Response); err != nil {
				return err
			}
			w.WriteHeader(http.StatusNoContent)
			return nil
		}, "account", "operation", "response"))
		if s.privilegedAdminEnabled() {
			s.registerPrivilegedActionProofRoutes(r, h, b.Cookie)
		}
	}
	if e := b.PrivilegedEnrollment; e != nil && e.Origin == s.cfg.PortalOrigin {
		s.registerPrivilegedEnrollmentRoutes(r, e)
	}
}

func (s *Server) registerPrivilegedActionProofRoutes(r chi.Router, h *privileged.HardwareLogin, codec *session.CookieCodec) {
	r.Post(privilegedPath+"/action-proof/options", s.privilegedRequest(func(w http.ResponseWriter, r *http.Request, input privilegedRequest) error {
		sid, raw, err := privilegedCookie(r, codec)
		if err != nil {
			return err
		}
		scope := privileged.ActionScope{Purpose: string(input.Purpose), Target: input.Target}
		options, err := h.BeginActionProof(r.Context(), input.Account, sid, raw, scope)
		if err == nil {
			writeJSON(w, http.StatusOK, options)
		}
		return err
	}, "account", "purpose", "target"))
	r.Post(privilegedPath+"/action-proof/verify", s.privilegedRequest(func(w http.ResponseWriter, r *http.Request, input privilegedRequest) error {
		sid, raw, err := privilegedCookie(r, codec)
		if err != nil {
			return err
		}
		scope := privileged.ActionScope{Purpose: string(input.Purpose), Target: input.Target}
		if err := h.FinishActionProof(r.Context(), input.Account, sid, input.Operation, raw, input.Response, scope); err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	}, "account", "operation", "purpose", "target", "response"))
}

func privilegedCookie(r *http.Request, codec *session.CookieCodec) (uuid.UUID, string, error) {
	cookies := r.CookiesNamed(codec.Name())
	sid, err := sqlIntent(r)
	if err != nil || sid == uuid.Nil || len(cookies) != 1 {
		return uuid.Nil, "", session.ErrNoSession
	}
	return sid, cookies[0].Value, nil
}

func (s *Server) registerPrivilegedEnrollmentRoutes(r chi.Router, e *privileged.EnrollmentCeremonies) {
	r.Post(privilegedPath+"/enrollment/redeem", s.privilegedRequest(func(w http.ResponseWriter, r *http.Request, input privilegedRequest) error {
		if err := e.Redeem(r.Context(), input.scope(), input.Authorization); err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	}, "account", "operation", "authorization"))
	r.Post(privilegedPath+"/enrollment/options", s.privilegedRequest(func(w http.ResponseWriter, r *http.Request, input privilegedRequest) error {
		options, err := e.Begin(r.Context(), input.scope(), input.Slot, input.Purpose)
		if err == nil {
			writeJSON(w, http.StatusOK, options)
		}
		return err
	}, "account", "operation", "slot", "purpose"))
	r.Post(privilegedPath+"/enrollment/register", s.privilegedRequest(func(w http.ResponseWriter, r *http.Request, input privilegedRequest) error {
		device, err := e.FinishRegistration(r.Context(), input.scope(), input.Profile, input.Response)
		if err == nil {
			writeJSON(w, http.StatusOK, struct {
				Device uuid.UUID `json:"device"`
			}{device})
		}
		return err
	}, "account", "operation", "profile", "response"))
	r.Post(privilegedPath+"/enrollment/assert", s.privilegedRequest(func(w http.ResponseWriter, r *http.Request, input privilegedRequest) error {
		if err := e.FinishAssertion(r.Context(), input.scope(), input.Purpose, input.Response); err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	}, "account", "operation", "purpose", "response"))
	r.Post(privilegedPath+"/replacement/options", s.privilegedRequest(func(w http.ResponseWriter, r *http.Request, input privilegedRequest) error {
		options, err := e.BeginReplacement(r.Context(), input.scope(), input.Device)
		if err == nil {
			writeJSON(w, http.StatusOK, options)
		}
		return err
	}, "account", "operation", "device"))
	r.Post(privilegedPath+"/replacement/commit", s.privilegedRequest(func(w http.ResponseWriter, r *http.Request, input privilegedRequest) error {
		if err := e.CommitReplacement(r.Context(), input.scope()); err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	}, "account", "operation"))
	r.Post(privilegedPath+"/replacement/receipt", s.privilegedRequest(func(w http.ResponseWriter, r *http.Request, input privilegedRequest) error {
		committed, err := e.ConfirmReplacement(r.Context(), input.scope())
		if err == nil {
			writeJSON(w, http.StatusOK, struct {
				Committed bool `json:"committed"`
			}{committed})
		}
		return err
	}, "account", "operation"))
}
