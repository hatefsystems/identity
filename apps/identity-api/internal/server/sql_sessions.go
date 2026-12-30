package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/clientip"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactcode"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/identification"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privileged"
	"github.com/hatefsystems/identity/apps/identity-api/internal/profile"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
)

// SQLSessions supplies the database-authoritative browser routes.
type SQLSessions struct {
	Login  *login.SQLLogin
	StepUp *stepup.SQL
	Cookie *session.CookieCodec
	Cipher contactproof.Cipher
	Ready  func(context.Context) error

	PrivilegedLogin      *privileged.HardwareLogin
	PrivilegedEnrollment *privileged.EnrollmentCeremonies
}

// Only the fully integrated routes are registered in SQL mode. An injected
// legacy service cannot make an additional session, token or repair lane live.
func (s *Server) registerSQLSessionRoutes() {
	b := s.deps.SQLSessions
	if b.Login == nil || b.Login.Admission == nil || b.Cookie == nil || b.Ready == nil || b.Cipher == nil || s.deps.DPoPValidator == nil {
		return
	}
	routes := s.router.With(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			if err := b.Ready(ctx); err != nil {
				s.writeBrowserSessionError(w, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	})
	if s.deps.PasswordLoginEnabled {
		routes.Post("/api/v1/auth/login", s.sqlPassword)
	}
	if s.deps.WebAuthn != nil {
		charge := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if s.sqlCharge(w, r, "webauthn-subnet") {
					next.ServeHTTP(w, r)
				}
			})
		}
		passkeys := routes.With(charge, s.browserLogin)
		passkeys.Post("/api/v1/auth/webauthn/login/generate-options", s.handleWebAuthnLoginOptions())
		passkeys.Post("/api/v1/auth/webauthn/login/verify", func(w http.ResponseWriter, r *http.Request) {
			body, ok := s.readWebAuthnBody(w, r)
			if !ok {
				return
			}
			d, err := s.deps.WebAuthn.FinishSQLLogin(r.Context(), body, b.Login.Authority, metadata(r))
			if err != nil {
				s.recordLoginFailed(r, err)
				if errors.Is(err, session.ErrSQLCommitUnknown) {
					s.writeLoginError(w, login.ErrOutcomeUnknown)
					return
				}
				s.writeWebAuthnLoginError(w, "finish SQL login", err)
				return
			}
			s.deliverSQLLogin(w, r, d, session.MethodPasskey)
		})
	}
	if b.Login.MFA != nil {
		routes.Post("/api/v1/auth/login/mfa", s.sqlMFA)
	}
	if b.StepUp != nil && b.Login.MFA != nil && b.StepUp.Admission == b.Login.Admission &&
		b.StepUp.Authority == b.Login.Authority && b.Login.Authority != nil && b.PrivilegedLogin == nil {
		actions := routes.With(s.sqlAction)
		chargeChallenge := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if s.sqlCharge(w, r, "webauthn-subnet") {
					next.ServeHTTP(w, r)
				}
			})
		}
		actions.With(chargeChallenge).Post("/api/v1/auth/stepup/challenge", s.handleStepUpChallenge())
		actions.Post("/api/v1/auth/stepup/verify", s.handleStepUpVerify())
		for _, proof := range []struct {
			enabled       bool
			path, purpose string
		}{
			{s.deps.AccountDeletionProofs != nil, accountDeletionProofPath, contactcode.PurposeAccountDeletion},
			{s.deps.PasswordChangeProofs != nil, passwordChangeProofPath, contactcode.PurposePasswordChange},
			{s.deps.FirstPasskeyProofs != nil, firstPasskeyProofPath, contactcode.PurposeFirstPasskey},
			{s.deps.MFAEnrollmentProofs != nil, mfaEnrollmentProofPath, contactcode.PurposeMFAEnrollment},
		} {
			if proof.enabled {
				actions.Post(proof.path+"/challenge", s.handleFixedProofCeremony(false, proof.purpose))
				actions.Post(proof.path+"/verify", s.handleFixedProofCeremony(true, proof.purpose))
			}
		}
		if s.deps.Contacts != nil {
			actions.Get("/api/v1/users/me/contacts", s.handleCurrentContacts())
			for _, target := range []string{"phone", "email"} {
				path := "/api/v1/users/me/" + target
				actions.Post(path+"/verify", s.handleContactFinish(target))
				actions.Post(path+"/send-code", s.handleContactStart(target))
				actions.Delete(path, s.handleContactRemove(target))
			}
		}
		if s.deps.ContactManagementProofs != nil {
			for _, proof := range []struct{ path, action string }{{contactChangeProofPath, contactChangeAction}, {contactRemovalProofPath, contactRemovalAction}} {
				actions.Post(proof.path+"/challenge", s.handleContactProof(false, proof.action))
				actions.Post(proof.path+"/verify", s.handleContactProof(true, proof.action))
			}
		}
		if s.deps.MFA != nil {
			actions.Post("/api/v1/auth/mfa/generate", s.handleMFAGenerate())
			actions.Post("/api/v1/auth/mfa/verify", s.handleMFAVerify())
			actions.Delete("/api/v1/auth/mfa", s.handleMFADisable())
		}
		if s.deps.Passwords != nil {
			actions.Put(passwordPath, s.handlePasswordMutation())
			actions.Delete(passwordPath, s.handlePasswordMutation())
		}
		if s.deps.WebAuthn != nil {
			actions.With(chargeChallenge).Post("/api/v1/auth/webauthn/register/generate-options", s.handleWebAuthnRegisterOptions())
			actions.Post("/api/v1/auth/webauthn/register/verify", s.handleWebAuthnRegisterVerify())
			actions.Get("/api/v1/auth/webauthn/keys", s.handleWebAuthnListKeys())
			actions.Patch("/api/v1/auth/webauthn/keys/{id}", s.handleWebAuthnRenameKey())
			actions.Delete("/api/v1/auth/webauthn/keys/{id}", s.handleWebAuthnDeleteKey())
		}
	}
	s.registerPrivilegedRoutes(routes)
	s.registerPrivilegedAdminRoutes()
	routes.Head("/api/v1/users/me", s.sqlSessionUse)
	routes.Get("/api/v1/users/me", s.sqlSessionUse)
	routes.Get("/api/v1/users/me/sessions", s.sqlSessionUse)
	routes.Delete("/api/v1/users/me/sessions/{id}", s.sqlSessionUse)
	routes.Post("/api/v1/auth/logout", s.sqlSessionUse)
}

// sqlAction is admission only. The handler must re-resolve this exact
// primary/completion after locking and spend its grant in the writer's tx.
func (s *Server) sqlAction(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := s.deps.SQLSessions
		if len(r.Header.Values("X-Portal-Bootstrap")) != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeJSON(w, http.StatusBadRequest, sessionErrorResponse{Error: "invalid_request"})
			return
		}
		cookies := r.CookiesNamed(b.Cookie.Name())
		if len(cookies) != 1 {
			s.writeBrowserSessionError(w, session.ErrNoSession)
			return
		}
		cookie, err := session.CapabilityDigest(cookies[0].Value)
		if err != nil {
			s.writeBrowserSessionError(w, err)
			return
		}
		var parent session.Session
		err = b.Login.Admission.Primary.Transaction(r.Context(), func(ctx context.Context, tx pgx.Tx) error {
			var e error
			parent, e = session.ResolveActionTx(ctx, tx, cookie)
			return e
		})
		if err != nil {
			s.writeBrowserSessionError(w, err)
			return
		}
		intent, err := sqlIntent(r)
		if err != nil || intent.String() != parent.ID {
			writeJSON(w, http.StatusConflict, sessionErrorResponse{Error: "session_changed"})
			return
		}
		proof, ok := s.verifyBrowserProof(w, r, parent.DPoPJKT)
		if !ok {
			return
		}
		ctx := session.WithSession(dpop.WithProof(r.Context(), proof), parent)
		b.Cookie.ServeAction(w, r.WithContext(ctx), next)
	})
}

func (s *Server) sqlCharge(w http.ResponseWriter, r *http.Request, budget string) bool {
	ok, err := s.deps.SQLSessions.Login.Admission.Charge(r.Context(), session.BudgetScope{Budget: budget, Value: ratelimit.Subnet(clientip.FromRequest(r))})
	if err != nil {
		s.writeLoginError(w, login.ErrUnavailable)
		return false
	}
	if !ok {
		w.Header().Set("Retry-After", "60")
		s.writeLoginError(w, login.ErrRateLimited)
		return false
	}
	return true
}
func metadata(r *http.Request) session.Metadata {
	m := session.Metadata{UserAgent: r.UserAgent()}
	if ip, err := netip.ParseAddr(clientip.FromRequest(r)); err == nil {
		m.IP = &ip
	}
	return m
}
func (s *Server) sqlPassword(w http.ResponseWriter, r *http.Request) {
	fields, ok := readLoginRequest(r, "")
	if !ok {
		writeJSON(w, 400, sessionErrorResponse{Error: "invalid_request"})
		return
	}
	if !s.sqlCharge(w, r, "login-nonce") {
		return
	}
	proof, ok := s.verifyBrowserProof(w, r, "")
	if !ok {
		return
	}
	delivery, err := s.deps.SQLSessions.Login.Password(r.Context(), identification.Selection{Kind: identification.Kind(fields["identifier_type"]), Value: fields["identifier"]}, fields["password"], clientip.FromRequest(r), proof, metadata(r))
	if err != nil {
		s.writeLoginError(w, err)
		return
	}
	s.deliverSQLLogin(w, r, delivery, session.MethodPassword)
}

func (s *Server) deliverSQLLogin(w http.ResponseWriter, r *http.Request, d session.SQLDelivery, method string) {
	now := time.Now()
	if d.Pending != "" && d.Cookie == "" && now.Before(d.Expires) && now.Before(d.DecisionUntil) {
		s.finishLogin(w, r, login.Result{Preauthentication: d.Pending, ExpiresAt: d.Expires})
		return
	}
	if d.Cookie == "" || d.Pending != "" || d.Subject == uuid.Nil || d.SID == uuid.Nil ||
		d.Expires.Sub(now) < time.Second || !now.Before(d.DecisionUntil) {
		s.writeLoginError(w, login.ErrOutcomeUnknown)
		return
	}
	s.record(r, audit.Event{EventType: audit.EventLoginSucceeded, ActionStatus: audit.StatusSuccess, ActorID: d.Subject, SubjectID: &d.Subject, Payload: map[string]any{"method": method}, Security: &audit.SecurityContext{AccountRef: d.Subject}})
	now = time.Now()
	remaining := d.Expires.Sub(now).Truncate(time.Second)
	if remaining < time.Second || !now.Before(d.DecisionUntil) {
		s.writeLoginError(w, login.ErrOutcomeUnknown)
		return
	}
	s.deps.SQLSessions.Cookie.WriteRemaining(w, d.Cookie, remaining)
	w.Header().Set("X-Portal-Subject", d.Subject.String())
	w.Header().Set(portalSessionHeader, d.SID.String())
	w.WriteHeader(http.StatusNoContent)
}

var (
	errSessionIntent = errors.New("different browser session")
	errRevokeTarget  = errors.New("no live revocation target")
)

func sqlIntent(r *http.Request) (uuid.UUID, error) {
	headers := r.Header.Values(portalSessionHeader)
	if len(headers) == 0 {
		return uuid.Nil, nil
	}
	if len(headers) != 1 {
		return uuid.Nil, errSessionIntent
	}
	id, err := uuid.Parse(headers[0])
	if err != nil || id == uuid.Nil || id.String() != headers[0] {
		return uuid.Nil, errSessionIntent
	}
	return id, nil
}

func (s *Server) sqlSessionUse(w http.ResponseWriter, r *http.Request) {
	b := s.deps.SQLSessions
	logout := r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/logout"
	clearLogout := func() {
		b.Cookie.Clear(w)
		w.WriteHeader(http.StatusNoContent)
	}
	cookies := r.CookiesNamed(b.Cookie.Name())
	if len(cookies) == 0 && logout {
		clearLogout()
		return
	}
	if len(cookies) != 1 {
		s.writeBrowserSessionError(w, session.ErrNoSession)
		return
	}
	cookie, err := session.CapabilityDigest(cookies[0].Value)
	if err != nil {
		if logout && errors.Is(err, session.ErrNoSession) {
			clearLogout()
			return
		}
		s.writeBrowserSessionError(w, err)
		return
	}
	hints := r.Header.Values("X-Portal-Bootstrap")
	bootstrap := r.Method == http.MethodGet && r.URL.Path == "/api/v1/users/me" && len(hints) == 1 && hints[0] == "1"
	if len(hints) > 0 && !bootstrap {
		writeJSON(w, 400, sessionErrorResponse{Error: "invalid_request"})
		return
	}
	expected, err := sqlIntent(r)
	wrongIntent := err != nil || r.Method != http.MethodHead && expected == uuid.Nil
	if wrongIntent && !logout {
		writeJSON(w, 409, sessionErrorResponse{Error: "session_changed"})
		return
	}
	primary := b.Login.Admission.Primary
	var initial db.LookupNormalSessionRow
	err = primary.Transaction(r.Context(), func(ctx context.Context, tx pgx.Tx) error {
		var e error
		initial, e = session.ResolveNormalTx(ctx, tx, cookie, uuid.Nil, uuid.Nil, nil, time.Time{})
		return e
	})
	if err != nil {
		if logout && errors.Is(err, session.ErrNoSession) {
			clearLogout()
			return
		}
		s.writeBrowserSessionError(w, err)
		return
	}
	if wrongIntent || expected != uuid.Nil && initial.Sid != expected {
		writeJSON(w, 409, sessionErrorResponse{Error: "session_changed"})
		return
	}
	_, ok := s.verifyBrowserProof(w, r, base64.RawURLEncoding.EncodeToString(initial.Key))
	if !ok {
		return
	}
	observe := r.Method == http.MethodHead || bootstrap
	var row db.LookupNormalSessionRow
	var list []sessionResponse
	var projection profile.Profile
	target := initial.Sid
	if r.Method == http.MethodDelete {
		raw := chi.URLParam(r, "id")
		target, err = uuid.Parse(raw)
		if err != nil || target == uuid.Nil || target.String() != raw {
			writeJSON(w, 400, sessionErrorResponse{Error: "invalid_request"})
			return
		}
	}
	err = primary.Transaction(r.Context(), func(ctx context.Context, tx pgx.Tx) error {
		q := db.New(tx)
		if !observe {
			if _, e := session.LockSQLAccountTx(ctx, tx, initial.Account, false); e != nil {
				return e
			}
			ids := []uuid.UUID{initial.Sid}
			if target != initial.Sid {
				ids = append(ids, target)
				slices.SortFunc(ids, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
			}
			for _, id := range ids {
				if _, e := q.LockNormalSID(ctx, db.LockNormalSIDParams{Account: initial.Account, Sid: id}); e != nil {
					if errors.Is(e, pgx.ErrNoRows) {
						if id == initial.Sid {
							return session.ErrNoSession
						}
						// Resolve the actor before answering about an absent target.
						continue
					}
					return e
				}
			}
		}
		var e error
		row, e = session.ResolveNormalTx(ctx, tx, cookie, initial.Account, initial.Sid, initial.Key, time.Time{})
		if e != nil {
			return e
		}
		deadline := row.IdleUntil.Time
		switch {
		case logout || r.Method == http.MethodDelete:
			if target != row.Sid {
				other, e := session.ResolveNormalTx(ctx, tx, nil, row.Account, target, nil, time.Time{})
				if errors.Is(e, session.ErrNoSession) {
					return errRevokeTarget
				}
				if e != nil {
					return e
				}
				if other.IdleUntil.Time.Before(deadline) {
					deadline = other.IdleUntil.Time
				}
			}
			n, e := q.RevokeNormalSession(ctx, db.RevokeNormalSessionParams{Account: row.Account, Sid: target})
			if e != nil {
				return e
			}
			if n != 1 {
				return session.ErrNoSession
			}
			if err := audit.EnqueueSecurityChangeTx(ctx, tx, audit.SecurityIntentSubject(ctx), row.Account, row.Account, "authority", row.Version, map[string]string{"operation": "revoked"}); err != nil {
				return err
			}
		case r.URL.Path == "/api/v1/users/me/sessions":
			digest := session.AuthorityDigest()
			entries, e := q.ListLiveNormalSessions(ctx, db.ListLiveNormalSessionsParams{Account: row.Account, Version: row.Version, RulesHash: digest[:]})
			if e != nil {
				return e
			}
			list = make([]sessionResponse, 0, len(entries))
			for _, entry := range entries {
				item := sessionResponse{ID: entry.Sid.String(), Current: entry.Sid == row.Sid, CreatedAt: entry.Issued.Time, LastSeenAt: entry.LastSeen.Time}
				if entry.Ip != nil {
					item.IP = entry.Ip.String()
				}
				if entry.UserAgent != nil {
					item.UserAgent = boundedSessionMetadata(*entry.UserAgent, 256)
				}
				list = append(list, item)
			}
		case r.Method == http.MethodGet:
			projection = profile.Profile{ID: row.Account, Email: row.Email, DisplayName: row.DisplayName, Status: "active", LifecycleRevision: strconv.FormatInt(row.LifecycleRevision, 10)}
			if s.deps.Passwords != nil && b.StepUp != nil && b.PrivilegedLogin == nil {
				var configured bool
				e := tx.QueryRow(ctx, `SELECT password_hash IS NOT NULL FROM public.users
					WHERE id=$1 AND auth_version=$2`, row.Account, row.Version).Scan(&configured)
				if errors.Is(e, pgx.ErrNoRows) {
					return session.ErrNoSession
				}
				if e != nil {
					return e
				}
				projection.PasswordConfigured = &configured
			}
			destination := ""
			if row.Email != nil {
				destination = *row.Email
			}
			ev, e := contactproof.Open(ctx, b.Cipher, row.EmailEvidence, row.Account, contactproof.Email, destination)
			if e != nil {
				return e
			}
			if ev != nil {
				projection.EmailVerifiedAt = &ev.VerifiedAt
			}
		}
		if !observe && !logout && (r.Method != http.MethodDelete || target != row.Sid) {
			now, e := q.SessionDecisionTime(ctx)
			if e != nil {
				return e
			}
			n, e := q.TouchNormalSession(ctx, db.TouchNormalSessionParams{Sid: row.Sid, At: now})
			if e != nil {
				return e
			}
			if n != 1 {
				return session.ErrNoSession
			}
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, deadline)
	})
	if err != nil {
		if errors.Is(err, errRevokeTarget) {
			writeJSON(w, 404, sessionErrorResponse{Error: "not_found"})
			return
		}
		s.writeBrowserSessionError(w, err)
		return
	}
	switch {
	case logout || r.Method == http.MethodDelete:
		if target == row.Sid {
			b.Cookie.Clear(w)
		}
		event := audit.EventSessionRevoked
		payload := map[string]any{"session_id": target.String()}
		if logout {
			event = audit.EventSessionLoggedOut
		} else {
			payload["self"] = target == row.Sid
		}
		s.record(r, audit.Event{EventType: event, ActionStatus: audit.StatusSuccess, ActorID: row.Account, SubjectID: &row.Account, Payload: payload})
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodHead:
		w.Header().Set("X-Portal-Subject", row.Account.String())
		w.Header().Set(portalSessionHeader, row.Sid.String())
		w.WriteHeader(http.StatusOK)
	case list != nil:
		writeJSON(w, 200, list)
	default:
		s.writeProfile(w, projection, session.Session{ID: row.Sid.String(), AbsoluteExpiry: row.AbsoluteUntil.Time})
	}
}

func (s *Server) sqlMFA(w http.ResponseWriter, r *http.Request) {
	fields, ok := readLoginRequest(r, "mfa")
	if !ok {
		writeJSON(w, 400, sessionErrorResponse{Error: "invalid_request"})
		return
	}
	if !s.sqlCharge(w, r, "login-nonce") || !s.sqlCharge(w, r, "login-subnet") {
		return
	}
	proof, ok := s.verifyBrowserProof(w, r, "")
	if !ok {
		return
	}
	d, err := s.deps.SQLSessions.Login.CompleteMFA(r.Context(), fields["preauthentication"], proof.JKT, fields["code"], metadata(r))
	if err != nil {
		s.writeLoginError(w, err)
		return
	}
	s.deliverSQLLogin(w, r, d, d.PrimaryMethod)
}
