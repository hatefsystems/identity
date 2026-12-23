//go:build !redisbrowserregression

package main

import (
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/adminaction"
	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa"
	"github.com/hatefsystems/identity/apps/identity-api/internal/passwordmanager"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privacy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/profile"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/rbac"
	"github.com/hatefsystems/identity/apps/identity-api/internal/recovery"
	"github.com/hatefsystems/identity/apps/identity-api/internal/registration"
	"github.com/hatefsystems/identity/apps/identity-api/internal/server"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/webauthn"
)

func TestRedisRouteClosure(t *testing.T) {
	codec, err := session.NewCookieCodec(session.CookieConfig{Name: "__Host-session", Secure: true, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := session.NewManager(session.NewMemoryStore(), codec, session.ManagerConfig{AbsoluteTTL: time.Hour, IdleTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	// Supply even the optional services. A disabled feature is not evidence of
	// route closure, nor is an authentication failure from a mounted handler.
	deps := server.Deps{
		SessionManager: manager, Profile: &profile.Service{}, Registration: &registration.Service{},
		Login: &login.Service{}, PasswordLoginEnabled: true, WebAuthn: &webauthn.Service{},
		StepUp: &stepup.Service{}, MFA: &mfa.Service{}, Passwords: &passwordmanager.Service{},
		Recovery: &recovery.Service{}, RecoveryFlow: &recovery.FlowService{},
		Privacy: &privacy.Service{}, PrivacyDeletionEnabled: true,
		Contacts:                struct{ server.ContactManager }{},
		ContactManagementProofs: struct{ server.ContactManagementProofs }{},
		AccountDeletionProofs:   struct{ server.AccountDeletionProofs }{},
		PasswordChangeProofs:    struct{ server.AccountDeletionProofs }{},
		FirstPasskeyProofs:      struct{ server.FirstPasskeyProofs }{},
		MFAEnrollmentProofs:     struct{ server.MFAEnrollmentProofs }{},
		AdminActions:            &adminaction.Service{},
		AdminStore:              struct{ server.AdminStore }{},
		AdminLimiter:            struct{ ratelimit.Limiter }{},
		RBAC:                    struct{ rbac.PermissionChecker }{},
	}
	for _, env := range []string{"production", "test", "development"} {
		cfg := config.Config{Environment: env, PortalOrigin: "https://localhost:12345"}
		cfg.Admin.Enabled = true
		handler := newRedisServer(cfg, slog.New(slog.DiscardHandler), deps).Handler()
		for _, tc := range []struct {
			method, path string
			status       int
		}{
			{"GET", "/healthz", 200},
			{"GET", "/readyz", 503},
			{"GET", "/api/v1/users/me", 401},
			{"GET", "/api/v1/users/me/contacts", 401},
			{"GET", "/api/v1/auth/webauthn/keys", 401},
			{"GET", "/api/v1/auth/recovery-codes/status", 401},
			{"DELETE", "/api/v1/users/me", 405},
			{"DELETE", "/api/v1/users/me/", 404},
			{"POST", "/api/v1/auth/mfa/verify", 404},
			{"POST", "/api/v1/users/me/phone/verify", 404},
			{"POST", "/api/v1/auth/enrollment/webauthn/register/verify", 404},
			{"POST", "/api/v1/auth/webauthn/register/verify", 404},
			{"POST", "/api/v1/auth/action-proofs/password-change/verify", 404},
			{"POST", "/api/v1/auth/stepup/challenge", 404},
			{"POST", "/api/v1/auth/mfa/verify-recovery-code", 404},
			{"GET", "/api/v1/admin/users", 404},
			{"GET", "/api/v1/admin/capabilities/", 404},
			{"PUT", "/api/v1/users/me/password", 404},
		} {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.Header.Set("Origin", cfg.PortalOrigin)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != tc.status {
				t.Errorf("%s %s %s: got %d, want %d", env, tc.method, tc.path, w.Code, tc.status)
			}
		}
		router := handler.(chi.Router)
		for _, path := range []string{"login", "login/mfa", "webauthn/login/generate-options", "webauthn/login/verify", "register", "register/passkey/options", "logout"} {
			if !router.Match(chi.NewRouteContext(), "POST", "/api/v1/auth/"+path) {
				t.Errorf("%s: missing %s", env, path)
			}
		}
	}
}
