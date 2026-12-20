package server

import (
	"log/slog"

	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
)

// NewRedis mounts only capabilities that do not need SQL action authority.
// Pass an allowlist, not a copy with StepUp cleared: pending completions,
// restricted enrollment, proof issuance and admin reads have independent
// entry points. In particular, Login owns its MFA verifier; Deps.MFA would
// also expose enrollment completion. An enabled but unavailable admin plane
// must continue to fail readiness.
func NewRedis(cfg config.Config, logger *slog.Logger, deps Deps) *Server {
	s := New(cfg, logger, Deps{
		SecurityIntentSubject: deps.SecurityIntentSubject,
		AuditRecorder:         deps.AuditRecorder,
		GRPCReady:             deps.GRPCReady,
		Geography:             deps.Geography,
		GeographyLimiter:      deps.GeographyLimiter,
		Registration:          deps.Registration,
		RegistrationReady:     deps.RegistrationReady,
		Usernames:             deps.Usernames,
		UsernameReady:         deps.UsernameReady,
		OIDC:                  deps.OIDC,
		Keys:                  deps.Keys,
		Clients:               deps.Clients,
		TokenService:          deps.TokenService,
		DPoPValidator:         deps.DPoPValidator,
		SessionManager:        deps.SessionManager,
		Login:                 deps.Login,
		PasswordLoginEnabled:  deps.PasswordLoginEnabled,
		Profile:               deps.Profile,
		PrivateProfile:        deps.PrivateProfile,
		WebAuthnLimiter:       deps.WebAuthnLimiter,
	})

	// These services mix safe routes with sensitive writes. Attach them after
	// automatic registration, retaining the same admission and session guards.
	if deps.WebAuthn != nil {
		s.deps.WebAuthn = deps.WebAuthn
		login := s.router.With(s.webAuthnChallengeAdmission, s.browserLogin)
		login.Post("/api/v1/auth/webauthn/login/generate-options", s.handleWebAuthnLoginOptions())
		login.Post("/api/v1/auth/webauthn/login/verify", s.handleWebAuthnLoginVerify())
	}
	if guard, ok := s.sessionGuard("account reads"); ok {
		reads := s.router.With(guard.Handler)
		if deps.WebAuthn != nil {
			reads.Get("/api/v1/auth/webauthn/keys", s.handleWebAuthnListKeys())
		}
		if deps.Contacts != nil {
			s.deps.Contacts = deps.Contacts
			reads.Get("/api/v1/users/me/contacts", s.handleCurrentContacts())
		}
		if deps.Recovery != nil {
			s.deps.Recovery = deps.Recovery
			reads.Get("/api/v1/auth/recovery-codes/status", s.handleRecoveryStatus())
		}
	}
	return s
}
