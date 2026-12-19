package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/password"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

type loginHTTPNames struct {
	id    uuid.UUID
	calls int
}

func (n *loginHTTPNames) NormalizeLookup(string) (username.Value, error) {
	// This protocol fixture intentionally accepts an ASCII name outside the
	// production namespace; real normalization is covered by real-store tests.
	return username.Value{}, username.ErrInvalidUsername
}

func (n *loginHTTPNames) Lookup(_ context.Context, name string) (uuid.UUID, error) {
	n.calls++
	if name != "fixture_user" {
		return uuid.Nil, username.ErrNotFound
	}
	return n.id, nil
}

type loginHTTPLimiter struct{}

type loginHTTPAccounts struct{ boundaryAccounts }

func (a *loginHTTPAccounts) WithActivePreauth(ctx context.Context, id string, version int64, _ session.Evidence, fn func() error) error {
	return a.WithActive(ctx, id, version, fn)
}

func (a *loginHTTPAccounts) ValidateEvidence(ctx context.Context, id string, version int64, _ session.Kind, _ session.Evidence) error {
	return a.Validate(ctx, id, version)
}

func (a *loginHTTPAccounts) WithActiveEvidence(ctx context.Context, id string, version int64, _ session.Kind, _ session.Evidence, fn func() error) error {
	return a.WithActive(ctx, id, version, fn)
}

func (loginHTTPLimiter) Allow(context.Context, string, int, time.Duration) (bool, error) {
	return true, nil
}

type loginHTTPFixture struct {
	server  *Server
	browser *portalTestClient
	manager *session.Manager
	service *login.Service
	users   *stepUpFakeUserStore
	names   *loginHTTPNames
	factor  *stepUpFakeTOTP
	redis   *miniredis.Miniredis
	user    db.User
}

func newLoginHTTPFixture(t *testing.T, enabled bool) *loginHTTPFixture {
	t.Helper()
	browser := newPortalTestClient(t, testPortalOrigin)
	r := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: r.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })
	pending, err := login.NewRedisPending(client)
	if err != nil {
		t.Fatal(err)
	}
	user := db.User{ID: uuid.New(), Status: "active", AuthVersion: 7, IsMfaEnabled: true}
	users := newStepUpFakeUserStore(user)
	names := &loginHTTPNames{id: user.ID}
	factor := &stepUpFakeTOTP{valid: "123456"}
	accounts := &loginHTTPAccounts{}
	service, err := login.New(login.Deps{Usernames: names, Users: users, Pending: pending, TOTP: factor, Replay: stepup.NewMemoryReplayGuard(), Accounts: accounts, Limiter: loginHTTPLimiter{}})
	if err != nil {
		t.Fatal(err)
	}
	codec, err := session.NewCookieCodec(session.CookieConfig{Name: "__Host-session", Secure: true, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := session.NewManager(session.NewMemoryStore(), codec, session.ManagerConfig{AbsoluteTTL: time.Hour, IdleTTL: time.Hour, AccountState: accounts})
	if err != nil {
		t.Fatal(err)
	}
	srv := New(config.Config{Environment: "production", PortalOrigin: browser.origin}, slog.New(slog.NewTextHandler(io.Discard, nil)), Deps{Login: service, PasswordLoginEnabled: enabled, SessionManager: manager, DPoPValidator: browser.validator, WebAuthnLimiter: loginHTTPLimiter{}})
	return &loginHTTPFixture{srv, browser, manager, service, users, names, factor, r, user}
}

func loginHTTPBody(t *testing.T, values map[string]string) string {
	t.Helper()
	body, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func loginHTTPRequest(t *testing.T, browser *portalTestClient, path, body string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.RemoteAddr = "203.0.113.8:4242"
	browser.sign(t, req)
	return req
}

func requireLoginNoCookie(t *testing.T, response *httptest.ResponseRecorder) {
	t.Helper()
	if len(response.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("preauthentication/failure set a normal session cookie")
	}
}

func (f *loginHTTPFixture) passkeyPending(t *testing.T) login.Result {
	t.Helper()
	result, err := f.service.Prepare(t.Context(), session.IssueParams{UserID: f.user.ID.String(), AuthVersion: 7, AuthVersionSet: true, DPoPJKT: f.browser.jkt, Evidence: session.PrimaryEvidence(session.MethodPasskey, session.UVVerified, "fixture-credential", time.Now().UTC())}, time.Time{})
	if err != nil || result.Issue != nil || result.Preauthentication == "" {
		t.Fatalf("create MFA preauth: %v", err)
	}
	return result
}

func TestLoginHTTPStrictUsernameContractAndBrowserProof(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		path   string
		mutate func(*http.Request)
		status int
	}{
		{name: "email_identifier", body: `{"email":"owned@example.invalid","password":"secret"}`, status: 400},
		{name: "missing_kind", body: `{"username":"fixture_user","password":"secret"}`, status: 400},
		{name: "unsupported_kind", body: `{"identifier_type":"mobile","identifier":"fixture_user","password":"secret"}`, status: 400},
		{name: "unknown_field", body: `{"identifier_type":"username","identifier":"fixture_user","password":"secret","email":"ignored@example.invalid"}`, status: 400},
		{name: "duplicate_field", body: `{"identifier_type":"username","identifier":"first","identifier":"last","password":"secret"}`, status: 400},
		{name: "null_password", body: `{"identifier_type":"username","identifier":"fixture_user","password":null}`, status: 400},
		{name: "lone_surrogate", body: `{"identifier_type":"username","identifier":"fixture_user","password":"\ud800"}`, status: 400},
		{name: "query_credentials", body: `{"identifier_type":"username","identifier":"fixture_user","password":"secret"}`, path: "/api/v1/auth/login?password=secret", status: 400},
		{name: "empty_query", body: `{"identifier_type":"username","identifier":"fixture_user","password":"secret"}`, path: "/api/v1/auth/login?", status: 400},
		{name: "oversized", body: `{"identifier_type":"username","identifier":"fixture_user","password":"` + strings.Repeat("x", 8192) + `"}`, status: 400},
		{name: "missing_proof", status: 401, mutate: func(r *http.Request) { r.Header.Del("DPoP") }},
		{name: "wrong_origin", status: 403, mutate: func(r *http.Request) { r.Header.Set("Origin", "https://sibling.identity.example") }},
		{name: "form_content_type", status: 415, mutate: func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLoginHTTPFixture(t, true)
			if tc.body == "" {
				tc.body = `{"identifier_type":"username","identifier":"fixture_user","password":"secret"}`
			}
			if tc.path == "" {
				tc.path = "/api/v1/auth/login"
			}
			req := loginHTTPRequest(t, f.browser, tc.path, tc.body)
			if tc.mutate != nil {
				tc.mutate(req)
			}
			response := boundaryServe(t, f.server, req, tc.status)
			requireLoginNoCookie(t, response)
			if f.names.calls != 0 || len(f.redis.Keys()) != 0 {
				t.Fatal("rejected transport reached login mutation")
			}
		})
	}
}

func TestLoginHTTPGenericPasswordFailures(t *testing.T) {
	hash, err := password.HashContext(t.Context(), "private fixture password")
	if err != nil {
		t.Fatal(err)
	}
	var publicBody string
	for _, scenario := range []string{"missing", "passkey_only", "wrong_password"} {
		t.Run(scenario, func(t *testing.T) {
			f := newLoginHTTPFixture(t, true)
			name := "fixture_user"
			if scenario == "missing" {
				name = "absent_user"
			}
			if scenario == "wrong_password" {
				f.user.PasswordHash = &hash
				f.users.byID[f.user.ID] = f.user
			}
			req := loginHTTPRequest(t, f.browser, "/api/v1/auth/login", loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": name, "password": "not the password"}))
			response := boundaryServe(t, f.server, req, 401)
			requireLoginNoCookie(t, response)
			if publicBody == "" {
				publicBody = response.Body.String()
			}
			if response.Body.String() != publicBody || !strings.Contains(publicBody, `"invalid_credentials"`) {
				t.Fatal("password failure disclosed account credential configuration")
			}
		})
	}
}

func TestLoginHTTPMFAHasNoSessionUntilCompletionAndPersistsEarnedEvidence(t *testing.T) {
	f := newLoginHTTPFixture(t, true)
	hash, err := password.HashContext(t.Context(), "private fixture password")
	if err != nil {
		t.Fatal(err)
	}
	f.user.PasswordHash = &hash
	f.users.byID[f.user.ID] = f.user
	first := boundaryServe(t, f.server, loginHTTPRequest(t, f.browser, "/api/v1/auth/login", `{"identifier_type":"username","identifier":"fixture_user","password":"private fixture password"}`), 200)
	requireLoginNoCookie(t, first)
	var challenge struct {
		Status            string    `json:"status"`
		Preauthentication string    `json:"preauthentication"`
		ExpiresAt         time.Time `json:"expires_at"`
	}
	if json.Unmarshal(first.Body.Bytes(), &challenge) != nil || challenge.Status != "mfa_required" || challenge.Preauthentication == "" || challenge.ExpiresAt.IsZero() {
		t.Fatal("password did not return opaque MFA-only response")
	}
	unauthorized := httptest.NewRequest(http.MethodGet, "/api/v1/users/me/sessions", nil)
	unauthorized.AddCookie(&http.Cookie{Name: "__Host-session", Value: challenge.Preauthentication, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	f.browser.sign(t, unauthorized)
	denied := boundaryServe(t, f.server, unauthorized, 401)
	requireLoginNoCookie(t, denied)
	other := newPortalTestClient(t, testPortalOrigin)
	other.validator = f.browser.validator
	complete := func(browser *portalTestClient, code string, status int) *httptest.ResponseRecorder {
		return boundaryServe(t, f.server, loginHTTPRequest(t, browser, "/api/v1/auth/login/mfa", loginHTTPBody(t, map[string]string{"preauthentication": challenge.Preauthentication, "code": code})), status)
	}
	requireLoginNoCookie(t, complete(other, "123456", 401))
	if f.factor.calls != 0 {
		t.Fatal("wrong browser reached MFA")
	}
	requireLoginNoCookie(t, complete(f.browser, "111111", 401))
	finished := complete(f.browser, "123456", 204)
	cookies := finished.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-session" || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("successful MFA omitted hardened normal session cookie")
	}
	resolve := httptest.NewRequest(http.MethodGet, "/", nil)
	resolve.AddCookie(cookies[0])
	current, err := f.manager.Resolve(resolve)
	if err != nil || current.Kind != session.KindAuthenticated || current.DPoPJKT != f.browser.jkt || current.AuthVersion != 7 || current.Evidence.PrimaryMethod != session.MethodPassword || !current.Evidence.TOTP || current.Evidence.UV != session.UVNotApplicable {
		t.Fatalf("completed MFA session lost earned evidence: %v", err)
	}
	requireLoginNoCookie(t, complete(f.browser, "123456", 401))
}

func TestLoginHTTPMFAAttemptExhaustionAndDefaultOffCompletion(t *testing.T) {
	f := newLoginHTTPFixture(t, false)
	response := boundaryServe(t, f.server, loginHTTPRequest(t, f.browser, "/api/v1/auth/login", `{"identifier_type":"username","identifier":"fixture_user","password":"secret"}`), 404)
	requireLoginNoCookie(t, response)
	first := f.passkeyPending(t)
	for _, code := range []string{"111111", "222222", "333333", "123456"} {
		response := boundaryServe(t, f.server, loginHTTPRequest(t, f.browser, "/api/v1/auth/login/mfa", loginHTTPBody(t, map[string]string{"preauthentication": first.Preauthentication, "code": code})), 401)
		requireLoginNoCookie(t, response)
		if code == "123456" && !strings.Contains(response.Body.String(), "challenge_expired") {
			t.Fatal("exhausted challenge not terminal")
		}
	}
	if f.factor.calls != 3 {
		t.Fatal("MFA limit reset")
	}
	second := f.passkeyPending(t)
	finished := boundaryServe(t, f.server, loginHTTPRequest(t, f.browser, "/api/v1/auth/login/mfa", loginHTTPBody(t, map[string]string{"preauthentication": second.Preauthentication, "code": "123456"})), 204)
	cookies := finished.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("disabled password login also disabled passkey MFA completion")
	}
	resolve := httptest.NewRequest(http.MethodGet, "/", nil)
	resolve.AddCookie(cookies[0])
	current, err := f.manager.Resolve(resolve)
	if err != nil || current.Evidence.PrimaryMethod != session.MethodPasskey || current.Evidence.UV != session.UVVerified || !current.Evidence.Admits(session.ProfileNormal, true, false) {
		t.Fatalf("completed passkey MFA lost typed UV or TOTP evidence: %v", err)
	}
}

func TestLoginHTTPFinishAndErrorClassificationNeverSetsFailureCookie(t *testing.T) {
	f := newLoginHTTPFixture(t, true)
	for _, tc := range []struct {
		err    error
		status int
		key    string
	}{
		{login.ErrInvalidCredentials, 401, "invalid_credentials"},
		{login.ErrChallengeExpired, 401, "challenge_expired"},
		{login.ErrRateLimited, 429, "rate_limited"},
		{login.ErrOutcomeUnknown, 503, "outcome_unknown"},
		{errors.New("private dependency error"), 503, "temporarily_unavailable"},
	} {
		response := httptest.NewRecorder()
		f.server.writeLoginError(response, tc.err)
		if response.Code != tc.status || !strings.Contains(response.Body.String(), tc.key) || strings.Contains(response.Body.String(), "private dependency") {
			t.Fatal("login leaked dependency details or conflated uncertainty")
		}
		requireLoginNoCookie(t, response)
	}
	for _, result := range []login.Result{{}, {Preauthentication: "opaque"}, {Issue: &session.IssueParams{}, Preauthentication: "opaque", ExpiresAt: time.Now()}} {
		response := httptest.NewRecorder()
		f.server.finishLogin(response, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil), result)
		if response.Code != 503 {
			t.Fatal("invalid or dual-authority result issued session")
		}
		requireLoginNoCookie(t, response)
	}
}

func TestLoginHTTPContactCodeRoutesAreNotMounted(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
	}{{"password_enabled", true}, {"password_disabled", false}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLoginHTTPFixture(t, tc.enabled)
			for _, request := range []struct{ path, body string }{
				{"/api/v1/auth/login/code/request", `{"username":"fixture_user","channel":"email"}`},
				{"/api/v1/auth/login/code/request", `{"username":"fixture_user","channel":"sms"}`},
				{"/api/v1/auth/login/code/verify", `{"challenge":"opaque","code":"123456"}`},
			} {
				response := boundaryServe(t, f.server, loginHTTPRequest(t, f.browser, request.path, request.body), http.StatusNotFound)
				requireLoginNoCookie(t, response)
				if response.Header().Get(dpop.HeaderNonce) != "" {
					t.Fatal("retired route entered browser proof admission")
				}
			}
			if f.names.calls != 0 || f.factor.calls != 0 || len(f.redis.Keys()) != 0 {
				t.Fatal("retired route reached login authority")
			}
		})
	}
}

func TestLoginHTTPHistoricalContactEvidenceCannotIssueSession(t *testing.T) {
	f := newLoginHTTPFixture(t, true)
	for _, totp := range []bool{false, true} {
		p := &session.IssueParams{UserID: f.user.ID.String(), AuthVersion: 7, AuthVersionSet: true, DPoPJKT: f.browser.jkt,
			Evidence: session.Evidence{PrimaryMethod: session.MethodContactCode, UV: session.UVNotApplicable, TOTPSet: true, TOTP: totp, AuthenticatedAt: time.Now().UTC()}}
		response := httptest.NewRecorder()
		f.server.finishLogin(response, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login/mfa", nil), login.Result{Issue: p})
		if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), `"invalid_credentials"`) {
			t.Fatalf("retired contact evidence was not rejected: status=%d", response.Code)
		}
		requireLoginNoCookie(t, response)
	}
}

func TestLoginAdmissionBoundsNonceAllocationAcrossAllRoutes(t *testing.T) {
	f := newLoginHTTPFixture(t, true)
	client := redis.NewClient(&redis.Options{Addr: f.redis.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })
	limiter, err := ratelimit.NewRedisLimiter(client)
	if err != nil {
		t.Fatal(err)
	}
	nonces, err := dpop.NewRedisNonceStore(client)
	if err != nil {
		t.Fatal(err)
	}
	validator, err := dpop.NewValidator(dpop.NewMemoryReplayGuard(), nonces)
	if err != nil {
		t.Fatal(err)
	}
	f.server.deps.WebAuthnLimiter, f.server.deps.DPoPValidator = limiter, validator
	routes := []struct{ path, body string }{
		{"/api/v1/auth/login", `{"identifier_type":"username","identifier":"fixture_user","password":"incorrect"}`},
		{"/api/v1/auth/login/mfa", `{"preauthentication":"opaque","code":"123456"}`},
	}
	for attempt := range 120 {
		route := routes[attempt%len(routes)]
		response := boundaryServe(t, f.server, loginHTTPRequest(t, f.browser, route.path, route.body), 401)
		if response.Header().Get(dpop.HeaderNonce) == "" {
			t.Fatal("admitted proof did not receive a nonce challenge")
		}
		requireLoginNoCookie(t, response)
	}
	before := len(f.redis.Keys())
	request := loginHTTPRequest(t, f.browser, routes[0].path, routes[0].body)
	request.RemoteAddr = "203.0.113.250:4242"
	response := boundaryServe(t, f.server, request, 429)
	if response.Header().Get(dpop.HeaderNonce) != "" || len(f.redis.Keys()) != before || f.names.calls != 0 {
		t.Fatal("quota rejection allocated nonce or resolved an account")
	}
	f.server.deps.WebAuthnLimiter = nil
	response = boundaryServe(t, f.server, loginHTTPRequest(t, f.browser, routes[0].path, routes[0].body), 503)
	if response.Header().Get(dpop.HeaderNonce) != "" {
		t.Fatal("missing production admission reached nonce allocation")
	}
}

func TestLoginHTTPProtectedFailuresCannotClearAConcurrentNewSession(t *testing.T) {
	for _, scenario := range []string{"revoked_version", "missing_cookie", "missing_session", "unknown_account_state", "unknown_store_state"} {
		t.Run(scenario, func(t *testing.T) {
			h := newBoundaryHarness(t, nil, nil)
			request := h.request(t, http.MethodGet, "/api/v1/users/me/sessions")
			want := 401
			switch scenario {
			case "revoked_version":
				h.accounts.err = session.ErrAccountIneligible
			case "missing_cookie":
				request.Header.Del("Cookie")
			case "missing_session":
				h.store.getErr = session.ErrSessionNotFound
			case "unknown_account_state":
				h.accounts.err = errors.New("account-state response unavailable")
				want = 503
			case "unknown_store_state":
				h.store.getErr = session.ErrStoreUnavailable
				want = 503
			}
			response := boundaryServe(t, h.server, request, want)
			// An old response must not delete the cookie of a newer concurrent login.
			requireLoginNoCookie(t, response)
		})
	}
}
