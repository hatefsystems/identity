//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/adminaction"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactcode"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/envelope"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/kms"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/password"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/legalpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/profile"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/rbac"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/testaccount"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

// Only fixture key names change. Production Lua, clocks, payloads, quotas and
// atomicity run against real Redis; cleanup cannot touch another fixture's keys.
type loginRedisNamespace struct {
	prefix, fault string
	calls         atomic.Int32
}

func (*loginRedisNamespace) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *loginRedisNamespace) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		args := cmd.Args()
		indexes := []int{}
		switch cmd.Name() {
		case "eval", "evalsha":
			n, err := strconv.Atoi(fmt.Sprint(args[2]))
			if err != nil {
				return err
			}
			for i := 3; i < 3+n; i++ {
				indexes = append(indexes, i)
			}
		case "set", "get", "hget", "hset", "hgetall", "pttl", "pexpire", "zcard":
			indexes = append(indexes, 1)
		case "del", "exists":
			for i := 1; i < len(args); i++ {
				indexes = append(indexes, i)
			}
		}
		for _, i := range indexes {
			if key, ok := args[i].(string); ok && !strings.HasPrefix(key, h.prefix) {
				args[i] = h.prefix + key
			}
		}
		lose := h.fault == "replay" && cmd.Name() == "set" && strings.Contains(fmt.Sprint(args[1]), "stepup:") ||
			h.fault == "consume" && cmd.Name() == "eval" && len(args) > 3 && strings.Contains(fmt.Sprint(args[3]), "login:preauth:v1:") && args[len(args)-1] == "consume"
		if err := next(ctx, cmd); err != nil {
			return err
		}
		if lose {
			h.calls.Add(1)
			return errors.New("confirmed mutation response lost")
		}
		return nil
	}
}
func (*loginRedisNamespace) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

type loginDeliveryCapture struct {
	mu    sync.Mutex
	code  string
	calls int
	err   error
}

func (c *loginDeliveryCapture) send(code string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.code = code
	c.calls++
	return c.err
}
func (c *loginDeliveryCapture) last() string { c.mu.Lock(); defer c.mu.Unlock(); return c.code }

type loginEmailCapture struct{ *loginDeliveryCapture }

func (c loginEmailCapture) SendCode(_ context.Context, _, code string, _ time.Time) error {
	return c.send(code)
}

type loginSMSCapture struct{ *loginDeliveryCapture }

func (c loginSMSCapture) SendCode(_ context.Context, _, code string) error { return c.send(code) }

type loginCodeCaptureStore struct {
	contactcode.Store
	record contactcode.Record
}

func (s *loginCodeCaptureStore) Reserve(ctx context.Context, rec contactcode.Record, budgets []contactcode.Budget, lock string, capacity int) error {
	s.record = rec
	return s.Store.Reserve(ctx, rec, budgets, lock, capacity)
}

func (s *loginCodeCaptureStore) Claim(ctx context.Context, rec contactcode.Record, candidate, lock string) (contactcode.VerifiedContact, error) {
	store, ok := s.Store.(interface {
		Claim(context.Context, contactcode.Record, string, string) (contactcode.VerifiedContact, error)
	})
	if !ok {
		return contactcode.VerifiedContact{}, contactcode.ErrUnavailable
	}
	return store.Claim(ctx, rec, candidate, lock)
}

type realLoginFixture struct {
	ctx           context.Context
	pool          *pgxpool.Pool
	client        *redis.Client
	sessionClient *redis.Client
	hook          *loginRedisNamespace
	cipher        contactproof.Cipher
	names         *username.Store
	pending       *login.RedisPending
	replay        *stepup.RedisReplayGuard
	accounts      *session.DBAccountState
	factor        *mfa.Service
	manager       *session.Manager
	service       *login.Service
	codeStore     *loginCodeCaptureStore
	delivery      *loginDeliveryCapture
	browser       *portalTestClient
	server        *Server
	index         int
}

// The former provider switches are ignored; shared fixtures configure their
// purpose-specific delivery separately.
func newRealLoginFixture(t *testing.T, _, _ bool) *realLoginFixture {
	t.Helper()
	ctx, pool, _ := phoneIntegrationServices(t)
	provider, err := kms.NewMockProvider(bytes.Repeat([]byte{0x79}, 32), 1)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := envelope.New(provider)
	if err != nil {
		t.Fatal(err)
	}
	// Explicit test-only policy installation, never a production policy default.
	normalizer, err := username.New(username.Policy{ID: uuid.New(), Normalization: username.NormalizationV1, MinLetters: 1, MaxCodePoints: 40, Folds: []username.Fold{{From: "\u064a", To: "\u06cc"}, {From: "\u0643", To: "\u06a9"}, {From: "\u0624", To: "\u0648"}, {From: "\u0626", To: "\u06cc"}}, ReservedNames: []string{}}, `[\x{0621}-\x{06CC}]+`, bytes.Repeat([]byte{0x51}, 32), "login-fixture-key")
	if err != nil {
		t.Fatal(err)
	}
	a := normalizer.Authority()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO username_policy_artifacts(policy_id,fingerprint,artifact) VALUES($1,$2,$3)`, []any{a.PolicyID, a.Fingerprint[:], normalizer.CanonicalArtifact()}},
		{`INSERT INTO username_lookup_keys(key_id,key_verifier) VALUES($1,$2)`, []any{a.KeyID, a.KeyVerifier[:]}},
		{`UPDATE username_active_policy SET policy_id=$1,fingerprint=$2,epoch=1,key_id=$3,key_verifier=$4,admission_state='open' WHERE singleton`, []any{a.PolicyID, a.Fingerprint[:], a.KeyID, a.KeyVerifier[:]}},
	} {
		if _, err := pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	names, err := username.NewStore(pool, cipher, normalizer)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := redis.ParseURL(os.Getenv("REDIS_URL"))
	if err != nil {
		t.Fatal("invalid owned Redis configuration")
	}
	opts.MaxRetries, opts.ContextTimeoutEnabled = -1, true
	client := redis.NewClient(opts)
	t.Cleanup(func() { _ = client.Close() })
	if err := client.Ping(ctx).Err(); err != nil {
		t.Fatal("owned Redis unavailable")
	}
	hook := &loginRedisNamespace{prefix: "login_fixture:" + uuid.NewString() + ":"}
	client.AddHook(hook)
	// Session Lua reconstructs fixed keys, so sessions and cleanup bypass the hook.
	cleanupClient := redis.NewClient(opts)
	t.Cleanup(func() {
		defer func() { _ = cleanupClient.Close() }()
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var cursor uint64
		for {
			keys, next, err := cleanupClient.Scan(cleanup, cursor, hook.prefix+"*", 100).Result()
			if err != nil {
				t.Error("owned login Redis cleanup scan failed")
				return
			}
			if len(keys) > 0 {
				if err := cleanupClient.Del(cleanup, keys...).Err(); err != nil {
					t.Error("owned login Redis cleanup failed")
					return
				}
			}
			cursor = next
			if cursor == 0 {
				break
			}
		}
		keys, _, err := cleanupClient.Scan(cleanup, 0, hook.prefix+"*", 100).Result()
		if err != nil || len(keys) != 0 {
			t.Error("owned login Redis teardown incomplete")
		}
	})
	pending, err := login.NewRedisPending(client)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := stepup.NewRedisReplayGuard(client, bytes.Repeat([]byte{0x32}, 32))
	if err != nil {
		t.Fatal(err)
	}
	limiter, err := ratelimit.NewRedisLimiter(client)
	if err != nil {
		t.Fatal(err)
	}
	accounts := session.NewDBAccountState(pool)
	factor, err := mfa.New(mfa.Config{}, db.New(pool), cipher, mfa.WithTransacter(pool))
	if err != nil {
		t.Fatal(err)
	}
	manager := newLoginSessionManager(t, cleanupClient, accounts)
	delivery := &loginDeliveryCapture{}
	redisCodes, err := contactcode.NewRedisStore(client)
	if err != nil {
		t.Fatal(err)
	}
	codeStore := &loginCodeCaptureStore{Store: redisCodes}
	service, err := login.New(login.Deps{Usernames: names, Users: db.New(pool), Pending: pending, TOTP: factor, Replay: replay, Accounts: accounts, Limiter: limiter})
	if err != nil {
		t.Fatal(err)
	}
	browser := newPortalTestClient(t, testPortalOrigin)
	srv := New(config.Config{Environment: "production", PortalOrigin: browser.origin}, slog.New(slog.NewTextHandler(io.Discard, nil)), Deps{Login: service, PasswordLoginEnabled: true, SessionManager: manager, DPoPValidator: browser.validator, WebAuthnLimiter: limiter})
	return &realLoginFixture{ctx: ctx, pool: pool, client: client, sessionClient: cleanupClient, hook: hook, cipher: cipher, names: names, pending: pending, replay: replay, accounts: accounts, factor: factor, manager: manager, service: service, codeStore: codeStore, delivery: delivery, browser: browser, server: srv}
}

type realLoginAccount struct {
	user                            db.User
	name, secret, totpSecret, phone string
}

func (f *realLoginFixture) account(t *testing.T, credential string, mfaEnabled bool) realLoginAccount {
	t.Helper()
	f.index++
	name := strings.Repeat("\u0633", f.index) + "\u0639\u0644\u06cc"
	email := uuid.NewString() + "@login.invalid"
	secret := "private fixture password"
	var hash *string
	if credential != "passkey_only" {
		value, err := password.HashContext(f.ctx, secret)
		if err != nil {
			t.Fatal(err)
		}
		hash = &value
	}
	user, err := db.New(f.pool).CreateUser(f.ctx, db.CreateUserParams{Email: &email, PasswordHash: hash, Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		id := user.ID.String()
		if err := f.manager.RevokeAllForUser(cleanup, id); err != nil {
			t.Error("owned login session revocation failed")
			return
		}
		// Revocation retains negative ID markers; remove only this UUID subject's.
		prefix := "identity:session:v1:id:" + strconv.Itoa(len(id)) + ":" + id + ":"
		var cursor uint64
		for {
			keys, next, err := f.sessionClient.Scan(cleanup, cursor, prefix+"*", 100).Result()
			if err != nil {
				t.Error("owned login session cleanup scan failed")
				return
			}
			if len(keys) > 0 {
				if err := f.sessionClient.Del(cleanup, keys...).Err(); err != nil {
					t.Error("owned login session marker cleanup failed")
					return
				}
			}
			cursor = next
			if cursor == 0 {
				break
			}
		}
		keys, _, err := f.sessionClient.Scan(cleanup, 0, prefix+"*", 100).Result()
		owner := "identity:session:v1:user:" + strconv.Itoa(len(id)) + ":" + id
		remaining, ownerErr := f.sessionClient.Exists(cleanup, owner).Result()
		if err != nil || len(keys) != 0 || ownerErr != nil || remaining != 0 {
			t.Error("owned login session teardown incomplete")
		}
	})
	if credential != "password_unclaimed" {
		value, err := f.names.Normalizer().Normalize(name)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := f.pool.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		if err := f.names.Assign(f.ctx, tx, user.ID, user.AuthVersion, value); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	if credential != "password_only" && credential != "password_unclaimed" {
		testaccount.CreatePasskey(f.ctx, t, db.New(f.pool), user.ID)
	}
	phone := fmt.Sprintf("+98912000%04d", f.index)
	f.contact(t, user.ID, contactproof.Email, email)
	f.contact(t, user.ID, contactproof.Phone, phone)
	for _, channel := range []string{contactproof.Email, contactproof.Phone} {
		testaccount.SeedAssociation(f.ctx, t, f.pool, f.cipher, user.ID, channel)
	}
	totpSecret, err := totp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if mfaEnabled {
		blob, err := f.cipher.Encrypt(f.ctx, []byte(totpSecret))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(f.ctx, `UPDATE users SET is_mfa_enabled=true,mfa_totp_secret_encrypted=$2 WHERE id=$1`, user.ID, blob); err != nil {
			t.Fatal(err)
		}
	}
	user, err = db.New(f.pool).GetUserByID(f.ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	return realLoginAccount{user, name, secret, totpSecret, phone}
}

func (f *realLoginFixture) contact(t *testing.T, id uuid.UUID, channel, destination string) {
	t.Helper()
	method := contactproof.EmailLink
	if channel == contactproof.Phone {
		method = contactproof.SMSOTP
		blob, err := f.cipher.Encrypt(f.ctx, []byte(destination))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(f.ctx, `UPDATE users SET phone_encrypted=$2,phone_blind_index=$3 WHERE id=$1`, id, blob, phoneFakeIndexer{}.Compute(destination)); err != nil {
			t.Fatal(err)
		}
	}
	blob, err := contactproof.Seal(f.ctx, f.cipher, id, channel, destination, method, time.Now().Add(-time.Second), contactproof.OriginRegistration)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO contact_verification_evidence(user_id,channel,evidence_encrypted) VALUES($1,$2,$3) ON CONFLICT(user_id,channel) DO UPDATE SET evidence_encrypted=EXCLUDED.evidence_encrypted`, id, channel, blob); err != nil {
		t.Fatal(err)
	}
}

func (f *realLoginFixture) request(t *testing.T, browser *portalTestClient, path string, body map[string]string, want int) *httptest.ResponseRecorder {
	t.Helper()
	return boundaryServe(t, f.server, loginHTTPRequest(t, browser, path, loginHTTPBody(t, body)), want)
}

func (f *realLoginFixture) session(t *testing.T, response *httptest.ResponseRecorder) session.Session {
	t.Helper()
	cookies := response.Result().Cookies()
	if response.Code != 204 || len(cookies) != 1 || cookies[0].Name != "__Host-session" || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("real login did not issue exactly one hardened session cookie")
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookies[0])
	current, err := f.manager.Resolve(req)
	if err != nil || current.Kind != session.KindAuthenticated || current.DPoPJKT != f.browser.jkt {
		t.Fatalf("real session/browser binding: %v", err)
	}
	return current
}

func (f *realLoginFixture) preauth(t *testing.T, a realLoginAccount, method string) login.Result {
	t.Helper()
	uv := session.UVNotApplicable
	if method == session.MethodPasskey {
		uv = session.UVVerified
	}
	// Prepare consumes previously earned first-factor evidence; it does not verify
	// an assertion. Real WebAuthn ceremony/browser proof has its own suites.
	result, err := f.service.Prepare(f.ctx, session.IssueParams{UserID: a.user.ID.String(), AuthVersion: a.user.AuthVersion, AuthVersionSet: true, DPoPJKT: f.browser.jkt, Evidence: session.PrimaryEvidence(method, uv, "fixture-credential", time.Now().UTC())}, time.Time{})
	if err != nil || result.Issue != nil || result.Preauthentication == "" {
		t.Fatalf("real preauthentication: %v", err)
	}
	return result
}

func realLoginCode(t *testing.T, a realLoginAccount) string {
	t.Helper()
	code, err := totp.GenerateCode(a.totpSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func (f *realLoginFixture) complete(t *testing.T, handle, code string, want int) *httptest.ResponseRecorder {
	t.Helper()
	return f.request(t, f.browser, "/api/v1/auth/login/mfa", map[string]string{"preauthentication": handle, "code": code}, want)
}

func TestLoginRealServicesPasswordCredentialMatrixIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	var accounts []realLoginAccount
	for _, credential := range []string{"password_only", "passkey_only", "dual"} {
		t.Run(credential, func(t *testing.T) {
			a := f.account(t, credential, false)
			accounts = append(accounts, a)
			want := 204
			if credential == "passkey_only" {
				want = 401
			}
			response := f.request(t, f.browser, "/api/v1/auth/login", map[string]string{"identifier_type": "username", "identifier": a.name, "password": a.secret}, want)
			if want == 401 {
				requireLoginNoCookie(t, response)
			} else {
				current := f.session(t, response)
				if current.UserID != a.user.ID.String() || current.Evidence.PrimaryMethod != session.MethodPassword || current.Evidence.TOTP || current.Evidence.AdminEligible() {
					t.Fatal("password configuration acquired wrong authority")
				}
			}
		})
	}
	if len(accounts) != 3 {
		t.Fatal("credential matrix fixtures incomplete")
	}
	var failureBody string
	for _, input := range []struct{ name, secret string }{
		{"\u0641\u0642\u062f", "wrong password"},
		{accounts[1].name, accounts[1].secret},
		{accounts[0].name, "wrong password"},
		{*accounts[0].user.Email, accounts[0].secret},
	} {
		response := f.request(t, f.browser, "/api/v1/auth/login", map[string]string{"identifier_type": "username", "identifier": input.name, "password": input.secret}, 401)
		requireLoginNoCookie(t, response)
		if failureBody == "" {
			failureBody = response.Body.String()
		}
		if response.Body.String() != failureBody || !strings.Contains(failureBody, `"invalid_credentials"`) {
			t.Fatal("real password failures disclosed account or credential configuration")
		}
	}
}

func TestLoginRealServicesMandatoryMFAAndCrossStepupReplayIntegration(t *testing.T) {
	passkeys := newRealPasswordFixture(t, true)
	f := passkeys.realLoginFixture
	deps := f.server.deps
	var err error
	deps.Profile, err = profile.New(f.pool, f.cipher)
	if err != nil {
		t.Fatal(err)
	}
	f.server = New(f.server.cfg, f.server.logger, deps)
	for _, method := range []string{session.MethodPassword, session.MethodPasskey} {
		t.Run(method, func(t *testing.T) {
			a := f.account(t, "dual", true)
			var response *httptest.ResponseRecorder
			switch method {
			case session.MethodPassword:
				response = f.request(t, f.browser, "/api/v1/auth/login", map[string]string{"identifier_type": "username", "identifier": a.name, "password": a.secret}, 200)
			default:
				key := passkeys.authenticator(t, a)
				for _, uv := range []bool{false, true} {
					options := f.request(t, f.browser, "/api/v1/auth/webauthn/login/generate-options", map[string]string{}, 200)
					var assertion protocol.CredentialAssertion
					if err := json.Unmarshal(options.Body.Bytes(), &assertion); err != nil {
						t.Fatal(err)
					}
					req := loginHTTPRequest(t, f.browser, "/api/v1/auth/webauthn/login/verify", string(passkeys.assertion(t, key, &assertion, uv)))
					if !uv {
						requireLoginHTTPDenial(t, boundaryServe(t, f.server, req, 401), 401)
						continue
					}
					response = boundaryServe(t, f.server, req, 200)
				}
			}
			requireLoginNoCookie(t, response)
			var first struct {
				Status            string    `json:"status"`
				Preauthentication string    `json:"preauthentication"`
				ExpiresAt         time.Time `json:"expires_at"`
			}
			if json.Unmarshal(response.Body.Bytes(), &first) != nil || first.Status != "mfa_required" || first.Preauthentication == "" || first.ExpiresAt.IsZero() {
				t.Fatal("mandatory MFA returned no preauth")
			}
			requireNoPrivateBootstrap(t, f.server, f.browser, first.Preauthentication)
			payload, err := f.client.HGet(f.ctx, loginPendingRedisKey(t, first.Preauthentication), "payload").Result()
			var original login.Pending
			if err != nil || !session.DecodeCanonicalEvidenceJSON(payload, &original) ||
				original.Issue.UserID != a.user.ID.String() || original.Issue.AuthVersion != a.user.AuthVersion ||
				original.Issue.DPoPJKT != f.browser.jkt || !original.ExpiresAt.Equal(first.ExpiresAt) {
				t.Fatal("preauth did not preserve the bound subject, version, browser and deadline")
			}
			other := f.account(t, "password_only", true)
			foreignCode := realLoginCode(t, other)
			for _, offset := range []time.Duration{-time.Second, time.Second} {
				if _, matches := totp.MatchCode(a.totpSecret, foreignCode, time.Now().Add(offset), 1); matches {
					t.Fatal("unrelated test factors collided")
				}
			}
			requireLoginHTTPDenial(t, f.complete(t, first.Preauthentication, foreignCode, 401), 401)
			code := realLoginCode(t, a)
			submittedAt := time.Now()
			current := f.session(t, f.complete(t, first.Preauthentication, code, 204))
			if !current.Evidence.TOTP || current.Evidence.PrimaryMethod != method ||
				!current.Evidence.AuthenticatedAt.Equal(original.Issue.Evidence.AuthenticatedAt) ||
				!current.AbsoluteExpiry.Equal(original.Issue.Evidence.AuthenticatedAt.Add(time.Hour)) ||
				current.Evidence.UV != original.Issue.Evidence.UV ||
				current.Evidence.Earned.PrimaryCredential != original.Issue.Evidence.Earned.PrimaryCredential {
				t.Fatal("MFA changed primary authentication evidence")
			}
			factorTime := current.Evidence.Earned.TOTPVerifiedAt
			step, matches := totp.MatchCode(a.totpSecret, code, factorTime, 1)
			if !current.Evidence.Admits(session.ProfileNormal, true, false) ||
				factorTime.Before(current.Evidence.AuthenticatedAt) || factorTime.Before(submittedAt) ||
				factorTime.After(current.Evidence.Earned.CompletedAt) || !matches ||
				current.Evidence.Earned.TOTPStep != step || !current.CreatedAt.Before(totp.StepExpiry(step, 1)) {
				t.Fatal("stored normal profile lost the primary, matched TOTP or policy completion time")
			}
			_, keyStore := newTestStepUpService(t, db.New(f.pool), nil, f.factor)
			grants, err := stepup.New(stepup.Config{Issuer: testStepUpIssuer, AccountState: f.accounts}, keyStore, db.New(f.pool), nil, f.factor, f.replay)
			if err != nil {
				t.Fatal(err)
			}
			ctx := session.WithSession(f.ctx, current)
			grant, _, err := grants.Verify(ctx, stepup.VerifyParams{UserID: a.user.ID, SessionID: current.ID, Method: stepup.MethodTOTP, Code: code, DPoPJKT: f.browser.jkt, ClientIP: "203.0.113.8"})
			if !errors.Is(err, stepup.ErrCodeReplayed) || grant != "" {
				t.Fatalf("login TOTP reused for step-up: %v", err)
			}
		})
	}
	// Reverse direction with a distinct account/secret, so this is a real first
	// claim by authenticated step-up, not a second login replay by the same guard.
	a := f.account(t, "dual", true)
	current, _ := f.browser.issueSession(t, f.manager, session.IssueParams{UserID: a.user.ID.String(), AuthVersion: a.user.AuthVersion, AuthVersionSet: true, Evidence: session.Evidence{PrimaryMethod: session.MethodPasskey, UV: session.UVVerified, TOTP: true, TOTPSet: true, AuthenticatedAt: time.Now().UTC()}})
	_, keyStore := newTestStepUpService(t, db.New(f.pool), nil, f.factor)
	grants, err := stepup.New(stepup.Config{Issuer: testStepUpIssuer, AccountState: f.accounts}, keyStore, db.New(f.pool), nil, f.factor, f.replay)
	if err != nil {
		t.Fatal(err)
	}
	code := realLoginCode(t, a)
	if grant, _, err := grants.Verify(session.WithSession(f.ctx, current), stepup.VerifyParams{UserID: a.user.ID, SessionID: current.ID, Method: stepup.MethodTOTP, Code: code, DPoPJKT: f.browser.jkt, ClientIP: "203.0.113.8"}); err != nil || grant == "" {
		t.Fatalf("initial real step-up: %v", err)
	}
	first := f.preauth(t, a, session.MethodPassword)
	requireLoginNoCookie(t, f.complete(t, first.Preauthentication, code, 401))
}

func loginPendingRedisKey(t *testing.T, handle string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(handle)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	return "login:preauth:v1:" + hex.EncodeToString(digest[:])
}

const (
	retiredCodeRequest = "/api/v1/auth/login/code/request"
	retiredCodeVerify  = "/api/v1/auth/login/code/verify"
	loginMFAPath       = "/api/v1/auth/login/mfa"
	fixtureContactOTP  = "654321"
)

// Import the former wire/storage shapes directly. Neither fixture invokes an
// issuer or verifier for the retired login purpose.
func (f *realLoginFixture) historicalContactCode(t *testing.T, a realLoginAccount, channel, destination, purpose string) (string, map[string]string) {
	t.Helper()
	handle, _, err := session.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	record := contactcode.Record{
		Result:  contactcode.Result{AccountID: a.user.ID, AuthVersion: a.user.AuthVersion, Channel: channel, Destination: destination},
		Purpose: purpose, JKT: f.browser.jkt, Operation: handle,
		ExpiresAt: time.Now().UTC().Add(3 * time.Minute).Truncate(time.Millisecond), MaxAttempts: 3, LockoutTTL: 15 * time.Minute,
	}
	bound, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, bytes.Repeat([]byte{0x33}, 32))
	_, _ = mac.Write([]byte("contactcode:v1:code\x00"))
	_, _ = mac.Write(bound)
	_, _ = mac.Write([]byte("\x00" + fixtureContactOTP))
	record.CodeHash = hex.EncodeToString(mac.Sum(nil))
	payload, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{"payload": string(payload), "expires_at": strconv.FormatInt(record.ExpiresAt.UnixMilli(), 10), "attempts": "0", "active": "1"}
	f.putHistoricalLoginHash(t, "contact:login:challenge:"+handle, fields, record.ExpiresAt)
	return handle, fields
}

func (f *realLoginFixture) historicalContactPending(t *testing.T, a realLoginAccount, channel, destination string, withBinding bool) string {
	t.Helper()
	handle, _, err := session.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	record := struct {
		login.Pending
		Contact map[string]string `json:"contact,omitempty"`
	}{Pending: login.Pending{
		Issue: session.IssueParams{UserID: a.user.ID.String(), AuthVersion: a.user.AuthVersion, AuthVersionSet: true, DPoPJKT: f.browser.jkt,
			Evidence: session.Evidence{PrimaryMethod: "contact_code", UV: session.UVNotApplicable, TOTPSet: true, AuthenticatedAt: now}},
		ExpiresAt: now.Add(5 * time.Minute),
	}}
	if withBinding {
		record.Contact = map[string]string{"channel": channel, "destination": destination}
	}
	payload, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	f.putHistoricalLoginHash(t, loginPendingRedisKey(t, handle), map[string]string{
		"purpose": "login_mfa", "jkt": f.browser.jkt, "payload": string(payload),
		"deadline": strconv.FormatInt(record.ExpiresAt.UnixMilli(), 10), "attempts": "0", "claim": "",
	}, record.ExpiresAt)
	return handle
}

func (f *realLoginFixture) putHistoricalLoginHash(t *testing.T, key string, fields map[string]string, expires time.Time) {
	t.Helper()
	if err := f.client.HSet(f.ctx, key, fields).Err(); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.sessionClient.PExpireAt(f.ctx, f.hook.prefix+key, expires).Result(); err != nil || !ok {
		t.Fatal("could not set the historical login deadline", err)
	}
}

func requireLoginHTTPDenial(t *testing.T, r *httptest.ResponseRecorder, status int) {
	t.Helper()
	if r.Code != status {
		t.Fatalf("login/authority denial status=%d, want %d", r.Code, status)
	}
	requireLoginNoCookie(t, r)
	for _, header := range []string{portalSessionHeader, "X-Portal-Subject", "Authorization"} {
		if len(r.Header().Values(header)) != 0 {
			t.Fatalf("login denial returned authority header %s", header)
		}
	}
	if r.Body.Len() == 0 {
		return // HEAD responses may have no body.
	}
	if status == http.StatusNotFound && r.Body.String() == "404 page not found\n" {
		return
	}
	var body map[string]string
	if err := json.Unmarshal(r.Body.Bytes(), &body); err != nil || len(body) != 1 || body["error"] == "" {
		t.Fatal("login denial returned more than an error envelope")
	}
}

func (f *realLoginFixture) requireNoRedisLoginAuthority(t *testing.T, accounts []realLoginAccount, expected ...string) {
	t.Helper()
	subjects := make(map[string]bool, len(accounts))
	for _, account := range accounts {
		id := account.user.ID.String()
		subjects[id] = true
		owner := "identity:session:v1:user:" + strconv.Itoa(len(id)) + ":" + id
		if n, err := f.sessionClient.Exists(f.ctx, owner).Result(); err != nil || n != 0 {
			t.Fatal("denied contact path committed a Redis session owner index", err)
		}
		ids := f.sessionClient.Scan(f.ctx, 0, "identity:session:v1:id:"+strconv.Itoa(len(id))+":"+id+":*", 100).Iterator()
		if ids.Next(f.ctx) || ids.Err() != nil {
			t.Fatal("denied contact path committed a Redis session ID", ids.Err())
		}
	}
	tokens := f.sessionClient.Scan(f.ctx, 0, "identity:session:v1:token:*", 100).Iterator()
	for tokens.Next(f.ctx) {
		id, err := f.sessionClient.HGet(f.ctx, tokens.Val(), "user_id").Result()
		if err != nil && !errors.Is(err, redis.Nil) || subjects[id] {
			t.Fatal("denied contact path committed a Redis session token or could not inventory it", err)
		}
	}
	if err := tokens.Err(); err != nil {
		t.Fatal("could not inventory Redis session tokens", err)
	}
	// Ignore transport rate limits. The exact historical keys are the only
	// admitted artifacts; new preauth/capacity, code, and TOTP replay are forbidden.
	want := make(map[string]bool, len(expected))
	for _, key := range expected {
		want[f.hook.prefix+key] = false
	}
	keys := f.sessionClient.Scan(f.ctx, 0, f.hook.prefix+"*", 100).Iterator()
	for keys.Next(f.ctx) {
		key := keys.Val()
		if strings.HasPrefix(key, f.hook.prefix+"rate:") {
			continue
		}
		if _, ok := want[key]; !ok {
			t.Fatal("denied contact path committed an unexpected Redis artifact")
		}
		want[key] = true
	}
	if err := keys.Err(); err != nil {
		t.Fatal("could not inventory historical Redis fixtures", err)
	}
	for _, seen := range want {
		if !seen {
			t.Fatal("Redis inventory could not account for a historical fixture key")
		}
	}
}

type loginTOTPProbe struct {
	*mfa.Service
	calls atomic.Int32
}

func (p *loginTOTPProbe) VerifyEnabledEvidence(ctx context.Context, id uuid.UUID, code string) (mfa.VerifiedTOTP, error) {
	p.calls.Add(1)
	return p.Service.VerifyEnabledEvidence(ctx, id, code)
}

func loginContactReplica(t *testing.T, f *realLoginFixture, pool *pgxpool.Pool, client *redis.Client, browser *portalTestClient, pending login.PendingStore) (*Server, *loginTOTPProbe) {
	t.Helper()
	names, err := username.NewStore(pool, f.cipher, f.names.Normalizer())
	if err != nil {
		t.Fatal(err)
	}
	q := db.New(pool)
	factor, err := mfa.New(mfa.Config{}, q, f.cipher, mfa.WithTransacter(pool))
	if err != nil {
		t.Fatal(err)
	}
	probe := &loginTOTPProbe{Service: factor}
	accounts := session.NewDBAccountState(pool)
	replay, err := stepup.NewRedisReplayGuard(client, bytes.Repeat([]byte{0x32}, 32))
	if err != nil {
		t.Fatal(err)
	}
	limiter, err := ratelimit.NewRedisLimiter(client)
	if err != nil {
		t.Fatal(err)
	}
	service, err := login.New(login.Deps{Usernames: names, Users: q, Pending: pending, TOTP: probe, Replay: replay, Accounts: accounts, Limiter: limiter})
	if err != nil {
		t.Fatal(err)
	}
	profileService, err := profile.New(pool, f.cipher)
	if err != nil {
		t.Fatal(err)
	}
	opts := *client.Options()
	opts.MaxRetries = -1
	sessionClient := redis.NewClient(&opts)
	t.Cleanup(func() { _ = sessionClient.Close() })
	manager := newLoginSessionManager(t, sessionClient, accounts)
	return New(f.server.cfg, f.server.logger, Deps{Login: service, PasswordLoginEnabled: true, SessionManager: manager, DPoPValidator: browser.validator, WebAuthnLimiter: limiter, Profile: profileService}), probe
}

func newLoginSessionManager(t *testing.T, client *redis.Client, accounts session.AccountState) *session.Manager {
	t.Helper()
	store, err := session.NewRedisStore(client)
	if err != nil {
		t.Fatal(err)
	}
	codec, err := session.NewCookieCodec(session.CookieConfig{Name: session.DefaultCookieName, Secure: true, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := session.NewManager(store, codec, session.ManagerConfig{AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, AccountState: accounts})
	if err != nil {
		t.Fatal(err)
	}
	return manager
}

func requireNoPrivateBootstrap(t *testing.T, srv *Server, browser *portalTestClient, handle string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/me", nil)
	req.AddCookie(&http.Cookie{Name: session.DefaultCookieName, Value: handle, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	req.Header.Set("X-Portal-Bootstrap", "1")
	browser.sign(t, req)
	r := httptest.NewRecorder()
	srv.Handler().ServeHTTP(r, req)
	requireLoginHTTPDenial(t, r, http.StatusUnauthorized)
}

func TestLoginRealServicesRetiredContactMatrixIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	server, probe := loginContactReplica(t, f, f.pool, f.client, f.browser, f.pending)
	f.server = server
	var accounts []realLoginAccount
	var historicalKeys []string
	for _, spec := range []struct {
		name, credential string
		mfa              bool
	}{
		{"password_only", "password_only", false},
		{"passkey_only", "passkey_only", false},
		{"both", "dual", false},
		{"mfa_required", "dual", true},
		{"privileged", "dual", true},
		{"absent_email", "dual", true},
		{"missing_evidence", "dual", true},
		{"mismatched_evidence", "dual", true},
		{"unknown_origin", "dual", true},
		{"suspended", "dual", true},
		{"banned", "dual", true},
		{"pending_deletion", "dual", true},
		{"deleted", "dual", true},
		{"unknown_account", "dual", true},
		{"archived_shared_mobile", "dual", true},
	} {
		// Keep the account and any accidentally issued sessions intact until
		// the inventory runs, rather than cleaning them up after each subtest.
		a := f.account(t, spec.credential, spec.mfa)
		t.Run(spec.name, func(t *testing.T) {
			email := *a.user.Email
			q := db.New(f.pool)
			switch spec.name {
			case "privileged":
				if _, err := f.pool.Exec(f.ctx, `INSERT INTO roles(id,description) VALUES('t20_contact_operator','fixture')`); err != nil {
					t.Fatal(err)
				}
				if _, err := f.pool.Exec(f.ctx, `INSERT INTO user_roles(user_id,role_id) VALUES($1,'t20_contact_operator')`, a.user.ID); err != nil {
					t.Fatal(err)
				}
			case "absent_email":
				if _, err := f.pool.Exec(f.ctx, `UPDATE users SET email=NULL WHERE id=$1`, a.user.ID); err != nil {
					t.Fatal(err)
				}
			case "missing_evidence":
				if _, err := f.pool.Exec(f.ctx, `DELETE FROM contact_verification_evidence WHERE user_id=$1`, a.user.ID); err != nil {
					t.Fatal(err)
				}
			case "mismatched_evidence", "unknown_origin":
				at := time.Now().UTC().Add(-time.Second).Truncate(time.Microsecond)
				var blob []byte
				var err error
				if spec.name == "mismatched_evidence" {
					blob, err = contactproof.Seal(f.ctx, f.cipher, a.user.ID, contactproof.Email, "different@login.invalid", contactproof.EmailLink, at, contactproof.OriginRegistration)
				} else {
					plain, marshalErr := json.Marshal(contactproof.Evidence{Purpose: "contact_verification_evidence:v1", AccountID: a.user.ID, Channel: contactproof.Email, Destination: email, Method: contactproof.EmailLink, VerifiedAt: at})
					if marshalErr != nil {
						t.Fatal(marshalErr)
					}
					blob, err = f.cipher.Encrypt(f.ctx, plain)
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := q.PutContactVerificationEvidence(f.ctx, db.PutContactVerificationEvidenceParams{UserID: a.user.ID, Channel: contactproof.Email, EvidenceEncrypted: blob}); err != nil {
					t.Fatal(err)
				}
			case "suspended", "banned", "pending_deletion":
				if _, err := f.pool.Exec(f.ctx, `UPDATE users SET status=$2 WHERE id=$1`, a.user.ID, spec.name); err != nil {
					t.Fatal(err)
				}
			case "deleted":
				if _, err := f.pool.Exec(f.ctx, `UPDATE users SET status='suspended',deleted_at=clock_timestamp() WHERE id=$1`, a.user.ID); err != nil {
					t.Fatal(err)
				}
			case "unknown_account":
				a.user.ID, a.name = uuid.New(), "unassigneduser"
				if _, err := q.GetUserByID(f.ctx, a.user.ID); !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal("fixture did not select an unassigned account")
				}
			case "archived_shared_mobile":
				// The live phone index is unique. An archived former holder can
				// share the current holder's actual destination and index.
				if _, err := f.pool.Exec(f.ctx, `UPDATE users SET status='suspended',deleted_at=clock_timestamp() WHERE id=$1`, a.user.ID); err != nil {
					t.Fatal(err)
				}
				a.phone = accounts[0].phone
				f.contact(t, a.user.ID, contactproof.Phone, a.phone)
				var count int
				if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM users WHERE phone_blind_index=$1`, phoneFakeIndexer{}.Compute(a.phone)).Scan(&count); err != nil || count != 2 {
					t.Fatal("shared-mobile fixture does not contain two holders", err)
				}
				other := accounts[0]
				handle, _ := f.historicalContactCode(t, other, "sms", a.phone, "login")
				historicalKeys = append(historicalKeys, "contact:login:challenge:"+handle)
				requireLoginHTTPDenial(t, f.request(t, f.browser, retiredCodeRequest, map[string]string{"username": other.name, "channel": "sms"}, 404), http.StatusNotFound)
				requireLoginHTTPDenial(t, f.request(t, f.browser, retiredCodeVerify, map[string]string{"challenge": handle, "code": fixtureContactOTP}, 404), http.StatusNotFound)
			}
			if spec.name != "archived_shared_mobile" && spec.name != "deleted" && spec.name != "unknown_account" {
				proof, err := contactproof.Read(f.ctx, q, f.cipher, a.user.ID, contactproof.Email)
				switch spec.name {
				case "absent_email", "missing_evidence":
					if err != nil || proof != nil {
						t.Fatal("fixture did not remove evidence")
					}
				case "mismatched_evidence":
					if !errors.Is(err, contactproof.ErrInvalid) || proof != nil {
						t.Fatal("fixture evidence did not mismatch the current destination")
					}
				case "unknown_origin":
					if err != nil || proof == nil || proof.Origin != contactproof.OriginUnknown {
						t.Fatal("fixture evidence did not retain unknown origin")
					}
				default:
					if err != nil || proof == nil || proof.Origin != contactproof.OriginRegistration {
						t.Fatal("fixture has no verified current email")
					}
				}
				live, err := q.GetUserByID(f.ctx, a.user.ID)
				if err != nil {
					t.Fatal(err)
				}
				if spec.name == "absent_email" && live.Email != nil {
					t.Fatal("fixture retained a current email")
				}
				a.user = live
			}
			accounts = append(accounts, a)
			for _, contact := range []struct{ channel, proofChannel, destination string }{{"email", contactproof.Email, email}, {"sms", contactproof.Phone, a.phone}} {
				t.Run(contact.channel, func(t *testing.T) {
					handle, fields := f.historicalContactCode(t, a, contact.channel, contact.destination, "login")
					key := "contact:login:challenge:" + handle
					historicalKeys = append(historicalKeys, key)
					requireLoginHTTPDenial(t, f.request(t, f.browser, retiredCodeRequest, map[string]string{"username": a.name, "channel": contact.channel}, 404), http.StatusNotFound)
					requireLoginHTTPDenial(t, f.request(t, f.browser, retiredCodeVerify, map[string]string{"challenge": handle, "code": fixtureContactOTP}, 404), http.StatusNotFound)
					requireNoPrivateBootstrap(t, f.server, f.browser, handle)
					got, err := f.client.HGetAll(f.ctx, key).Result()
					if err != nil || !maps.Equal(got, fields) {
						t.Fatal("removed route changed an existing contact code, attempts, or deadline", err)
					}
					pending := f.historicalContactPending(t, a, contact.proofChannel, contact.destination, true)
					historicalKeys = append(historicalKeys, loginPendingRedisKey(t, pending))
					r := f.complete(t, pending, realLoginCode(t, a), 401)
					requireLoginHTTPDenial(t, r, http.StatusUnauthorized)
					if strings.TrimSpace(r.Body.String()) != `{"error":"challenge_expired"}` {
						t.Fatal("retired preauthentication did not get the generic challenge rejection")
					}
					requireNoPrivateBootstrap(t, f.server, f.browser, pending)
				})
			}
		})
	}
	if probe.calls.Load() != 0 || f.delivery.calls != 0 {
		t.Fatal("contact denial reached TOTP or delivery")
	}
	f.requireNoRedisLoginAuthority(t, accounts, historicalKeys...)
}

type loginPendingClaimBarrier struct {
	login.PendingStore
	entered chan<- struct{}
	release <-chan struct{}
}

func (b loginPendingClaimBarrier) Claim(ctx context.Context, handle, jkt, claim string) (login.Pending, error) {
	select {
	case b.entered <- struct{}{}:
	case <-ctx.Done():
		return login.Pending{}, ctx.Err()
	}
	select {
	case <-b.release:
		return b.PendingStore.Claim(ctx, handle, jkt, claim)
	case <-ctx.Done():
		return login.Pending{}, ctx.Err()
	}
}

func TestLoginRealServicesRetiredContactConcurrentReplicasIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	a := f.account(t, "dual", true)
	email := *a.user.Email
	handle, original := f.historicalContactCode(t, a, "email", email, "login")
	foreign, originalForeign := f.historicalContactCode(t, a, "email", email, "signup")
	// Without the old binding field, the exact same primary must still be denied
	// by the evidence policy, not merely by strict JSON decoding.
	pending := f.historicalContactPending(t, a, contactproof.Email, email, false)
	pendingKey := loginPendingRedisKey(t, pending)
	deadline, err := f.client.HGet(f.ctx, pendingKey, "deadline").Result()
	if err != nil {
		t.Fatal(err)
	}
	code := realLoginCode(t, a)
	if _, err := f.factor.VerifyEnabledEvidence(f.ctx, a.user.ID, code); err != nil {
		t.Fatal("fixture TOTP does not verify", err)
	}
	newReplica := func(entered chan<- struct{}, release <-chan struct{}) (*Server, *portalTestClient, *loginTOTPProbe) {
		pool, err := pgxpool.NewWithConfig(f.ctx, f.pool.Config())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		opts := *f.client.Options()
		opts.MaxRetries = -1
		client := redis.NewClient(&opts)
		client.AddHook(&loginRedisNamespace{prefix: f.hook.prefix})
		t.Cleanup(func() { _ = client.Close() })
		store, err := login.NewRedisPending(client)
		if err != nil {
			t.Fatal(err)
		}
		var pendingStore login.PendingStore = store
		if entered != nil {
			pendingStore = loginPendingClaimBarrier{PendingStore: store, entered: entered, release: release}
		}
		browser := *f.browser
		browser.validator = newPortalTestClient(t, testPortalOrigin).validator
		srv, probe := loginContactReplica(t, f, pool, client, &browser, pendingStore)
		return srv, &browser, probe
	}
	verify := func(browser *portalTestClient, challenge string) *http.Request {
		return loginHTTPRequest(t, browser, retiredCodeVerify, loginHTTPBody(t, map[string]string{"challenge": challenge, "code": fixtureContactOTP}))
	}
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	entered, release := make(chan struct{}, 2), make(chan struct{})
	responses := make(chan *httptest.ResponseRecorder, 4)
	var servers []*Server
	var browsers []*portalTestClient
	var probes []*loginTOTPProbe
	for range 2 {
		srv, browser, probe := newReplica(entered, release)
		servers = append(servers, srv)
		browsers = append(browsers, browser)
		probes = append(probes, probe)
	}
	for i, srv := range servers {
		browser := browsers[i]
		mfa := loginHTTPRequest(t, browser, loginMFAPath, loginHTTPBody(t, map[string]string{"preauthentication": pending, "code": code}))
		verifyReq := verify(browser, handle)
		go func() {
			for _, req := range []*http.Request{verifyReq, mfa} {
				r := httptest.NewRecorder()
				srv.Handler().ServeHTTP(r, req.WithContext(ctx))
				responses <- r
			}
		}()
	}
	for range 2 {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("independent HTTP replicas did not reach the shared Redis claim")
		}
	}
	// Both replicas are now at the same claim before either can mutate Redis.
	close(release)
	for range 2 {
		requireLoginHTTPDenial(t, <-responses, http.StatusNotFound)
	}
	for range 2 {
		select {
		case r := <-responses:
			requireLoginHTTPDenial(t, r, http.StatusUnauthorized)
		case <-ctx.Done():
			t.Fatal("independent HTTP replicas did not finish the claim")
		}
	}
	restarted, browser, probe := newReplica(nil, nil)
	probes = append(probes, probe)
	requireLoginHTTPDenial(t, boundaryServe(t, restarted, verify(browser, handle), http.StatusNotFound), http.StatusNotFound)
	other := newPortalTestClient(t, testPortalOrigin)
	other.validator = browser.validator
	for _, req := range []*http.Request{verify(other, handle), verify(browser, foreign)} {
		requireLoginHTTPDenial(t, boundaryServe(t, restarted, req, http.StatusNotFound), http.StatusNotFound)
	}
	r := boundaryServe(t, restarted, loginHTTPRequest(t, browser, loginMFAPath, loginHTTPBody(t, map[string]string{"preauthentication": pending, "code": code})), http.StatusUnauthorized)
	requireLoginHTTPDenial(t, r, http.StatusUnauthorized)
	requireNoPrivateBootstrap(t, restarted, browser, pending)
	for _, p := range probes {
		if p.calls.Load() != 0 {
			t.Fatal("retired contact preauthentication reached TOTP on a replica")
		}
	}
	for key, want := range map[string]map[string]string{"contact:login:challenge:" + handle: original, "contact:login:challenge:" + foreign: originalForeign} {
		got, err := f.client.HGetAll(f.ctx, key).Result()
		if err != nil || !maps.Equal(got, want) {
			t.Fatal("replicas changed a historical or foreign-purpose code", err)
		}
	}
	got, err := f.client.HGetAll(f.ctx, pendingKey).Result()
	if err != nil || got["deadline"] != deadline || got["attempts"] != "1" {
		t.Fatal("historical claim was renewed, reactivated, or charged more than once", err)
	}
	f.requireNoRedisLoginAuthority(t, []realLoginAccount{a}, "contact:login:challenge:"+handle, "contact:login:challenge:"+foreign, pendingKey)
}

func TestLoginRealServicesPendingExpiryAttemptsAndOneWinnerIntegration(t *testing.T) {
	f := newRealLoginFixture(t, true, false)
	a := f.account(t, "dual", true)
	first := f.preauth(t, a, session.MethodPassword)
	key := loginPendingRedisKey(t, first.Preauthentication)
	deadline := f.client.HGet(f.ctx, key, "deadline").Val()
	other := newPortalTestClient(t, testPortalOrigin)
	other.validator = f.browser.validator
	requireLoginNoCookie(t, f.request(t, other, "/api/v1/auth/login/mfa", map[string]string{"preauthentication": first.Preauthentication, "code": realLoginCode(t, a)}, 401))
	if f.client.HGet(f.ctx, key, "attempts").Val() != "0" {
		t.Fatal("wrong browser burned attempt")
	}
	validCodes := make(map[string]bool)
	for offset := -2; offset <= 2; offset++ {
		code, err := totp.GenerateCode(a.totpSecret, time.Now().Add(time.Duration(offset)*30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		validCodes[code] = true
	}
	wrongCodes := []string{}
	for candidate := 0; len(wrongCodes) < 3; candidate++ {
		code := fmt.Sprintf("%06d", candidate)
		if !validCodes[code] {
			wrongCodes = append(wrongCodes, code)
		}
	}
	for _, code := range wrongCodes {
		requireLoginNoCookie(t, f.complete(t, first.Preauthentication, code, 401))
		if f.client.HGet(f.ctx, key, "deadline").Val() != deadline {
			t.Fatal("failed MFA refreshed original expiry")
		}
	}
	requireLoginNoCookie(t, f.complete(t, first.Preauthentication, realLoginCode(t, a), 401))
	short := f.preauth(t, a, session.MethodPassword)
	claimed, err := f.pending.Claim(f.ctx, short.Preauthentication, f.browser.jkt, "fixture_claim")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.pending.Consume(f.ctx, short.Preauthentication, "fixture_claim"); err != nil {
		t.Fatal(err)
	}
	claimed.ExpiresAt = time.Now().UTC().Add(100 * time.Millisecond)
	if err := f.pending.Create(f.ctx, short.Preauthentication, claimed); err != nil {
		t.Fatal(err)
	}
	if err := f.client.PExpire(f.ctx, loginPendingRedisKey(t, short.Preauthentication), 5*time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(claimed.ExpiresAt) + 10*time.Millisecond)
	requireLoginNoCookie(t, f.complete(t, short.Preauthentication, realLoginCode(t, a), 401))

	first = f.preauth(t, a, session.MethodPassword)
	code := realLoginCode(t, a)
	requests := make([]*http.Request, 12)
	for i := range requests {
		requests[i] = loginHTTPRequest(t, f.browser, "/api/v1/auth/login/mfa", loginHTTPBody(t, map[string]string{"preauthentication": first.Preauthentication, "code": code}))
	}
	start := make(chan struct{})
	responses := make(chan *httptest.ResponseRecorder, len(requests))
	for _, req := range requests {
		go func() {
			<-start
			response := httptest.NewRecorder()
			f.server.Handler().ServeHTTP(response, req)
			responses <- response
		}()
	}
	close(start)
	winners := 0
	for range requests {
		response := <-responses
		if response.Code == 204 {
			winners++
			_ = f.session(t, response)
		} else {
			if response.Code != 401 {
				t.Fatalf("concurrent completion status=%d", response.Code)
			}
			requireLoginNoCookie(t, response)
		}
	}
	if winners != 1 {
		t.Fatalf("real MFA completion winners=%d", winners)
	}
}

type loginTOTPBarrier struct {
	factor           *mfa.Service
	entered, release chan struct{}
}

func (b *loginTOTPBarrier) VerifyEnabledEvidence(ctx context.Context, id uuid.UUID, code string) (mfa.VerifiedTOTP, error) {
	match, err := b.factor.VerifyEnabledEvidence(ctx, id, code)
	if err != nil {
		return mfa.VerifiedTOTP{}, err
	}
	close(b.entered)
	select {
	case <-b.release:
		return match, nil
	case <-ctx.Done():
		return mfa.VerifiedTOTP{}, ctx.Err()
	}
}

func TestLoginRealServicesRoleAndStatusBetweenFactorsIntegration(t *testing.T) {
	f := newRealLoginFixture(t, true, false)
	actions, err := adminaction.New(f.pool, f.cipher, "identity.audit.login-fixture", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	op, err := actions.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = op.Rollback(f.ctx) }()
	op.Event = audit.Event{ActorID: uuid.New(), ActorSPIFFEID: "spiffe://identity.test/login-policy-operator"}
	policy := legalpolicy.Policy{ID: uuid.New(), ApprovalReference: "login-fixture-approval", Fixture: true, ContextRetentionSeconds: 3600, ReleasedHoldRetentionSeconds: 3600, ContextClock: legalpolicy.ClockCreatedAt, ReleasedHoldClock: legalpolicy.ClockReleasedAt, HoldTombstoneFields: legalpolicy.HoldTombstoneFields(), HoldTombstoneLifetime: legalpolicy.LifetimeNoExpiry, LegacyInventoryReference: "login-fixture-inventory"}
	if err := legalpolicy.Install(f.ctx, op, policy, "test"); err != nil {
		t.Fatal(err)
	}
	if err := op.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"grant", "revoke", "suspended", "during_totp"} {
		t.Run(change, func(t *testing.T) {
			a := f.account(t, "dual", true)
			operator := uuid.New()
			if change == "revoke" {
				if err := rbac.ProvisionRole(f.ctx, actions, operator, "spiffe://identity.test/login-role-operator", a.user.ID, "dpo", false, "test", accountpolicy.Policy{PasswordLoginEnabled: true, Usernames: f.names}); err != nil {
					t.Fatal(err)
				}
				a.user, err = db.New(f.pool).GetUserByID(f.ctx, a.user.ID)
				if err != nil {
					t.Fatal(err)
				}
			}
			first := f.preauth(t, a, session.MethodPassword)
			switch change {
			case "grant", "revoke":
				if err := rbac.ProvisionRole(f.ctx, actions, operator, "spiffe://identity.test/login-role-operator", a.user.ID, "dpo", change == "revoke", "test", accountpolicy.Policy{PasswordLoginEnabled: true, Usernames: f.names}); err != nil {
					t.Fatal(err)
				}
				var version int64
				if err := f.pool.QueryRow(f.ctx, `SELECT auth_version FROM users WHERE id=$1`, a.user.ID).Scan(&version); err != nil || version != a.user.AuthVersion+1 {
					t.Fatal("real role mutation did not advance version")
				}
			case "suspended":
				if _, err := f.pool.Exec(f.ctx, `UPDATE users SET status='suspended',auth_version=auth_version+1 WHERE id=$1`, a.user.ID); err != nil {
					t.Fatal(err)
				}
			}
			if change != "during_totp" {
				requireLoginNoCookie(t, f.complete(t, first.Preauthentication, realLoginCode(t, a), 401))
				return
			}
			barrier := &loginTOTPBarrier{factor: f.factor, entered: make(chan struct{}), release: make(chan struct{})}
			defer func() {
				select {
				case <-barrier.release:
				default:
					close(barrier.release)
				}
			}()
			service, err := login.New(login.Deps{Users: db.New(f.pool), Pending: f.pending, TOTP: barrier, Replay: f.replay, Accounts: f.accounts, Limiter: loginHTTPLimiter{}})
			if err != nil {
				t.Fatal(err)
			}
			f.server.deps.Login = service
			defer func() { f.server.deps.Login = f.service }()
			req := loginHTTPRequest(t, f.browser, "/api/v1/auth/login/mfa", loginHTTPBody(t, map[string]string{"preauthentication": first.Preauthentication, "code": realLoginCode(t, a)}))
			response := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); f.server.Handler().ServeHTTP(response, req) }()
			select {
			case <-barrier.entered:
			case <-done:
				t.Fatal("real TOTP did not reach authority barrier")
			case <-f.ctx.Done():
				t.Fatal("MFA authority barrier timed out")
			}
			if _, err := f.pool.Exec(f.ctx, `UPDATE users SET status='suspended',auth_version=auth_version+1 WHERE id=$1`, a.user.ID); err != nil {
				t.Fatal(err)
			}
			close(barrier.release)
			select {
			case <-done:
			case <-f.ctx.Done():
				t.Fatal("MFA completion timed out")
			}
			if response.Code != 401 {
				t.Fatal("authority changed during valid TOTP still issued session")
			}
			requireLoginNoCookie(t, response)
		})
	}
}

func TestLoginRealServicesUnknownMFACommitNeverIssuesAuthorityIntegration(t *testing.T) {
	for _, fault := range []string{"replay", "consume"} {
		t.Run(fault, func(t *testing.T) {
			f := newRealLoginFixture(t, false, false)
			a := f.account(t, "dual", true)
			first := f.preauth(t, a, session.MethodPassword)
			f.hook.fault = fault
			response := f.complete(t, first.Preauthentication, realLoginCode(t, a), 503)
			requireLoginHTTPDenial(t, response, http.StatusServiceUnavailable)
			if !strings.Contains(response.Body.String(), "outcome_unknown") || f.hook.calls.Load() != 1 {
				t.Fatal("lost commit classified as confirmed success/failure or retried")
			}
			f.hook.fault = ""
			requireLoginHTTPDenial(t, f.complete(t, first.Preauthentication, realLoginCode(t, a), 401), http.StatusUnauthorized)
			if current, err := f.manager.List(f.ctx, a.user.ID.String()); err != nil || len(current) != 0 {
				t.Fatal("unknown login commit persisted Redis session authority", err)
			}
		})
	}
}

// Compile-time contracts keep the fixtures on the production service surfaces.
var _ contactcode.Store = (*loginCodeCaptureStore)(nil)

type loginDBIssuanceBarrier struct {
	session.EvidenceAccountState
	entered, release chan struct{}
}

func (b *loginDBIssuanceBarrier) WithActiveEvidence(ctx context.Context, id string, version int64, kind session.Kind, evidence session.Evidence, fn func() error) error {
	close(b.entered)
	select {
	case <-b.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	return b.EvidenceAccountState.WithActiveEvidence(ctx, id, version, kind, evidence, fn)
}

func TestLoginRealServicesAccountChangeBeforeFinalIssuanceIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	for _, spec := range []struct {
		name string
		mfa  bool
		sql  string
	}{
		{"primary_revoked", false, "UPDATE users SET status='suspended',auth_version=auth_version+1 WHERE id=$1"},
		{"mfa_primary_revoked", true, "UPDATE users SET status='suspended',auth_version=auth_version+1 WHERE id=$1"},
		{"mfa_factor_missing", true, "UPDATE users SET mfa_totp_secret_encrypted=NULL WHERE id=$1"},
		{"mfa_disabled", true, "UPDATE users SET is_mfa_enabled=false WHERE id=$1"},
		{"mfa_deadline_during_row_lock", true, ""},
	} {
		t.Run(spec.name, func(t *testing.T) {
			a := f.account(t, "dual", spec.mfa)
			barrier := &loginDBIssuanceBarrier{EvidenceAccountState: f.accounts, entered: make(chan struct{}), release: make(chan struct{})}
			deps := f.server.deps
			deps.SessionManager = newLoginSessionManager(t, f.sessionClient, barrier)
			srv := New(f.server.cfg, f.server.logger, deps)
			path, input := "/api/v1/auth/login", map[string]string{"identifier_type": "username", "identifier": a.name, "password": a.secret}
			var deadline time.Time
			if spec.mfa {
				at := time.Now().UTC()
				if spec.sql == "" {
					at = at.Add(-5*time.Minute + 3*time.Second)
				}
				p := session.IssueParams{UserID: a.user.ID.String(), AuthVersion: a.user.AuthVersion, AuthVersionSet: true,
					DPoPJKT: f.browser.jkt, Evidence: session.PrimaryEvidence(session.MethodPasskey, session.UVVerified, "fixture-credential", at)}
				first, err := f.service.Prepare(f.ctx, p, time.Time{})
				if err != nil || first.Preauthentication == "" {
					t.Fatalf("bound preauth: %v", err)
				}
				deadline = first.ExpiresAt
				path, input = loginMFAPath, map[string]string{"preauthentication": first.Preauthentication, "code": realLoginCode(t, a)}
			}
			ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
			defer cancel()
			request := loginHTTPRequest(t, f.browser, path, loginHTTPBody(t, input)).WithContext(ctx)
			response := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); srv.Handler().ServeHTTP(response, request) }()
			select {
			case <-barrier.entered:
			case <-done:
				t.Fatal("real login did not reach the final issuance barrier")
			case <-ctx.Done():
				t.Fatal("real issuance barrier timed out")
			}
			if spec.sql == "" {
				hold, err := f.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = hold.Rollback(ctx) }()
				if _, err := db.New(hold).GetUserByIDForUpdate(ctx, a.user.ID); err != nil {
					t.Fatal(err)
				}
				close(barrier.release)
				for {
					var blocked bool
					if err := f.pool.QueryRow(ctx, "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1::integer=ANY(pg_blocking_pids(pid)))", hold.Conn().PgConn().PID()).Scan(&blocked); err != nil {
						t.Fatal(err)
					}
					if blocked {
						break
					}
					select {
					case <-done:
						t.Fatal("completion did not wait for the account row lock")
					case <-ctx.Done():
						t.Fatal("no PostgreSQL lock wait observed")
					case <-time.After(10 * time.Millisecond):
					}
				}
				if !time.Now().Before(deadline) {
					t.Fatal("fixture locked the account after preauth expiry")
				}
				time.Sleep(time.Until(deadline))
				if err := hold.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := f.pool.Exec(ctx, spec.sql, a.user.ID); err != nil {
					t.Fatal(err)
				}
				close(barrier.release)
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("real final issuance did not finish")
			}
			requireLoginHTTPDenial(t, response, http.StatusUnauthorized)
			if current, err := f.manager.List(f.ctx, a.user.ID.String()); err != nil || len(current) != 0 {
				t.Fatal("stale account persisted real Redis session authority", err)
			}
		})
	}
}

func TestLoginRealServicesEquivalentUsernameQuotaIntegration(t *testing.T) {
	f := newRealLoginFixture(t, true, false)
	a := f.account(t, "password_only", false)
	spellings := []string{a.name, strings.ReplaceAll(a.name, "\u06cc", "\u064a")}
	for _, spelling := range spellings {
		id, err := f.names.Lookup(f.ctx, spelling)
		if err != nil || id != a.user.ID {
			t.Fatal("real alias does not resolve to the same account")
		}
	}
	for attempt := range 10 {
		requireLoginNoCookie(t, f.request(t, f.browser, "/api/v1/auth/login", map[string]string{"identifier_type": "username", "identifier": spellings[attempt%len(spellings)], "password": "wrong fixture password"}, 401))
	}
	for _, spelling := range spellings {
		request := loginHTTPRequest(t, f.browser, "/api/v1/auth/login", loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": spelling, "password": a.secret}))
		request.RemoteAddr = "198.51.100.8:4242"
		response := boundaryServe(t, f.server, request, 429)
		requireLoginNoCookie(t, response)
		if !strings.Contains(response.Body.String(), "rate_limited") {
			t.Fatal("equivalent username bypassed real identifier quota")
		}
	}
}
