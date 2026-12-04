//go:build integration && t19a_faults

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactadmission"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/registration"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/smsotp"
)

// Only the test-only coordinator can fault its own containers. Both API
// listeners retain independent database and Redis connections during the run.
func TestT19AFaultsAcrossHTTPReplicas(t *testing.T) {
	control, err := url.Parse(os.Getenv("T19A_FAULT_CONTROL"))
	token := os.Getenv("T19A_FAULT_TOKEN")
	if err != nil || control.Scheme != "http" || control.Hostname() != "127.0.0.1" || control.Port() == "" || control.User != nil || len(token) != 43 {
		t.Fatal("run-owned fault controller required")
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 40 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	dialer := &net.Dialer{Timeout: time.Second}
	controlClient := &http.Client{Timeout: 40 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", control.Port()))
	}}}
	t.Cleanup(controlClient.CloseIdleConnections)
	apply := func(action string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1/"+action, nil)
		if err != nil {
			t.Fatal("build isolated control request")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := controlClient.Do(req)
		if err != nil {
			t.Fatalf("isolated fault control unavailable: %s", action)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNoContent {
			t.Fatalf("isolated fault did not complete: %s", action)
		}
	}
	f := newSignupIntegration(t)
	pool, err := pgxpool.NewWithConfig(f.ctx, f.database.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	openCache := func(name string) *redis.Client {
		t.Helper()
		opts, err := redis.ParseURL(os.Getenv(name))
		if err != nil {
			t.Fatal("owned cache connection required")
		}
		host, _, err := net.SplitHostPort(opts.Addr)
		if err != nil || host != "127.0.0.1" {
			t.Fatal("nonlocal cache fixture refused")
		}
		opts.MaxRetries, opts.ReadTimeout, opts.DialTimeout = -1, time.Second, time.Second
		cache := redis.NewClient(opts)
		t.Cleanup(func() { _ = cache.Close() })
		return cache
	}
	primary, promoted := openCache("REDIS_URL"), openCache("T19A_REDIS_PROMOTED_URL")
	limiter, err := ratelimit.NewRedisLimiter(promoted)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := contactadmission.New(session.PrimaryDB{Pool: pool}, bytes.Repeat([]byte{19}, 32))
	if err != nil {
		t.Fatal(err)
	}
	users, err := smsotp.NewUserStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	otps, err := smsotp.NewRedisOTPStore(promoted)
	if err != nil {
		t.Fatal(err)
	}
	phoneService, err := smsotp.New(smsotp.Config{HashPepper: bytes.Repeat([]byte{9}, 32), SignupEnabled: true, SignupStore: admission, GlobalPerDay: 100000, MaxPendingSignup: 100}, users, f.cipher, f.index, limiter, otps, f.sender)
	if err != nil {
		t.Fatal(err)
	}
	store, err := registration.NewStore(pool, f.cipher, 100, f.usernames)
	if err != nil {
		t.Fatal(err)
	}
	email, err := registration.NewEmail(registration.EmailConfig{From: "identity@example.com", PublicOrigin: testPortalOrigin}, f.mail)
	if err != nil {
		t.Fatal(err)
	}
	second, err := registration.NewService(registration.Deps{Store: store, Database: pool, Email: email, Phone: phoneService, WebAuthn: f.wa, Encryptor: f.cipher, Indexer: f.index, Limiter: limiter, Admission: admission, Usernames: f.usernames, GlobalDailyLimit: 100000, EmailHourlyLimit: 10})
	if err != nil {
		t.Fatal(err)
	}
	deps := f.server.deps
	deps.Registration = second
	firstHTTP := httptest.NewServer(f.server.Handler())
	secondHTTP := httptest.NewServer(New(f.server.cfg, f.server.logger, deps).Handler())
	t.Cleanup(firstHTTP.Close)
	t.Cleanup(secondHTTP.Close)
	call := func(target *httptest.Server, operation string, body any) (int, map[string]string) {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target.URL+registrationPath+"/"+operation, bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		f.client.sign(t, req)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal("replica request unavailable", err)
		}
		defer func() { _ = res.Body.Close() }()
		output := map[string]string{}
		if res.StatusCode == http.StatusOK && json.NewDecoder(res.Body).Decode(&output) != nil {
			t.Fatal("missing expected code handle")
		}
		return res.StatusCode, output
	}
	request := func(target *httptest.Server, operation string, body any, want int) map[string]string {
		t.Helper()
		status, output := call(target, operation, body)
		if status != want {
			t.Fatalf("%s status %d, want %d", operation, status, want)
		}
		return output
	}
	race := func(operation string, body any, want []int) map[string]string {
		t.Helper()
		type result struct {
			status int
			output map[string]string
		}
		start := make(chan struct{})
		results := make(chan result, 2)
		for _, target := range []*httptest.Server{firstHTTP, secondHTTP} {
			go func() {
				answer := result{}
				defer func() { results <- answer }()
				<-start
				answer.status, answer.output = call(target, operation, body)
			}()
		}
		close(start)
		first, second := <-results, <-results
		got := []int{first.status, second.status}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("concurrent %s returned %v, want %v", operation, got, want)
		}
		if first.status == http.StatusOK {
			return first.output
		}
		return second.output
	}
	prepare := func(target *httptest.Server) (registration.Authority, map[string]any) {
		t.Helper()
		phone := signupRandomPhone(t)
		a := f.start(t, uuid.NewString()+"@example.com", phone)
		request(target, "email/verify", map[string]string{"attempt_id": a.AttemptID.String(), "token": f.mail.token}, 204)
		id := request(target, "phone/send", signupAuthorityBody(a), 200)["verification_id"]
		body := signupAuthorityBody(a)
		code := f.sender.code(phone)
		body["verification_id"], body["code"] = id, code
		if id == "" || len(code) != 6 {
			t.Fatal("unknown delivery or inactive verification")
		}
		return a, body
	}
	assertState := func(body map[string]any, want string, attempts int) time.Time {
		t.Helper()
		handle, _ := body["verification_id"].(string)
		digest := sha256.Sum256([]byte("signup-sms\x00" + handle))
		var state string
		var count int
		var deadline time.Time
		if err := pool.QueryRow(f.ctx, `SELECT state,attempts,deadline FROM session_auth.contact_code WHERE domain='signup-sms' AND digest=$1`, digest[:]).Scan(&state, &count, &deadline); err != nil || state != want || count != attempts {
			t.Fatalf("durable proof state %q/%d, want %s/%d (%v)", state, count, want, attempts, err)
		}
		return deadline
	}
	locked, rejected := prepare(firstHTTP)
	wrong := signupAuthorityBody(locked)
	wrong["verification_id"], wrong["code"] = rejected["verification_id"], "123456"
	if wrong["code"] == rejected["code"] {
		wrong["code"] = "123457"
	}
	request(firstHTTP, "phone/verify", wrong, 409)
	request(secondHTTP, "phone/verify", wrong, 409)
	request(firstHTTP, "phone/verify", wrong, 429)
	blockedAt := assertState(rejected, "exhausted", 3)
	proved, spent := prepare(secondHTTP)
	foreign := signupAuthorityBody(proved)
	foreign["verification_id"], foreign["code"] = rejected["verification_id"], rejected["code"]
	request(firstHTTP, "phone/verify", foreign, 401)
	race("phone/verify", spent, []int{204, 409})
	spentAt := assertState(spent, "spent", 0)
	handle, _ := rejected["verification_id"].(string)
	exhaustedDigest := sha256.Sum256([]byte("signup-sms\x00" + handle))
	lockoutExpiry := func() time.Time {
		t.Helper()
		var expiry time.Time
		err := pool.QueryRow(f.ctx, `SELECT charge.expires FROM session_auth.admission_charge AS charge
			JOIN session_auth.contact_code AS code ON charge.scope_hash = code.lock_tag
			WHERE code.domain = 'signup-sms' AND code.digest = $1 AND charge.budget = 'contact-lockout'`, exhaustedDigest[:]).Scan(&expiry)
		if err != nil {
			t.Fatal("missing committed destination lockout", err)
		}
		return expiry
	}
	lockedUntil := lockoutExpiry()
	proveUnchanged := func(target *httptest.Server) {
		t.Helper()
		request(target, "phone/verify", rejected, 409)
		request(target, "phone/send", signupAuthorityBody(locked), 429)
		request(target, "phone/verify", spent, 409)
		if !assertState(rejected, "exhausted", 3).Equal(blockedAt) ||
			!assertState(spent, "spent", 0).Equal(spentAt) || !lockoutExpiry().Equal(lockedUntil) {
			t.Fatal("fault changed a proof or lockout deadline")
		}
	}
	for _, action := range []string{"flush", "corrupt", "evict", "restart", "partition", "failover"} {
		apply(action)
		if action == "partition" && primary.Ping(f.ctx).Err() == nil {
			t.Fatal("the original cache remained reachable during partition")
		}
		if action == "failover" && promoted.Ping(f.ctx).Err() != nil {
			t.Fatal("promoted Redis was not reachable")
		}
		proveUnchanged(firstHTTP)
		proveUnchanged(secondHTTP)
		t.Logf("observed %s with preserved SQL proof and budget state", action)
	}
	apply("database-down")
	request(firstHTTP, "phone/verify", spent, 503)
	request(secondHTTP, "phone/send", signupAuthorityBody(locked), 503)
	apply("database-up")
	proveUnchanged(firstHTTP)
	proveUnchanged(secondHTTP)
	spentHandle, _ := spent["verification_id"].(string)
	if _, err := admission.Get(f.ctx, "signup-sms", spentHandle); !errors.Is(err, contactadmission.ErrInactive) {
		t.Fatal("post-recovery store made a spent proof active", err)
	}

	// Keep the real destination minute budget. Both replicas race after it
	// clears, while the old proof still has time left on its original deadline.
	phone := signupRandomPhone(t)
	resending := f.start(t, uuid.NewString()+"@example.com", phone)
	request(secondHTTP, "email/verify", map[string]string{"attempt_id": resending.AttemptID.String(), "token": f.mail.token}, 204)
	oldProof := signupAuthorityBody(resending)
	oldProof["verification_id"] = request(firstHTTP, "phone/send", signupAuthorityBody(resending), 200)["verification_id"]
	oldProof["code"] = f.sender.code(phone)
	originalDeadline := assertState(oldProof, "active", 0)
	original, err := store.Get(f.ctx, resending.AttemptID, resending.Capability, resending.JKT)
	if err != nil || !original.Record.SmsVerificationRef.Valid {
		t.Fatal("missing original committed generation", err)
	}
	calls := f.sender.calls
	time.Sleep(time.Minute)
	newProof := signupAuthorityBody(resending)
	newProof["verification_id"] = race("phone/send", signupAuthorityBody(resending), []int{200, 429})["verification_id"]
	newProof["code"] = f.sender.code(phone)
	current, err := store.Get(f.ctx, resending.AttemptID, resending.Capability, resending.JKT)
	if err != nil || !current.Record.SmsVerificationRef.Valid ||
		current.Record.SmsVerificationRef == original.Record.SmsVerificationRef ||
		current.Record.ChallengeRevision != original.Record.ChallengeRevision+1 ||
		!current.Record.ExpiresAt.Time.Equal(original.Record.ExpiresAt.Time) ||
		current.Record.PhoneVerifiedAt.Valid || f.sender.calls != calls+1 {
		t.Fatal("concurrent resend did not commit exactly one generation and delivery", err)
	}
	if !time.Now().Before(originalDeadline) {
		t.Fatal("superseded proof expired before its generation fence was tested")
	}
	request(firstHTTP, "phone/verify", oldProof, 401)
	request(secondHTTP, "phone/verify", oldProof, 401)
	if !assertState(oldProof, "active", 0).Equal(originalDeadline) {
		t.Fatal("superseded proof attempt changed the original deadline")
	}
	race("phone/verify", newProof, []int{204, 409})
	assertState(newProof, "spent", 0)
	t.Log("observed one committed resend and one spend across both HTTP replicas")
}
