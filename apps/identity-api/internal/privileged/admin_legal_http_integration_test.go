//go:build integration

package privileged_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/adminaction"
	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/blindindex"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/fixturefault"
	"github.com/hatefsystems/identity/apps/identity-api/internal/legalhold"
	"github.com/hatefsystems/identity/apps/identity-api/internal/legalreport"
	"github.com/hatefsystems/identity/apps/identity-api/internal/legalworkflow"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privileged"
	"github.com/hatefsystems/identity/apps/identity-api/internal/server"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

type toggleAdminLimiter struct {
	fail atomic.Bool
}

type observedWorkflowCipher struct {
	legalworkflow.Encryptor
	opens atomic.Int32
}

func (c *observedWorkflowCipher) Decrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	c.opens.Add(1)
	return c.Encryptor.Decrypt(ctx, ciphertext)
}

func (l *toggleAdminLimiter) Allow(context.Context, string, int, time.Duration) (bool, error) {
	if l.fail.Load() {
		return false, errors.New("redis unavailable")
	}
	return true, nil
}

type operatorHTTPClient struct {
	t      *testing.T
	origin string
	h      http.Handler
	op     *privileged.CloseoutOperator
	key    *ecdsa.PrivateKey
	cookie *http.Cookie
	sid    string
	remote string
}

func loginOperatorHTTP(t *testing.T, origin string, h http.Handler, op *privileged.CloseoutOperator, remote string) *operatorHTTPClient {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &operatorHTTPClient{t: t, origin: origin, h: h, op: op, key: key, remote: remote}

	var opt struct {
		Attempt   uuid.UUID `json:"attempt"`
		Assertion struct {
			Challenge protocol.URLEncodedBase64 `json:"challenge"`
		} `json:"assertion"`
	}
	r := c.postPrivileged("/login/options", map[string]any{"account": op.Account, "device": op.PrimaryDevice})
	if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &opt) != nil {
		t.Fatalf("login options for %s: %d %s", op.Email, r.Code, r.Body.String())
	}
	r = c.postPrivileged("/login/verify", map[string]any{
		"account": op.Account, "operation": opt.Attempt,
		"response": json.RawMessage(op.SignPrimary(opt.Assertion.Challenge)),
	})
	if r.Code != http.StatusNoContent {
		t.Fatalf("privileged login verify: %d %s", r.Code, r.Body.String())
	}
	c.sid = r.Header().Get("X-Portal-Session")
	if c.sid == "" || r.Header().Get("X-Portal-Subject") != op.Account.String() {
		t.Fatal("privileged login missing its session binding")
	}
	for _, ck := range r.Result().Cookies() {
		if ck.Name == session.DefaultCookieName {
			c.cookie = ck
		}
	}
	if c.cookie == nil {
		t.Fatal("privileged login did not set session cookie")
	}
	return c
}

func (c *operatorHTTPClient) do(ctx context.Context, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	c.t.Helper()
	return c.doWithRetryHandler(ctx, method, path, body, headers, c.h)
}

func (c *operatorHTTPClient) doWithRetryHandler(ctx context.Context, method, path string, body any, headers map[string]string, retry http.Handler) *httptest.ResponseRecorder {
	c.t.Helper()
	var wire []byte
	if body != nil {
		if raw, ok := body.([]byte); ok {
			wire = raw
		} else {
			var err error
			wire, err = json.Marshal(body)
			if err != nil {
				c.t.Fatal(err)
			}
		}
	}
	send := func(handler http.Handler, nonce string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, c.origin+path, bytes.NewReader(wire)).WithContext(ctx)
		req.RemoteAddr = c.remote
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if method != http.MethodGet && method != http.MethodHead {
			req.Header.Set("Origin", c.origin)
		}
		req.Header.Set(dpop.HeaderProof, signBrowserProof(c.t, c.key, method, c.origin+path, nonce))
		if c.sid != "" {
			req.Header.Set("X-Portal-Session", c.sid)
		}
		if c.cookie != nil {
			req.AddCookie(c.cookie)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	first := send(c.h, "")
	nonce := first.Header().Get(dpop.HeaderNonce)
	if first.Code == http.StatusUnauthorized && nonce != "" {
		return send(retry, nonce)
	}
	return first
}

func (c *operatorHTTPClient) postPrivileged(route string, body any) *httptest.ResponseRecorder {
	return c.do(c.t.Context(), http.MethodPost, "/api/v1/auth/privileged"+route, body, nil)
}

func (c *operatorHTTPClient) mintActionProof(purpose string, target uuid.UUID) uuid.UUID {
	c.t.Helper()
	var opt struct {
		Attempt   uuid.UUID `json:"attempt"`
		Assertion struct {
			Challenge protocol.URLEncodedBase64 `json:"challenge"`
		} `json:"assertion"`
	}
	r := c.postPrivileged("/action-proof/options", map[string]any{
		"account": c.op.Account, "purpose": purpose, "target": target,
	})
	if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &opt) != nil {
		c.t.Fatalf("action-proof options %s/%s: %d %s", purpose, target, r.Code, r.Body.String())
	}
	r = c.postPrivileged("/action-proof/verify", map[string]any{
		"account": c.op.Account, "operation": opt.Attempt, "purpose": purpose, "target": target,
		"response": json.RawMessage(c.op.SignPrimary(opt.Assertion.Challenge)),
	})
	if r.Code != http.StatusNoContent {
		c.t.Fatalf("action-proof verify %s/%s: %d %s", purpose, target, r.Code, r.Body.String())
	}
	return opt.Attempt
}

func TestProtectedAdminAndLegalOperationsHTTPMatrix(t *testing.T) {
	env := privileged.NewCloseoutEnv(t)
	ctx := t.Context()

	// Enroll four real hardware privileged operators + two targets (ordinary &
	// post-role-removal unresolved-loss governed account).
	supportOp := env.EnrollOperator(t, "support", "closeout-support@fixture.invalid")
	modOp := env.EnrollOperator(t, "moderator", "closeout-mod@fixture.invalid")
	dpo1Op := env.EnrollOperator(t, "dpo", "closeout-dpo1@fixture.invalid")
	dpo2Op := env.EnrollOperator(t, "dpo", "closeout-dpo2@fixture.invalid")

	ordinaryTarget := uuid.New()
	ordinaryEmail := "ordinary-subject@fixture.invalid"
	if _, err := env.Owner.Exec(ctx, `INSERT INTO public.users(id,email,status) VALUES ($1,$2,'active')`, ordinaryTarget, ordinaryEmail); err != nil {
		t.Fatal(err)
	}
	postRemovalTarget := env.EnrollOperator(t, "support", "post-removal-mod-target@fixture.invalid")
	if _, err := env.Owner.Exec(ctx, `DELETE FROM public.user_roles WHERE user_id=$1`, postRemovalTarget.Account); err != nil {
		t.Fatal(err)
	}

	cookieCodec, err := session.NewCookieCodec(session.CookieConfig{Name: session.DefaultCookieName, Secure: true, TTL: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	admission, err := session.NewSQLAdmission(env.Hardware.Primary, "browser:"+env.Hardware.Origin, bytes.Repeat([]byte{41}, 32))
	if err != nil {
		t.Fatal(err)
	}
	validator, err := dpop.NewAtomicValidator(observedProofStore{SQLAdmission: admission})
	if err != nil {
		t.Fatal(err)
	}
	actions, err := adminaction.New(env.Admin, env.Cipher, env.AuditLane, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	indexer, err := blindindex.New(bytes.Repeat([]byte{55}, 32), 1)
	if err != nil {
		t.Fatal(err)
	}
	adminQueries := db.New(env.Admin)
	holds, err := legalhold.New(adminQueries, env.Cipher,
		legalhold.WithReleasedMetadataRetention(time.Hour),
		legalhold.WithMaxQueryWindow(30*24*time.Hour),
		legalhold.WithLookup(indexer, true),
	)
	if err != nil {
		t.Fatal(err)
	}
	workflowCipher := &observedWorkflowCipher{Encryptor: env.Cipher}
	workflow, err := legalworkflow.New(workflowCipher, legalworkflow.Config{Enabled: true, PolicyID: env.PolicyID, Environment: "test"})
	if err != nil {
		t.Fatal(err)
	}
	reports, err := legalreport.New(legalreport.Config{Enabled: true, PolicyID: env.PolicyID, Environment: "test"})
	if err != nil {
		t.Fatal(err)
	}

	limiter := &toggleAdminLimiter{}
	cfg := config.Config{
		Environment: "test", PortalOrigin: env.Hardware.Origin,
		Admin: config.AdminConfig{
			Enabled: true, WorkflowEnabled: true,
			GovernancePolicyID: env.PolicyID.String(), WorkflowPolicyID: env.PolicyID.String(),
			AllowedOrigins: []string{env.Hardware.Origin}, RequestTimeout: 5 * time.Second,
			PerActorPerMinute: 600, PerSubnetPerMinute: 600,
			PageSizeDefault: 20, PageSizeMax: 100,
			AuditMaxWindow: 30 * 24 * time.Hour, ChainVerifyMaxLimit: 1000,
		},
	}
	deps := server.Deps{
		AdminActions: actions, AdminStore: adminQueries, RBAC: adminQueries,
		LegalHold: holds, LegalWorkflow: workflow, LegalReports: reports,
		LedgerProofDB: env.Admin, AdminLimiter: limiter,
		DPoPValidator: validator, SecurityIntentSubject: env.AuditLane,
		SQLSessions: &server.SQLSessions{
			Login:           &login.SQLLogin{Admission: admission, Authority: env.Hardware.Authority},
			Cookie:          cookieCodec,
			Cipher:          env.Cipher,
			Ready:           env.Hardware.Primary.Pool.Ping,
			PrivilegedLogin: &env.Hardware,
		},
	}
	srv := server.New(cfg, nil, deps)
	handler := srv.Handler()

	t.Run("privileged WebAuthn subnet limit", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		request := func(path, remote string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, env.Hardware.Origin+"/api/v1/auth/privileged"+path, strings.NewReader(`{}`)).WithContext(ctx)
			req.RemoteAddr = remote
			req.Header.Set("Origin", env.Hardware.Origin)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(dpop.HeaderProof, signBrowserProof(t, key, req.Method, req.URL.String(), ""))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec
		}
		for range 30 {
			if rec := request("/action-proof/options", "198.18.10.20:4321"); rec.Code != http.StatusUnauthorized || rec.Header().Get(dpop.HeaderNonce) == "" {
				t.Fatalf("subnet budget rejected a request before 30 charges: %d", rec.Code)
			}
		}
		if rec := request("/reauthentication/options", "198.18.10.21:4321"); rec.Code != http.StatusTooManyRequests ||
			rec.Header().Get("Retry-After") != "60" || rec.Header().Get(dpop.HeaderNonce) != "" {
			t.Fatalf("shared SQL WebAuthn subnet budget did not deny before allocating a nonce: %d", rec.Code)
		}
		if rec := request("/reauthentication/options", "198.18.11.20:4321"); rec.Code != http.StatusUnauthorized || rec.Header().Get(dpop.HeaderNonce) == "" {
			t.Fatalf("independent subnet did not have its own budget: %d", rec.Code)
		}
	})

	support := loginOperatorHTTP(t, env.Hardware.Origin, handler, supportOp, "192.0.2.20:4321")
	mod := loginOperatorHTTP(t, env.Hardware.Origin, handler, modOp, "198.51.100.20:4321")
	dpo1 := loginOperatorHTTP(t, env.Hardware.Origin, handler, dpo1Op, "203.0.113.20:4321")
	dpo2 := loginOperatorHTTP(t, env.Hardware.Origin, handler, dpo2Op, "198.18.1.20:4321")

	// 0. Duplicate JSON key rejected at outer privileged HTTP boundary.
	dup := mod.do(ctx, http.MethodPost, "/api/v1/auth/privileged/action-proof/options",
		[]byte(`{"account":"`+modOp.Account.String()+`","account":"`+modOp.Account.String()+`","purpose":"admin.users.status.write","target":"`+ordinaryTarget.String()+`"}`), nil)
	if dup.Code != http.StatusBadRequest {
		t.Fatalf("duplicate outer JSON keys not rejected: %d", dup.Code)
	}

	// 1. Capabilities endpoint: fresh parent succeeds, unexpected action-proof header denied.
	if r := support.do(ctx, http.MethodGet, "/api/v1/admin/capabilities", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("support capabilities failed: %d %s", r.Code, r.Body.String())
	} else if !strings.Contains(r.Body.String(), `"users_read":true`) || !strings.Contains(r.Body.String(), `"users_pii":false`) {
		t.Fatalf("unexpected support capabilities: %s", r.Body.String())
	}
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/capabilities", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("dpo capabilities failed: %d %s", r.Code, r.Body.String())
	} else if !strings.Contains(r.Body.String(), `"legal_holds_apply":true`) || !strings.Contains(r.Body.String(), `"legal_inquiry_lookup":true`) {
		t.Fatalf("unexpected dpo capabilities: %s", r.Body.String())
	}
	if r := support.do(ctx, http.MethodGet, "/api/v1/admin/capabilities", nil, map[string]string{"X-Privileged-Action-Proof": uuid.NewString()}); r.Code != http.StatusForbidden {
		t.Fatalf("unexpected proof header on capabilities not rejected: %d", r.Code)
	}

	// 2. Users list: support (non-PII) succeeds with fresh parent & redacted emails;
	//    moderator (PII) denied without admin.users.list.pii proof, succeeds with exact proof, replay denied.
	if r := support.do(ctx, http.MethodGet, "/api/v1/admin/users?limit=5", nil, nil); r.Code != http.StatusOK || strings.Contains(r.Body.String(), ordinaryEmail) {
		t.Fatalf("support list users leaked PII or failed: %d %s", r.Code, r.Body.String())
	}
	if r := mod.do(ctx, http.MethodGet, "/api/v1/admin/users?limit=5", nil, nil); r.Code != http.StatusForbidden {
		t.Fatalf("moderator PII list without action proof not denied: %d", r.Code)
	}
	listProof := mod.mintActionProof(privileged.ActionUserListPII, modOp.Account)
	if r := mod.do(ctx, http.MethodGet, "/api/v1/admin/users?limit=20", nil, map[string]string{"X-Privileged-Action-Proof": listProof.String()}); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), ordinaryEmail) {
		t.Fatalf("moderator PII list with proof failed: %d %s", r.Code, r.Body.String())
	}
	if r := mod.do(ctx, http.MethodGet, "/api/v1/admin/users?limit=20", nil, map[string]string{"X-Privileged-Action-Proof": listProof.String()}); r.Code != http.StatusForbidden {
		t.Fatalf("replayed list PII proof not denied: %d", r.Code)
	}

	// 3. Exact email lookup: wrong-email proof denied, exact email proof succeeds, replay denied.
	wrongLookupProof := mod.mintActionProof(privileged.ActionUserLookupPII, privileged.LookupTarget(privileged.ActionUserLookupPII, "other@fixture.invalid"))
	if r := mod.do(ctx, http.MethodPost, "/api/v1/admin/users/lookup", map[string]string{"email": ordinaryEmail}, map[string]string{"X-Privileged-Action-Proof": wrongLookupProof.String()}); r.Code != http.StatusForbidden {
		t.Fatalf("wrong-email lookup proof not denied: %d", r.Code)
	}
	exactLookupProof := mod.mintActionProof(privileged.ActionUserLookupPII, privileged.LookupTarget(privileged.ActionUserLookupPII, ordinaryEmail))
	if r := mod.do(ctx, http.MethodPost, "/api/v1/admin/users/lookup", map[string]string{"email": ordinaryEmail}, map[string]string{"X-Privileged-Action-Proof": exactLookupProof.String()}); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), ordinaryTarget.String()) {
		t.Fatalf("exact email lookup failed: %d %s", r.Code, r.Body.String())
	}
	if r := mod.do(ctx, http.MethodPost, "/api/v1/admin/users/lookup", map[string]string{"email": ordinaryEmail}, map[string]string{"X-Privileged-Action-Proof": exactLookupProof.String()}); r.Code != http.StatusForbidden {
		t.Fatalf("replayed email lookup proof not denied: %d", r.Code)
	}

	// 4. Status moderation: post-role-removal unresolved-loss privileged_governed target DENIED.
	govProof := mod.mintActionProof(privileged.ActionUserStatusWrite, postRemovalTarget.Account)
	if r := mod.do(ctx, http.MethodPatch, "/api/v1/admin/users/"+postRemovalTarget.Account.String()+"/status",
		map[string]any{"status": "suspended", "reason": "Fixture status review", "expected_revision": "1"},
		map[string]string{"X-Privileged-Action-Proof": govProof.String()}); r.Code != http.StatusForbidden {
		t.Fatalf("moderating post-role-removal privileged_governed target was not denied: %d %s", r.Code, r.Body.String())
	}

	// 5. Audit logs & chain verification (DPO fresh parent OK; moderator forbidden; unexpected proof denied).
	now := time.Now().UTC()
	auditQuery := "/api/v1/admin/audit-logs?start_time=" + now.Add(-time.Hour).Format(time.RFC3339) + "&end_time=" + now.Add(time.Hour).Format(time.RFC3339)
	if r := dpo1.do(ctx, http.MethodGet, auditQuery, nil, nil); r.Code != http.StatusOK {
		t.Fatalf("dpo audit-logs failed: %d %s", r.Code, r.Body.String())
	}
	if r := mod.do(ctx, http.MethodGet, auditQuery, nil, nil); r.Code != http.StatusForbidden {
		t.Fatalf("moderator audit-logs not denied: %d", r.Code)
	}
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/audit-logs/verify", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("dpo audit-logs/verify failed: %d %s", r.Code, r.Body.String())
	}
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/ledger/verify", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("dpo ledger/verify failed: %d %s", r.Code, r.Body.String())
	}

	// 6. Legal holds, preservation, hold reviews, release, and legal inquiry lookup
	//    + cross-operation proof isolation!
	preserveProof := dpo1.mintActionProof(privileged.ActionLegalPreservationCreate, ordinaryTarget)
	holdKey := uuid.New()
	holdBody := map[string]any{
		"account_ref": ordinaryTarget.String(), "reason": "Closeout legal preservation test",
		"requesting_authority": "Court-2026-01", "legal_basis": "Warrant-2026-01",
		"review_at": now.Add(7 * 24 * time.Hour).Format(time.RFC3339),
	}
	// Cross-operation confusion: preservation proof MUST be denied on /legal-holds!
	if r := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-holds", holdBody, map[string]string{
		"Idempotency-Key": holdKey.String(), "X-Privileged-Action-Proof": preserveProof.String(),
	}); r.Code != http.StatusForbidden {
		t.Fatalf("cross-operation preservation proof accepted on /legal-holds: %d %s", r.Code, r.Body.String())
	}
	applyProof := dpo1.mintActionProof(privileged.ActionLegalHoldsApply, ordinaryTarget)
	applyRec := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-holds", holdBody, map[string]string{
		"Idempotency-Key": holdKey.String(), "X-Privileged-Action-Proof": applyProof.String(),
	})
	if applyRec.Code != http.StatusCreated {
		t.Fatalf("apply legal hold failed: %d %s", applyRec.Code, applyRec.Body.String())
	}
	var holdResp struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.Unmarshal(applyRec.Body.Bytes(), &holdResp); err != nil || holdResp.ID == uuid.Nil {
		t.Fatalf("invalid legal hold response: %v %s", err, applyRec.Body.String())
	}
	// Extra disclosure ceremonies use another workstation subnet so they do not
	// exhaust the original webauthn subnet budget.
	disclosureRemote := dpo1.remote
	dpo1.remote = "198.18.8.20:4321"
	// Sealed hold details require legal.holds.read bound to that account.
	// An operator-targeted or omitted account filter must not widen the page.
	actorHoldProof := dpo1.mintActionProof(privileged.ActionLegalHoldsRead, dpo1.op.Account)
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-holds", nil, map[string]string{
		"X-Privileged-Action-Proof": actorHoldProof.String(),
	}); r.Code != http.StatusForbidden || strings.Contains(r.Body.String(), "Closeout legal preservation test") || strings.Contains(r.Body.String(), holdResp.ID.String()) {
		t.Fatalf("unfiltered legal holds disclosed sealed details: %d %s", r.Code, r.Body.String())
	}
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-holds?account_ref="+dpo1.op.Account.String(), nil, map[string]string{
		"X-Privileged-Action-Proof": actorHoldProof.String(),
	}); r.Code != http.StatusOK || strings.Contains(r.Body.String(), holdResp.ID.String()) || strings.Contains(r.Body.String(), "Closeout legal preservation test") {
		t.Fatalf("operator-targeted proof disclosed another account after unfiltered denial: %d %s", r.Code, r.Body.String())
	}
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-holds?account_ref="+ordinaryTarget.String(), nil, nil); r.Code != http.StatusForbidden {
		t.Fatalf("list legal holds without proof not denied: %d", r.Code)
	}
	readHoldProof := dpo1.mintActionProof(privileged.ActionLegalHoldsRead, ordinaryTarget)
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-holds/"+holdResp.ID.String()+"/reviews", nil, map[string]string{
		"X-Privileged-Action-Proof": readHoldProof.String(),
	}); r.Code != http.StatusForbidden {
		t.Fatalf("account list proof read hold review history: %d %s", r.Code, r.Body.String())
	}
	otherAccount := uuid.New()
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-holds?account_ref="+otherAccount.String(), nil, map[string]string{
		"X-Privileged-Action-Proof": readHoldProof.String(),
	}); r.Code != http.StatusForbidden || strings.Contains(r.Body.String(), holdResp.ID.String()) {
		t.Fatalf("cross-account legal hold proof accepted: %d %s", r.Code, r.Body.String())
	}
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-holds?account_ref="+ordinaryTarget.String(), nil, map[string]string{
		"X-Privileged-Action-Proof": readHoldProof.String(),
	}); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "Closeout legal preservation test") {
		t.Fatalf("list legal holds failed: %d %s", r.Code, r.Body.String())
	}

	// Review hold & prove cross-operation isolation (review proof CANNOT release hold!).
	reviewHoldProof := dpo1.mintActionProof(privileged.ActionLegalHoldsReview, holdResp.ID)
	if r := dpo1.do(ctx, http.MethodDelete, "/api/v1/admin/legal-holds/"+holdResp.ID.String(), nil, map[string]string{
		"X-Privileged-Action-Proof": reviewHoldProof.String(),
	}); r.Code != http.StatusForbidden {
		t.Fatalf("cross-operation hold review proof accepted on DELETE /legal-holds/{id}: %d", r.Code)
	}
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-holds/"+holdResp.ID.String()+"/reviews", nil, map[string]string{
		"X-Privileged-Action-Proof": reviewHoldProof.String(),
	}); r.Code != http.StatusForbidden || strings.Contains(r.Body.String(), "Active matter") {
		t.Fatalf("hold review mutation proof read history: %d %s", r.Code, r.Body.String())
	}
	nextRev := now.Add(14 * 24 * time.Hour).Format(time.RFC3339)
	if r := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-holds/"+holdResp.ID.String()+"/reviews", map[string]any{
		"expected_version": 0, "decision": "continue", "rationale": "Active matter", "next_review_at": nextRev,
	}, map[string]string{
		"Idempotency-Key": uuid.NewString(), "X-Privileged-Action-Proof": reviewHoldProof.String(),
	}); r.Code != http.StatusOK {
		t.Fatalf("review legal hold failed: %d %s", r.Code, r.Body.String())
	}
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-holds/"+holdResp.ID.String()+"/reviews", nil, nil); r.Code != http.StatusForbidden || strings.Contains(r.Body.String(), "Active matter") {
		t.Fatalf("hold review history without proof disclosed rationale: %d %s", r.Code, r.Body.String())
	}
	historyPath := "/api/v1/admin/legal-holds/" + holdResp.ID.String() + "/reviews"
	wrongHistoryProof := dpo1.mintActionProof(privileged.ActionLegalHoldsReviewsRead, uuid.New())
	opensBefore := workflowCipher.opens.Load()
	if r := dpo1.do(ctx, http.MethodGet, historyPath, nil, map[string]string{
		"X-Privileged-Action-Proof": wrongHistoryProof.String(),
	}); r.Code != http.StatusForbidden || strings.Contains(r.Body.String(), "Active matter") || workflowCipher.opens.Load() != opensBefore {
		t.Fatalf("cross-hold history proof reached sealed history or returned an unexpected result: %d", r.Code)
	}
	reviewHistoryProof := dpo1.mintActionProof(privileged.ActionLegalHoldsReviewsRead, holdResp.ID)
	historyHeaders := map[string]string{
		"X-Privileged-Action-Proof": reviewHistoryProof.String(),
	}
	assertHistoryDecision := func(expectedConsumed bool, expectedAudits int) {
		t.Helper()
		var proofs, consumed, audits, privateAudits int
		if err := env.Owner.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM privileged_auth.reauthentication WHERE attempt IN ($1,$2) AND verified IS NOT NULL),
			(SELECT count(*) FROM privileged_auth.reauthentication WHERE attempt=$1 AND consumed IS NOT NULL),
			(SELECT count(*) FROM public.event_outbox WHERE admin_action AND payload::json->>'event_type'='legal.review.hold_read'
			   AND payload::json->>'action_status'='success' AND payload::json->>'actor_id'=$3),
			(SELECT count(*) FROM public.event_outbox WHERE admin_action AND payload::json->>'event_type'='legal.review.hold_read'
			   AND (payload LIKE '%Active matter%' OR payload LIKE '%response_digest%' OR payload LIKE '%' || $1::uuid::text || '%' OR payload LIKE '%' || $2::uuid::text || '%'))`,
			reviewHistoryProof, wrongHistoryProof, dpo1Op.Account.String()).Scan(&proofs, &consumed, &audits, &privateAudits); err != nil ||
			proofs != 2 || (consumed == 1) != expectedConsumed || audits != expectedAudits || privateAudits != 0 {
			t.Fatalf("history decision state: proofs=%d consumed=%d audits=%d private=%d err=%v", proofs, consumed, audits, privateAudits, err)
		}
		var wrongConsumed bool
		if err := env.Owner.QueryRow(ctx, `SELECT consumed IS NOT NULL FROM privileged_auth.reauthentication WHERE attempt=$1`, wrongHistoryProof).
			Scan(&wrongConsumed); err != nil || wrongConsumed {
			t.Fatalf("cross-hold denial changed the unrelated proof: %v", err)
		}
	}
	assertHistoryDecision(false, 0)
	historyFaultPool, historyFaultFired, err := fixturefault.CommitPool(ctx, env.Admin, false)
	if err != nil {
		t.Fatal(err)
	}
	defer historyFaultPool.Close()
	historyFaultDeps := deps
	historyFaultDeps.AdminActions, err = adminaction.New(historyFaultPool, env.Cipher, env.AuditLane, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	historyFault := server.New(cfg, nil, historyFaultDeps).Handler()
	if r := dpo1.doWithRetryHandler(ctx, http.MethodGet, historyPath, nil, historyHeaders, historyFault); r.Code != http.StatusServiceUnavailable ||
		!strings.Contains(r.Body.String(), "audit_unavailable") || strings.Contains(r.Body.String(), "Active matter") || !historyFaultFired() {
		t.Fatalf("hold review history released after an undelivered commit: %d", r.Code)
	}
	assertHistoryDecision(false, 0)

	history := dpo1.do(ctx, http.MethodGet, historyPath, nil, historyHeaders)
	if history.Code != http.StatusOK || !strings.Contains(history.Body.String(), "Active matter") {
		t.Fatalf("get hold reviews failed: %d %s", history.Code, history.Body.String())
	}
	opensBefore = workflowCipher.opens.Load()
	if r := dpo1.do(ctx, http.MethodGet, historyPath, nil, historyHeaders); r.Code != http.StatusForbidden ||
		strings.Contains(r.Body.String(), "Active matter") || workflowCipher.opens.Load() != opensBefore {
		t.Fatalf("hold review history proof replay disclosed rationale: %d %s", r.Code, r.Body.String())
	}
	assertHistoryDecision(true, 1)
	dpo1.remote = disclosureRemote

	// Preservation request using the previously minted preservation proof!
	if r := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/preservation-requests", map[string]any{
		"account_ref": ordinaryTarget.String(), "requesting_authority": "Court-2026-02", "reason": "Preserve evidence",
		"expires_at": now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
	}, map[string]string{
		"Idempotency-Key": uuid.NewString(), "X-Privileged-Action-Proof": preserveProof.String(),
	}); r.Code != http.StatusCreated {
		t.Fatalf("preservation request failed: %d %s", r.Code, r.Body.String())
	}

	// Legal inquiry lookup (email-bound action proof; wrong email rejected).
	wrongInqProof := dpo1.mintActionProof(privileged.ActionLegalInquiryLookup, privileged.LookupTarget(privileged.ActionLegalInquiryLookup, "wrong@fixture.invalid"))
	inqBody := map[string]any{
		"identifier_type": "email", "identifier": ordinaryEmail,
		"requesting_authority": "Court-2026-03", "case_reference": "CASE-2026-03", "purpose": "Lawful inquiry",
		"start_time": now.Add(-time.Hour).Format(time.RFC3339), "end_time": now.Add(time.Hour).Format(time.RFC3339),
		"limit": 10, "fields": []string{"client_ip"},
	}
	if r := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-inquiry/lookup", inqBody, map[string]string{
		"X-Privileged-Action-Proof": wrongInqProof.String(),
	}); r.Code != http.StatusForbidden {
		t.Fatalf("wrong-email legal inquiry proof not denied: %d", r.Code)
	}
	exactInqProof := dpo1.mintActionProof(privileged.ActionLegalInquiryLookup, privileged.LookupTarget(privileged.ActionLegalInquiryLookup, ordinaryEmail))
	if r := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-inquiry/lookup", inqBody, map[string]string{
		"X-Privileged-Action-Proof": exactInqProof.String(),
	}); r.Code != http.StatusOK {
		t.Fatalf("legal inquiry lookup failed: %d %s", r.Code, r.Body.String())
	}

	// Release legal hold with exact legal.holds.release proof.
	dpo1.remote = "198.18.4.20:4321"
	releaseProof := dpo1.mintActionProof(privileged.ActionLegalHoldsRelease, holdResp.ID)
	if r := dpo1.do(ctx, http.MethodDelete, "/api/v1/admin/legal-holds/"+holdResp.ID.String(), nil, map[string]string{
		"X-Privileged-Action-Proof": releaseProof.String(),
	}); r.Code != http.StatusNoContent {
		t.Fatalf("release legal hold failed: %d %s", r.Code, r.Body.String())
	}

	// 7. Move the fixture operator to a separate workstation subnet for the legal case workflow.
	dpo1.remote = "198.18.2.20:4321"
	caseKey := uuid.New()
	createCaseProof := dpo1.mintActionProof(privileged.ActionLegalCasesCreate, caseKey)
	caseContent := map[string]any{
		"request_type": "disclosure", "authority_reference": "AUTH-2026-10", "request_reference": "REQ-2026-10",
		"legal_basis": "Statutory order", "minimum_necessary_scope": "Account status",
		"notification_disposition": "restricted", "notification_restriction": "pending review", "evidence_reference": "EV-1",
	}
	caseRec := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-cases", map[string]any{
		"expected_version": 0, "received_at": now.Add(-time.Hour).Format(time.RFC3339),
		"next_review_at": nextRev, "content": caseContent, "subject_ids": []string{ordinaryTarget.String()},
	}, map[string]string{"Idempotency-Key": caseKey.String(), "X-Privileged-Action-Proof": createCaseProof.String()})
	if caseRec.Code != http.StatusCreated {
		t.Fatalf("create legal case failed: %d %s", caseRec.Code, caseRec.Body.String())
	}
	var caseMut legalworkflow.MutationResult
	if err := json.Unmarshal(caseRec.Body.Bytes(), &caseMut); err != nil || caseMut.ID == uuid.Nil {
		t.Fatalf("decode case mutation: %v %s", err, caseRec.Body.String())
	}
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-cases?limit=10", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("list legal cases failed: %d %s", r.Code, r.Body.String())
	}
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-cases/"+caseMut.ID.String(), nil, nil); r.Code != http.StatusForbidden {
		t.Fatalf("get legal case without proof not denied: %d", r.Code)
	}
	getCaseProof := dpo1.mintActionProof(privileged.ActionLegalCasesRead, caseMut.ID)
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-cases/"+caseMut.ID.String(), nil, map[string]string{
		"X-Privileged-Action-Proof": getCaseProof.String(),
	}); r.Code != http.StatusOK {
		t.Fatalf("get legal case failed: %d %s", r.Code, r.Body.String())
	}
	// Revise case
	reviseProof := dpo1.mintActionProof(privileged.ActionLegalCasesRevise, caseMut.ID)
	caseContent["evidence_reference"] = "EV-2"
	r := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-cases/"+caseMut.ID.String()+"/revisions", map[string]any{
		"expected_version": caseMut.Version, "content": caseContent, "subject_ids": []string{ordinaryTarget.String()},
	}, map[string]string{"Idempotency-Key": uuid.NewString(), "X-Privileged-Action-Proof": reviseProof.String()})
	if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &caseMut) != nil {
		t.Fatalf("revise legal case failed: %d %s", r.Code, r.Body.String())
	}
	// Review case (and prove review proof cannot be used on /close!)
	reviewCaseProof := dpo1.mintActionProof(privileged.ActionLegalCasesReview, caseMut.ID)
	if bad := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-cases/"+caseMut.ID.String()+"/close", map[string]any{
		"expected_version": caseMut.Version, "reason": "withdrawn", "rationale": "Cross-op attempt",
	}, map[string]string{"Idempotency-Key": uuid.NewString(), "X-Privileged-Action-Proof": reviewCaseProof.String()}); bad.Code != http.StatusForbidden {
		t.Fatalf("cross-operation case review proof accepted on /close: %d", bad.Code)
	}
	r = dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-cases/"+caseMut.ID.String()+"/reviews", map[string]any{
		"expected_version": caseMut.Version, "content_revision": caseMut.ContentRevision,
		"decision": "accepted", "rationale": "Verified legal scope", "next_review_at": nextRev,
	}, map[string]string{"Idempotency-Key": uuid.NewString(), "X-Privileged-Action-Proof": reviewCaseProof.String()})
	if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &caseMut) != nil {
		t.Fatalf("review legal case failed: %d %s", r.Code, r.Body.String())
	}
	dpo1.remote = "198.18.5.20:4321"

	// Prepare response -> self-approval by dpo1 DENIED -> second-operator approval by dpo2 SUCCEEDS -> deliver!
	prepProof := dpo1.mintActionProof(privileged.ActionLegalCasesResponsePrep, caseMut.ID)
	r = dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-cases/"+caseMut.ID.String()+"/response", map[string]any{
		"expected_version": caseMut.Version, "content_revision": caseMut.ContentRevision,
		"outcome": legalworkflow.OutcomePartialDisclosure, "rationale": "Minimum scope approved for disclosure",
		"manifest": map[string]any{
			"recipient_reference": "AUTH-2026-10", "evidence_reference": "EV-2", "legal_basis": "Statutory order",
			"subject_ids": []string{ordinaryTarget.String()}, "fields": []string{"event_type"},
			"from": now.Add(-2 * time.Hour), "until": now.Add(-time.Hour),
			"artifacts": []legalworkflow.Artifact{{Reference: "fixture-artifact", Digest: strings.Repeat("a", 64)}},
		},
	}, map[string]string{"Idempotency-Key": uuid.NewString(), "X-Privileged-Action-Proof": prepProof.String()})
	if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &caseMut) != nil {
		t.Fatalf("prepare legal response failed: %d %s", r.Code, r.Body.String())
	}
	selfApproveProof := dpo1.mintActionProof(privileged.ActionLegalCasesResponseAppr, caseMut.ID)
	if bad := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-cases/"+caseMut.ID.String()+"/response/approve", map[string]any{
		"expected_version": caseMut.Version, "content_revision": caseMut.ContentRevision, "proposal_revision": caseMut.ProposalRevision,
	}, map[string]string{"Idempotency-Key": uuid.NewString(), "X-Privileged-Action-Proof": selfApproveProof.String()}); bad.Code != http.StatusForbidden {
		t.Fatalf("same-operator legal response self-approval not denied: %d", bad.Code)
	}
	peerApproveProof := dpo2.mintActionProof(privileged.ActionLegalCasesResponseAppr, caseMut.ID)
	r = dpo2.do(ctx, http.MethodPost, "/api/v1/admin/legal-cases/"+caseMut.ID.String()+"/response/approve", map[string]any{
		"expected_version": caseMut.Version, "content_revision": caseMut.ContentRevision, "proposal_revision": caseMut.ProposalRevision,
	}, map[string]string{"Idempotency-Key": uuid.NewString(), "X-Privileged-Action-Proof": peerApproveProof.String()})
	if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &caseMut) != nil {
		t.Fatalf("second-operator legal response approve failed: %d %s", r.Code, r.Body.String())
	}
	deliverProof := dpo1.mintActionProof(privileged.ActionLegalCasesResponseDeliv, caseMut.ID)
	r = dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-cases/"+caseMut.ID.String()+"/response/delivery", map[string]any{
		"expected_version": caseMut.Version, "content_revision": caseMut.ContentRevision, "proposal_revision": caseMut.ProposalRevision,
		"delivered_at": time.Now().UTC().Truncate(time.Microsecond), "receipt_reference": "RCPT-2026-10",
	}, map[string]string{"Idempotency-Key": uuid.NewString(), "X-Privileged-Action-Proof": deliverProof.String()})
	if r.Code != http.StatusOK {
		t.Fatalf("deliver legal response failed: %d %s", r.Code, r.Body.String())
	}
	// Create a second case to exercise explicit /close + /legal-reviews queue!
	case2Key := uuid.New()
	c2Proof := dpo1.mintActionProof(privileged.ActionLegalCasesCreate, case2Key)
	c2Rec := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-cases", map[string]any{
		"expected_version": 0, "received_at": now.Add(-time.Hour).Format(time.RFC3339),
		"next_review_at": nextRev, "content": caseContent, "subject_ids": []string{ordinaryTarget.String()},
	}, map[string]string{"Idempotency-Key": case2Key.String(), "X-Privileged-Action-Proof": c2Proof.String()})
	if c2Rec.Code != http.StatusCreated || json.Unmarshal(c2Rec.Body.Bytes(), &caseMut) != nil {
		t.Fatalf("create second legal case failed: %d %s", c2Rec.Code, c2Rec.Body.String())
	}
	closeProof := dpo1.mintActionProof(privileged.ActionLegalCasesClose, caseMut.ID)
	if r := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-cases/"+caseMut.ID.String()+"/close", map[string]any{
		"expected_version": caseMut.Version, "reason": "withdrawn", "rationale": "Authority withdrew request",
	}, map[string]string{"Idempotency-Key": uuid.NewString(), "X-Privileged-Action-Proof": closeProof.String()}); r.Code != http.StatusOK {
		t.Fatalf("close legal case failed: %d %s", r.Code, r.Body.String())
	}
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-reviews?limit=10", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("legal-reviews failed: %d %s", r.Code, r.Body.String())
	}

	dpo1.remote = "198.18.3.20:4321"

	// 8. Dual-operator Legal Transparency Report workflow (monthly, prepare, get, approve, download).
	reportYear := now.UTC().Year() - 1
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-transparency/monthly?start="+now.UTC().Format("2006-01")+"&months=1", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("monthly legal transparency failed: %d %s", r.Code, r.Body.String())
	}
	prepReportKey := uuid.New()
	prepReportProof := dpo1.mintActionProof(privileged.ActionLegalTranspPrepare, prepReportKey)
	repRec := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-transparency/reports", map[string]any{
		"year": reportYear, "expected_version": 0,
	}, map[string]string{"Idempotency-Key": prepReportKey.String(), "X-Privileged-Action-Proof": prepReportProof.String()})
	if repRec.Code != http.StatusCreated {
		t.Fatalf("prepare transparency report failed: %d %s", repRec.Code, repRec.Body.String())
	}
	var reportResp legalreport.Report
	if err := json.Unmarshal(repRec.Body.Bytes(), &reportResp); err != nil || reportResp.ID == uuid.Nil {
		t.Fatalf("decode transparency report: %v %s", err, repRec.Body.String())
	}
	reportGet := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-transparency/reports/"+reportResp.ID.String(), nil, nil)
	if reportGet.Code != http.StatusOK || strings.Contains(reportGet.Body.String(), "schema_version") || !strings.Contains(reportGet.Body.String(), `"payload":null`) || !strings.Contains(reportGet.Body.String(), reportResp.Digest) {
		t.Fatalf("transparency review disclosed artifact bytes: %d %s", reportGet.Code, reportGet.Body.String())
	}
	if r := dpo1.do(ctx, http.MethodGet, "/api/v1/admin/legal-transparency/reports/"+reportResp.ID.String(), nil, map[string]string{
		"X-Privileged-Action-Proof": dpo1.mintActionProof(privileged.ActionLegalTranspDownload, reportResp.ID).String(),
	}); r.Code != http.StatusForbidden || strings.Contains(r.Body.String(), "schema_version") {
		t.Fatalf("download proof on transparency review disclosed artifact bytes: %d %s", r.Code, r.Body.String())
	}
	approveRepProof := dpo2.mintActionProof(privileged.ActionLegalTranspApprove, reportResp.ID)
	appRec := dpo2.do(ctx, http.MethodPost, "/api/v1/admin/legal-transparency/reports/"+reportResp.ID.String()+"/approve", map[string]any{
		"expected_version": reportResp.Version, "data_version": reportResp.DataVersion,
		"policy_version": reportResp.PolicyVersion, "digest": reportResp.Digest,
	}, map[string]string{"Idempotency-Key": uuid.NewString(), "X-Privileged-Action-Proof": approveRepProof.String()})
	if appRec.Code != http.StatusOK || json.Unmarshal(appRec.Body.Bytes(), &reportResp) != nil {
		t.Fatalf("approve transparency report failed: %d %s", appRec.Code, appRec.Body.String())
	}
	dlProof := dpo1.mintActionProof(privileged.ActionLegalTranspDownload, reportResp.ID)
	if r := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-transparency/reports/"+reportResp.ID.String()+"/download", map[string]any{
		"expected_version": reportResp.Version,
	}, map[string]string{"Idempotency-Key": uuid.NewString(), "X-Privileged-Action-Proof": dlProof.String()}); r.Code != http.StatusOK {
		t.Fatalf("download transparency report failed: %d %s", r.Code, r.Body.String())
	}

	// 9. Role-permission policy revision revocation invalidates a pending legal action proof
	//    even if the permission is immediately re-granted!
	staleLegalProof := dpo1.mintActionProof(privileged.ActionLegalHoldsApply, ordinaryTarget)
	if _, err := env.Owner.Exec(ctx, `DELETE FROM public.role_permissions WHERE role_id='dpo' AND permission_id='legal.holds.write'`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.Owner.Exec(ctx, `INSERT INTO public.role_permissions(role_id, permission_id) VALUES ('dpo', 'legal.holds.write')`); err != nil {
		t.Fatal(err)
	}
	if r := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-holds", holdBody, map[string]string{
		"Idempotency-Key": uuid.NewString(), "X-Privileged-Action-Proof": staleLegalProof.String(),
	}); r.Code != http.StatusForbidden {
		t.Fatalf("policy-revoked legal action proof succeeded after re-grant: %d %s", r.Code, r.Body.String())
	}

	// 10. Concurrent HTTP action-proof race: 8 goroutines simultaneously submit the
	//     SAME action proof to PATCH /users/{id}/status -> EXACTLY ONE 204, SEVEN 403s!
	raceProof := mod.mintActionProof(privileged.ActionUserStatusWrite, ordinaryTarget)
	const racers = 8
	var startGate sync.WaitGroup
	startGate.Add(1)
	var wg sync.WaitGroup
	var okCount, deniedCount atomic.Int32
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			startGate.Wait()
			res := mod.do(ctx, http.MethodPatch, "/api/v1/admin/users/"+ordinaryTarget.String()+"/status",
				map[string]any{"status": "suspended", "reason": "Fixture status review", "expected_revision": "0"},
				map[string]string{"X-Privileged-Action-Proof": raceProof.String()})
			switch res.Code {
			case http.StatusNoContent:
				okCount.Add(1)
			case http.StatusForbidden:
				deniedCount.Add(1)
			default:
				t.Errorf("unexpected status in action-proof race: %d %s", res.Code, res.Body.String())
			}
		}()
	}
	startGate.Done()
	wg.Wait()
	if okCount.Load() != 1 || deniedCount.Load() != racers-1 {
		t.Fatalf("expected 1 success and %d denials in concurrent action-proof race, got %d/%d", racers-1, okCount.Load(), deniedCount.Load())
	}

	// 11. Redis limiter outage: privileged session bootstrap & reauthentication
	//     STILL SUCCEED on PostgreSQL, while rate-limited admin HTTP fails closed 503!
	limiter.fail.Store(true)
	if r := mod.postPrivileged("/session", map[string]any{"account": modOp.Account}); r.Code != http.StatusOK {
		t.Fatalf("privileged /session failed during Redis limiter outage: %d %s", r.Code, r.Body.String())
	}
	if r := mod.do(ctx, http.MethodGet, "/api/v1/admin/capabilities", nil, nil); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("admin HTTP did not fail closed 503 during Redis limiter outage: %d", r.Code)
	}
	limiter.fail.Store(false)

	// 12. Uncertain admin commit via fixturefault.CommitPool: dropped COMMIT
	//     acknowledgement on POST /api/v1/admin/legal-holds withholds 201 and
	//     returns 503 audit_unavailable without silent retry!
	faultAdminPool, faultFired, err := fixturefault.CommitPool(ctx, env.Admin, true)
	if err != nil {
		t.Fatal(err)
	}
	defer faultAdminPool.Close()
	faultActions, err := adminaction.New(faultAdminPool, env.Cipher, env.AuditLane, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	faultDeps := deps
	faultDeps.AdminActions = faultActions
	faultDeps.AdminStore = db.New(faultAdminPool)
	faultDeps.RBAC = db.New(faultAdminPool)
	faultHolds, err := legalhold.New(db.New(faultAdminPool), env.Cipher,
		legalhold.WithReleasedMetadataRetention(time.Hour),
		legalhold.WithMaxQueryWindow(30*24*time.Hour),
		legalhold.WithLookup(indexer, true),
	)
	if err != nil {
		t.Fatal(err)
	}
	faultDeps.LegalHold = faultHolds
	faultSrv := server.New(cfg, nil, faultDeps)
	faultProof := dpo1.mintActionProof(privileged.ActionLegalHoldsApply, ordinaryTarget)
	faultKey := uuid.New()
	faultRec := dpo1.doWithRetryHandler(ctx, http.MethodPost, "/api/v1/admin/legal-holds", holdBody, map[string]string{
		"Idempotency-Key": faultKey.String(), "X-Privileged-Action-Proof": faultProof.String(),
	}, faultSrv.Handler())
	if faultRec.Code != http.StatusServiceUnavailable || !strings.Contains(faultRec.Body.String(), "audit_unavailable") || !faultFired() {
		t.Fatalf("dropped admin commit reply did not fail closed with 503 audit_unavailable: code=%d body=%s fired=%v",
			faultRec.Code, faultRec.Body.String(), faultFired())
	}
	var committed int
	if err := env.Owner.QueryRow(ctx, `SELECT count(*) FROM public.legal_holds WHERE idempotency_key=$1`, faultKey).Scan(&committed); err != nil || committed != 1 {
		t.Fatalf("lost reply did not leave exactly one committed hold: count=%d err=%v", committed, err)
	}
	// Verify the action proof was consumed atomically with the committed hold
	// and cannot be replayed after the uncertain-outcome 503.
	if replay := dpo1.do(ctx, http.MethodPost, "/api/v1/admin/legal-holds", holdBody, map[string]string{
		"Idempotency-Key": uuid.NewString(), "X-Privileged-Action-Proof": faultProof.String(),
	}); replay.Code != http.StatusForbidden {
		t.Fatalf("action proof remained replayable after committed dropped-reply 503: %d", replay.Code)
	}
}
