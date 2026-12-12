//go:build integration

package privileged_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privileged"
	"github.com/hatefsystems/identity/apps/identity-api/internal/server"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func TestWitnessedEnrollmentAndInitialRoleAdmission(t *testing.T) {
	privileged.ExerciseDisposableLifecycle(t, checkPrivilegedHTTP)
}

func checkPrivilegedHTTP(t *testing.T, hardware privileged.HardwareLogin, cipher contactproof.Cipher, account, device uuid.UUID, auditLane string, signHardware func([]byte) []byte) {
	t.Helper()
	cookieCodec, err := session.NewCookieCodec(session.CookieConfig{Name: session.DefaultCookieName, Secure: true, TTL: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	admission, err := session.NewSQLAdmission(hardware.Primary, "browser:"+hardware.Origin, bytes.Repeat([]byte{31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	validator, err := dpop.NewAtomicValidator(admission)
	if err != nil {
		t.Fatal(err)
	}
	svc := server.New(config.Config{Environment: "test", PortalOrigin: hardware.Origin}, nil, server.Deps{
		DPoPValidator: validator, SecurityIntentSubject: auditLane,
		SQLSessions: &server.SQLSessions{
			Login:  &login.SQLLogin{Admission: admission, Authority: hardware.Authority},
			Cookie: cookieCodec, Cipher: cipher, Ready: hardware.Primary.Pool.Ping, PrivilegedLogin: &hardware,
		},
	})

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/auth/privileged"
	send := func(route string, input any, cookie *http.Cookie, sid string, nonce string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, hardware.Origin+path+route, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", hardware.Origin)
		req.Header.Set(dpop.HeaderProof, browserProof(t, key, hardware.Origin+path+route, nonce))
		if sid != "" {
			req.Header.Set("X-Portal-Session", sid)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		response := httptest.NewRecorder()
		svc.Handler().ServeHTTP(response, req)
		return response
	}
	call := func(route string, input any, cookie *http.Cookie, sid string) *httptest.ResponseRecorder {
		t.Helper()
		response := send(route, input, cookie, sid, "")
		nonce := response.Header().Get(dpop.HeaderNonce)
		if response.Code != http.StatusUnauthorized || nonce == "" {
			t.Fatalf("route %s did not issue its nonce: %d", route, response.Code)
		}
		return send(route, input, cookie, sid, nonce)
	}
	optionsResponse := call("/login/options", map[string]uuid.UUID{"account": account, "device": device}, nil, "")
	var options privileged.LoginOptions
	if optionsResponse.Code != http.StatusOK || json.Unmarshal(optionsResponse.Body.Bytes(), &options) != nil ||
		len(options.Assertion.Challenge) != 32 {
		t.Fatalf("HTTP hardware login did not return options: %d", optionsResponse.Code)
	}
	issued := call("/login/verify", struct {
		Account   uuid.UUID       `json:"account"`
		Operation uuid.UUID       `json:"operation"`
		Response  json.RawMessage `json:"response"`
	}{account, options.Attempt, signHardware(options.Assertion.Challenge)}, nil, "")
	sid := issued.Header().Get("X-Portal-Session")
	cookies := issued.Result().Cookies()
	if issued.Code != http.StatusNoContent || sid == "" || len(cookies) != 1 ||
		cookies[0].Name != session.DefaultCookieName || !cookies[0].Secure || !cookies[0].HttpOnly ||
		cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("HTTP hardware login failed to issue its strict cookie: %d", issued.Code)
	}
	private := call("/session", map[string]uuid.UUID{"account": account}, cookies[0], sid)
	if private.Code != http.StatusOK || private.Header().Get("Cache-Control") != "private, no-store" ||
		!bytes.Contains(private.Body.Bytes(), []byte(sid)) || bytes.Contains(private.Body.Bytes(), []byte(cookies[0].Value)) {
		t.Fatalf("privileged HTTP bootstrap failed its binding or response policy: %d", private.Code)
	}
	refreshOptions := call("/reauthentication/options", map[string]uuid.UUID{"account": account}, cookies[0], sid)
	var refresh privileged.LoginOptions
	if refreshOptions.Code != http.StatusOK || json.Unmarshal(refreshOptions.Body.Bytes(), &refresh) != nil ||
		len(refresh.Assertion.Challenge) != 32 {
		t.Fatalf("reauthentication did not return its own challenge: %d", refreshOptions.Code)
	}
	proof := struct {
		Account   uuid.UUID       `json:"account"`
		Operation uuid.UUID       `json:"operation"`
		Response  json.RawMessage `json:"response"`
	}{account, refresh.Attempt, signHardware(refresh.Assertion.Challenge)}
	reauthenticated := call("/reauthentication/verify", proof, cookies[0], sid)
	if reauthenticated.Code != http.StatusNoContent || len(reauthenticated.Result().Cookies()) != 0 {
		t.Fatalf("reauthentication changed the browser capability or failed: %d", reauthenticated.Code)
	}
	if again := call("/reauthentication/verify", proof, cookies[0], sid); again.Code != http.StatusForbidden {
		t.Fatalf("reauthentication replay returned %d", again.Code)
	}
	if after := call("/session", map[string]uuid.UUID{"account": account}, cookies[0], sid); after.Code != http.StatusOK ||
		!bytes.Equal(after.Body.Bytes(), private.Body.Bytes()) {
		t.Fatalf("reauthentication changed original authority times: %d", after.Code)
	}

}

func browserProof(t *testing.T, key *ecdsa.PrivateKey, url, nonce string) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"htm": "POST", "htu": url, "iat": time.Now().Unix(), "jti": uuid.NewString(), "nonce": nonce,
	})
	if nonce == "" {
		delete(token.Claims.(jwt.MapClaims), "nonce")
	}
	token.Header["typ"] = "dpop+jwt"
	token.Header["jwk"] = map[string]string{
		"kty": "EC", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 32))),
		"y": base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 32))),
	}
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}
