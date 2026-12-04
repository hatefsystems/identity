//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactadmission"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/blindindex"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/envelope"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/kms"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/registration"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/smsotp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/smsotp/smsir"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
	"github.com/hatefsystems/identity/apps/identity-api/internal/webauthn"
)

// These fixtures never adopt/migrate the supplied DATABASE_URL. The shared
// helper creates a uniquely named child DB and confirms its teardown.
type signupIntegrationDB struct {
	*pgxpool.Pool
	failAfter           atomic.Int32
	writes              atomic.Int32
	unknownCommit       atomic.Bool
	unknownBeforeCommit atomic.Bool
}
type signupIntegrationTx struct {
	pgx.Tx
	database *signupIntegrationDB
}
type signupFailureRow struct {
	pgx.Row
	database *signupIntegrationDB
	mutation bool
}

func signupMutation(sql string) bool {
	for _, name := range []string{"CreateUser", "AdvanceUserLifecycleRevision", "InsertLifecycleEvent", "AssignUsername", "SetWebauthnUserHandle", "CreateWebauthnCredential", "SetUserPhone", "PutContactVerificationEvidence", "CompleteRegistrationAttempt", "SaveRegistrationAttempt"} {
		if strings.HasPrefix(sql, "-- name: "+name+" ") {
			return true
		}
	}
	return false
}
func (d *signupIntegrationDB) wrote() error {
	n := d.writes.Add(1)
	if d.failAfter.Load() == n {
		return errors.New("injected failure after durable SQL write")
	}
	return nil
}
func (d *signupIntegrationDB) BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	tx, err := d.Pool.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &signupIntegrationTx{tx, d}, nil
}
func (tx *signupIntegrationTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tag, err := tx.Tx.Exec(ctx, sql, args...)
	if err == nil && signupMutation(sql) {
		err = tx.database.wrote()
	}
	return tag, err
}
func (tx *signupIntegrationTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return signupFailureRow{tx.Tx.QueryRow(ctx, sql, args...), tx.database, signupMutation(sql)}
}
func (r signupFailureRow) Scan(dest ...any) error {
	err := r.Row.Scan(dest...)
	if err == nil && r.mutation {
		err = r.database.wrote()
	}
	return err
}
func (tx *signupIntegrationTx) Commit(ctx context.Context) error {
	if tx.database.unknownBeforeCommit.Swap(false) {
		return errors.New("injected precommit connection failure")
	}
	if err := tx.Tx.Commit(ctx); err != nil {
		return err
	}
	if tx.database.unknownCommit.Swap(false) {
		return errors.New("injected lost positive commit response")
	}
	return nil
}

type signupIntegrationMail struct {
	mu      sync.Mutex
	token   string
	attempt string
	to      string
	err     error
	before  func()
}

func (m *signupIntegrationMail) Send(_ context.Context, to string, message []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.before != nil {
		m.before()
	}
	text := string(message)
	marker := "#attempt_id="
	start := strings.Index(text, marker)
	if start < 0 {
		return errors.New("missing verification fragment")
	}
	fragment := strings.Split(text[start+len(marker):], "\r\n")[0]
	values := strings.Split(fragment, "&token=")
	if len(values) != 2 {
		return errors.New("malformed verification fragment")
	}
	m.attempt, m.token, m.to = values[0], values[1], to
	return m.err
}

type signupIntegrationSender struct {
	mu     sync.Mutex
	codes  map[string]string
	err    error
	before func(context.Context)
	calls  int
}

func (s *signupIntegrationSender) SendCode(ctx context.Context, phone, code string) error {
	if s.before != nil {
		s.before(ctx)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.codes[phone] = code
	return s.err
}
func (s *signupIntegrationSender) code(phone string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.codes[phone]
}

type signupIntegration struct {
	ctx       context.Context
	database  *signupIntegrationDB
	cipher    *envelope.Encryptor
	index     *blindindex.Indexer
	limiter   *ratelimit.RedisLimiter
	mail      *signupIntegrationMail
	sender    *signupIntegrationSender
	phone     *smsotp.Service
	admission *contactadmission.Store
	wa        *webauthn.Service
	store     *registration.Store
	usernames *username.Store
	service   *registration.Service
	server    *Server
	client    *portalTestClient
	sequence  uint32
	subnet    uint32
}

func newSignupIntegration(t *testing.T) *signupIntegration {
	t.Helper()
	return newSignupIntegrationWithTTL(t, 0)
}

func newSignupIntegrationWithTTL(t *testing.T, codeTTL time.Duration) *signupIntegration {
	t.Helper()
	if os.Getenv("REQUIRE_REGISTRATION_INTEGRATION") == "1" && (os.Getenv("DATABASE_URL") == "" || os.Getenv("REDIS_URL") == "") {
		t.Fatal("mandatory registration integration requires isolated PostgreSQL and Redis")
	}
	ctx, pool, otps := phoneIntegrationServices(t)
	opts, err := redis.ParseURL(os.Getenv("REDIS_URL"))
	if err != nil {
		t.Fatal("invalid fixture Redis config")
	}
	opts.ContextTimeoutEnabled = true
	opts.MaxRetries = -1
	client := redis.NewClient(opts)
	t.Cleanup(func() { _ = client.Close() })
	if client.Ping(ctx).Err() != nil {
		t.Fatal("configured fixture Redis unavailable")
	}
	provider, err := kms.NewMockProvider(bytes.Repeat([]byte{7}, 32), 1)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := envelope.New(provider)
	if err != nil {
		t.Fatal(err)
	}
	index, err := blindindex.New(bytes.Repeat([]byte{8}, 32), 1)
	if err != nil {
		t.Fatal(err)
	}
	limiter, err := ratelimit.NewRedisLimiter(client)
	if err != nil {
		t.Fatal(err)
	}
	users, err := smsotp.NewUserStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	sender := &signupIntegrationSender{codes: map[string]string{}}
	admission, err := contactadmission.New(session.PrimaryDB{Pool: pool}, bytes.Repeat([]byte{19}, 32))
	if err != nil {
		t.Fatal(err)
	}
	phone, err := smsotp.New(smsotp.Config{HashPepper: bytes.Repeat([]byte{9}, 32), SignupEnabled: true, SignupStore: admission, GlobalPerDay: 100000, MaxPendingSignup: 100, CodeTTL: codeTTL}, users, cipher, index, limiter, otps, sender)
	if err != nil {
		t.Fatal(err)
	}
	challenges, err := webauthn.NewRedisChallengeStore(client)
	if err != nil {
		t.Fatal(err)
	}
	wa, err := webauthn.New(webauthn.Config{RPID: "identity.example", RPOrigins: []string{testPortalOrigin}, RPDisplayName: "Identity", ChallengeTTL: time.Minute, MockChallengeKey: bytes.Repeat([]byte{10}, 32)}, db.New(pool), db.New(pool), challenges, webauthn.WithTransacter(pool), webauthn.WithPrimaryEmailBinding(contactproof.BindPrimaryEmail(cipher)))
	if err != nil {
		t.Fatal(err)
	}
	database := &signupIntegrationDB{Pool: pool}
	usernames := signupIntegrationUsernames(ctx, t, database, cipher)
	store, err := registration.NewStore(database, cipher, 100, usernames)
	if err != nil {
		t.Fatal(err)
	}
	mail := &signupIntegrationMail{}
	email, err := registration.NewEmail(registration.EmailConfig{From: "identity@example.com", PublicOrigin: testPortalOrigin}, mail)
	if err != nil {
		t.Fatal(err)
	}
	service, err := registration.NewService(registration.Deps{Store: store, Database: database, Email: email, Phone: phone, WebAuthn: wa, Encryptor: cipher, Indexer: index, Limiter: limiter, Admission: admission, Usernames: usernames, GlobalDailyLimit: 100000, EmailHourlyLimit: 10})
	if err != nil {
		t.Fatal(err)
	}
	browser := newPortalTestClient(t, testPortalOrigin)
	server := New(config.Config{Environment: "production", PortalOrigin: testPortalOrigin}, nil, Deps{Registration: service, Usernames: usernames, WebAuthn: wa, DPoPValidator: browser.validator})
	network := uuid.New()
	return &signupIntegration{ctx: ctx, database: database, cipher: cipher, index: index, limiter: limiter, mail: mail, sender: sender, phone: phone, admission: admission, wa: wa, store: store, usernames: usernames, service: service, server: server, client: browser, subnet: binary.BigEndian.Uint32(network[:4])}
}

func signupIntegrationUsernames(ctx context.Context, t *testing.T, database *signupIntegrationDB, cipher *envelope.Encryptor) *username.Store {
	t.Helper()
	policyJSON, err := os.ReadFile("../username/testdata/policy-review/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	policy, err := username.DecodePolicy(policyJSON)
	if err != nil {
		t.Fatal(err)
	}
	regex, err := os.ReadFile("../username/testdata/policy-review/regex.txt")
	if err != nil {
		t.Fatal(err)
	}
	normalizer, err := username.New(policy, string(regex), bytes.Repeat([]byte{11}, 32), "signup-integration-only")
	if err != nil {
		t.Fatal("construct approved username fixture policy failed")
	}
	// Explicit test-only installation in the harness-owned child, never startup
	// fallback or activation of the supplied provisioning database.
	a := normalizer.Authority()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO username_policy_artifacts(policy_id,fingerprint,artifact) VALUES($1,$2,$3)`, []any{a.PolicyID, a.Fingerprint[:], normalizer.CanonicalArtifact()}},
		{`INSERT INTO username_lookup_keys(key_id,key_verifier) VALUES($1,$2)`, []any{a.KeyID, a.KeyVerifier[:]}},
		{`UPDATE username_active_policy SET policy_id=$1,fingerprint=$2,epoch=1,key_id=$3,key_verifier=$4,admission_state='open' WHERE singleton`, []any{a.PolicyID, a.Fingerprint[:], a.KeyID, a.KeyVerifier[:]}},
	} {
		if tag, err := database.Exec(ctx, statement.sql, statement.args...); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("seed owned username fixture authority failed")
		}
	}
	store, err := username.NewStore(database, cipher, normalizer)
	if err != nil || store.CheckReady(ctx) != nil {
		t.Fatal("real username fixture store not ready")
	}
	return store
}

func signupIntegrationUsername() string {
	// A UUID-derived Persian suffix keeps independent contact/credential races
	// independent of username collisions while preserving the submitted aliases.
	const hex = "0123456789abcdef"
	letters := []rune("\u0627\u0628\u067e\u062a\u062b\u062c\u0686\u062d\u062e\u062f\u0630\u0631\u0632\u0698\u0633\u0634")
	var suffix strings.Builder
	for _, scalar := range strings.ReplaceAll(uuid.NewString(), "-", "")[:30] {
		suffix.WriteRune(letters[strings.IndexRune(hex, scalar)])
	}
	return "\u0639\u0644\u064a.\u0645\u0624\u0645\u0646\u06cc." + suffix.String()
}

func (f *signupIntegration) ip() string {
	// Each attempt has an owned documentation /64, so reruns exercise real Redis
	// rate limits without sharing fixed-IP counters or flushing another fixture.
	subnet := f.subnet + f.sequence
	return fmt.Sprintf("2001:db8:%x:%x::9", subnet>>16, subnet&0xffff)
}

func (f *signupIntegration) request(t *testing.T, operation string, body any, want int) *httptest.ResponseRecorder {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	path := registrationPath
	if operation != "" {
		path += "/" + operation
	}
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(encoded))
	r.RemoteAddr = "[" + f.ip() + "]:12345"
	f.client.sign(t, r)
	w := boundaryServe(t, f.server, r, want)
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("signup minted session cookie")
	}
	return w
}
func signupAuthorityBody(a registration.Authority) map[string]any {
	return map[string]any{"attempt_id": a.AttemptID.String(), "capability": base64.RawURLEncoding.EncodeToString(a.Capability)}
}
func signupRandomPhone(t *testing.T) string {
	t.Helper()
	n, err := rand.Int(rand.Reader, big.NewInt(1000000000))
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("+989%09d", n.Int64())
}
func (f *signupIntegration) start(t *testing.T, email, phone string) registration.Authority {
	t.Helper()
	f.sequence++
	chosen := signupIntegrationUsername()
	w := f.request(t, "start", map[string]string{"email": email, "phone": phone, "username": chosen}, 201)
	var response struct {
		AttemptID       string `json:"attempt_id"`
		Capability      string `json:"capability"`
		CanonicalEmail  string `json:"canonical_email"`
		UsernameDisplay string `json:"username_display"`
		EmailSent       bool   `json:"email_sent"`
	}
	if json.Unmarshal(w.Body.Bytes(), &response) != nil || !response.EmailSent {
		t.Fatal("pending proof email not issued")
	}
	if response.UsernameDisplay != chosen {
		t.Fatal("accepted username display changed the submitted NFC spelling")
	}
	id, err := uuid.Parse(response.AttemptID)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := base64.RawURLEncoding.DecodeString(response.Capability)
	if err != nil || len(capability) != 32 {
		t.Fatal("invalid independent signup capability")
	}
	if response.Capability == f.mail.token {
		t.Fatal("email token reused signup capability")
	}
	return registration.Authority{AttemptID: id, Capability: capability, JKT: f.client.jkt}
}
func (f *signupIntegration) prove(t *testing.T, a registration.Authority, phone string) *protocol.CredentialCreation {
	t.Helper()
	f.request(t, "email/verify", map[string]string{"attempt_id": a.AttemptID.String(), "token": f.mail.token}, 204)
	w := f.request(t, "phone/send", signupAuthorityBody(a), 200)
	var response struct {
		ID string `json:"verification_id"`
	}
	if json.Unmarshal(w.Body.Bytes(), &response) != nil || response.ID == "" {
		t.Fatal("missing phone challenge")
	}
	body := signupAuthorityBody(a)
	body["verification_id"] = response.ID
	body["code"] = f.sender.code(phone)
	f.request(t, "phone/verify", body, 204)
	w = f.request(t, "passkey/options", signupAuthorityBody(a), 200)
	var options protocol.CredentialCreation
	if json.Unmarshal(w.Body.Bytes(), &options) != nil {
		t.Fatal("invalid passkey options")
	}
	return &options
}
func (f *signupIntegration) inventory(t *testing.T) (int, int, int, int) {
	t.Helper()
	var users, credentials, roles, events int
	if f.database.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM users),(SELECT count(*) FROM webauthn_credentials),(SELECT count(*) FROM user_roles),(SELECT count(*) FROM event_outbox WHERE subject='identity.user.created')`).Scan(&users, &credentials, &roles, &events) != nil {
		t.Fatal("fixture inventory failed")
	}
	return users, credentials, roles, events
}
func (f *signupIntegration) assertInventory(t *testing.T, wantUsers, wantCredentials, wantEvents int) {
	t.Helper()
	users, credentials, roles, events := f.inventory(t)
	if users != wantUsers || credentials != wantCredentials || roles != 0 || events != wantEvents {
		t.Fatalf("account birth inventory users=%d credentials=%d roles=%d intents=%d", users, credentials, roles, events)
	}
	var claimed int
	if err := f.database.QueryRow(f.ctx, `SELECT count(*) FROM users WHERE username_key IS NOT NULL`).Scan(&claimed); err != nil || claimed != wantEvents {
		t.Fatal("username ownership did not commit atomically with account birth")
	}
}

type signupAuthenticator struct {
	key        *ecdsa.PrivateKey
	id         []byte
	handle     []byte
	cose       []byte
	origin, rp string
}

func newSignupAuthenticator(t *testing.T, options *protocol.CredentialCreation) *signupAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)}, Curve: int64(webauthncose.P256), XCoord: point[1:33], YCoord: point[33:]})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(options.Response.User.ID)
	var encoded string
	_ = json.Unmarshal(raw, &encoded)
	handle, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(handle) != 8 {
		t.Fatal("handle is not independent8 bytes")
	}
	id := make([]byte, 32)
	if _, err = rand.Read(id); err != nil {
		t.Fatal(err)
	}
	return &signupAuthenticator{key: key, id: id, handle: handle, cose: cose, origin: testPortalOrigin, rp: "identity.example"}
}
func (a *signupAuthenticator) authData(flags byte, count uint32, attested bool) []byte {
	rpHash := sha256.Sum256([]byte(a.rp))
	data := append([]byte{}, rpHash[:]...)
	data = append(data, flags)
	data = binary.BigEndian.AppendUint32(data, count)
	if attested {
		data = append(data, make([]byte, 16)...)
		idLength := len(a.id)
		if idLength > math.MaxUint16 {
			panic("fixture credential ID exceeds the WebAuthn length field")
		}
		data = binary.BigEndian.AppendUint16(data, uint16(idLength))
		data = append(data, a.id...)
		data = append(data, a.cose...)
	}
	return data
}
func (a *signupAuthenticator) credential(t *testing.T, options *protocol.CredentialCreation, uv bool) json.RawMessage {
	t.Helper()
	flags := byte(0x41)
	if uv {
		flags |= 0x04
	}
	object, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(flags, 0, true)})
	if err != nil {
		t.Fatal(err)
	}
	clientData, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": base64.RawURLEncoding.EncodeToString(options.Response.Challenge), "origin": a.origin, "crossOrigin": false})
	enc := base64.RawURLEncoding.EncodeToString
	body, _ := json.Marshal(map[string]any{"id": enc(a.id), "rawId": enc(a.id), "type": "public-key", "authenticatorAttachment": "platform", "clientExtensionResults": map[string]any{"credProps": map[string]bool{"rk": true}}, "response": map[string]any{"clientDataJSON": enc(clientData), "attestationObject": enc(object), "transports": []string{"internal"}}})
	return body
}
func (a *signupAuthenticator) assertion(t *testing.T, options *protocol.CredentialAssertion) []byte {
	t.Helper()
	return a.assertionWithCount(t, options, 1)
}

func (a *signupAuthenticator) assertionWithCount(t *testing.T, options *protocol.CredentialAssertion, count uint32) []byte {
	t.Helper()
	clientData, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": base64.RawURLEncoding.EncodeToString(options.Response.Challenge), "origin": a.origin, "crossOrigin": false})
	authData := a.authData(0x05, count, false)
	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(bytes.Clone(authData), clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	body, _ := json.Marshal(map[string]any{"id": enc(a.id), "rawId": enc(a.id), "type": "public-key", "response": map[string]any{"clientDataJSON": enc(clientData), "authenticatorData": enc(authData), "signature": enc(signature), "userHandle": enc(a.handle)}})
	return body
}

func TestRegistrationHTTPUsernameLengthAdmissionIntegration(t *testing.T) {
	f := newSignupIntegration(t)
	for _, tt := range []struct {
		name, input, display string
	}{
		{"three", "سلا", ""},
		{"four", "سلام", "سلام"},
		{"three_with_dots", "س.ل.ا", ""},
		{"four_with_dots_and_aliases", "كي.سل", "كي.سل"},
		{"forty_after_nfc", strings.Repeat("س", 39) + "و\u0654", strings.Repeat("س", 39) + "ؤ"},
		{"forty_one_with_dot", strings.Repeat("س", 39) + ".س", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f.sequence++
			validate := map[string]any{"stage": "username", "registration": map[string]string{"username": tt.input}}
			start := map[string]string{"email": tt.name + "@example.test", "phone": signupRandomPhone(t), "username": tt.input}
			if tt.display == "" {
				previousMail := f.mail.token
				for path, body := range map[string]any{"validate": validate, "start": start} {
					response := f.request(t, path, body, http.StatusBadRequest)
					var failure struct {
						Fields map[string]string `json:"field_errors"`
					}
					if json.Unmarshal(response.Body.Bytes(), &failure) != nil || failure.Fields["username"] != "invalid_username" {
						t.Fatal("assignment entry point did not return the username field error")
					}
				}
				if f.mail.token != previousMail {
					t.Fatal("length rejection issued a proof")
				}
				return
			}
			advice := f.request(t, "validate", validate, http.StatusOK)
			var result struct {
				Display   string `json:"username_display"`
				Available bool   `json:"available"`
			}
			if json.Unmarshal(advice.Body.Bytes(), &result) != nil || result.Display != tt.display || !result.Available {
				t.Fatal("advisory validation rejected an admitted spelling")
			}
			started := f.request(t, "start", start, http.StatusCreated)
			var pending struct {
				Display string `json:"username_display"`
			}
			if json.Unmarshal(started.Body.Bytes(), &pending) != nil || pending.Display != tt.display {
				t.Fatal("registration start disagreed with advisory validation")
			}
		})
	}
}

func TestRegistrationHTTPAtomicBirthAndLostResponseFreshLoginIntegration(t *testing.T) {
	f := newSignupIntegration(t)
	phone := signupRandomPhone(t)
	email := "\u062d\u0633\u0627\u0628" + uuid.NewString() + "@example.com"
	f.mail.before = func() {
		var count int
		if f.database.QueryRow(f.ctx, "SELECT count(*) FROM registration_attempts").Scan(&count) != nil || count != 1 {
			t.Error("mail sent before pending SQL commit")
		}
	}
	a := f.start(t, strings.ToUpper(email), phone)
	if f.mail.to != email {
		t.Fatal("registration link was not sent to the exact canonical mailbox")
	}
	f.assertInventory(t, 0, 0, 0)
	if _, err := f.service.PasskeyOptions(f.ctx, a); !errors.Is(err, registration.ErrProofRequired) {
		t.Fatal("unproven contacts got ceremony")
	}
	options := f.prove(t, a, phone)
	f.assertInventory(t, 0, 0, 0)
	var emailAt, phoneAt time.Time
	if err := f.database.QueryRow(f.ctx, `SELECT email_verified_at, phone_verified_at FROM registration_attempts WHERE id=$1`, a.AttemptID).Scan(&emailAt, &phoneAt); err != nil {
		t.Fatal("missing successful HTTP verification times", err)
	}
	auth := newSignupAuthenticator(t, options)
	credential := auth.credential(t, options, true)
	f.database.unknownCommit.Store(true)
	if _, err := f.service.Complete(f.ctx, a, credential); !errors.Is(err, registration.ErrOutcomeUnknown) {
		t.Fatal("lost commit response not explicit")
	}
	f.assertInventory(t, 1, 1, 1)
	q := db.New(f.database.Pool)
	user, err := q.GetUserByEmail(f.ctx, email)
	if err != nil || user.PasswordHash != nil || user.LifecycleRevision != 1 || !bytes.Equal(user.WebauthnUserHandle, auth.handle) {
		t.Fatal("account birth mapping incomplete")
	}
	originalProofs := make(map[string][]byte, 2)
	for _, channel := range []string{contactproof.Email, contactproof.Phone} {
		row, err := q.GetCurrentContactEvidence(f.ctx, db.GetCurrentContactEvidenceParams{UserID: user.ID, Channel: channel})
		if err != nil || len(row.EvidenceEncrypted) == 0 {
			t.Fatal("committed account did not have both original proofs", err)
		}
		originalProofs[channel] = row.EvidenceEncrypted
	}
	result := f.request(t, "result", signupAuthorityBody(a), 200)
	var receipt registration.Outcome
	if json.Unmarshal(result.Body.Bytes(), &receipt) != nil || receipt.Next != "login" || receipt.State != "completed" {
		t.Fatal("durable receipt not recovered")
	}
	if replay, err := f.service.Complete(f.ctx, a, credential); err != nil || !replay.ReceiptExpiresAt.Equal(*receipt.ReceiptExpiresAt) {
		t.Fatal("same completion did not return exact receipt")
	}
	if _, err := f.service.Complete(f.ctx, a, json.RawMessage(`{"changed":true}`)); !errors.Is(err, registration.ErrConflict) {
		t.Fatal("changed completed request accepted")
	}
	f.assertInventory(t, 1, 1, 1)
	for _, expected := range []struct {
		channel, destination, method string
		at                           time.Time
	}{
		{contactproof.Email, email, contactproof.EmailLink, emailAt},
		{contactproof.Phone, phone, contactproof.SMSOTP, phoneAt},
	} {
		evidence, err := contactproof.Read(f.ctx, q, f.cipher, user.ID, expected.channel)
		if err != nil || evidence == nil || evidence.Destination != expected.destination || evidence.Method != expected.method || evidence.Origin != contactproof.OriginRegistration || !evidence.VerifiedAt.Equal(expected.at) {
			t.Fatal("account evidence did not preserve the earned HTTP proof", err)
		}
		row, err := q.GetCurrentContactEvidence(f.ctx, db.GetCurrentContactEvidenceParams{UserID: user.ID, Channel: expected.channel})
		if err != nil || !bytes.Equal(row.EvidenceEncrypted, originalProofs[expected.channel]) {
			t.Fatal("receipt replay rewrote registration provenance", err)
		}
	}
	name, err := f.usernames.Get(f.ctx, user.ID, user.AuthVersion)
	if err != nil || name == nil || !strings.HasPrefix(name.Display, "\u0639\u0644\u064a.\u0645\u0624\u0645\u0646\u06cc.") {
		t.Fatal("account-bound username did not preserve the accepted display")
	}
	plain, err := f.cipher.Decrypt(f.ctx, user.PhoneEncrypted)
	if err != nil || string(plain) != phone {
		t.Fatal("verified encrypted phone did not match frozen proof")
	}
	ctx := dpop.WithProof(f.ctx, &dpop.Proof{JKT: a.JKT})
	loginOptions, err := f.wa.BeginDiscoverableLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	login, err := f.wa.FinishLoginVersioned(ctx, auth.assertion(t, loginOptions))
	if err != nil || login.ID != user.ID || login.DPoPJKT != a.JKT {
		t.Fatal("fresh normal discoverable login failed")
	}
	named, err := f.wa.BeginLogin(ctx, strings.ToUpper(email))
	if err != nil {
		t.Fatal("named login with earned registration evidence did not start", err)
	}
	login, err = f.wa.FinishLoginVersioned(ctx, auth.assertionWithCount(t, named, 2))
	if err != nil || login.ID != user.ID || login.DPoPJKT != a.JKT {
		t.Fatal("named login did not resolve the verified registration mailbox", err)
	}
	stale, err := f.wa.BeginLogin(ctx, email)
	if err != nil {
		t.Fatal("named login did not capture the original mailbox proof", err)
	}
	// An association changed away and back must not revive the original proof.
	tx, err := f.database.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, address := range []string{"replaced-" + uuid.NewString() + "@example.com", email} {
		if _, err := tx.Exec(ctx, "UPDATE users SET email=$2 WHERE id=$1", user.ID, address); err != nil {
			t.Fatal("contact association fixture failed", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("contact association fixture commit failed", err)
	}
	if _, err := f.wa.FinishLoginVersioned(ctx, auth.assertionWithCount(t, stale, 3)); !errors.Is(err, webauthn.ErrVerification) {
		t.Fatal("stale named ceremony survived association invalidation", err)
	}
	decoy, err := f.wa.BeginLogin(ctx, email)
	if err != nil {
		t.Fatal("unverified named login did not return opaque options", err)
	}
	if _, err := f.wa.FinishLoginVersioned(ctx, auth.assertionWithCount(t, decoy, 3)); !errors.Is(err, webauthn.ErrMockChallenge) {
		t.Fatal("unverified mailbox selected the account", err)
	}
	creds, err := q.ListWebauthnCredentialsByUser(ctx, user.ID)
	if err != nil || len(creds) != 1 || creds[0].SignCount != 2 {
		t.Fatal("denied ceremony advanced the credential counter", err)
	}
}

func TestRegistrationSQLFailureAfterEveryBirthWriteIntegration(t *testing.T) {
	f := newSignupIntegration(t)
	for write := int32(1); write <= 10; write++ {
		t.Run(fmt.Sprintf("write_%d", write), func(t *testing.T) {
			phone := signupRandomPhone(t)
			a := f.start(t, uuid.NewString()+"@example.com", phone)
			options := f.prove(t, a, phone)
			auth := newSignupAuthenticator(t, options)
			f.database.writes.Store(0)
			f.database.failAfter.Store(write)
			if _, err := f.service.Complete(f.ctx, a, auth.credential(t, options, true)); err == nil {
				t.Fatal("injected write failure reported success")
			}
			if f.database.writes.Load() != write {
				t.Fatal("account birth did not reach the selected SQL failure boundary")
			}
			f.database.failAfter.Store(0)
			f.assertInventory(t, 0, 0, 0)
			var proofs int
			if err := f.database.QueryRow(f.ctx, `SELECT count(*) FROM contact_verification_evidence`).Scan(&proofs); err != nil || proofs != 0 {
				t.Fatal("failed birth left contact verification evidence", err)
			}
			result, err := f.service.Result(f.ctx, a)
			if err != nil || result.State != "pending" {
				t.Fatal("failed birth changed durable outcome")
			}
		})
	}
}

func TestRegistrationTwoReplicaAndDuplicateIdentityIntegration(t *testing.T) {
	f := newSignupIntegration(t)
	phone := signupRandomPhone(t)
	email := uuid.NewString() + "@example.com"
	a := f.start(t, email, phone)
	options := f.prove(t, a, phone)
	auth := newSignupAuthenticator(t, options)
	credential := auth.credential(t, options, true)
	store, err := registration.NewStore(f.database, f.cipher, 100, f.usernames)
	if err != nil {
		t.Fatal(err)
	}
	emailSender, err := registration.NewEmail(registration.EmailConfig{From: "identity@example.com", PublicOrigin: testPortalOrigin}, f.mail)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := registration.NewService(registration.Deps{Store: store, Database: f.database, Email: emailSender, Phone: f.phone, WebAuthn: f.wa, Encryptor: f.cipher, Indexer: f.index, Limiter: f.limiter, Admission: f.admission, Usernames: f.usernames, GlobalDailyLimit: 100000, EmailHourlyLimit: 10})
	if err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	var wg sync.WaitGroup
	for _, service := range []*registration.Service{f.service, replica} {
		wg.Add(1)
		go func(service *registration.Service) {
			defer wg.Done()
			<-gate
			if result, err := service.Complete(f.ctx, a, credential); err != nil || result.State != "completed" {
				t.Errorf("replica finalization failed: %v", err)
			}
		}(service)
	}
	close(gate)
	wg.Wait()
	f.assertInventory(t, 1, 1, 1)
	// SQL uniqueness remains authoritative; a canonical-equivalent mailbox must
	// never attach another credential to the first user.
	phone = signupRandomPhone(t)
	duplicate := f.start(t, strings.ToUpper(email), phone)
	options = f.prove(t, duplicate, phone)
	auth = newSignupAuthenticator(t, options)
	if _, err = f.service.Complete(f.ctx, duplicate, auth.credential(t, options, true)); !errors.Is(err, registration.ErrConflict) {
		t.Fatal("duplicate identity attached credential")
	}
	f.assertInventory(t, 1, 1, 1)
	// Two independently proven attempts compete for one new canonical identity.
	email = uuid.NewString() + "@example.com"
	firstPhone, secondPhone := signupRandomPhone(t), signupRandomPhone(t)
	first := f.start(t, email, firstPhone)
	firstOptions := f.prove(t, first, firstPhone)
	firstAuth := newSignupAuthenticator(t, firstOptions)
	second := f.start(t, strings.ToUpper(email), secondPhone)
	secondOptions := f.prove(t, second, secondPhone)
	secondAuth := newSignupAuthenticator(t, secondOptions)
	var won, conflicted atomic.Int32
	gate = make(chan struct{})
	for _, candidate := range []struct {
		service   *registration.Service
		authority registration.Authority
		body      json.RawMessage
	}{{f.service, first, firstAuth.credential(t, firstOptions, true)}, {replica, second, secondAuth.credential(t, secondOptions, true)}} {
		wg.Add(1)
		go func(candidate struct {
			service   *registration.Service
			authority registration.Authority
			body      json.RawMessage
		}) {
			defer wg.Done()
			<-gate
			_, err := candidate.service.Complete(f.ctx, candidate.authority, candidate.body)
			if err == nil {
				won.Add(1)
			} else if errors.Is(err, registration.ErrConflict) {
				conflicted.Add(1)
			} else {
				t.Errorf("duplicate identity race failure: %v", err)
			}
		}(candidate)
	}
	close(gate)
	wg.Wait()
	if won.Load() != 1 || conflicted.Load() != 1 {
		t.Fatal("duplicate identity finalization did not have one authoritative winner")
	}
	f.assertInventory(t, 2, 2, 2)
}

func TestRegistrationBindingsExpiryCollisionsAndConsumeFailureIntegration(t *testing.T) {
	f := newSignupIntegration(t)
	phone := signupRandomPhone(t)
	a := f.start(t, uuid.NewString()+"@example.com", phone)
	foreign := a
	foreign.JKT = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{22}, 32))
	token, _ := base64.RawURLEncoding.DecodeString(f.mail.token)
	if err := f.service.VerifyEmail(f.ctx, a.AttemptID, token, foreign.JKT); !errors.Is(err, registration.ErrUnauthorized) {
		t.Fatal("wrong browser verified email")
	}
	if _, err := f.service.Result(f.ctx, foreign); !errors.Is(err, registration.ErrUnauthorized) {
		t.Fatal("wrong JKT read receipt")
	}
	if _, err := f.service.Result(f.ctx, registration.Authority{AttemptID: a.AttemptID, Capability: token, JKT: a.JKT}); !errors.Is(err, registration.ErrUnauthorized) {
		t.Fatal("email token became signup capability")
	}
	f.request(t, "email/verify", map[string]string{"attempt_id": a.AttemptID.String(), "token": f.mail.token}, 204)
	id, err := f.service.SendPhone(f.ctx, a, f.ip())
	if err != nil {
		t.Fatal(err)
	}
	f.database.writes.Store(0)
	f.database.failAfter.Store(1)
	if err = f.service.VerifyPhone(f.ctx, a, id, f.sender.code(phone)); !errors.Is(err, registration.ErrRestartRequired) {
		t.Fatal("SQL-failed consumed OTP not restart-required")
	}
	f.database.failAfter.Store(0)
	if err = f.service.VerifyPhone(f.ctx, a, id, f.sender.code(phone)); !errors.Is(err, registration.ErrRestartRequired) {
		t.Fatal("consumed OTP resurrected")
	}
	f.assertInventory(t, 0, 0, 0)
	// A separate proof-complete attempt isolates the real handle constraint.
	phone = signupRandomPhone(t)
	a = f.start(t, uuid.NewString()+"@example.com", phone)
	options := f.prove(t, a, phone)
	auth := newSignupAuthenticator(t, options)
	for _, kind := range []string{"origin", "rp", "uv"} {
		candidate := *auth
		if kind == "origin" {
			candidate.origin = "https://attacker.example"
		}
		if kind == "rp" {
			candidate.rp = "attacker.example"
		}
		if _, err = f.service.Complete(f.ctx, a, candidate.credential(t, options, kind != "uv")); err == nil {
			t.Fatal("invalid signed signup accepted")
		}
	}
	if _, err = f.database.Exec(f.ctx, "INSERT INTO users(email,status,webauthn_user_handle) VALUES($1,'active',$2)", uuid.NewString()+"@collision.invalid", auth.handle); err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.Complete(f.ctx, a, auth.credential(t, options, true)); !errors.Is(err, registration.ErrNewCeremony) {
		t.Fatal("handle collision did not require new ceremony")
	}
	f.assertInventory(t, 1, 0, 0)
	result, err := f.service.Result(f.ctx, a)
	if err != nil || result.State != "failed" {
		t.Fatal("handle collision attempt remained usable")
	}
	// Missing/corrupted envelopes and expired proof clocks are fail closed.
	phone = signupRandomPhone(t)
	a = f.start(t, uuid.NewString()+"@example.com", phone)
	if _, err = f.database.Exec(f.ctx, "UPDATE registration_attempts SET details_encrypted=overlay(details_encrypted placing '\\x00'::bytea from 1 for 1) WHERE id=$1", a.AttemptID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.Result(f.ctx, a); err == nil {
		t.Fatal("corrupted attempt admitted")
	}
}

func TestRegistrationSignupAuthorityCannotUseSessionRoutesIntegration(t *testing.T) {
	f := newSignupIntegration(t)
	a := f.start(t, uuid.NewString()+"@example.com", signupRandomPhone(t))
	codec, err := session.NewCookieCodec(session.CookieConfig{Name: "__Host-session", Secure: true, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := session.NewManager(session.NewMemoryStore(), codec, session.ManagerConfig{AbsoluteTTL: time.Hour, IdleTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	f.server.deps.SessionManager = manager
	guard, ok := f.server.sessionGuard("registration test")
	if !ok {
		t.Fatal("no session guard")
	}
	for _, path := range []string{"/api/v1/users/me", "/api/v1/auth/webauthn/register/verify", "/api/v1/auth/recovery-codes", "/api/v1/auth/stepup/verify", "/api/v1/admin/users/lookup"} {
		// Exercise the common real guard, without substituting signup for cookies.
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		r.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(a.Capability))
		f.client.sign(t, r)
		w := httptest.NewRecorder()
		guard.Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("signup authority entered session route") })).ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatal("signup token authenticated account route")
		}
	}
}

func TestRegistrationReservedIdentitiesAndCredentialCollisionsIntegration(t *testing.T) {
	f := newSignupIntegration(t)
	for _, kind := range []string{"pending_deletion_email", "pending_deletion_phone", "credential"} {
		t.Run(kind, func(t *testing.T) {
			phone := signupRandomPhone(t)
			email := uuid.NewString() + "@example.com"
			a := f.start(t, email, phone)
			options := f.prove(t, a, phone)
			auth := newSignupAuthenticator(t, options)
			var owner uuid.UUID
			reservationEmail := uuid.NewString() + "@reservation.invalid"
			if kind == "pending_deletion_email" {
				reservationEmail = email
			}
			if err := f.database.QueryRow(f.ctx, "INSERT INTO users(email,status,deleted_at) VALUES($1,'pending_deletion',clock_timestamp()) RETURNING id", reservationEmail).Scan(&owner); err != nil {
				t.Fatal(err)
			}
			if kind == "pending_deletion_phone" {
				index := f.index.Compute(phone)
				encrypted, err := f.cipher.Encrypt(f.ctx, []byte(phone))
				if err != nil {
					t.Fatal(err)
				}
				if _, err = f.database.Exec(f.ctx, "UPDATE users SET phone_blind_index=$2,phone_encrypted=$3 WHERE id=$1", owner, index, encrypted); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "credential" {
				if _, err := db.New(f.database.Pool).CreateWebauthnCredential(f.ctx, db.CreateWebauthnCredentialParams{ID: auth.id, UserID: owner, PublicKey: auth.cose, AttestationType: "none", UserPresent: true, UserVerified: true}); err != nil {
					t.Fatal(err)
				}
			}
			users, credentials, roles, events := f.inventory(t)
			if _, err := f.service.Complete(f.ctx, a, auth.credential(t, options, true)); !errors.Is(err, registration.ErrConflict) {
				t.Fatal("SQL reservation/collision not a sanitized conflict")
			}
			u, c, r, e := f.inventory(t)
			if u != users || c != credentials || r != roles || e != events {
				t.Fatal("conflict attached credentials or committed partial birth")
			}
		})
	}
}

func TestRegistrationProofExpiryAndUnknownPhoneCommitIntegration(t *testing.T) {
	f := newSignupIntegration(t)
	for _, commitWins := range []bool{false, true} {
		t.Run(fmt.Sprintf("phone_commit_%t", commitWins), func(t *testing.T) {
			phone := signupRandomPhone(t)
			a := f.start(t, uuid.NewString()+"@example.com", phone)
			token, _ := base64.RawURLEncoding.DecodeString(f.mail.token)
			if err := f.service.VerifyEmail(f.ctx, a.AttemptID, token, a.JKT); err != nil {
				t.Fatal(err)
			}
			id, err := f.service.SendPhone(f.ctx, a, f.ip())
			if err != nil {
				t.Fatal(err)
			}
			if commitWins {
				f.database.unknownCommit.Store(true)
			} else {
				f.database.unknownBeforeCommit.Store(true)
			}
			err = f.service.VerifyPhone(f.ctx, a, id, f.sender.code(phone))
			if !errors.Is(err, registration.ErrOutcomeUnknown) {
				t.Fatal("unknown phone SQL outcome released a result")
			}
			result, err := f.service.Result(f.ctx, a)
			if err != nil || result.PhoneVerified != commitWins {
				t.Fatal("durable phone proof differs from result")
			}
			if _, err := f.phone.ConsumeSignupCode(f.ctx, a.AttemptID, a.JKT, phone, id, f.sender.code(phone)); !errors.Is(err, smsotp.ErrNoActiveCode) {
				t.Fatal("unknown commit restored a usable phone proof")
			}
		})
	}
	phone := signupRandomPhone(t)
	a := f.start(t, uuid.NewString()+"@example.com", phone)
	options := f.prove(t, a, phone)
	auth := newSignupAuthenticator(t, options)
	// Move every authoritative clock together, preserving the schema's fixed
	// durations and frozen bindings, rather than relying on a wall-clock sleep.
	if _, err := f.database.Exec(f.ctx, `UPDATE registration_attempts SET
		created_at=created_at-interval '20 minutes',expires_at=expires_at-interval '20 minutes',
		email_token_issued_at=email_token_issued_at-interval '20 minutes',email_token_expires_at=email_token_expires_at-interval '20 minutes',
		email_verified_at=email_verified_at-interval '20 minutes',phone_verified_at=phone_verified_at-interval '20 minutes',
		passkey_created_at=passkey_created_at-interval '20 minutes',passkey_expires_at=passkey_expires_at-interval '20 minutes' WHERE id=$1`, a.AttemptID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Complete(f.ctx, a, auth.credential(t, options, true)); !errors.Is(err, registration.ErrExpired) {
		t.Fatal("expired pending authority created account")
	}
	if _, err := f.service.Result(f.ctx, a); !errors.Is(err, registration.ErrExpired) {
		t.Fatal("expired pending capability regained authority")
	}
	f.assertInventory(t, 0, 0, 0)
}

func TestRegistrationHTTPResendFencesPreviousGenerationIntegration(t *testing.T) {
	f := newSignupIntegration(t)
	phone := signupRandomPhone(t)
	a := f.start(t, uuid.NewString()+"@example.com", phone)
	f.request(t, "email/verify", map[string]string{"attempt_id": a.AttemptID.String(), "token": f.mail.token}, 204)
	first := f.request(t, "phone/send", signupAuthorityBody(a), 200)
	var firstSend struct {
		ID string `json:"verification_id"`
	}
	if json.Unmarshal(first.Body.Bytes(), &firstSend) != nil || firstSend.ID == "" {
		t.Fatal("first generation unavailable")
	}
	old, err := f.store.Get(f.ctx, a.AttemptID, a.Capability, a.JKT)
	if err != nil || !old.Record.SmsVerificationRef.Valid {
		t.Fatal("first generation not committed")
	}
	oldCode := f.sender.code(phone)
	verify := signupAuthorityBody(a)
	verify["verification_id"], verify["code"] = firstSend.ID, strings.Repeat("0", 8192)
	f.request(t, "phone/verify", verify, 400)
	verify["code"] = oldCode
	other := f.start(t, uuid.NewString()+"@example.com", signupRandomPhone(t))
	f.request(t, "email/verify", map[string]string{"attempt_id": other.AttemptID.String(), "token": f.mail.token}, 204)
	foreign := signupAuthorityBody(other)
	foreign["verification_id"], foreign["code"] = firstSend.ID, oldCode
	f.request(t, "phone/verify", foreign, 401)
	f.request(t, "phone/send", signupAuthorityBody(a), 429)
	// Keep the real one-minute destination quota. Block only the second transport
	// so verification observes the already-committed replacement during dispatch.
	time.Sleep(time.Minute)
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	f.sender.before = func(ctx context.Context) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
		}
	}
	encoded, err := json.Marshal(signupAuthorityBody(a))
	if err != nil {
		t.Fatal("encode resend request")
	}
	r := httptest.NewRequest(http.MethodPost, registrationPath+"/phone/send", bytes.NewReader(encoded))
	r.RemoteAddr = "[" + f.ip() + "]:12345"
	f.client.sign(t, r)
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.server.Handler().ServeHTTP(response, r)
	}()
	defer func() { unblock(); <-done }()
	select {
	case <-entered:
	case <-done:
		t.Fatalf("resend did not reach transport: HTTP %d", response.Code)
	case <-time.After(5 * time.Second):
		t.Fatal("resend did not reach transport")
	}
	f.request(t, "phone/verify", verify, 401)
	current, err := f.store.Get(f.ctx, a.AttemptID, a.Capability, a.JKT)
	if err != nil || !current.Record.SmsVerificationRef.Valid || current.Record.SmsVerificationRef == old.Record.SmsVerificationRef || current.Record.ChallengeRevision != old.Record.ChallengeRevision+1 || !current.Record.ExpiresAt.Time.Equal(old.Record.ExpiresAt.Time) || !current.Record.EmailVerifiedAt.Time.Equal(old.Record.EmailVerifiedAt.Time) || current.Record.PhoneVerifiedAt.Valid {
		t.Fatal("resend did not commit only the new generation at the original deadline")
	}
	// Unblock transport before checking the new HTTP handle and replay boundary.
	unblock()
	<-done
	var next struct {
		ID string `json:"verification_id"`
	}
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &next) != nil || next.ID == "" || next.ID == firstSend.ID || f.sender.calls != 2 {
		t.Fatal("resend did not activate one new generation")
	}
	verify["verification_id"], verify["code"] = next.ID, f.sender.code(phone)
	f.request(t, "phone/verify", verify, 204)
	f.request(t, "phone/verify", verify, 409)
	proved, err := f.store.Get(f.ctx, a.AttemptID, a.Capability, a.JKT)
	if err != nil || !proved.Record.PhoneVerifiedAt.Valid || proved.Record.SmsVerificationRef != current.Record.SmsVerificationRef || !proved.Record.ExpiresAt.Time.Equal(old.Record.ExpiresAt.Time) {
		t.Fatal("verification did not persist exactly one proof for the winning generation")
	}
	f.assertInventory(t, 0, 0, 0)
}

func TestRegistrationHTTPNoAuthorityFromUncertainSendIntegration(t *testing.T) {
	f := newSignupIntegration(t)
	for _, state := range []string{"provider_unknown", "sql_committed", "sql_not_committed", "provider_rejected"} {
		t.Run(state, func(t *testing.T) {
			phone := signupRandomPhone(t)
			a := f.start(t, uuid.NewString()+"@example.com", phone)
			f.request(t, "email/verify", map[string]string{"attempt_id": a.AttemptID.String(), "token": f.mail.token}, 204)
			before, err := f.store.Get(f.ctx, a.AttemptID, a.Capability, a.JKT)
			if err != nil {
				t.Fatal("load admitted attempt")
			}
			f.sender.err = nil
			calls := f.sender.calls
			key, committed := "result_required", true
			switch state {
			case "provider_unknown":
				f.sender.err = errors.New("discarded private provider error")
				key, calls = "outcome_unknown", calls+1
			case "provider_rejected":
				f.sender.err = &smsir.Error{Reason: smsir.Throttle}
				key, calls = "send_failed", calls+1
			case "sql_committed":
				f.database.unknownCommit.Store(true)
			case "sql_not_committed":
				f.database.unknownBeforeCommit.Store(true)
				committed = false
			}
			res := f.request(t, "phone/send", signupAuthorityBody(a), 503)
			var body map[string]string
			if json.Unmarshal(res.Body.Bytes(), &body) != nil || len(body) != 1 || body["error"] != key || f.sender.calls != calls {
				t.Fatal("uncertain or rejected submission released a handle or retried")
			}
			after, err := f.store.Get(f.ctx, a.AttemptID, a.Capability, a.JKT)
			if err != nil || after.Record.SmsVerificationRef.Valid != committed || after.Record.PhoneVerifiedAt.Valid || !after.Record.ExpiresAt.Time.Equal(before.Record.ExpiresAt.Time) || !after.Record.EmailVerifiedAt.Time.Equal(before.Record.EmailVerifiedAt.Time) {
				t.Fatal("unexpected committed generation, evidence or deadline after failed submission")
			}
			f.request(t, "result", signupAuthorityBody(a), 200)
			if f.sender.calls != calls {
				t.Fatal("read-only reconciliation resubmitted SMS")
			}
		})
	}
	f.assertInventory(t, 0, 0, 0)
}

func TestRegistrationHTTPCodeExpiryBeforeCeremonyExpiryIntegration(t *testing.T) {
	f := newSignupIntegrationWithTTL(t, 2*time.Second)
	phone := signupRandomPhone(t)
	a := f.start(t, uuid.NewString()+"@example.com", phone)
	f.request(t, "email/verify", map[string]string{"attempt_id": a.AttemptID.String(), "token": f.mail.token}, 204)
	w := f.request(t, "phone/send", signupAuthorityBody(a), 200)
	var sent struct {
		ID string `json:"verification_id"`
	}
	if json.Unmarshal(w.Body.Bytes(), &sent) != nil || sent.ID == "" {
		t.Fatal("missing short-lived generation")
	}
	digest := sha256.Sum256([]byte("signup-sms\x00" + sent.ID))
	var deadline time.Time
	if err := f.database.QueryRow(f.ctx, `SELECT deadline FROM session_auth.contact_code WHERE domain='signup-sms' AND digest=$1 AND state='active'`, digest[:]).Scan(&deadline); err != nil {
		t.Fatal("short-lived generation is not active", err)
	}
	time.Sleep(time.Until(deadline) + time.Millisecond)
	body := signupAuthorityBody(a)
	body["verification_id"], body["code"] = sent.ID, f.sender.code(phone)
	w = f.request(t, "phone/verify", body, 409)
	if !strings.Contains(w.Body.String(), "restart_phone_proof") {
		t.Fatal("expired code not distinguished from a wrong code")
	}
	after, err := f.store.Get(f.ctx, a.AttemptID, a.Capability, a.JKT)
	if err != nil || !after.Record.SmsVerificationRef.Valid || after.Record.PhoneVerifiedAt.Valid || !after.Record.EmailVerifiedAt.Valid {
		t.Fatal("code expiry changed or granted SQL evidence")
	}
}

const (
	disconnectBeforeCommit int32 = iota + 1
	disconnectAfterCommit
)

// signupCommitConnection drops the real connection on either side of COMMIT.
// Only the deciding transaction uses this pool. A separate pool observes the
// durable proof claim and the resulting registration state.
type signupCommitConnection struct {
	net.Conn
	commitMessage       []byte
	fault               *atomic.Int32
	discardCommitResult atomic.Bool
}

func (c *signupCommitConnection) Write(message []byte) (int, error) {
	if bytes.Equal(message, c.commitMessage) {
		switch c.fault.Swap(0) {
		case disconnectBeforeCommit:
			_ = c.Conn.Close()
			return 0, net.ErrClosed
		case disconnectAfterCommit:
			c.discardCommitResult.Store(true)
		}
	}
	return c.Conn.Write(message)
}

func (c *signupCommitConnection) Read(message []byte) (int, error) {
	n, err := c.Conn.Read(message)
	if n > 0 && c.discardCommitResult.Load() {
		_ = c.Conn.Close()
		return 0, io.EOF
	}
	return n, err
}

func TestRegistrationHTTPUncertainPhoneVerificationKeepsDurableClaimIntegration(t *testing.T) {
	f := newSignupIntegration(t)
	witness := f.database.Pool
	config := witness.Config()
	commitMessage, err := (&pgproto3.Query{String: "commit"}).Encode(nil)
	if err != nil {
		t.Fatal(err)
	}
	var fault atomic.Int32
	dial := config.ConnConfig.DialFunc
	config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &signupCommitConnection{Conn: conn, commitMessage: commitMessage, fault: &fault}, nil
	}
	writer, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	f.database.Pool = writer
	for _, scenario := range []struct {
		name      string
		committed bool
		state     string
		fault     int32
	}{
		{name: "not_committed", state: "claimed", fault: disconnectBeforeCommit},
		{name: "committed", committed: true, state: "spent", fault: disconnectAfterCommit},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			phone := signupRandomPhone(t)
			a := f.start(t, uuid.NewString()+"@example.com", phone)
			f.request(t, "email/verify", map[string]string{"attempt_id": a.AttemptID.String(), "token": f.mail.token}, 204)
			sent := f.request(t, "phone/send", signupAuthorityBody(a), 200)
			var response struct {
				ID string `json:"verification_id"`
			}
			if err := json.Unmarshal(sent.Body.Bytes(), &response); err != nil || response.ID == "" {
				t.Fatal("missing delivered code handle", err)
			}
			proof := signupAuthorityBody(a)
			proof["verification_id"], proof["code"] = response.ID, f.sender.code(phone)
			before, err := f.store.Get(f.ctx, a.AttemptID, a.Capability, a.JKT)
			if err != nil {
				t.Fatal(err)
			}
			fault.Store(scenario.fault)
			verified := f.request(t, "phone/verify", proof, 503)
			var outcome map[string]string
			if err := json.Unmarshal(verified.Body.Bytes(), &outcome); err != nil ||
				len(outcome) != 1 || outcome["error"] != "result_required" ||
				len(verified.Result().Cookies()) != 0 || fault.Load() != 0 {
				t.Fatal("uncertain verification exposed authority")
			}
			f.request(t, "phone/verify", proof, 409)
			f.request(t, "result", signupAuthorityBody(a), 200)
			after, err := f.store.Get(f.ctx, a.AttemptID, a.Capability, a.JKT)
			if err != nil || after.Record.PhoneVerifiedAt.Valid != scenario.committed ||
				after.Record.SmsVerificationRef != before.Record.SmsVerificationRef ||
				!after.Record.ExpiresAt.Time.Equal(before.Record.ExpiresAt.Time) {
				t.Fatal("unknown outcome or result lookup changed authority", err)
			}
			digest := sha256.Sum256([]byte("signup-sms\x00" + response.ID))
			var state string
			var attempts int
			if err := witness.QueryRow(f.ctx, `SELECT state, attempts FROM session_auth.contact_code
				WHERE domain='signup-sms' AND digest=$1`, digest[:]).Scan(&state, &attempts); err != nil ||
				state != scenario.state || attempts != 0 {
				t.Fatalf("unexpected committed code state %q/%d: %v", state, attempts, err)
			}
		})
	}
	f.assertInventory(t, 0, 0, 0)
}

func TestRegistrationHTTPPublicProofReplayDoesNotAllocateIntegration(t *testing.T) {
	f := newSignupIntegration(t)
	f.sequence++
	body, _ := json.Marshal(map[string]string{"email": uuid.NewString() + "@example.com", "phone": signupRandomPhone(t), "username": signupIntegrationUsername()})
	request := httptest.NewRequest(http.MethodPost, registrationPath+"/start", bytes.NewReader(body))
	request.RemoteAddr = "[" + f.ip() + "]:12345"
	f.client.sign(t, request)
	proof := request.Header.Get("DPoP")
	boundaryServe(t, f.server, request, http.StatusCreated)
	request = httptest.NewRequest(http.MethodPost, registrationPath+"/start", bytes.NewReader(body))
	request.RemoteAddr = "[" + f.ip() + "]:12345"
	f.client.prepare(request)
	request.Header.Set("DPoP", proof)
	boundaryServe(t, f.server, request, http.StatusUnauthorized)
	var attempts int
	if f.database.QueryRow(f.ctx, "SELECT count(*) FROM registration_attempts").Scan(&attempts) != nil || attempts != 1 {
		t.Fatal("transport proof replay allocated another attempt")
	}
	f.assertInventory(t, 0, 0, 0)
}
