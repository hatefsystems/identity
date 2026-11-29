//go:build portalfixture

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/redis/go-redis/v9"

	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/keys"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
)

const fixtureRunID = "0123456789abcdef0123456789abcdef"

func TestFixtureDatabaseBoundary(t *testing.T) {
	runID := "0123456789abcdef0123456789abcdef"
	for _, dsn := range []string{
		"postgres://127.0.0.1:1234/portal_browser_" + runID + "?sslmode=disable",
		"postgresql://localhost:1234/portal_browser_" + runID,
		"postgres://[::1]:1234/portal_browser_" + runID,
	} {
		if err := validateDatabase(dsn, runID); err != nil {
			t.Fatal("valid disposable database rejected")
		}
	}
	for _, dsn := range []string{
		"postgres://127.0.0.1/identity", "postgres://db.internal/portal_browser_" + runID,
		"postgres://127.0.0.1/portal_browser_other", "postgres://127.0.0.1/portal_browser_" + runID + "?host=db.internal",
		"postgres://127.0.0.1/portal_browser_" + runID + "?dbname=identity",
		"postgres://127.0.0.1/portal_browser_" + runID + "#fragment", "host=127.0.0.1 dbname=identity",
	} {
		if validateDatabase(dsn, runID) == nil {
			t.Fatal("unsafe database accepted")
		}
	}
}

func TestFixtureCredentialMatchesCDPAndCOSE(t *testing.T) {
	handle := []byte("12345678")
	cred, id, cose, err := newCredential(handle)
	if err != nil {
		t.Fatal(err)
	}
	der, err := base64.StdEncoding.DecodeString(cred.PrivateKey)
	if err != nil {
		t.Fatal("invalid private-key encoding")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatal("CDP credential is not PKCS8")
	}
	privateKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || privateKey.Curve.Params().Name != "P-256" {
		t.Fatal("expected P-256 fixture")
	}
	var fields map[int]any
	if err := webauthncbor.Unmarshal(cose, &fields); err != nil {
		t.Fatal("invalid COSE fixture")
	}
	x, xOK := fields[-2].([]byte)
	y, yOK := fields[-3].([]byte)
	if !xOK || !yOK || sha256.Sum256(x) != sha256.Sum256(privateKey.X.FillBytes(make([]byte, 32))) || sha256.Sum256(y) != sha256.Sum256(privateKey.Y.FillBytes(make([]byte, 32))) {
		t.Fatal("COSE public key does not match CDP private key")
	}
	if cred.RPID != "localhost" || !cred.IsResidentCredential || len(id) != 32 || cred.CredentialID != base64.StdEncoding.EncodeToString(id) || cred.UserHandle != base64.StdEncoding.EncodeToString(handle) {
		t.Fatal("invalid discoverable CDP fixture")
	}
}

func TestFixtureSessionHashUsesCanonicalBase64URL(t *testing.T) {
	sum := sha256.Sum256([]byte("fixture session"))
	valid := base64.RawURLEncoding.EncodeToString(sum[:])
	if !validSessionHash(valid) {
		t.Fatal("canonical session hash was rejected")
	}
	for _, value := range []string{"", valid + "=", base64.RawURLEncoding.EncodeToString(sum[:31]), "not-a-session-hash"} {
		if validSessionHash(value) {
			t.Fatalf("invalid session hash was accepted: %q", value)
		}
	}
}

func TestFixtureCertificateIsLocalAndShortLived(t *testing.T) {
	material, err := localCertificate()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(material["cert"]))
	if block == nil {
		t.Fatal("missing local certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal("invalid local certificate")
	}
	if cert.VerifyHostname("localhost") != nil || cert.VerifyHostname("127.0.0.1") != nil || cert.VerifyHostname("example.com") == nil || cert.NotAfter.Sub(cert.NotBefore).Minutes() > 62 {
		t.Fatal("certificate escaped local test boundary")
	}
	caBlock, _ := pem.Decode([]byte(material["ca"]))
	if caBlock == nil {
		t.Fatal("missing local CA certificate")
	}
	ca, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 || cert.IsCA || cert.CheckSignatureFrom(ca) != nil {
		t.Fatal("expected separate CA and locally signed server certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: "127.0.0.1"}); err != nil {
		t.Fatal("production SMTP trust verification rejected the fixture chain")
	}
	if len(material) != 3 {
		t.Fatal("fixture must not export the CA private key")
	}
}

func TestFixtureRejectsUnarmedAndProductionRuns(t *testing.T) {
	for _, action := range []string{"login-policy", "login-seed", "login-session-state", "admin-grant"} {
		t.Setenv("PORTAL_FIXTURE_ALLOW", "")
		if run([]string{action}) == nil {
			t.Fatal("unarmed login fixture accepted")
		}
		t.Setenv("PORTAL_FIXTURE_ALLOW", "1")
		t.Setenv("PORTAL_FIXTURE_RUN_ID", fixtureRunID)
		t.Setenv("APP_ENV", "production")
		if run([]string{action}) == nil {
			t.Fatal("production login fixture accepted")
		}
	}
	for _, action := range []string{"seed", "totp-code", "migrate", "notifier-role", "deletion-state", "reclaim-totp-code", "reclaim-totp-only", "email-absent", "private-geography", "admin-policy", "admin-worker-roles", "admin-seed", "admin-audit", "admin-delivery", "admin-revoke", "admin-state", "admin-audit-failure", "admin-tamper", "admin-chain-state", "admin-revision", "admin-legal-probe", "admin-legal-seed", "admin-legal-state", "admin-legal-append", "admin-legal-cleanup"} {
		t.Run(action, func(t *testing.T) {
			t.Setenv("PORTAL_FIXTURE_ALLOW", "")
			if run([]string{action}) == nil {
				t.Fatal("unarmed fixture accepted")
			}
			t.Setenv("PORTAL_FIXTURE_ALLOW", "1")
			t.Setenv("PORTAL_FIXTURE_RUN_ID", fixtureRunID)
			t.Setenv("APP_ENV", "production")
			if run([]string{action}) == nil {
				t.Fatal("production fixture accepted")
			}
		})
	}
}

func TestAdminFixtureRequiresExplicitNonproductionMode(t *testing.T) {
	t.Setenv("PORTAL_FIXTURE_ALLOW", "1")
	t.Setenv("PORTAL_FIXTURE_RUN_ID", fixtureRunID)
	t.Setenv("APP_ENV", "test")
	t.Setenv("PORTAL_FIXTURE_ADMIN", "0")
	if run([]string{"admin-policy"}) == nil {
		t.Fatal("admin fixture accepted without explicit mode")
	}
	t.Setenv("PORTAL_FIXTURE_ADMIN", "1")
	t.Setenv("APP_ENV", "development")
	if run([]string{"admin-policy"}) == nil {
		t.Fatal("admin fixture accepted outside explicit test environment")
	}
	if policy := fixturePolicy(); !policy.Fixture || policy.Workflow != nil {
		t.Fatal("browser fixture masquerades as production governance or enables legal workflows")
	}
	for _, role := range []string{"ordinary", "support", "moderator", "dpo", "super_admin", "combined"} {
		if _, err := fixtureRoles(role); err != nil {
			t.Fatal("documented fixture role missing")
		}
	}
	if _, err := fixtureRoles("admin"); err == nil {
		t.Fatal("unrecognized privilege alias accepted")
	}
	if _, _, err := fixtureStatus("deleted"); err == nil {
		t.Fatal("unknown lifecycle state accepted")
	}
}

func TestLegalFixtureReferencesRemainRunOwnedAfterDeletion(t *testing.T) {
	seen := map[uuid.UUID]bool{}
	for _, kind := range []string{"deleted", "current", "absent"} {
		id, err := legalFixtureReference(fixtureRunID, kind)
		if err != nil || id == uuid.Nil || seen[id] {
			t.Fatal("legal fixture references must be distinct, nonzero and deterministic")
		}
		seen[id] = true
		again, _ := legalFixtureReference(fixtureRunID, kind)
		owned, err := ownedLegalReference(fixtureRunID, id.String())
		if again != id || err != nil || owned != id {
			t.Fatal("known legal reference cannot be recovered without a live account")
		}
		if _, err := ownedLegalReference(strings.Repeat("a", 32), id.String()); err == nil {
			t.Fatal("another fixture run can mutate a deleted subject")
		}
	}
	for _, raw := range []string{"", uuid.Nil.String(), uuid.NewString(), "PRIVATE-IDENTITY", "{" + uuid.NewString() + "}"} {
		if _, err := ownedLegalReference(fixtureRunID, raw); err == nil || strings.Contains(err.Error(), raw) && raw != "" {
			t.Fatal("foreign legal reference was admitted or echoed")
		}
	}
	for _, input := range [][2]string{{"", "deleted"}, {fixtureRunID, "unknown"}, {"../private", "absent"}} {
		if _, err := legalFixtureReference(input[0], input[1]); err == nil {
			t.Fatal("invalid legal fixture namespace accepted")
		}
	}
}

func TestLegalFixtureMetadataContainsOnlySupportedSyntheticDisclosures(t *testing.T) {
	metadata := legalFixtureMetadata(fixtureRunID)
	if len(metadata) != 6 {
		t.Fatal("legal fixture must exercise exactly the six supported opt-in fields")
	}
	for _, key := range []string{"client_ip", "ip_subnet", "user_agent", "device_fingerprint", "client_id", "scope"} {
		if metadata[key] == "" {
			t.Fatal("missing legal disclosure fixture")
		}
	}
	if !strings.Contains(metadata["client_id"], fixtureRunID) || !strings.Contains(metadata["user_agent"], "<img") {
		t.Fatal("legal fixture must keep run ownership and exercise inert telemetry rendering")
	}
	for _, key := range []string{"email", "identity_blind_index", "blind_index_version", "payload"} {
		if _, ok := metadata[key]; ok {
			t.Fatal("fixture exposed a forbidden attribution field")
		}
	}
}

func fixtureKEK(t *testing.T) {
	t.Helper()
	t.Setenv("APP_ENV", "test")
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal("cannot generate test KEK")
	}
	t.Setenv(config.EnvMasterKEK, base64.StdEncoding.EncodeToString(key))
	t.Setenv(config.EnvMasterKEKVersion, "37")
}

func TestFixtureEnvironmentAdmissionBeforeInputOrResources(t *testing.T) {
	t.Setenv("PORTAL_FIXTURE_ALLOW", "1")
	t.Setenv("PORTAL_FIXTURE_RUN_ID", fixtureRunID)
	t.Setenv("PORTAL_FIXTURE_ADMIN", "1")
	for _, raw := range []string{"missing", "", " ", "staging", "development ", "TEST", "production"} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv("APP_ENV", raw)
			if raw == "missing" {
				if err := os.Unsetenv("APP_ENV"); err != nil {
					t.Fatal(err)
				}
			}
			for _, action := range []string{"tls", "seed", "migrate", "admin-policy"} {
				err := run([]string{action})
				if err == nil || strings.Contains(err.Error(), "stdin") || strings.Contains(err.Error(), "PostgreSQL") {
					t.Fatalf("unsafe mode reached input/resources: %v", err)
				}
			}
		})
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	previous := os.Stdin
	os.Stdin = reader
	t.Cleanup(func() { os.Stdin = previous; _ = reader.Close() })
	for _, environment := range []string{"development", "test"} {
		t.Setenv("APP_ENV", environment)
		err := run([]string{"tls"})
		if err == nil || !strings.Contains(err.Error(), "stdin") {
			t.Fatalf("explicit local fixture mode rejected: %v", err)
		}
	}
	t.Setenv("APP_ENV", "test")
	if err := run([]string{"admin-policy"}); err == nil || !strings.Contains(err.Error(), "stdin") {
		t.Fatalf("explicit admin test fixture rejected: %v", err)
	}
	t.Setenv("APP_ENV", "development")
	if err := run([]string{"admin-policy"}); err == nil || !strings.Contains(err.Error(), "test-only") {
		t.Fatalf("admin development exemption: %v", err)
	}
}

func TestFixtureTLSRunsInExplicitLocalModesWithoutServices(t *testing.T) {
	for _, environment := range []string{"development", "test"} {
		t.Run(environment, func(t *testing.T) {
			t.Setenv("APP_ENV", environment)
			t.Setenv("PORTAL_FIXTURE_ALLOW", "1")
			t.Setenv("PORTAL_FIXTURE_RUN_ID", fixtureRunID)
			t.Setenv("DATABASE_URL", "")
			t.Setenv("REDIS_URL", "")
			t.Setenv(config.EnvMasterKEK, "")
			inputReader, inputWriter, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = inputReader.Close(); _ = inputWriter.Close() }()
			if _, err := inputWriter.WriteString("{}"); err != nil {
				t.Fatal(err)
			}
			_ = inputWriter.Close()
			outputReader, outputWriter, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = outputReader.Close(); _ = outputWriter.Close() }()
			previousInput, previousOutput := os.Stdin, os.Stdout
			os.Stdin, os.Stdout = inputReader, outputWriter
			defer func() { os.Stdin, os.Stdout = previousInput, previousOutput }()
			output := make(chan []byte, 1)
			go func() { data, _ := io.ReadAll(outputReader); output <- data }()
			err = run([]string{"tls"})
			_ = outputWriter.Close()
			data := <-output
			var material map[string]string
			if err != nil || json.Unmarshal(data, &material) != nil || material["cert"] == "" || material["key"] == "" || material["ca"] == "" {
				t.Fatal("explicit local TLS fixture failed without services")
			}
		})
	}
}

type seedTransaction struct {
	pgx.Tx
	user        db.User
	committed   bool
	rolledBack  bool
	failMFA     bool
	credentials int
}

func (s *seedTransaction) Begin(context.Context) (pgx.Tx, error) { return s, nil }
func (s *seedTransaction) Commit(context.Context) error {
	s.committed = true
	return nil
}
func (s *seedTransaction) Rollback(context.Context) error {
	s.rolledBack = true
	return nil
}
func (s *seedTransaction) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if strings.Contains(sql, "INSERT INTO webauthn_credentials") {
		s.credentials++
	}
	if strings.Contains(sql, "INSERT INTO users") {
		s.user = db.User{ID: args[0].(uuid.UUID), Email: new(args[1].(string)), Status: "active"}
	}
	if strings.Contains(sql, "is_mfa_enabled = TRUE") {
		if s.failMFA {
			return pgconn.CommandTag{}, errors.New("private driver diagnostic must not escape")
		}
		if args[0] != s.user.ID {
			return pgconn.CommandTag{}, errors.New("wrong TOTP account")
		}
		deadline, ok := args[2].(pgtype.Timestamptz)
		if !ok || !deadline.Valid || deadline.InfinityModifier != 0 || !deadline.Time.After(time.Now()) {
			return pgconn.NewCommandTag("UPDATE 0"), nil
		}
		s.user.IsMfaEnabled = true
		s.user.MfaTotpSecretEncrypted = args[1].([]byte)
	}
	return pgconn.NewCommandTag("INSERT 0 1"), nil
}

func TestLoginFixtureCredentialConfigurations(t *testing.T) {
	for _, tc := range []struct {
		scenario string
		count    int
		password bool
	}{{"password-only", 0, true}, {"passkey-only", 1, false}, {"dual", 1, true}} {
		t.Run(tc.scenario, func(t *testing.T) {
			count, password, err := loginCredentialCount(tc.scenario)
			if err != nil || count != tc.count || password != tc.password {
				t.Fatal("wrong credential configuration")
			}
			tx := &seedTransaction{}
			account, err := seedCredentialAccount(context.Background(), tx, fixtureRunID, count, false)
			if err != nil || !tx.committed || len(account.Credentials) != count || tx.credentials != count || tx.user.IsMfaEnabled {
				t.Fatal("fixture did not seed exact credential configuration")
			}
		})
	}
	if _, _, err := loginCredentialCount("legacy"); err == nil {
		t.Fatal("unrequested legacy account population admitted")
	}
	for _, count := range []int{-1, 3} {
		tx := &seedTransaction{}
		if _, err := seedCredentialAccount(context.Background(), tx, fixtureRunID, count, false); err == nil || tx.committed {
			t.Fatal("unbounded fixture credential count admitted")
		}
	}
}

func TestLoginFixtureVerifiedContactsUseProductionEvidenceBindings(t *testing.T) {
	fixtureKEK(t)
	ctx := context.Background()
	cipher, err := fixtureEncryptor()
	if err != nil {
		t.Fatal("cannot build fixture envelope")
	}
	id := uuid.New()
	for _, proof := range []struct{ channel, destination, method string }{
		{contactproof.Email, "login@" + fixtureRunID + ".example.test", contactproof.EmailLink},
		{contactproof.Phone, "+989123456789", contactproof.SMSOTP},
	} {
		blob, err := contactproof.Seal(ctx, cipher, id, proof.channel, proof.destination, proof.method, time.Now(), contactproof.OriginRegistration)
		if err != nil || bytes.Contains(blob, []byte(proof.destination)) {
			t.Fatal("contact proof was not protected")
		}
		opened, err := contactproof.Open(ctx, cipher, blob, id, proof.channel, proof.destination)
		if err != nil || opened == nil || opened.Method != proof.method {
			t.Fatal("fixture contact cannot be read by production verifier")
		}
		if _, err := contactproof.Open(ctx, cipher, blob, uuid.New(), proof.channel, proof.destination); err == nil {
			t.Fatal("another account accepted fixture contact evidence")
		}
		if _, err := contactproof.Open(ctx, cipher, blob, id, proof.channel, proof.destination+"0"); err == nil {
			t.Fatal("changed contact accepted prior proof")
		}
	}
}

func TestFixtureSeedTOTPIsOptInAndTransactional(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		fail       bool
	}{
		{"omitted", `{}`, false},
		{"disabled", `{"totp":false}`, false},
		{"enabled", `{"credentials":2,"totp":true}`, false},
		{"rollback", `{"totp":true}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var input request
			if err := json.Unmarshal([]byte(tc.body), &input); err != nil {
				t.Fatal("invalid test request")
			}
			t.Setenv(config.EnvMasterKEK, "")
			if input.TOTP {
				fixtureKEK(t)
			}
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal("cannot capture fixture JSON")
			}
			previous := os.Stdout
			os.Stdout = writer
			t.Cleanup(func() {
				os.Stdout = previous
				_ = reader.Close()
				_ = writer.Close()
			})
			tx := &seedTransaction{failMFA: tc.fail}
			err = seed(context.Background(), tx, fixtureRunID, input.Credentials, input.TOTP)
			os.Stdout = previous
			_ = writer.Close()
			output, readErr := io.ReadAll(reader)
			if readErr != nil {
				t.Fatal("cannot read captured fixture JSON")
			}
			if tc.fail {
				if err == nil || tx.committed || !tx.rolledBack || len(output) != 0 || strings.Contains(err.Error(), "private driver") {
					t.Fatal("failed TOTP seed must roll back without output or private diagnostics")
				}
				return
			}
			if err != nil || !tx.committed || tx.user.IsMfaEnabled != input.TOTP {
				t.Fatal("seed did not commit the requested factor state")
			}
			var result map[string]json.RawMessage
			if json.Unmarshal(output, &result) != nil || len(result) != 3 || result["user_id"] == nil || result["email"] == nil || result["credentials"] == nil {
				t.Fatal("seed output must retain its existing contract without TOTP material")
			}
			if input.TOTP {
				if _, err := currentTOTPCode(context.Background(), tx.user, fixtureRunID, time.Now(), false); err != nil {
					t.Fatal("seeded TOTP ciphertext is not usable")
				}
			} else if len(tx.user.MfaTotpSecretEncrypted) != 0 {
				t.Fatal("seed enabled TOTP without explicit opt-in")
			}
		})
	}
	for _, body := range []string{`{"totp":"true"}`, `{"totp":1}`, `{"totp":{}}`} {
		if json.Unmarshal([]byte(body), new(request)) == nil {
			t.Fatal("non-boolean TOTP opt-in accepted")
		}
	}
}

type fixtureUsers struct {
	mfa.UserStore
	user db.User
}

func (s fixtureUsers) GetUserByID(_ context.Context, id uuid.UUID) (db.User, error) {
	if id != s.user.ID {
		return db.User{}, pgx.ErrNoRows
	}
	return s.user, nil
}

func TestFixtureTOTPMatchesProductionMFAAndCrossReplicaReplay(t *testing.T) {
	fixtureKEK(t)
	ctx := context.Background()
	ciphertext, err := newTOTPSecret(ctx)
	if err != nil || len(ciphertext) == 0 || ciphertext[0] != 37 {
		t.Fatal("fixture must use the configured production envelope version")
	}
	user := db.User{ID: uuid.New(), Email: new("portal@" + fixtureRunID + ".example.test"), Status: "active", IsMfaEnabled: true, MfaTotpSecretEncrypted: ciphertext}
	enc, err := fixtureEncryptor()
	if err != nil {
		t.Fatal("cannot construct production-compatible decryptor")
	}
	secret, err := enc.Decrypt(ctx, ciphertext)
	if err != nil || len(secret) != 32 || bytes.Contains(ciphertext, secret) {
		t.Fatal("expected an encrypted production TOTP secret")
	}
	defer clear(secret)
	now := time.Now()
	code, err := currentTOTPCode(ctx, user, fixtureRunID, now, false)
	if err != nil || !totp.ValidateCode(string(secret), code.Code, now, 0) {
		t.Fatal("fixture code must match the real TOTP engine")
	}
	encoded, err := json.Marshal(code)
	var output map[string]json.RawMessage
	if err != nil || json.Unmarshal(encoded, &output) != nil || len(output) != 2 || output["code"] == nil || output["expires_at"] == nil || bytes.Contains(encoded, secret) {
		t.Fatal("current-code JSON must contain only code and step boundary")
	}
	boundary := now.UTC().Truncate(30 * time.Second).Add(30 * time.Second)
	if code.ExpiresAt != boundary {
		t.Fatal("incorrect current-step boundary")
	}
	next, err := currentTOTPCode(ctx, user, fixtureRunID, boundary, false)
	if err != nil || next.ExpiresAt != boundary.Add(30*time.Second) || !totp.ValidateCode(string(secret), next.Code, boundary, 0) {
		t.Fatal("fixture must follow the real clock without rotating or resetting the secret")
	}
	redisServer := miniredis.RunT(t)
	hmacKey := make([]byte, 32)
	if _, err := rand.Read(hmacKey); err != nil {
		t.Fatal("cannot generate test replay key")
	}
	active, err := keys.NewEphemeralES256()
	if err != nil {
		t.Fatal("cannot generate test signing key")
	}
	nextKey, err := keys.NewEphemeralES256()
	if err != nil {
		t.Fatal("cannot generate test next signing key")
	}
	keyStore, err := keys.NewManager(active, nextKey, nil)
	if err != nil {
		t.Fatal("cannot create test key manager")
	}
	for replica := range 2 {
		client := redis.NewClient(&redis.Options{Addr: redisServer.Addr(), ContextTimeoutEnabled: true, MaxRetries: -1})
		t.Cleanup(func() { _ = client.Close() })
		guard, err := stepup.NewRedisReplayGuard(client, hmacKey)
		if err != nil {
			t.Fatal("cannot create production replay guard")
		}
		replicaEncryptor, err := fixtureEncryptor()
		if err != nil {
			t.Fatal("cannot create independent replica encryptor")
		}
		users := fixtureUsers{user: user}
		mfaService, err := mfa.New(mfa.Config{}, users, replicaEncryptor)
		if err != nil {
			t.Fatal("cannot create production MFA service")
		}
		svc, err := stepup.New(stepup.Config{Issuer: "https://localhost:43210"}, keyStore, users, nil, mfaService, guard)
		if err != nil {
			t.Fatal("cannot create production step-up service")
		}
		again, err := currentTOTPCode(ctx, user, fixtureRunID, now, false)
		if err != nil || again != code {
			t.Fatal("code retrieval changed the factor or consumed replay state")
		}
		grant, _, err := svc.Verify(ctx, stepup.VerifyParams{UserID: user.ID, SessionID: uuid.NewString(), Method: stepup.MethodTOTP, Code: again.Code})
		if replica == 0 && (err != nil || grant == "") {
			t.Fatal("real MFA and step-up must accept the first fixture code")
		}
		if replica == 1 && (!errors.Is(err, stepup.ErrCodeReplayed) || grant != "") {
			t.Fatal("the second replica must reject the same code even in a different session")
		}
	}
}

func TestFixtureTOTPRefusesForeignInactiveMissingAndCorruptFactors(t *testing.T) {
	fixtureKEK(t)
	ciphertext, err := newTOTPSecret(context.Background())
	if err != nil {
		t.Fatal("cannot create test ciphertext")
	}
	for name, mutate := range map[string]func(*testing.T, *db.User){
		"foreign":    func(_ *testing.T, u *db.User) { u.Email = new("portal@another-run.example.test") },
		"suffix":     func(_ *testing.T, u *db.User) { u.Email = new(*u.Email + ".invalid") },
		"absent":     func(_ *testing.T, u *db.User) { u.Email = nil },
		"deleted":    func(_ *testing.T, u *db.User) { u.DeletedAt.Valid = true },
		"missing":    func(_ *testing.T, u *db.User) { u.ID = uuid.Nil },
		"inactive":   func(_ *testing.T, u *db.User) { u.Status = "suspended" },
		"disabled":   func(_ *testing.T, u *db.User) { u.IsMfaEnabled = false },
		"no secret":  func(_ *testing.T, u *db.User) { u.MfaTotpSecretEncrypted = nil },
		"tampered":   func(_ *testing.T, u *db.User) { u.MfaTotpSecretEncrypted[len(ciphertext)-1] ^= 1 },
		"malformed":  func(_ *testing.T, u *db.User) { u.MfaTotpSecretEncrypted = []byte("private malformed ciphertext") },
		"wrong KEK":  func(t *testing.T, _ *db.User) { fixtureKEK(t) },
		"bad config": func(t *testing.T, _ *db.User) { t.Setenv(config.EnvMasterKEKVersion, "private invalid version") },
	} {
		t.Run(name, func(t *testing.T) {
			user := db.User{ID: uuid.New(), Email: new("portal@" + fixtureRunID + ".example.test"), Status: "active", IsMfaEnabled: true, MfaTotpSecretEncrypted: bytes.Clone(ciphertext)}
			mutate(t, &user)
			output, err := currentTOTPCode(context.Background(), user, fixtureRunID, time.Now(), false)
			if err == nil || output != (totpCode{}) || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid fixture factor must fail without a code or private diagnostic")
			}
		})
	}
}

func TestFixturePendingTOTPIsExplicitOwnedAndWithinOriginalWindow(t *testing.T) {
	fixtureKEK(t)
	ctx := context.Background()
	ciphertext, err := newTOTPSecret(ctx)
	if err != nil {
		t.Fatal("cannot create pending fixture factor")
	}
	now := time.Now()
	user := db.User{
		ID: uuid.New(), Email: new("pending@" + fixtureRunID + ".example.test"), Status: "pending_deletion",
		DeletedAt:    pgtype.Timestamptz{Time: now.Add(-time.Hour), Valid: true},
		IsMfaEnabled: true, MfaTotpSecretEncrypted: ciphertext,
	}
	code, err := currentTOTPCode(ctx, user, fixtureRunID, now, true)
	if err != nil || len(code.Code) != 6 {
		t.Fatal("owned pending fixture cannot obtain a recovery code")
	}
	if _, err := currentTOTPCode(ctx, user, fixtureRunID, now, false); err == nil {
		t.Fatal("ordinary TOTP action accepted a deleted account")
	}
	enc, err := fixtureEncryptor()
	if err != nil {
		t.Fatal("cannot load fixture decryptor")
	}
	secret, err := enc.Decrypt(ctx, ciphertext)
	if err != nil || !totp.ValidateCode(string(secret), code.Code, now, 0) {
		t.Fatal("pending fixture code diverges from production TOTP")
	}
	clear(secret)
	for name, mutate := range map[string]func(*db.User){
		"active":    func(u *db.User) { u.Status = "active"; u.DeletedAt.Valid = false },
		"suspended": func(u *db.User) { u.Status = "suspended" },
		"foreign":   func(u *db.User) { u.Email = new("foreign@another.example.test") },
		"absent":    func(u *db.User) { u.Email = nil },
		"no-date":   func(u *db.User) { u.DeletedAt.Valid = false },
		"future":    func(u *db.User) { u.DeletedAt.Time = now.Add(time.Second) },
		"deadline":  func(u *db.User) { u.DeletedAt.Time = now.Add(-720 * time.Hour) },
		"expired":   func(u *db.User) { u.DeletedAt.Time = now.Add(-721 * time.Hour) },
		"disabled":  func(u *db.User) { u.IsMfaEnabled = false },
	} {
		t.Run(name, func(t *testing.T) {
			copy := user
			mutate(&copy)
			if output, err := currentTOTPCode(ctx, copy, fixtureRunID, now, true); err == nil || output != (totpCode{}) {
				t.Fatal("ineligible account yielded a pending recovery code")
			}
		})
	}
}

func TestFixtureAuditBoundary(t *testing.T) {
	t.Setenv(config.EnvAuditStreamName, "PORTAL_BROWSER_AUDIT_"+fixtureRunID)
	t.Setenv(config.EnvAuditSubject, "identity.audit.logs")
	for _, endpoint := range []string{"nats://127.0.0.1:4222", "nats://localhost:43210", "nats://[::1]:43210"} {
		t.Setenv(config.EnvNATSURL, endpoint)
		if _, err := fixtureAuditConfig(fixtureRunID); err != nil {
			t.Fatal("valid fixture audit configuration rejected")
		}
	}
	for _, endpoint := range []string{"", "nats://remote.test:4222", "tls://localhost:4222", "nats://localhost", "nats://localhost:0", "nats://localhost:65536", "nats://user:private@localhost:4222", "nats://localhost:4222/path", "nats://localhost:4222?", "nats://localhost:4222?token=private", "nats://localhost:4222#private"} {
		t.Setenv(config.EnvNATSURL, endpoint)
		if _, err := fixtureAuditConfig(fixtureRunID); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatal("unsafe NATS endpoint accepted or disclosed")
		}
	}
	t.Setenv(config.EnvNATSURL, "nats://localhost:4222")
	for _, name := range []string{"IDENTITY_AUDIT", "PORTAL_BROWSER_AUDIT", "PORTAL_BROWSER_AUDIT_another-run"} {
		t.Setenv(config.EnvAuditStreamName, name)
		if _, err := fixtureAuditConfig(fixtureRunID); err == nil {
			t.Fatal("unowned audit stream accepted")
		}
	}
}

type fixtureJetStream struct {
	jetstream.JetStream
	streams  int
	foreign  bool
	failure  bool
	created  *jetstream.StreamConfig
	lookedUp string
}

func (s *fixtureJetStream) AccountInfo(context.Context) (*jetstream.AccountInfo, error) {
	if s.failure {
		return nil, errors.New("private broker diagnostic")
	}
	info := &jetstream.AccountInfo{}
	info.Streams = s.streams
	return info, nil
}
func (s *fixtureJetStream) Stream(_ context.Context, name string) (jetstream.Stream, error) {
	s.lookedUp = name
	if s.foreign {
		return nil, jetstream.ErrStreamNotFound
	}
	return nil, nil
}
func (s *fixtureJetStream) CreateOrUpdateStream(_ context.Context, cfg jetstream.StreamConfig) (jetstream.Stream, error) {
	s.created = &cfg
	return nil, nil
}

func TestFixtureAuditStreamUsesProductionPolicyWithoutClaimingForeignStreams(t *testing.T) {
	t.Setenv(config.EnvNATSURL, "nats://localhost:43210")
	t.Setenv(config.EnvAuditStreamName, "PORTAL_BROWSER_AUDIT_"+fixtureRunID)
	cfg, err := fixtureAuditConfig(fixtureRunID)
	if err != nil {
		t.Fatal("cannot load fixture audit config")
	}
	for _, js := range []*fixtureJetStream{{}, {streams: 1}, {streams: 1, foreign: true}, {streams: 2}, {failure: true}} {
		err := ensureAuditStream(context.Background(), js, cfg)
		if js.foreign || js.streams > 1 || js.failure {
			if err == nil || js.created != nil || strings.Contains(err.Error(), "private") {
				t.Fatal("fixture must not change an unowned or unavailable broker")
			}
			continue
		}
		stream := js.created
		if err != nil || stream == nil || stream.Name != cfg.StreamName || (js.streams == 1 && js.lookedUp != cfg.StreamName) {
			t.Fatal("fixture must provision only its own stream, idempotently")
		}
		if len(stream.Subjects) != 1 || stream.Subjects[0] != config.StreamSubjectPattern || stream.Retention != jetstream.WorkQueuePolicy || stream.Storage != jetstream.FileStorage || stream.Discard != jetstream.DiscardNew || stream.MaxAge != 0 || !stream.DenyDelete || !stream.DenyPurge || stream.MaxBytes != cfg.StreamMaxBytes || stream.Duplicates != cfg.DuplicateWindow || stream.Replicas != 1 {
			t.Fatal("fixture audit topology diverges from the production helper")
		}
	}
}
