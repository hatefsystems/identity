//go:build integration

// Package testaccount creates protected identities only in test-owned databases.
package testaccount

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

// Policy installs a synthetic namespace in a disposable test database.
func Policy(ctx context.Context, t *testing.T, pool *pgxpool.Pool, cipher contactproof.Cipher) accountpolicy.Policy {
	t.Helper()
	n, err := username.New(username.Policy{
		ID: uuid.New(), Normalization: username.NormalizationV1, MinLetters: 1, MaxCodePoints: 40, ReservedNames: []string{},
		Folds: []username.Fold{{From: "\u064a", To: "\u06cc"}, {From: "\u0643", To: "\u06a9"}, {From: "\u0624", To: "\u0648"}, {From: "\u0626", To: "\u06cc"}},
	}, `[\x{0628}\x{0633}\x{0639}\x{0642}]+`, bytes.Repeat([]byte{0x53}, 32), "factor-management-test")
	if err != nil {
		t.Fatal(err)
	}
	a := n.Authority()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO username_policy_artifacts(policy_id,fingerprint,artifact) VALUES($1,$2,$3)`, []any{a.PolicyID, a.Fingerprint[:], n.CanonicalArtifact()}},
		{`INSERT INTO username_lookup_keys(key_id,key_verifier) VALUES($1,$2)`, []any{a.KeyID, a.KeyVerifier[:]}},
		{`UPDATE username_active_policy SET policy_id=$1,fingerprint=$2,epoch=1,key_id=$3,key_verifier=$4,admission_state='open' WHERE singleton`, []any{a.PolicyID, a.Fingerprint[:], a.KeyID, a.KeyVerifier[:]}},
	} {
		if _, err := pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	names, err := username.NewStore(pool, cipher, n)
	if err != nil {
		t.Fatal(err)
	}
	return accountpolicy.Policy{Usernames: names, ContactCipher: cipher}
}

// AssignUsername gives a fixture its immutable protected identifier.
func AssignUsername(ctx context.Context, t *testing.T, pool *pgxpool.Pool, policy accountpolicy.Policy, user db.User) {
	t.Helper()
	name := make([]rune, 32)
	letters := []rune("بسعق")
	for i, b := range user.ID {
		name[2*i] = letters[b&3]
		name[2*i+1] = letters[b>>2&3]
	}
	value, err := policy.Usernames.Normalizer().Normalize(string(name))
	if err != nil {
		t.Fatal(err)
	}
	err = pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return policy.Usernames.Assign(ctx, tx, user.ID, user.AuthVersion, value)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// VerifyEmail stores exact verification evidence for the fixture mailbox.
func VerifyEmail(ctx context.Context, t *testing.T, q *db.Queries, cipher contactproof.Cipher, user db.User) {
	t.Helper()
	proof, err := contactproof.Seal(ctx, cipher, user.ID, contactproof.Email, *user.Email, contactproof.EmailLink, time.Now().Add(-time.Minute), contactproof.OriginRegistration)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.PutContactVerificationEvidence(ctx, db.PutContactVerificationEvidenceParams{UserID: user.ID, Channel: contactproof.Email, EvidenceEncrypted: proof}); err != nil {
		t.Fatal(err)
	}
}

// CreatePasskey stores usable fixture public material and its account handle.
func CreatePasskey(ctx context.Context, t *testing.T, q *db.Queries, id uuid.UUID) []byte {
	t.Helper()
	if _, err := q.SetWebauthnUserHandle(ctx, db.SetWebauthnUserHandleParams{
		ID: id, WebauthnUserHandle: id[:accountpolicy.PasskeyHandleSize],
	}); err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := key.PublicKey().Bytes()
	encoded, err := webauthncbor.Marshal(map[int]any{
		1: 2, 3: -7, -1: 1,
		-2: public[1:33],
		-3: public[33:65],
	})
	if err != nil {
		t.Fatal(err)
	}
	keyID := []byte(fmt.Sprintf("fixture-%s", uuid.New()))
	if _, err := q.CreateWebauthnCredential(ctx, db.CreateWebauthnCredentialParams{
		ID: keyID, UserID: id, PublicKey: encoded, AttestationType: "none",
		UserPresent: true, UserVerified: true,
	}); err != nil {
		t.Fatal(err)
	}
	return keyID
}

// SeedAssociation installs matching synthetic history in the disposable owner
// fixture. Runtime logins have no direct history write privileges.
func SeedAssociation(ctx context.Context, t *testing.T, pool *pgxpool.Pool, cipher contactproof.Cipher, id uuid.UUID, channel string) {
	t.Helper()
	proof, err := contactproof.Read(ctx, db.New(pool), cipher, id, channel)
	if err != nil || proof == nil {
		t.Fatal("missing fixture evidence", err)
	}
	birth := proof.Origin == contactproof.OriginRegistration
	eligible := proof.VerifiedAt
	if !birth {
		eligible = eligible.Add(24 * time.Hour)
	}
	res, err := pool.Exec(ctx, `INSERT INTO contact_associations(user_id,channel,verification_sha256,verified_at,method,initial_registration,recovery_eligible_at,auth_version)
    SELECT user_id,channel,sha256(evidence_encrypted),$3,$4,$5,$6,auth_version FROM contact_verification_evidence JOIN users ON id=user_id WHERE user_id=$1 AND channel=$2`, id, channel, proof.VerifiedAt, proof.Method, birth, eligible)
	if err != nil || res.RowsAffected() != 1 {
		t.Fatal("seed association", err)
	}
}

// MatureEmail supplies a verified survivor for lifecycle tests without a
// clock override or editing a committed cooldown.
func MatureEmail(ctx context.Context, t *testing.T, pool *pgxpool.Pool, cipher contactproof.Cipher, user db.User) {
	t.Helper()
	blob, err := contactproof.Seal(ctx, cipher, user.ID, contactproof.Email, *user.Email, contactproof.EmailOTP, time.Now().Add(-25*time.Hour), contactproof.OriginMaintenance)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.New(pool).PutContactVerificationEvidence(ctx, db.PutContactVerificationEvidenceParams{UserID: user.ID, Channel: contactproof.Email, EvidenceEncrypted: blob}); err != nil {
		t.Fatal(err)
	}
	SeedAssociation(ctx, t, pool, cipher, user.ID, contactproof.Email)
}
