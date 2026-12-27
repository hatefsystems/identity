package accountpolicy

import (
	"context"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/password"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

// PasskeyHandleSize is the byte width of an account's opaque WebAuthn handle.
const PasskeyHandleSize = 8

// ManagementState is read from the account's deciding transaction. A writer
// copies it and updates only the fields that its verified mutation will change.
type ManagementState struct {
	State
	Username      string
	Email         *contactproof.Evidence
	Phone         *contactproof.Evidence
	StoredKeys    int
	PasswordRoute bool
	MFARequired   bool
	EligibleKeys  map[string]struct{}
}

// CheckResulting enforces the self-service management policy. The current
// privileged evidence provider is closed until T17A. Ordinary TOTP disable
// is a distinct strongly authorized operation under the existing MFA contract.
func (s ManagementState) CheckResulting() error {
	if s.Privileged {
		return ErrLastFactor
	}
	if err := s.Check(); err != nil {
		return err
	}
	if s.Username == "" {
		return username.ErrUnavailable
	}
	if s.MFARequired && !s.TOTP {
		return ErrLastFactor
	}
	if s.Email == nil && s.Phone == nil {
		return ErrLastVerifiedContact
	}
	return nil
}

// WithPassword evaluates the proposed verifier using the same format admission
// as login. The immutable username and route policy come from the locked read.
func (s ManagementState) WithPassword(hash *string) ManagementState {
	s.Password = s.PasswordRoute && s.Username != "" && hash != nil && password.SupportedHash(*hash)
	return s
}

// WithoutPasskey subtracts an eligible credential by its authoritative ID.
func (s ManagementState) WithoutPasskey(id []byte) ManagementState {
	if _, eligible := s.EligibleKeys[string(id)]; eligible {
		s.Passkeys--
	}
	return s
}

// ManagementGuard acquires username authority independently of whether password
// login is enabled. Acquire it before taking the account advisory lock.
func (p Policy) ManagementGuard(ctx context.Context, tx pgx.Tx) (username.GuardAuthority, error) {
	if p.Usernames == nil {
		if p.PasswordLoginEnabled {
			return username.GuardAuthority{}, username.ErrUnavailable
		}
		return username.GuardAuthority{}, username.AcquireOwnershipGuard(ctx, tx)
	}
	return p.Usernames.GuardAuthority(ctx, tx)
}

// EligiblePasskey checks whether the stored material can participate in
// sign-in. Actual UV is verified on each assertion. Historical UV, attestation
// labels and backup flags cannot establish privileged evidence.
func EligiblePasskey(handle, id, key []byte) bool {
	if len(handle) != PasskeyHandleSize || len(id) == 0 || len(id) > 1024 {
		return false
	}
	parsed, err := webauthncose.ParsePublicKey(key)
	if err != nil {
		return false
	}
	if rsa, ok := parsed.(webauthncose.RSAPublicKeyData); ok {
		switch webauthncose.COSEAlgorithmIdentifier(rsa.Algorithm) {
		case webauthncose.AlgRS1, webauthncose.AlgRS256, webauthncose.AlgRS384, webauthncose.AlgRS512,
			webauthncose.AlgPS256, webauthncose.AlgPS384, webauthncose.AlgPS512:
			return true
		default:
			return false
		}
	}
	return true
}

// ReadManagement reads protection after the caller has acquired the account
// advisory and row locks. It shares the caller's connection and transaction.
func (p Policy) ReadManagement(ctx context.Context, tx pgx.Tx, user db.User, authority username.GuardAuthority) (ManagementState, error) {
	if err := session.RequireRepairBarrierClearTx(ctx, tx, user.ID); err != nil {
		return ManagementState{}, err
	}
	q := db.New(tx)
	name, err := p.Usernames.GetInTx(ctx, tx, user.ID, user.AuthVersion, authority)
	if err != nil {
		return ManagementState{}, err
	}
	keys, err := q.ListWebauthnCredentialsByUser(ctx, user.ID)
	if err != nil {
		return ManagementState{}, err
	}
	privileged, err := q.UserHasPrivilegedRole(ctx, user.ID)
	if err != nil {
		return ManagementState{}, err
	}
	s := ManagementState{
		PasswordRoute: p.PasswordLoginEnabled, StoredKeys: len(keys), MFARequired: user.IsMfaEnabled,
		State: State{Privileged: privileged},
	}
	if name != nil {
		s.Username = name.Display
	}
	s.EligibleKeys = make(map[string]struct{}, len(keys))
	for _, key := range keys {
		if key.UserVerified && key.UserPresent && EligiblePasskey(user.WebauthnUserHandle, key.ID, key.PublicKey) {
			s.Passkeys++
			s.EligibleKeys[string(key.ID)] = struct{}{}
		}
	}
	if user.IsMfaEnabled && len(user.MfaTotpSecretEncrypted) > 0 && p.ContactCipher != nil {
		secret, err := p.ContactCipher.Decrypt(ctx, user.MfaTotpSecretEncrypted)
		if err == nil {
			_, err = totp.GenerateCode(string(secret), time.Unix(0, 0))
			s.TOTP = err == nil
		}
		clear(secret)
	}
	s = s.WithPassword(user.PasswordHash)
	if user.Email != nil {
		s.Email, err = contactproof.Read(ctx, q, p.ContactCipher, user.ID, contactproof.Email)
		if err != nil && !errors.Is(err, contactproof.ErrInvalid) {
			return ManagementState{}, err
		}
	}
	if len(user.PhoneEncrypted) != 0 {
		s.Phone, err = contactproof.Read(ctx, q, p.ContactCipher, user.ID, contactproof.Phone)
		if err != nil && !errors.Is(err, contactproof.ErrInvalid) {
			return ManagementState{}, err
		}
	}
	return s, nil
}
