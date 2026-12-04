package smsotp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactadmission"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
)

const signupDomain = "signup-sms"

// SignupStore is the primary SQL authority for signup codes and their shared budgets.
type SignupStore interface {
	Reserve(context.Context, contactadmission.Code, []contactadmission.Budget, int, bool) error
	ActivateTx(context.Context, pgx.Tx, string, string) error
	Get(context.Context, string, string) ([]byte, error)
	Verify(context.Context, string, string, []byte, []byte) (contactadmission.Claim, error)
	SpendTx(context.Context, pgx.Tx, contactadmission.Claim) error
}

// SendSignupCode submits once after admit makes the inactive reservation current.
// The activation callback rechecks and activates that generation in its deciding
// SQL transaction after provider acceptance.
func (s *Service) SendSignupCode(ctx context.Context, attemptID uuid.UUID, jkt, phone, clientIP string, expiresAt time.Time, admit, activate func(context.Context, string) error) (string, error) {
	if !s.DeliveryEnabled() || !s.cfg.SignupEnabled {
		return "", ErrDisabled
	}
	if missingDependency(s.cfg.SignupStore) || admit == nil || activate == nil {
		return "", ErrUnavailable
	}
	binding := OTPBinding{PurposeSignup, attemptID.String(), jkt}
	if !validBinding(binding) || !ContactDestinationSupported(phone) {
		return "", ErrNoActiveCode
	}
	now := time.Now()
	deadline := expiresAt.UTC().Truncate(time.Millisecond)
	if ceiling := now.Add(s.cfg.CodeTTL).UTC().Truncate(time.Millisecond); ceiling.Before(deadline) {
		deadline = ceiling
	}
	if deadline.Sub(now) < time.Second {
		return "", ErrNoActiveCode
	}
	code, err := generateCode()
	if err != nil {
		return "", ErrUnavailable
	}
	id, err := generateVerificationID()
	if err != nil {
		return "", ErrUnavailable
	}
	record := OTPRecord{OTPBinding: binding, Phone: phone, ExpiresAtMillis: deadline.UnixMilli()}
	payload := signupPayload(record)
	defer clear(payload)
	verifier := s.hashSignupCode(id, record, code)
	defer clear(verifier)
	budgets := []contactadmission.Budget{
		{Key: subnetRateKey(ratelimit.Subnet(clientIP)), Limit: s.cfg.PerSubnetPerHour, Window: time.Hour},
		{Key: phoneRateKey(phone, "1m"), Limit: s.cfg.PerPhonePerMinute, Window: time.Minute},
		{Key: phoneRateKey(phone, "1h"), Limit: s.cfg.PerPhonePerHour, Window: time.Hour},
		{Key: "rate:otp:global:1d", Limit: s.cfg.GlobalPerDay, Window: 24 * time.Hour},
	}
	if err := s.cfg.SignupStore.Reserve(ctx, contactadmission.Code{
		Domain: signupDomain, Handle: id, LockKey: lockoutKey(phone), Payload: payload, Verifier: verifier,
		Deadline: deadline, MaxAttempts: s.cfg.MaxAttempts, Lockout: s.cfg.LockoutTTL,
	}, budgets, s.cfg.MaxPendingSignup, true); err != nil {
		return "", signupStoreError(err)
	}
	if err := admit(ctx, id); err != nil {
		return "", err
	}
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		return "", ErrNoActiveCode
	}
	if err := deliverContactCode(ctx, s.sender, phone, code, deadline); err != nil {
		return "", err
	}
	if !time.Now().Before(deadline) || activate(ctx, id) != nil {
		return "", ErrOutcomeUnknown
	}
	return id, nil
}

// ActivateSignupCodeTx activates this reservation only as part of the caller's
// locked registration transaction after delivery acceptance.
func (s *Service) ActivateSignupCodeTx(ctx context.Context, tx pgx.Tx, id string) error {
	if s == nil || !s.cfg.SignupEnabled || missingDependency(s.cfg.SignupStore) {
		return ErrDisabled
	}
	return signupStoreError(s.cfg.SignupStore.ActivateTx(ctx, tx, signupDomain, id))
}

// ConsumeSignupCode irreversibly claims matching proof for the exact attempt,
// JKT and frozen phone. The claim is not ownership until spent in the caller tx.
func (s *Service) ConsumeSignupCode(ctx context.Context, attemptID uuid.UUID, jkt, phone, id, code string) (contactadmission.Claim, error) {
	if s == nil || !s.cfg.SignupEnabled || missingDependency(s.cfg.SignupStore) {
		return contactadmission.Claim{}, ErrDisabled
	}
	if !ContactDestinationSupported(phone) {
		return contactadmission.Claim{}, ErrInvalidPhone
	}
	binding := OTPBinding{PurposeSignup, attemptID.String(), jkt}
	if !validBinding(binding) || !validVerificationID(id) {
		return contactadmission.Claim{}, ErrNoActiveCode
	}
	if len(code) != 6 || strings.IndexFunc(code, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return contactadmission.Claim{}, ErrInvalidCode
	}
	payload, err := s.cfg.SignupStore.Get(ctx, signupDomain, id)
	if err != nil {
		return contactadmission.Claim{}, signupStoreError(err)
	}
	defer clear(payload)
	if len(payload) <= sha256.Size || len(payload) > sha256.Size+19 {
		return contactadmission.Claim{}, ErrNoActiveCode
	}
	expiresAtMillis, err := strconv.ParseInt(string(payload[sha256.Size:]), 10, 64)
	if err != nil || expiresAtMillis <= 0 {
		return contactadmission.Claim{}, ErrNoActiveCode
	}
	record := OTPRecord{OTPBinding: binding, Phone: phone, ExpiresAtMillis: expiresAtMillis}
	expected := signupPayload(record)
	defer clear(expected)
	if !bytes.Equal(payload, expected) {
		return contactadmission.Claim{}, ErrNoActiveCode
	}
	candidate := s.hashSignupCode(id, record, code)
	defer clear(candidate)
	claim, err := s.cfg.SignupStore.Verify(ctx, signupDomain, id, expected, candidate)
	if err != nil {
		return contactadmission.Claim{}, signupStoreError(err)
	}
	if !claim.Deadline.Equal(time.UnixMilli(record.ExpiresAtMillis)) {
		return contactadmission.Claim{}, ErrNoActiveCode
	}
	return claim, nil
}

// SpendSignupCodeTx spends a claimed signup proof in the locked attempt tx.
func (s *Service) SpendSignupCodeTx(ctx context.Context, tx pgx.Tx, claim contactadmission.Claim) error {
	if s == nil || !s.cfg.SignupEnabled || missingDependency(s.cfg.SignupStore) {
		return ErrDisabled
	}
	return signupStoreError(s.cfg.SignupStore.SpendTx(ctx, tx, claim))
}

func signupPayload(rec OTPRecord) []byte {
	binding := sha256.Sum256([]byte(strings.Join([]string{rec.Purpose, rec.OwnerID, rec.BindingID, rec.Phone}, "\x00")))
	return strconv.AppendInt(binding[:], rec.ExpiresAtMillis, 10)
}

func (s *Service) hashSignupCode(id string, rec OTPRecord, code string) []byte {
	// Canonical fields exclude the delimiter; the proof binds the generation's
	// handle and original deadline as well as its pre-account owner.
	mac := hmac.New(sha256.New, s.cfg.HashPepper)
	_, _ = mac.Write([]byte(strings.Join([]string{"smsotp:v1", rec.Purpose, "sms", rec.OwnerID, rec.BindingID, rec.Phone, id, strconv.FormatInt(rec.ExpiresAtMillis, 10), code}, "\x00")))
	return mac.Sum(nil)
}

func signupStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, contactadmission.ErrInactive):
		return ErrNoActiveCode
	case errors.Is(err, contactadmission.ErrIncorrect):
		return ErrInvalidCode
	case errors.Is(err, contactadmission.ErrLocked):
		return ErrLockedOut
	case errors.Is(err, contactadmission.ErrLimited):
		return ErrRateLimited
	case errors.Is(err, contactadmission.ErrOutcomeUnknown):
		return ErrOutcomeUnknown
	default:
		return ErrUnavailable
	}
}
