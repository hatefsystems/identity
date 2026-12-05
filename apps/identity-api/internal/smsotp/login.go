package smsotp

import (
	"context"
	"strings"
	"time"

	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
)

// DeliveryBudget names an existing sliding-window spend bucket shared with signup.
type DeliveryBudget struct {
	Key    string
	Limit  int
	Window time.Duration
}

// LoginPolicy exposes shared contact delivery bounds, not login authority.
type LoginPolicy struct {
	CodeTTL     time.Duration
	MaxAttempts int
	LockoutTTL  time.Duration
	LockoutKey  string
	Budgets     []DeliveryBudget
}

// DeletionDeliveryEnabled requires the separate deletion-template sender.
func (s *Service) DeletionDeliveryEnabled() bool {
	return s != nil && s.cfg.DeletionSender != nil
}

// ContactDeletionTTL exposes the same stricter SMS lifetime, without delivery.
func (s *Service) ContactDeletionTTL() time.Duration {
	if !s.DeletionDeliveryEnabled() {
		return 0
	}
	return s.cfg.CodeTTL
}

// ContactDeletionPolicy reuses the exact signup/enrollment spend and lockout
// keys. The caller must reserve them atomically with its deletion challenge.
func (s *Service) ContactDeletionPolicy(phone, sourceIP string) (LoginPolicy, error) {
	if !s.DeletionDeliveryEnabled() {
		return LoginPolicy{}, ErrDisabled
	}
	return s.contactPolicy(phone, sourceIP)
}

// PasswordChangeDeliveryEnabled requires its separately configured sender.
func (s *Service) PasswordChangeDeliveryEnabled() bool {
	return s != nil && s.cfg.PasswordChangeSender != nil
}

// ContactPasswordChangeTTL exposes shared SMS bounds without issuing a proof.
func (s *Service) ContactPasswordChangeTTL() time.Duration {
	if !s.PasswordChangeDeliveryEnabled() {
		return 0
	}
	return s.cfg.CodeTTL
}

// ContactPasswordChangePolicy shares signup/enrollment quotas and lockout.
func (s *Service) ContactPasswordChangePolicy(phone, sourceIP string) (LoginPolicy, error) {
	if !s.PasswordChangeDeliveryEnabled() {
		return LoginPolicy{}, ErrDisabled
	}
	return s.contactPolicy(phone, sourceIP)
}

// FirstPasskeyDeliveryEnabled requires the separate first-passkey template sender.
func (s *Service) FirstPasskeyDeliveryEnabled() bool {
	return s != nil && s.cfg.FirstPasskeySender != nil
}

// ContactFirstPasskeyTTL exposes shared bounds, without issuing authority.
func (s *Service) ContactFirstPasskeyTTL() time.Duration {
	if !s.FirstPasskeyDeliveryEnabled() {
		return 0
	}
	return s.cfg.CodeTTL
}

// ContactFirstPasskeyPolicy retains the existing cross-purpose spend and lockout.
func (s *Service) ContactFirstPasskeyPolicy(phone, sourceIP string) (LoginPolicy, error) {
	if !s.FirstPasskeyDeliveryEnabled() {
		return LoginPolicy{}, ErrDisabled
	}
	return s.contactPolicy(phone, sourceIP)
}

// MFAEnrollmentDeliveryEnabled requires a separately configured enrollment template.
func (s *Service) MFAEnrollmentDeliveryEnabled() bool {
	return s != nil && s.cfg.MFAEnrollmentSender != nil
}

// ContactMFAEnrollmentTTL exposes shared bounds without issuing authority.
func (s *Service) ContactMFAEnrollmentTTL() time.Duration {
	if !s.MFAEnrollmentDeliveryEnabled() {
		return 0
	}
	return s.cfg.CodeTTL
}

// ContactMFAEnrollmentPolicy preserves cross-purpose quotas and destination lockout.
func (s *Service) ContactMFAEnrollmentPolicy(phone, sourceIP string) (LoginPolicy, error) {
	if !s.MFAEnrollmentDeliveryEnabled() {
		return LoginPolicy{}, ErrDisabled
	}
	return s.contactPolicy(phone, sourceIP)
}

func (s *Service) contactPolicy(phone, sourceIP string) (LoginPolicy, error) {
	canonical, err := NormalizePhone(phone)
	if err != nil || canonical != phone {
		return LoginPolicy{}, ErrInvalidPhone
	}
	p := LoginPolicy{CodeTTL: s.cfg.CodeTTL, MaxAttempts: s.cfg.MaxAttempts, LockoutTTL: s.cfg.LockoutTTL, LockoutKey: lockoutKey(phone), Budgets: []DeliveryBudget{
		{phoneRateKey(phone, "1m"), s.cfg.PerPhonePerMinute, time.Minute},
		{phoneRateKey(phone, "1h"), s.cfg.PerPhonePerHour, time.Hour},
		{subnetRateKey(ratelimit.Subnet(sourceIP)), s.cfg.PerSubnetPerHour, time.Hour},
	}}
	if s.cfg.GlobalPerDay > 0 {
		p.Budgets = append(p.Budgets, DeliveryBudget{"rate:otp:global:1d", s.cfg.GlobalPerDay, 24 * time.Hour})
	}
	return p, nil
}

// DeliverContactDeletionCode sends once using only the deletion-template sender.
// It never issues an enrollment proof, retries, refunds spend or extends expiry.
func (s *Service) DeliverContactDeletionCode(ctx context.Context, phone, code string, expiresAt time.Time) error {
	if !s.DeletionDeliveryEnabled() {
		return ErrDisabled
	}
	return deliverContactCode(ctx, s.cfg.DeletionSender, phone, code, expiresAt)
}

// DeliverContactPasswordChangeCode submits once after shared spend reservation.
func (s *Service) DeliverContactPasswordChangeCode(ctx context.Context, phone, code string, expiresAt time.Time) error {
	if !s.PasswordChangeDeliveryEnabled() {
		return ErrDisabled
	}
	return deliverContactCode(ctx, s.cfg.PasswordChangeSender, phone, code, expiresAt)
}

// DeliverContactFirstPasskeyCode submits once, without retries or quota refunds.
func (s *Service) DeliverContactFirstPasskeyCode(ctx context.Context, phone, code string, expiresAt time.Time) error {
	if !s.FirstPasskeyDeliveryEnabled() {
		return ErrDisabled
	}
	return deliverContactCode(ctx, s.cfg.FirstPasskeySender, phone, code, expiresAt)
}

// DeliverContactMFAEnrollmentCode submits once after shared quota reservation.
func (s *Service) DeliverContactMFAEnrollmentCode(ctx context.Context, phone, code string, expiresAt time.Time) error {
	if !s.MFAEnrollmentDeliveryEnabled() {
		return ErrDisabled
	}
	return deliverContactCode(ctx, s.cfg.MFAEnrollmentSender, phone, code, expiresAt)
}

func deliverContactCode(ctx context.Context, sender Sender, phone, code string, expiresAt time.Time) error {
	canonical, err := NormalizePhone(phone)
	if err != nil || canonical != phone || len(code) != 6 || strings.IndexFunc(code, func(r rune) bool { return r < '0' || r > '9' }) >= 0 || !expiresAt.After(time.Now()) {
		return ErrNoActiveCode
	}
	ctx, cancel := context.WithDeadline(ctx, expiresAt)
	defer cancel()
	if err := sender.SendCode(ctx, phone, code); err != nil {
		switch reason := SendFailureReason(err); reason {
		case "credentials", "account", "egress", "template", "parameters", "credit", "throttle", "recipient":
			return &sendError{reason: reason}
		default:
			return ErrOutcomeUnknown
		}
	}
	return nil
}
