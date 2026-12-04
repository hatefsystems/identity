package smsotp

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

type contactDeliveryError string

func (e contactDeliveryError) Error() string          { return "private-provider-diagnostic" }
func (e contactDeliveryError) DeliveryReason() string { return string(e) }

func TestContactPolicyReusesExistingSpendAndStricterLimits(t *testing.T) {
	f := fixture(t, Config{CodeTTL: time.Minute, MaxAttempts: 1, LockoutTTL: 30 * time.Minute, GlobalPerDay: 4, FirstPasskeySender: &fakeSender{}})
	p, err := f.svc.ContactFirstPasskeyPolicy(testPhone, "203.0.113.8")
	if err != nil || p.CodeTTL != time.Minute || p.MaxAttempts != 1 || p.LockoutTTL != 30*time.Minute || p.LockoutKey != lockoutKey(testPhone) || len(p.Budgets) != 4 {
		t.Fatal("contact proof did not retain existing SMS policy")
	}
	for i, want := range []DeliveryBudget{
		{phoneRateKey(testPhone, "1m"), 1, time.Minute},
		{phoneRateKey(testPhone, "1h"), 5, time.Hour},
		{subnetRateKey("203.0.113.0/24"), 10, time.Hour},
		{"rate:otp:global:1d", 4, 24 * time.Hour},
	} {
		if p.Budgets[i] != want {
			t.Fatal("contact proof introduced independent SMS spend allowance")
		}
	}
	if f.sender.calls != 0 || len(f.limiter.calls) != 0 || f.users.writes != 0 {
		t.Fatal("policy lookup mutated delivery, budgets or account")
	}
}

func TestDeletionPolicyAndDeliveryRequireSeparateSender(t *testing.T) {
	f := fixture(t, Config{CodeTTL: time.Minute, MaxAttempts: 1, LockoutTTL: 30 * time.Minute, GlobalPerDay: 4})
	if f.svc.DeletionDeliveryEnabled() || f.svc.ContactDeletionTTL() != 0 {
		t.Fatal("signup sender implicitly enabled deletion")
	}
	if _, err := f.svc.ContactDeletionPolicy(testPhone, "203.0.113.8"); err != ErrDisabled {
		t.Fatal("deletion policy enabled without separate sender")
	}
	if err := f.svc.DeliverContactDeletionCode(context.Background(), testPhone, "000042", time.Now().Add(time.Minute)); err != ErrDisabled || f.sender.calls != 0 {
		t.Fatal("deletion used signup sender")
	}
	sender := &fakeSender{}
	f.svc.cfg.DeletionSender = sender
	shared, err := f.svc.contactPolicy(testPhone, "203.0.113.8")
	if err != nil {
		t.Fatal(err)
	}
	deletion, err := f.svc.ContactDeletionPolicy(testPhone, "203.0.113.8")
	if err != nil || !reflect.DeepEqual(shared, deletion) || f.svc.ContactDeletionTTL() != time.Minute {
		t.Fatal("deletion created separate spend/lockout or loosened SMS policy")
	}
	if err := f.svc.DeliverContactDeletionCode(context.Background(), testPhone, "000042", time.Now().Add(time.Minute)); err != nil || sender.calls != 1 || f.sender.calls != 0 || f.users.writes != 0 || len(f.limiter.calls) != 0 {
		t.Fatal("deletion did not use the explicitly separate transport only")
	}
	for _, phone := range []string{"", "invalid", "+98 9123456789"} {
		if _, err := f.svc.ContactDeletionPolicy(phone, "203.0.113.8"); err != ErrInvalidPhone {
			t.Fatal("deletion normalized exact phone bytes")
		}
		if err := f.svc.DeliverContactDeletionCode(context.Background(), phone, "000042", time.Now().Add(time.Minute)); err != ErrNoActiveCode {
			t.Fatal("deletion sent invalid destination")
		}
	}
	for _, code := range []string{"", "12345", "\u06f1\u06f2\u06f3\u06f4\u06f5\u06f6"} {
		if err := f.svc.DeliverContactDeletionCode(context.Background(), testPhone, code, time.Now().Add(time.Minute)); err != ErrNoActiveCode {
			t.Fatal("deletion sent invalid code")
		}
	}
	if err := f.svc.DeliverContactDeletionCode(context.Background(), testPhone, "000042", time.Now().Add(-time.Second)); err != ErrNoActiveCode || sender.calls != 1 {
		t.Fatal("deletion sent expired code")
	}
	var typedNil *fakeSender
	f = fixture(t, Config{DeletionSender: typedNil})
	if f.svc.DeletionDeliveryEnabled() {
		t.Fatal("typed nil enabled deletion delivery")
	}
	var disabled *Service
	if disabled.DeletionDeliveryEnabled() || disabled.ContactDeletionTTL() != 0 {
		t.Fatal("nil service enabled deletion")
	}
}

func TestDeletionSMSDeliveryClassifiesUnknownAndNeverRetries(t *testing.T) {
	for _, reason := range []string{"credentials", "account", "egress", "template", "parameters", "credit", "throttle", "recipient", "unavailable", "rejected", "private"} {
		t.Run(reason, func(t *testing.T) {
			sender := &fakeSender{err: contactDeliveryError(reason)}
			f := fixture(t, Config{DeletionSender: sender})
			err := f.svc.DeliverContactDeletionCode(context.Background(), testPhone, "000042", time.Now().Add(time.Minute))
			want := ErrSendFailed
			if reason == "unavailable" || reason == "rejected" || reason == "private" {
				want = ErrOutcomeUnknown
			}
			if !errors.Is(err, want) || sender.calls != 1 || f.sender.calls != 0 || strings.Contains(err.Error(), "private") || f.users.writes != 0 {
				t.Fatal("deletion transport uncertainty was hidden, leaked or retried")
			}
		})
	}
	sender := &fakeSender{err: errPrivate}
	f := fixture(t, Config{DeletionSender: sender})
	if err := f.svc.DeliverContactDeletionCode(context.Background(), testPhone, "000042", time.Now().Add(time.Minute)); err != ErrOutcomeUnknown || sender.calls != 1 || f.sender.calls != 0 {
		t.Fatal("unclassified transport error was not explicitly uncertain")
	}
}
