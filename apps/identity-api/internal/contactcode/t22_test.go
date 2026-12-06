package contactcode

import (
	"testing"
	"time"
)

func TestBoundActionDeadlineAndClosedPurposes(t *testing.T) {
	for _, purpose := range []string{PurposeAccountDeletion, PurposePasswordChange} {
		t.Run(purpose, func(t *testing.T) {
			f := newDeletionFixture(t, Config{}, nil)
			f.svc.cfg.PasswordChangeEmail = f.mail
			original := time.Now().UTC().Add(20 * time.Second).Truncate(time.Millisecond)
			handle, expires, err := f.svc.RequestBoundAction(f.ctx, f.binding, purpose, ChannelEmail, "owner@example.test", f.evidence, "203.0.113.8", original)
			if err != nil || !validCapability(handle) || !expires.Equal(original) {
				t.Fatal("bounded action renewed coordinator deadline", err)
			}
		})
	}
	for _, deadline := range []time.Time{{}, time.Now().Add(-time.Second)} {
		f := newDeletionFixture(t, Config{}, nil)
		if handle, _, err := f.svc.RequestBoundAction(f.ctx, f.binding, PurposeAccountDeletion, ChannelEmail, "owner@example.test", f.evidence, "203.0.113.8", deadline); err == nil || handle != "" || f.mail.calls() != 0 {
			t.Fatal("absent/expired password authority dispatched a code")
		}
	}
	for _, purpose := range []string{PurposeLogin, PurposeContactOwnership, "arc", "mfa_backup", "admin", "legal", "stepup"} {
		f := newDeletionFixture(t, Config{}, nil)
		if handle, _, err := f.svc.RequestBoundAction(f.ctx, f.binding, purpose, ChannelEmail, "owner@example.test", f.evidence, "203.0.113.8", time.Now().Add(time.Minute)); err == nil || handle != "" || f.mail.calls() != 0 {
			t.Fatal("foreign purpose used fixed action delivery")
		}
	}
}
