package contactcode

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hatefsystems/identity/apps/identity-api/internal/emailaddress"
	"github.com/hatefsystems/identity/apps/identity-api/internal/smtptransport"
)

// MessageSender is the existing registration SMTP transport contract. Keeping
// the seam structural avoids coupling login proofs to signup's service graph.
type MessageSender interface {
	Send(context.Context, string, []byte) error
}

// Email reuses the registration SMTP transport seam, without reusing signup
// tokens, links or purpose. Transport failures may include lost DATA ACKs.
type Email struct {
	from      string
	transport MessageSender
	purpose   string
}

// NewEmail validates the system sender and reuses the existing SMTP transport.
func NewEmail(from string, transport MessageSender) (*Email, error) {
	if missing(transport) || !emailaddress.ValidMailbox(from) || len(from) > 254 || strings.IndexFunc(from, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return nil, ErrInvalid
	}
	return &Email{from: from, transport: transport}, nil
}

// NewDeletionEmail creates an explicitly deletion-only message adapter for the
// existing SMTP transport. Configure it as Config.DeletionEmail, not login email.
func NewDeletionEmail(from string, transport MessageSender) (*Email, error) {
	email, err := NewEmail(from, transport)
	if err != nil {
		return nil, err
	}
	email.purpose = PurposeAccountDeletion
	return email, nil
}

// NewPasswordChangeEmail creates password-change-only copy with no login fallback.
func NewPasswordChangeEmail(from string, transport MessageSender) (*Email, error) {
	email, err := NewEmail(from, transport)
	if err != nil {
		return nil, err
	}
	email.purpose = PurposePasswordChange
	return email, nil
}

// NewFirstPasskeyEmail never reuses sign-in or other action-proof copy.
func NewFirstPasskeyEmail(from string, transport MessageSender) (*Email, error) {
	email, err := NewEmail(from, transport)
	if err != nil {
		return nil, err
	}
	email.purpose = PurposeFirstPasskey
	return email, nil
}

// NewMFAEnrollmentEmail creates enrollment-only copy, never disable authority.
func NewMFAEnrollmentEmail(from string, transport MessageSender) (*Email, error) {
	email, err := NewEmail(from, transport)
	if err != nil {
		return nil, err
	}
	email.purpose = PurposeMFAEnrollment
	return email, nil
}

// NewContactChangeEmail selects action authorization, not new ownership copy.
func NewContactChangeEmail(from string, transport MessageSender) (*Email, error) {
	return newContactEmail(from, transport, PurposeContactChange)
}

// NewContactRemovalEmail selects removal-only authorization copy.
func NewContactRemovalEmail(from string, transport MessageSender) (*Email, error) {
	return newContactEmail(from, transport, PurposeContactRemove)
}

// NewContactOwnershipEmail never describes new-destination ownership as authority.
func NewContactOwnershipEmail(from string, transport MessageSender) (*Email, error) {
	return newContactEmail(from, transport, PurposeContactOwnership)
}

func newContactEmail(from string, transport MessageSender, purpose string) (*Email, error) {
	email, err := NewEmail(from, transport)
	if err != nil {
		return nil, err
	}
	email.purpose = purpose
	return email, nil
}

// SendCode submits one fixed-purpose message with exact code, recipient and deadline.
// Ambiguous SMTP acceptance is returned as ErrOutcomeUnknown without retry.
func (e *Email) SendCode(ctx context.Context, destination, code string, expiresAt time.Time) error {
	if e == nil || !validDestination(ChannelEmail, destination) || !validCode(code) || !expiresAt.After(time.Now()) {
		return ErrInvalid
	}
	subject := "Your account sign-in code"
	body := "Enter this code only in the browser where you started signing in:\r\n%s\r\n\r\nThis sign-in code expires at %s. It cannot verify a signup or change your contacts. If you did not request it, ignore this message.\r\n"
	switch e.purpose {
	case PurposeAccountDeletion:
		subject = "Your account-deletion request code"
		body = "Enter this code only in the browser where you requested account deletion:\r\n%s\r\n\r\nThis code authorizes one account-deletion request and expires at %s. It cannot sign you in, verify a signup or change your contacts. If you did not request account deletion, do not share or enter this code.\r\n"
	case PurposePasswordChange:
		subject = "Your password-change code"
		body = "Enter this code only in the browser where you requested a password change:\r\n%s\r\n\r\nThis code authorizes one password change and expires at %s. It cannot sign you in, add or remove a password, delete your account, verify a signup or change your contacts. If you did not request a password change, do not share or enter this code.\r\n"
	case PurposeFirstPasskey:
		subject = "Your first-passkey enrollment code"
		body = "Enter this code only in the browser where you requested your first passkey:\r\n%s\r\n\r\nThis code authorizes one first-passkey enrollment start and expires at %s. It cannot sign you in, change your password, delete your account, verify a signup or change your contacts. If you did not request a first passkey, do not share or enter this code.\r\n"
	case PurposeMFAEnrollment:
		subject = "Your authenticator enrollment code"
		body = "Enter this code only in the browser where you requested an authenticator:\r\n%s\r\n\r\nThis code authorizes one authenticator enrollment start and expires at %s. It cannot disable an authenticator, sign you in, change your password, add a passkey, delete your account, verify a signup or change your contacts. If you did not request an authenticator, do not share or enter this code.\r\n"
	case PurposeContactChange:
		subject = "Your contact-change authorization code"
		body = "Enter this code only in the browser where you requested a contact change:\r\n%s\r\n\r\nThis code authorizes one contact-change start and expires at %s. It cannot remove a contact, prove ownership of a new address, sign you in or verify a signup. If you did not request this change, do not share or enter this code.\r\n"
	case PurposeContactRemove:
		subject = "Your contact-removal authorization code"
		body = "Enter this code only in the browser where you requested contact removal:\r\n%s\r\n\r\nThis code authorizes one contact removal and expires at %s. It cannot replace a contact, prove ownership of a new address, sign you in or verify a signup. If you did not request this removal, do not share or enter this code.\r\n"
	case PurposeContactOwnership:
		subject = "Verify your new contact email"
		body = "Enter this code only in the browser where you requested this new contact email:\r\n%s\r\n\r\nThis code proves ownership of this exact new email address and expires at %s. It is not authorization to modify an account, remove a contact, sign in or verify a signup. If you did not request this address, do not share or enter this code.\r\n"
	}
	message := []byte(fmt.Sprintf("From: <%s>\r\nTo: <%s>\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n", e.from, destination, subject) + fmt.Sprintf(body, code, expiresAt.UTC().Format(time.RFC3339Nano)))
	defer clear(message)
	ctx, cancel := context.WithDeadline(ctx, expiresAt)
	defer cancel()
	if err := e.transport.Send(ctx, destination, message); err != nil {
		if smtptransport.SubmissionRejected(err) {
			return ErrSendFailed
		}
		return ErrOutcomeUnknown
	}
	return nil
}
