// Package securitynotice implements dormant transactional security notices.
// Neither a notice nor its transport outcome is an authorization credential.
package securitynotice

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/notification"
)

// Channel names a supported notification transport boundary.
type Channel string

// Admitted channels never supply authentication or recovery proof.
const (
	Email Channel = "email"
	SMS   Channel = "sms"
)

// Binding is the immutable database identity authenticated by the snapshot.
type Binding struct {
	ID, EventID, AccountID, RouteID uuid.UUID
	Channel                         Channel
	Profile, Kind                   string
	Locale                          notification.Locale
	PolicyRevision                  int32
	TemplateRevision                int16
	CreatedAt, SendUntil            time.Time
	EvidenceSHA256                  []byte
}

// Delivery holds the private, already rendered bytes for one committed attempt.
type Delivery struct {
	Channel                    Channel
	Profile, Sender, Recipient string
	Body                       []byte
}

// Outcome describes observed submission, not recipient delivery.
type Outcome string

// These are the only provider classifications that the dormant worker records.
const (
	Accepted              Outcome = "accepted"
	ProviderRejected      Outcome = "provider_rejected"
	ProvedNotSubmitted    Outcome = "proved_not_submitted"
	SubmissionUnconfirmed Outcome = "submission_unconfirmed"
)

// Provider classifies one submission. It must honor the context deadline and
// must not internally retry or fail over. No adapter can report delivery here.
type Provider interface {
	Submit(context.Context, Delivery) Outcome
}
