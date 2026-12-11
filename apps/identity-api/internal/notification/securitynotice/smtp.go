package securitynotice

import (
	"context"
	"errors"

	"github.com/hatefsystems/identity/apps/identity-api/internal/smtptransport"
)

// SMTP submits notices for one exact email lane. It does not select recipients,
// render content, retry a submission, or infer mailbox delivery.
type SMTP struct {
	transport *smtptransport.Transport
	profile   string
	sender    string
}

var _ Provider = (*SMTP)(nil)

// NewSMTP binds the exact route profile and envelope sender to an existing
// verified TLS transport. It does not connect or load provider configuration.
func NewSMTP(transport *smtptransport.Transport, profile, sender string) (*SMTP, error) {
	if !validNoticeProfile(profile) || !transport.MatchesSender(sender) {
		return nil, errors.New("security notice: invalid SMTP lane")
	}
	return &SMTP{transport: transport, profile: profile, sender: sender}, nil
}

// Submit transmits the frozen bytes for this lane and returns only a bounded
// outcome. The caller owns durable submission fencing.
func (s *SMTP) Submit(ctx context.Context, delivery Delivery) Outcome {
	if s == nil || s.transport == nil || delivery.Channel != Email || delivery.Profile != s.profile || delivery.Sender != s.sender {
		return ProvedNotSubmitted
	}
	switch s.transport.Submit(ctx, delivery.Recipient, delivery.Body) {
	case smtptransport.Accepted:
		return Accepted
	case smtptransport.ProviderRejected:
		return ProviderRejected
	case smtptransport.ProvedNotSubmitted:
		return ProvedNotSubmitted
	default:
		return SubmissionUnconfirmed
	}
}
