package securitynotice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime"
	"mime/quotedprintable"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/envelope"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/kms"
	"github.com/hatefsystems/identity/apps/identity-api/internal/emailaddress"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification"
)

const (
	snapshotFormat           = "security_notice.v1"
	snapshotTimeLayout       = "2006-01-02T15:04:05.000000Z"
	snapshotEnvelopeOverhead = 1 + 2*(kms.NonceSize+kms.TagSize) + kms.DEKSize
	maxSnapshotEnvelopeBytes = 32 << 10
	maxSnapshotBodyBytes     = 16 << 10
	maxSnapshotSMSUnits      = 70
)

var (
	// ErrInvalidSnapshot conclusively identifies invalid structure, binding or wire bytes.
	ErrInvalidSnapshot = errors.New("security notice: invalid snapshot")
	// ErrSnapshotUnavailable means validation could not establish a definitive result.
	ErrSnapshotUnavailable = errors.New("security notice: snapshot unavailable")

	noticeProfilePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	noticePhonePattern   = regexp.MustCompile(`^\+[1-9][0-9]{7,14}$`)
	noticeHTMLV1         = template.Must(template.New(snapshotFormat).Parse(`<!doctype html><html lang="{{.Locale}}" dir="{{.Direction}}"><body><p>{{.Sentence}}</p><p>{{.Guidance}}</p></body></html>`))
)

type snapshotIdentity struct {
	Format           string              `json:"format"`
	KeyNamespace     string              `json:"key_namespace"`
	ID               uuid.UUID           `json:"id"`
	EventID          uuid.UUID           `json:"source_event_id"`
	AccountID        uuid.UUID           `json:"account_id"`
	RouteID          uuid.UUID           `json:"route_id"`
	Channel          Channel             `json:"channel"`
	Profile          string              `json:"profile"`
	Kind             string              `json:"kind"`
	Locale           notification.Locale `json:"locale"`
	PolicyRevision   int32               `json:"policy_revision"`
	TemplateRevision int16               `json:"template_revision"`
	CreatedAt        string              `json:"created_at"`
	SendUntil        string              `json:"send_until"`
	EvidenceSHA256   string              `json:"evidence_sha256"`
}

type snapshotPayload struct {
	snapshotIdentity
	Recipient string `json:"recipient"`
	Sender    string `json:"sender,omitempty"`
	Body      []byte `json:"body"`
}

func validNoticeProfile(profile string) bool { return noticeProfilePattern.MatchString(profile) }

func validNoticeSender(channel Channel, sender string) bool {
	return channel == SMS && sender == "" ||
		channel == Email && emailaddress.ValidMailbox(sender) && utf8.RuneCountInString(sender) == len(sender)
}

func validNoticeRecipient(channel Channel, recipient string) bool {
	return channel == Email && emailaddress.ValidCanonicalMailbox(recipient) ||
		channel == SMS && noticePhonePattern.MatchString(recipient)
}

func snapshotIdentityFor(b Binding) (snapshotIdentity, bool) {
	created, cutoff := b.CreatedAt.UTC(), b.SendUntil.UTC()
	if b.ID == uuid.Nil || b.EventID == uuid.Nil || b.AccountID == uuid.Nil || b.RouteID == uuid.Nil ||
		(b.Channel != Email && b.Channel != SMS) || !validNoticeProfile(b.Profile) ||
		b.PolicyRevision < 1 || len(b.EvidenceSHA256) != sha256.Size ||
		created.IsZero() || created.Year() < 1 || cutoff.Year() > 9999 || !cutoff.After(created) ||
		created.Nanosecond()%1000 != 0 || cutoff.Nanosecond()%1000 != 0 ||
		(b.Channel == Email && created.Year() < 1900) {
		return snapshotIdentity{}, false
	}
	return snapshotIdentity{
		Format: snapshotFormat, KeyNamespace: "security_notice.payload." + string(b.Channel),
		ID: b.ID, EventID: b.EventID, AccountID: b.AccountID, RouteID: b.RouteID,
		Channel: b.Channel, Profile: b.Profile, Kind: b.Kind, Locale: b.Locale,
		PolicyRevision: b.PolicyRevision, TemplateRevision: b.TemplateRevision,
		CreatedAt: created.Format(snapshotTimeLayout), SendUntil: cutoff.Format(snapshotTimeLayout),
		EvidenceSHA256: hex.EncodeToString(b.EvidenceSHA256),
	}, true
}

// Seal freezes one already-verified, canonical recipient and exact outbound bytes.
// The caller owns evidence verification and supplies the channel-scoped envelope key.
func Seal(ctx context.Context, cipher contactproof.Encryptor, binding Binding, recipient, sender string) ([]byte, error) {
	identity, bound := snapshotIdentityFor(binding)
	text, supported := snapshotText(binding)
	if !bound || !supported || !validNoticeRecipient(binding.Channel, recipient) || !validNoticeSender(binding.Channel, sender) {
		return nil, ErrInvalidSnapshot
	}
	if cipher == nil || ctx.Err() != nil {
		return nil, ErrSnapshotUnavailable
	}
	body, err := renderSnapshotBody(binding, text, recipient, sender)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	plain, err := json.Marshal(snapshotPayload{snapshotIdentity: identity, Recipient: recipient, Sender: sender, Body: body})
	defer clear(plain)
	if err != nil || len(plain) > maxSnapshotEnvelopeBytes-snapshotEnvelopeOverhead {
		return nil, ErrInvalidSnapshot
	}
	sealed, err := cipher.Encrypt(ctx, plain)
	if err != nil || len(sealed) != len(plain)+snapshotEnvelopeOverhead {
		return nil, ErrSnapshotUnavailable
	}
	return sealed, nil
}

// Open authenticates the namespace and immutable row bindings before returning
// the stored bytes, never regenerated bytes. The caller supplies the cipher and
// sender for the claimed route; unavailable key/configuration is not corruption.
func Open(ctx context.Context, cipher contactproof.Cipher, binding Binding, sealed []byte, expectedSender string) (Delivery, error) {
	identity, bound := snapshotIdentityFor(binding)
	text, supported := snapshotText(binding)
	if !bound || !supported || len(sealed) <= snapshotEnvelopeOverhead || len(sealed) > maxSnapshotEnvelopeBytes {
		return Delivery{}, ErrInvalidSnapshot
	}
	if cipher == nil || ctx.Err() != nil {
		return Delivery{}, ErrSnapshotUnavailable
	}
	plain, err := cipher.Decrypt(ctx, sealed)
	defer clear(plain)
	if err != nil {
		// A PII tag failure after authenticated DEK unwrap is definitive. A
		// failed unwrap may instead be a missing or incorrectly deployed key.
		if errors.Is(err, envelope.ErrDecrypt) || errors.Is(err, envelope.ErrMalformed) {
			return Delivery{}, ErrInvalidSnapshot
		}
		return Delivery{}, ErrSnapshotUnavailable
	}
	if len(plain) != len(sealed)-snapshotEnvelopeOverhead || !utf8.Valid(plain) {
		return Delivery{}, ErrInvalidSnapshot
	}
	var payload snapshotPayload
	defer func() { clear(payload.Body) }()
	if json.Unmarshal(plain, &payload) != nil || payload.snapshotIdentity != identity ||
		!validNoticeSender(binding.Channel, payload.Sender) || !validNoticeRecipient(binding.Channel, payload.Recipient) ||
		len(payload.Body) == 0 || len(payload.Body) > maxSnapshotBodyBytes {
		return Delivery{}, ErrInvalidSnapshot
	}
	// Exact canonical bytes disallow even equivalent duplicate/unknown keys,
	// nulls, case aliases, alternate encodings and trailing whitespace.
	canonical, err := json.Marshal(payload)
	defer clear(canonical)
	if err != nil || !bytes.Equal(plain, canonical) {
		return Delivery{}, ErrInvalidSnapshot
	}
	matchingBody, err := renderSnapshotBody(binding, text, payload.Recipient, payload.Sender)
	defer clear(matchingBody)
	if err != nil || !bytes.Equal(payload.Body, matchingBody) {
		return Delivery{}, ErrInvalidSnapshot
	}
	if payload.Sender != expectedSender {
		return Delivery{}, ErrSnapshotUnavailable
	}
	delivery := Delivery{Channel: binding.Channel, Profile: binding.Profile, Sender: payload.Sender, Recipient: payload.Recipient, Body: payload.Body}
	payload.Body = nil // Transfer the verified bytes to the caller.
	return delivery, nil
}

func renderSnapshotBody(b Binding, text noticeText, recipient, sender string) ([]byte, error) {
	if b.Channel == SMS {
		body := text.SMSPrefix + text.Sentence
		if !utf8.ValidString(body) || strings.ContainsAny(body, "\r\n") || len(utf16.Encode([]rune(body))) > maxSnapshotSMSUnits {
			return nil, ErrInvalidSnapshot
		}
		return []byte(body), nil
	}

	var message bytes.Buffer
	boundary := "security-notice-" + b.ID.String()
	_, domain, _ := strings.Cut(sender, "@")
	subject := " " + text.Subject
	if encoded := mime.QEncoding.Encode("UTF-8", text.Subject); encoded != text.Subject {
		// RFC 2047 allows up to 76 characters per line containing encoded words.
		subject = "\r\n " + strings.ReplaceAll(encoded, " ", "\r\n ")
	}
	_, _ = fmt.Fprintf(&message, "From: <%s>\r\nTo: <%s>\r\nSubject:%s\r\nDate: %s\r\nMessage-ID: <security-notice.%s@%s>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=%q\r\n\r\n",
		sender, recipient, subject, b.CreatedAt.UTC().Format(time.RFC1123Z), b.ID, domain, boundary)
	// Write the fixed boundaries directly; multipart.NewWriter draws randomness
	// before SetBoundary, even when validating an already-frozen message.
	for _, media := range []string{"text/plain", "text/html"} {
		_, _ = fmt.Fprintf(&message, "--%s\r\nContent-Type: %s; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary, media)
		part := quotedprintable.NewWriter(&message)
		if media == "text/plain" {
			if _, err := io.WriteString(part, text.Sentence+"\r\n\r\n"+text.Guidance+"\r\n"); err != nil {
				return nil, ErrInvalidSnapshot
			}
		} else if err := noticeHTMLV1.Execute(part, text); err != nil {
			return nil, ErrInvalidSnapshot
		}
		if err := part.Close(); err != nil {
			return nil, ErrInvalidSnapshot
		}
		message.WriteString("\r\n")
	}
	_, _ = fmt.Fprintf(&message, "--%s--\r\n", boundary)
	if message.Len() > maxSnapshotBodyBytes {
		return nil, ErrInvalidSnapshot
	}
	return message.Bytes(), nil
}
