package securitynotice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/envelope"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/kms"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification"
)

const (
	snapshotFixtureSender    = "Security@example.test"
	snapshotFixtureRecipient = "person@example.test"
	snapshotFixtureMobile    = "+12025550123"
	snapshotFixtureID        = "50e25d62-ace3-47fb-9815-5d1a7cb058a4"
)

func snapshotTestBinding() Binding {
	digest := sha256.Sum256([]byte("fixture T14 ciphertext"))
	created := time.Date(2026, time.December, 9, 11, 46, 42, 123456000, time.UTC)
	return Binding{
		ID: uuid.MustParse(snapshotFixtureID), EventID: uuid.MustParse("d30e7254-3cd4-4d15-876a-c8b7a057b4d0"),
		AccountID: uuid.MustParse("bc1e6d25-0a6a-476c-896e-60e32d809279"), RouteID: uuid.MustParse("d33e9e09-fcf2-4134-ab1d-588a8f28412d"),
		Channel: Email, Profile: "notice-relay_1", Kind: "password_changed", Locale: notification.English,
		PolicyRevision: 7, TemplateRevision: 1, CreatedAt: created, SendUntil: created.Add(time.Hour), EvidenceSHA256: digest[:],
	}
}

func snapshotTestCipher(t *testing.T, key, version byte) *envelope.Encryptor {
	t.Helper()
	provider, err := kms.NewMockProvider(bytes.Repeat([]byte{key}, kms.KEKSize), version)
	if err != nil {
		t.Fatal("fixture key ring failed")
	}
	cipher, err := envelope.New(provider)
	if err != nil {
		t.Fatal("fixture envelope failed")
	}
	return cipher
}

func sealSnapshotFixture(t *testing.T, cipher contactproof.Encryptor, b Binding, recipient, sender string) []byte {
	t.Helper()
	sealed, err := Seal(t.Context(), cipher, b, recipient, sender)
	if err != nil || len(sealed) < 90 || len(sealed) > 32768 {
		t.Fatalf("could not seal bounded snapshot: %v", err)
	}
	return sealed
}

func openSnapshotFixture(t *testing.T, cipher contactproof.Cipher, b Binding, sealed []byte, recipient, sender string) []byte {
	t.Helper()
	delivery, err := Open(t.Context(), cipher, b, sealed, sender)
	if err != nil || delivery.Channel != b.Channel || delivery.Profile != b.Profile ||
		delivery.Sender != sender || delivery.Recipient != recipient || len(delivery.Body) == 0 || len(delivery.Body) > 16<<10 {
		t.Fatalf("could not open exact snapshot: %v", err)
	}
	return delivery.Body
}

func TestSecurityNoticeSnapshotCatalog(t *testing.T) {
	kinds := [...]string{
		"password_added", "password_changed", "password_removed", "passkey_added", "passkey_removed",
		"totp_enabled", "totp_replaced", "totp_disabled", "email_added", "email_replaced", "email_removed", "email_verified",
		"mobile_added", "mobile_replaced", "mobile_removed", "mobile_verified", "role_granted", "role_revoked",
		"mfa_backup_issued", "mfa_backup_regenerated", "mfa_backup_revoked", "mfa_backup_used",
		"arc_issued", "arc_regenerated", "arc_revoked", "repair_granted", "repair_password", "repair_passkey", "repair_totp",
	}
	if len(kinds) != 29 || len(noticeSentencesV1) != len(kinds) {
		t.Fatal("catalog revision 1 must cover exactly 29 kinds")
	}
	examples := [...]struct{ key, sentence string }{
		{"en/totp_replaced", "Your authenticator verification setup was replaced."},
		{"en/repair_granted", "Permission was granted to repair one sign-in factor."},
		{"en/email_removed", "Your account's primary email address was removed."},
		{"fa-IR/repair_passkey", "در فرایند ترمیم حساب، یک کلید عبور جدید ثبت شد."},
		{"fa-IR/repair_totp", "در فرایند ترمیم حساب، تنظیمات تأیید با رمزساز جایگزین شد."},
		{"fa-IR/mfa_backup_used", "از یکی از کدهای پشتیبان احراز هویت چندعاملی شما استفاده شد."},
	}
	// Digests are from docs/t41a-notification-foundation.md in table order, not
	// the implementation. Per kind: key then decoded subject/plain/HTML or SMS,
	// with a NUL after each value to pin the exact Unicode and CRLF composition.
	for _, tc := range []struct {
		locale                    notification.Locale
		channel                   Channel
		recipient, sender, prefix string
		catalogSHA256             string
		longestSMS                int
	}{
		{notification.English, Email, snapshotFixtureRecipient, snapshotFixtureSender, "", "9ceb7d721dcbddd1643ed1c0865e5ec233f947f6393cdf915be7c047db103c0f", 0},
		{notification.Persian, Email, "علی@xn--mgbh0fb.xn--mgba3a4f16a", snapshotFixtureSender, "", "6843182ffce39e4f9729a745d0613263e1703db4bddb904c49055b9ea086ea22", 0},
		{notification.English, SMS, snapshotFixtureMobile, "", "Hatef Identity: ", "8fc5b9c07a9a0aa88f84fa861181e867a2268f0143b27005dabcc2304c8211bb", 68},
		{notification.Persian, SMS, snapshotFixtureMobile, "", "هویت هاتف: ", "d7e5c4d5365f2c00cafac32891df699f87b6f4b34e23244b67bfb92badcc4dad", 70},
	} {
		t.Run(string(tc.locale)+"/"+string(tc.channel), func(t *testing.T) {
			cipher := snapshotTestCipher(t, 0x1b, 12)
			var inventory strings.Builder
			var longest int
			for _, kind := range kinds {
				t.Run(kind, func(t *testing.T) {
					b := snapshotTestBinding()
					b.Kind, b.Channel, b.Locale = kind, tc.channel, tc.locale
					sealed := sealSnapshotFixture(t, cipher, b, tc.recipient, tc.sender)
					body := openSnapshotFixture(t, cipher, b, sealed, tc.recipient, tc.sender)
					inventory.WriteString(kind + "\x00")
					var sentence string
					if tc.channel == Email {
						subject, plain, html := readSnapshotFixtureMIME(t, body, tc.recipient, tc.sender, tc.locale)
						inventory.WriteString(subject + "\x00" + plain + "\x00" + html + "\x00")
						sentence, _, _ = strings.Cut(plain, "\r\n\r\n")
						if kind == "email_removed" && tc.locale == notification.English &&
							!strings.Contains(html, "<p>Your account&#39;s primary email address was removed.</p>") {
							t.Fatal("HTML alternative did not escape the sentence")
						}
					} else {
						message := string(body)
						units := len(utf16.Encode([]rune(message)))
						if !utf8.Valid(body) || strings.ContainsAny(message, "\r\n") || units > 70 || !strings.HasPrefix(message, tc.prefix) {
							t.Fatal("SMS violates the bounded literal catalog")
						}
						inventory.WriteString(message + "\x00")
						longest = max(longest, units)
						sentence = strings.TrimPrefix(message, tc.prefix)
					}
					for _, example := range examples {
						if example.key == string(tc.locale)+"/"+kind && sentence != example.sentence {
							t.Fatal("revised event semantics changed")
						}
					}
				})
			}
			if got := fmt.Sprintf("%x", sha256.Sum256([]byte(inventory.String()))); got != tc.catalogSHA256 || longest != tc.longestSMS {
				t.Fatalf("catalog differs from revision 1: SHA-256 %s, longest SMS %d", got, longest)
			}
		})
	}
}

func readSnapshotFixtureMIME(t *testing.T, body []byte, recipient, sender string, locale notification.Locale) (subject, plain, html string) {
	t.Helper()
	wire := string(body)
	if !strings.HasSuffix(wire, "\r\n") || strings.ContainsAny(strings.ReplaceAll(wire, "\r\n", ""), "\r\n") {
		t.Fatal("email has noncanonical line endings")
	}
	headers, _, _ := strings.Cut(wire, "\r\n\r\n")
	for _, line := range strings.Split(headers, "\r\n") {
		if len(line) > 998 || (strings.Contains(line, "=?UTF-8?q?") && len(line) > 76) {
			t.Fatal("email has an overlong physical header line")
		}
	}
	message, err := mail.ReadMessage(bytes.NewReader(body))
	if err != nil || len(message.Header) != 7 {
		t.Fatal("invalid or unexpected MIME headers")
	}
	for key, want := range map[string]string{
		"From": "<" + sender + ">", "To": "<" + recipient + ">", "Date": "Wed, 09 Dec 2026 11:46:42 +0000",
		"Message-ID": "<security-notice." + snapshotFixtureID + "@example.test>", "MIME-Version": "1.0",
		"Content-Type": `multipart/alternative; boundary="security-notice-` + snapshotFixtureID + `"`,
	} {
		if message.Header.Get(key) != want || len(message.Header[textproto.CanonicalMIMEHeaderKey(key)]) != 1 {
			t.Fatalf("unexpected %s header", key)
		}
	}
	rawSubject := message.Header.Get("Subject")
	subject, err = (&mime.WordDecoder{}).DecodeHeader(rawSubject)
	if err != nil || len(message.Header["Subject"]) != 1 || len(rawSubject) != utf8.RuneCountInString(rawSubject) ||
		(locale == notification.Persian && !strings.HasPrefix(rawSubject, "=?UTF-8?q?")) {
		t.Fatal("invalid UTF-8 subject encoding")
	}
	parts := multipart.NewReader(message.Body, "security-notice-"+snapshotFixtureID)
	for _, part := range []struct {
		media string
		out   *string
	}{
		{"text/plain", &plain}, {"text/html", &html},
	} {
		p, err := parts.NextRawPart()
		if err != nil || len(p.Header) != 2 || p.Header.Get("Content-Type") != part.media+"; charset=UTF-8" ||
			p.Header.Get("Content-Transfer-Encoding") != "quoted-printable" {
			t.Fatal("unexpected MIME alternative")
		}
		decoded, err := io.ReadAll(quotedprintable.NewReader(p))
		if err != nil || !utf8.Valid(decoded) {
			t.Fatal("could not decode the MIME alternative as UTF-8")
		}
		*part.out = string(decoded)
	}
	if _, err := parts.NextRawPart(); err != io.EOF {
		t.Fatal("unexpected extra MIME part")
	}
	return subject, plain, html
}

func assertSnapshotRejected(t *testing.T, cipher contactproof.Cipher, b Binding, sealed []byte, sender string, want error) {
	t.Helper()
	delivery, err := Open(t.Context(), cipher, b, sealed, sender)
	if err != want || delivery.Channel != "" || delivery.Profile != "" || delivery.Sender != "" || delivery.Recipient != "" || delivery.Body != nil {
		t.Fatal("unexpected classification or partial delivery on failure")
	}
}

func TestSecurityNoticeSnapshotBinding(t *testing.T) {
	cipher := snapshotTestCipher(t, 0x23, 4)
	b := snapshotTestBinding()
	sealed := sealSnapshotFixture(t, cipher, b, snapshotFixtureRecipient, snapshotFixtureSender)
	original := openSnapshotFixture(t, cipher, b, sealed, snapshotFixtureRecipient, snapshotFixtureSender)
	zone := time.FixedZone("fixture offset", 3*60*60+30*60)
	local := b
	local.CreatedAt, local.SendUntil = b.CreatedAt.In(zone), b.SendUntil.In(zone)
	again := sealSnapshotFixture(t, cipher, local, snapshotFixtureRecipient, snapshotFixtureSender)
	if bytes.Equal(sealed, again) || !bytes.Equal(original, openSnapshotFixture(t, cipher, local, again, snapshotFixtureRecipient, snapshotFixtureSender)) {
		t.Fatal("snapshot must use fresh crypto and stable RFC bytes for the exact instants")
	}
	for _, tc := range []struct {
		name   string
		change func(*Binding)
	}{
		{"id", func(b *Binding) { b.ID = uuid.New() }},
		{"source", func(b *Binding) { b.EventID = uuid.New() }},
		{"subject", func(b *Binding) { b.AccountID = uuid.New() }},
		{"route", func(b *Binding) { b.RouteID = uuid.New() }},
		{"channel", func(b *Binding) { b.Channel = SMS }},
		{"profile", func(b *Binding) { b.Profile = "other-relay" }},
		{"kind", func(b *Binding) { b.Kind = "password_removed" }},
		{"excluded-kind", func(b *Binding) { b.Kind = "authority_issued" }},
		{"locale", func(b *Binding) { b.Locale = notification.Persian }},
		{"unsupported-locale", func(b *Binding) { b.Locale = "fa" }},
		{"policy", func(b *Binding) { b.PolicyRevision++ }},
		{"template", func(b *Binding) { b.TemplateRevision++ }},
		{"creation-microsecond", func(b *Binding) { b.CreatedAt = b.CreatedAt.Add(time.Microsecond) }},
		{"cutoff-microsecond", func(b *Binding) { b.SendUntil = b.SendUntil.Add(-time.Microsecond) }},
		{"submicrosecond", func(b *Binding) { b.CreatedAt = b.CreatedAt.Add(time.Nanosecond) }},
		{"cutoff-not-after-creation", func(b *Binding) { b.SendUntil = b.CreatedAt }},
		{"evidence", func(b *Binding) { b.EvidenceSHA256 = bytes.Repeat([]byte{0x42}, 32) }},
		{"missing-evidence", func(b *Binding) { b.EvidenceSHA256 = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := b
			tc.change(&changed)
			sender := snapshotFixtureSender
			if changed.Channel == SMS {
				sender = ""
			}
			assertSnapshotRejected(t, cipher, changed, sealed, sender, ErrInvalidSnapshot)
		})
	}
	assertSnapshotRejected(t, cipher, b, sealed, "security@example.test", ErrSnapshotUnavailable)
	clear(original)
	openSnapshotFixture(t, cipher, b, sealed, snapshotFixtureRecipient, snapshotFixtureSender)
}

func TestSecurityNoticeSnapshotRejectsNoncanonicalPayload(t *testing.T) {
	cipher := snapshotTestCipher(t, 0x29, 4)
	b := snapshotTestBinding()
	b.Channel = SMS
	sealed := sealSnapshotFixture(t, cipher, b, snapshotFixtureMobile, "")
	plain, err := cipher.Decrypt(t.Context(), sealed)
	if err != nil || !bytes.Contains(plain, []byte(`"created_at":"2026-12-09T11:46:42.123456Z","send_until":"2026-12-09T12:46:42.123456Z"`)) {
		t.Fatal("snapshot timestamps not frozen as canonical UTC microseconds")
	}
	for _, tc := range []struct {
		name, old, new string
	}{
		{"unknown", "{", `{"extra":null,`},
		{"duplicate", "{", `{"format":"security_notice.v1",`},
		{"mixed", "{", `{"sender":"",`},
		{"case-alias", `"format":`, `"Format":`},
		{"format", "security_notice.v1", "security_notice.v2"},
		{"key-namespace", "security_notice.payload.sms", "security_notice.receipt.sms"},
		{"timestamp-zone", `42.123456Z"`, `42.123456+00:00"`},
		{"base64-line-break", `"body":"`, `"body":"\n`},
		{"json-trailing", "}", "}{}"},
		{"whitespace-trailing", "}", "}\n"},
		{"not-utf8", snapshotFixtureMobile, "\xff"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := bytes.Replace(plain, []byte(tc.old), []byte(tc.new), 1)
			if bytes.Equal(plain, changed) {
				t.Fatal("mutation missed the fixture payload")
			}
			blob, err := cipher.Encrypt(t.Context(), changed)
			if err != nil {
				t.Fatal("could not authenticate mutant fixture")
			}
			assertSnapshotRejected(t, cipher, b, blob, "", ErrInvalidSnapshot)
		})
	}
}

func TestSecurityNoticeSnapshotRejectsAlteredWire(t *testing.T) {
	cipher := snapshotTestCipher(t, 0x31, 4)
	b := snapshotTestBinding()
	sealed := sealSnapshotFixture(t, cipher, b, snapshotFixtureRecipient, snapshotFixtureSender)
	plain, err := cipher.Decrypt(t.Context(), sealed)
	if err != nil {
		t.Fatal("could not decode fixture encryption")
	}
	for _, tc := range []struct {
		name, old, new string
	}{
		{"from", "From: <Security@", "From: <Other@"},
		{"to", "To: <person@", "To: <other@"},
		{"date", "11:46:42 +0000", "11:46:43 +0000"},
		{"subject", "Hatef Identity security alert", "Hatef Identity notice"},
		{"plain", "Your account password was changed.", "Your account password was added."},
		{"html", "</html>", "</html><img src=\"https://example.test/\">"},
		{"equivalent-mime", "charset=UTF-8", "charset=utf-8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var payload snapshotPayload
			if json.Unmarshal(plain, &payload) != nil || !bytes.Contains(payload.Body, []byte(tc.old)) {
				t.Fatal("mutation missed the fixture wire")
			}
			payload.Body = bytes.Replace(payload.Body, []byte(tc.old), []byte(tc.new), 1)
			assertSnapshotRejected(t, cipher, b, sealSnapshotMutant(t, cipher, payload), snapshotFixtureSender, ErrInvalidSnapshot)
		})
	}
	var payload snapshotPayload
	if json.Unmarshal(plain, &payload) != nil {
		t.Fatal("invalid fixture payload")
	}
	payload.Recipient = "another@example.test"
	assertSnapshotRejected(t, cipher, b, sealSnapshotMutant(t, cipher, payload), snapshotFixtureSender, ErrInvalidSnapshot)
	payload.Recipient = snapshotFixtureRecipient
	payload.Sender = "next-sender@example.test"
	assertSnapshotRejected(t, cipher, b, sealSnapshotMutant(t, cipher, payload), snapshotFixtureSender, ErrInvalidSnapshot)
	payload.Sender = "invalid sender"
	assertSnapshotRejected(t, cipher, b, sealSnapshotMutant(t, cipher, payload), snapshotFixtureSender, ErrInvalidSnapshot)
	payload.Sender = snapshotFixtureSender
	payload.Body = bytes.Repeat([]byte("x"), (16<<10)+1)
	assertSnapshotRejected(t, cipher, b, sealSnapshotMutant(t, cipher, payload), snapshotFixtureSender, ErrInvalidSnapshot)
}

func sealSnapshotMutant(t *testing.T, cipher contactproof.Encryptor, payload snapshotPayload) []byte {
	t.Helper()
	plain, err := json.Marshal(payload)
	if err != nil {
		t.Fatal("could not serialize mutant fixture")
	}
	blob, err := cipher.Encrypt(t.Context(), plain)
	if err != nil {
		t.Fatal("could not authenticate mutant fixture")
	}
	return blob
}

func TestSecurityNoticeSnapshotRejectsNoncanonicalAddresses(t *testing.T) {
	cipher := snapshotTestCipher(t, 0x41, 4)
	for _, tc := range []struct {
		name              string
		channel           Channel
		recipient, sender string
	}{
		{"recipient-display-name", Email, "Person <person@example.test>", snapshotFixtureSender},
		{"recipient-renormalized-local", Email, "Person@example.test", snapshotFixtureSender},
		{"recipient-renormalized-domain", Email, "person@EXAMPLE.test", snapshotFixtureSender},
		{"recipient-renormalized-eai", Email, "e\u0301@example.test", snapshotFixtureSender},
		{"recipient-header-injection", Email, "a@example.test\r\nBcc: b@example.test", snapshotFixtureSender},
		{"sender-eai", Email, snapshotFixtureRecipient, "é@example.test"},
		{"sender-header-injection", Email, snapshotFixtureRecipient, "a@example.test\r\nBcc: b@example.test"},
		{"sender-display-name", Email, snapshotFixtureRecipient, "Alias <a@example.test>"},
		{"sender-missing", Email, snapshotFixtureRecipient, ""},
		{"sms-leading-zero", SMS, "+02025550123", ""},
		{"sms-missing-prefix", SMS, "12025550123", ""},
		{"sms-formatted", SMS, "+1 (202) 555-0123", ""},
		{"sms-unicode-digits", SMS, "+۱۲۰۲۵۵۵۰۱۲۳", ""},
		{"sms-sender-not-admitted", SMS, snapshotFixtureMobile, snapshotFixtureSender},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := snapshotTestBinding()
			b.Channel = tc.channel
			if sealed, err := Seal(t.Context(), cipher, b, tc.recipient, tc.sender); err != ErrInvalidSnapshot || sealed != nil {
				t.Fatal("invalid sender or recipient was not rejected")
			}
		})
	}
}

type snapshotFaultCipher struct{}

func (snapshotFaultCipher) Encrypt(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("private diagnostic from wrap")
}

func (snapshotFaultCipher) Decrypt(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("private diagnostic from unwrap")
}

func TestSecurityNoticeSnapshotCryptoFailureClassification(t *testing.T) {
	cipher := snapshotTestCipher(t, 0x51, 7)
	b := snapshotTestBinding()
	sealed := sealSnapshotFixture(t, cipher, b, snapshotFixtureRecipient, snapshotFixtureSender)
	for _, tc := range []struct {
		name   string
		cipher contactproof.Cipher
		blob   []byte
		want   error
	}{
		{"short-envelope", cipher, sealed[:89], ErrInvalidSnapshot},
		{"oversized-envelope", cipher, make([]byte, 32769), ErrInvalidSnapshot},
		{"missing-cipher", nil, sealed, ErrSnapshotUnavailable},
		{"crypto-outage", snapshotFaultCipher{}, sealed, ErrSnapshotUnavailable},
		{"missing-key-version", snapshotTestCipher(t, 0x51, 8), sealed, ErrSnapshotUnavailable},
		{"other-channel-key", snapshotTestCipher(t, 0x52, 7), sealed, ErrSnapshotUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertSnapshotRejected(t, tc.cipher, b, tc.blob, snapshotFixtureSender, tc.want)
		})
	}
	assertSnapshotRejected(t, cipher, b, sealed, "", ErrSnapshotUnavailable)
	wrapped := bytes.Clone(sealed)
	wrapped[1] ^= 1
	assertSnapshotRejected(t, cipher, b, wrapped, snapshotFixtureSender, ErrSnapshotUnavailable)
	corrupt := bytes.Clone(sealed)
	corrupt[len(corrupt)-1] ^= 1
	assertSnapshotRejected(t, cipher, b, corrupt, snapshotFixtureSender, ErrInvalidSnapshot)
	if blob, err := Seal(t.Context(), snapshotFaultCipher{}, b, snapshotFixtureRecipient, snapshotFixtureSender); err != ErrSnapshotUnavailable || blob != nil {
		t.Fatal("wrap failure exposed diagnostics or returned partial ciphertext")
	}
}
