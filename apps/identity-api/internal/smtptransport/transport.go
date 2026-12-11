// Package smtptransport sends a single bounded message through authenticated,
// verified TLS SMTP. Templates, delivery identities, expiry and retries belong
// to callers. No raw relay diagnostics or message material escape as errors.
package smtptransport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hatefsystems/identity/apps/identity-api/internal/emailaddress"
)

const (
	// StartTLS upgrades the relay connection to verified TLS before authentication.
	StartTLS = "starttls"
	// Implicit establishes verified TLS before reading the relay greeting.
	Implicit = "implicit"

	// MaxCABundleBytes bounds the operator-supplied PEM trust store.
	MaxCABundleBytes = 1 << 20
	// MaxMessageBytes bounds each caller-rendered message.
	MaxMessageBytes = 16 << 10
	// MaxRelayBytes bounds multiline/unterminated responses and TLS handshake input.
	MaxRelayBytes = 128 << 10
)

// Config has no plaintext or skip-verification option. Never log its credentials.
// System sender/auth/host remain ASCII even when recipients require SMTPUTF8.
type Config struct {
	Host         string
	Port         int
	TLSMode      string
	Username     string
	Password     string
	From         string
	Timeout      time.Duration
	CABundlePath string
}

// Validate protects direct construction without dialing or reading a trust store.
func (c Config) Validate() error {
	if !validHost(c.Host) || c.Port < 1 || c.Port > 65535 ||
		(c.TLSMode != StartTLS && c.TLSMode != Implicit) ||
		!ascii(c.Username, 1, 256, false) || !ascii(c.Password, 1, 1024, true) || strings.TrimSpace(c.Password) == "" ||
		!ascii(c.From, 3, 254, false) || !emailaddress.ValidMailbox(c.From) ||
		c.Timeout < time.Millisecond || c.Timeout > time.Minute ||
		(c.CABundlePath != "" && (!ascii(c.CABundlePath, 1, 4096, true) || strings.TrimSpace(c.CABundlePath) != c.CABundlePath)) {
		return errors.New("smtp transport: invalid configuration")
	}
	return nil
}

func ascii(value string, minimum, maximum int, spaces bool) bool {
	if len(value) < minimum || len(value) > maximum {
		return false
	}
	for i := range len(value) {
		if value[i] < 33 && (!spaces || value[i] != ' ') || value[i] > 126 {
			return false
		}
	}
	return true
}

func validHost(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Zone() == "" && !address.Is4In6() && address.String() == host
	}
	if len(host) == 0 || len(host) > 253 || host != strings.ToLower(host) {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// Transport is immutable and safe for concurrent calls, each with its own socket.
type Transport struct {
	cfg       Config
	tlsConfig *tls.Config
}

// New loads an optional bounded PEM CA bundle. SASL PLAIN is only sent inside
// verified TLS 1.2 or newer; system roots are used without an explicit bundle.
func New(cfg Config) (*Transport, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	var roots *x509.CertPool
	if cfg.CABundlePath != "" {
		var err error
		roots, err = loadRoots(cfg.CABundlePath)
		if err != nil {
			return nil, err
		}
	}
	return &Transport{cfg: cfg, tlsConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, ServerName: cfg.Host, RootCAs: roots,
	}}, nil
}

func loadRoots(path string) (*x509.CertPool, error) {
	invalid := errors.New("smtp transport: invalid trusted CA bundle")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > MaxCABundleBytes {
		return nil, invalid
	}
	file, err := os.Open(path) // #nosec G304 -- explicit operator-supplied trust store, bounded below.
	if err != nil {
		return nil, invalid
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, MaxCABundleBytes+1))
	if err != nil || len(data) > MaxCABundleBytes {
		return nil, invalid
	}
	roots := x509.NewCertPool()
	count := 0
	for len(bytes.TrimSpace(data)) > 0 {
		data = bytes.TrimSpace(data)
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, invalid
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, invalid
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !certificate.IsCA || !certificate.BasicConstraintsValid || certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, invalid
		}
		roots.AddCert(certificate)
		count++
		data = rest
	}
	if count == 0 {
		return nil, invalid
	}
	return roots, nil
}

// Error contains only a fixed stage and retry classification, never an underlying
// diagnostic. Operator-repairable TLS/auth/capability failures are retryable.
type Error struct {
	stage     string
	permanent bool
	rejected  bool
}

func (e *Error) Error() string { return "smtp transport: " + e.stage + " failed" }

// Permanent reports whether retrying this delivery failure is inappropriate.
func (e *Error) Permanent() bool { return e.permanent }

// SubmissionRejected reports a definitive negative message reply, including 4xx.
// It is independent of whether an asynchronous delivery worker may retry later.
func SubmissionRejected(err error) bool {
	var failure *Error
	return errors.As(err, &failure) && failure.rejected
}

// Submission is the relay outcome of a single attempt, not proof of delivery.
type Submission uint8

const (
	// SubmissionUnconfirmed means the DATA terminator could have reached the relay without an authoritative reply.
	SubmissionUnconfirmed Submission = iota
	// ProvedNotSubmitted means the client never attempted to write the DATA terminator.
	ProvedNotSubmitted
	// ProviderRejected means a complete negative reply rejected a message command.
	ProviderRejected
	// Accepted means a complete final 250 followed a successful DATA flush.
	Accepted
)

// MatchesSender compares an exact envelope sender without disclosing configuration.
func (t *Transport) MatchesSender(sender string) bool {
	return t != nil && t.cfg.From != "" && t.cfg.From == sender
}

// Send submits one exact, already-bound recipient and caller-rendered message.
// It never canonicalizes/reroutes the recipient, retries, or modifies message
// bytes. Success requires complete DATA flush and a positive ACK, not delivery
// to an inbox. A lost ACK remains ambiguous; callers own duplicate-safe retries.
// Caller context must carry any absolute proof expiry; Timeout bounds each call.
func (t *Transport) Send(ctx context.Context, recipient string, message []byte) error {
	_, err := t.send(ctx, recipient, message, false)
	return err
}

// Submit attempts one submission of a frozen, CRLF-terminated message. Its
// result carries no relay diagnostics. It never retries, including after an
// unconfirmed submission.
func (t *Transport) Submit(ctx context.Context, recipient string, message []byte) Submission {
	result, _ := t.send(ctx, recipient, message, true)
	return result
}

func (t *Transport) send(ctx context.Context, recipient string, message []byte, strict bool) (Submission, error) {
	if err := ctx.Err(); err != nil {
		return ProvedNotSubmitted, err
	}
	if !emailaddress.ValidMailbox(recipient) {
		return ProvedNotSubmitted, &Error{stage: "recipient_validation", permanent: true}
	}
	if len(message) == 0 || len(message) > MaxMessageBytes || strict && !exactDATA(message) {
		return ProvedNotSubmitted, &Error{stage: "message_validation", permanent: true}
	}
	ctx, cancel := context.WithTimeout(ctx, t.cfg.Timeout)
	defer cancel()
	local, _, _ := strings.Cut(recipient, "@")
	client, closeConnection, err := t.open(ctx, !ascii(local, 1, 64, false))
	if err != nil {
		return ProvedNotSubmitted, err
	}
	defer closeConnection()
	// Match net/smtp's envelope commands and negotiated parameters. Reading
	// their replies here lets Submit validate them before relying on a rejection.
	mail := "MAIL FROM:<" + t.cfg.From + ">"
	if ok, _ := client.Extension("8BITMIME"); ok {
		mail += " BODY=8BITMIME"
	}
	if ok, _ := client.Extension("SMTPUTF8"); ok {
		mail += " SMTPUTF8"
	}
	if err := messageCommand(client.Text, mail, 250, strict); err != nil {
		return messageFailure(ctx, "sender", err, ProvedNotSubmitted)
	}
	if err := messageCommand(client.Text, "RCPT TO:<"+recipient+">", 25, strict); err != nil {
		return messageFailure(ctx, "recipient", err, ProvedNotSubmitted)
	}
	return sendData(ctx, client.Text, message, strict)
}

func exactDATA(message []byte) bool {
	if !bytes.HasSuffix(message, []byte("\r\n")) {
		return false
	}
	for i, b := range message {
		if b == 0 || b == '\r' && (i+1 == len(message) || message[i+1] != '\n') || b == '\n' && (i == 0 || message[i-1] != '\r') {
			return false
		}
	}
	return true
}

// Check verifies the configured relay's TLS, post-TLS EHLO capabilities and
// authenticated SASL PLAIN negotiation without sending MAIL, RCPT, DATA or any
// test message. When requireSMTPUTF8 is true, that capability must be advertised
// after verified TLS and before authentication. This is a bounded readiness
// probe, not proof of recipient acceptance or inbox delivery; Send rechecks each
// new connection independently. It never retries or relaxes TLS requirements.
func (t *Transport) Check(ctx context.Context, requireSMTPUTF8 bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, t.cfg.Timeout)
	defer cancel()
	_, closeConnection, err := t.open(ctx, requireSMTPUTF8)
	if err != nil {
		return err
	}
	defer closeConnection()
	return ctx.Err()
}

// open shares the bounded, verified negotiation for sends and message-free
// probes. The caller supplies the whole-operation deadline and owns the returned
// cleanup; unsuccessful negotiation always closes its socket and cancellation hook.
func (t *Transport) open(ctx context.Context, requireSMTPUTF8 bool) (*smtp.Client, func(), error) {
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(t.cfg.Host, strconv.Itoa(t.cfg.Port)))
	if err != nil {
		return nil, nil, safeError(ctx, "connect", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	closeConnection := func() { stop(); _ = conn.Close() }
	opened := false
	defer func() {
		if !opened {
			closeConnection()
		}
	}()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, nil, safeError(ctx, "deadline", err)
	}
	var transport net.Conn = &limitedConn{Conn: conn, remaining: MaxRelayBytes}
	if t.cfg.TLSMode == Implicit {
		secure := tls.Client(transport, t.tlsConfig.Clone())
		if err := secure.HandshakeContext(ctx); err != nil {
			return nil, nil, safeError(ctx, "tls", err)
		}
		transport = secure
	}
	client, err := smtp.NewClient(transport, t.cfg.Host)
	if err != nil {
		return nil, nil, safeError(ctx, "greeting", err)
	}
	if err := client.Hello("identity.invalid"); err != nil {
		return nil, nil, safeError(ctx, "hello", err)
	}
	if t.cfg.TLSMode == StartTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return nil, nil, &Error{stage: "tls_required"}
		}
		if err := client.StartTLS(t.tlsConfig.Clone()); err != nil {
			return nil, nil, safeError(ctx, "tls", err)
		}
	}
	if state, ok := client.TLSConnectionState(); !ok || !state.HandshakeComplete || len(state.VerifiedChains) == 0 {
		return nil, nil, &Error{stage: "tls_verification"}
	}
	if requireSMTPUTF8 {
		// StartTLS reissues EHLO and discards pre-TLS capabilities. net/smtp only
		// adds SMTPUTF8 when advertised; it does not require it for EAI itself.
		if ok, _ := client.Extension("SMTPUTF8"); !ok {
			return nil, nil, &Error{stage: "smtputf8_required"}
		}
	}
	ok, mechanisms := client.Extension("AUTH")
	plain := false
	for _, mechanism := range strings.Fields(mechanisms) {
		plain = plain || strings.EqualFold(mechanism, "PLAIN")
	}
	if !ok || !plain {
		return nil, nil, &Error{stage: "authentication_required"}
	}
	if err := client.Auth(smtp.PlainAuth("", t.cfg.Username, t.cfg.Password, t.cfg.Host)); err != nil {
		return nil, nil, safeError(ctx, "authentication", err)
	}
	opened = true
	return client, func() { _ = client.Close(); closeConnection() }, nil
}

func messageCommand(wire *textproto.Conn, command string, expected int, strict bool) error {
	if strict && wire.R.Buffered() != 0 {
		return errInvalidReply // no PIPELINING; buffered early bytes cannot be a reply to this command
	}
	if err := wire.PrintfLine("%s", command); err != nil {
		return err
	}
	return readReply(wire, expected, strict)
}

func sendData(ctx context.Context, wire *textproto.Conn, message []byte, strict bool) (Submission, error) {
	if err := messageCommand(wire, "DATA", 354, strict); err != nil {
		return messageFailure(ctx, "data", err, ProvedNotSubmitted)
	}
	// net/smtp's DATA closer discards DotWriter.Close's flush error. Require
	// both complete write/flush and positive ACK, even if a reply was buffered.
	data := wire.DotWriter()
	if _, err := data.Write(message); err != nil {
		// Closing a partial DATA writer could submit a truncated message.
		return ProvedNotSubmitted, safeError(ctx, "write", err)
	}
	if strict {
		if err := ctx.Err(); err != nil {
			return ProvedNotSubmitted, err
		}
		if wire.R.Buffered() != 0 {
			return ProvedNotSubmitted, safeError(ctx, "data", errInvalidReply)
		}
	}
	// Close writes the terminating dot. A failed flush can still have reached
	// the relay, and an early or buffered positive reply cannot prove otherwise.
	if err := data.Close(); err != nil {
		return SubmissionUnconfirmed, safeError(ctx, "write", err)
	}
	if err := readReply(wire, 250, strict); err != nil {
		return messageFailure(ctx, "acknowledgement", err, SubmissionUnconfirmed)
	}
	// A QUIT/close failure cannot turn a positive DATA ACK into a retry.
	return Accepted, nil
}

var errInvalidReply = errors.New("invalid SMTP reply")

func readReply(wire *textproto.Conn, expected int, strict bool) error {
	if !strict {
		_, _, err := wire.ReadResponse(expected)
		return err
	}
	// textproto accepts truncated, bare-LF and mixed-code multiline replies.
	// Require complete SMTP reply lines before relying on any numeric code.
	var code int
	for {
		line, err := wire.R.ReadSlice('\n')
		if err != nil {
			return err
		}
		if len(line) < 5 || len(line) > 512 || line[len(line)-2] != '\r' ||
			line[0] < '2' || line[0] > '5' || line[1] < '0' || line[1] > '5' || line[2] < '0' || line[2] > '9' {
			return errInvalidReply
		}
		line = line[:len(line)-2]
		current := int(line[0]-'0')*100 + int(line[1]-'0')*10 + int(line[2]-'0')
		if code != 0 && current != code {
			return errInvalidReply
		}
		code = current
		if len(line) == 3 {
			break
		}
		if line[3] != ' ' && line[3] != '-' || !utf8.Valid(line[4:]) {
			return errInvalidReply
		}
		for _, b := range line[4:] {
			if b < ' ' && b != '\t' || b == 0x7f {
				return errInvalidReply
			}
		}
		if line[3] == ' ' {
			break
		}
	}
	if code == expected || expected == 25 && code/10 == expected {
		return nil
	}
	return &textproto.Error{Code: code}
}

func messageFailure(ctx context.Context, stage string, err error, otherwise Submission) (Submission, error) {
	if rejectionCode(err) != 0 {
		otherwise = ProviderRejected
	}
	return otherwise, safeError(ctx, stage, err)
}

func rejectionCode(err error) int {
	var reply *textproto.Error
	if errors.As(err, &reply) && reply.Code >= 400 && reply.Code < 600 {
		return reply.Code
	}
	return 0
}

func safeError(ctx context.Context, stage string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var network net.Error
	if errors.As(err, &network) && network.Timeout() {
		return context.DeadlineExceeded
	}
	code := rejectionCode(err)
	rejected := (stage == "sender" || stage == "recipient" || stage == "data" || stage == "acknowledgement") && code != 0
	return &Error{stage: stage, rejected: rejected, permanent: rejected && code >= 500}
}

type limitedConn struct {
	net.Conn
	remaining int
}

func (c *limitedConn) Read(p []byte) (int, error) {
	if c.remaining == 0 {
		return 0, errors.New("smtp transport: relay response limit exceeded")
	}
	if len(p) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.Conn.Read(p)
	c.remaining -= n
	return n, err
}
