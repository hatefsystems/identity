package securitynotice

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hatefsystems/identity/apps/identity-api/internal/smtptransport"
)

const smtpSinkSender = "notices@example.test"

type smtpSinkObservation struct {
	sender    string
	recipient string
	body      []byte
}

// startSMTPSink accepts only authenticated SMTP on an ephemeral TLS loopback
// listener. An empty finalReply closes the socket after DATA without an ACK.
func startSMTPSink(t *testing.T, finalReply string) (*smtptransport.Transport, <-chan smtpSinkObservation) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "smtp-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	const fixtureUser = "sink-fixture"
	fixturePass := rand.Text()
	transport, err := smtptransport.New(smtptransport.Config{
		Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, TLSMode: smtptransport.Implicit,
		Username: fixtureUser, Password: fixturePass, From: smtpSinkSender, CABundlePath: caPath, Timeout: time.Second,
	})
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	auth := "AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00"+fixtureUser+"\x00"+fixturePass)) + "\r\n"
	observations, stop, done := make(chan smtpSinkObservation, 2), make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		close(stop)
		_ = listener.Close()
		<-done
	})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			result := observeSMTP(conn, auth)
			select {
			case observations <- result:
			case <-stop:
				_ = conn.Close()
				return
			}
			if result.body != nil && finalReply != "" {
				_, _ = io.WriteString(conn, finalReply)
			}
			_ = conn.Close()
		}
	}()
	return transport, observations
}

func observeSMTP(conn net.Conn, auth string) (result smtpSinkObservation) {
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return
	}
	reader := bufio.NewReaderSize(conn, smtptransport.MaxMessageBytes+1)
	send := func(reply string) bool { _, err := io.WriteString(conn, reply); return err == nil }
	read := func() string { line, _ := reader.ReadSlice('\n'); return string(line) }
	if !send("220 fixture\r\n") || read() != "EHLO identity.invalid\r\n" ||
		!send("250-test sink\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250 AUTH PLAIN\r\n") || read() != auth ||
		!send("235 authenticated\r\n") || read() != "MAIL FROM:<"+smtpSinkSender+"> BODY=8BITMIME SMTPUTF8\r\n" || !send("250 sender\r\n") {
		return
	}
	result.sender = smtpSinkSender
	line := read()
	if !strings.HasPrefix(line, "RCPT TO:<") || !strings.HasSuffix(line, ">\r\n") ||
		!send("250 recipient\r\n") || read() != "DATA\r\n" || !send("354 content\r\n") {
		return
	}
	result.recipient = strings.TrimSuffix(strings.TrimPrefix(line, "RCPT TO:<"), ">\r\n")
	body := make([]byte, 0, 512)
	for len(body) <= smtptransport.MaxMessageBytes {
		line, err := reader.ReadSlice('\n')
		if err != nil || !bytes.HasSuffix(line, []byte("\r\n")) {
			return
		}
		if bytes.Equal(line, []byte(".\r\n")) {
			result.body = body
			return
		}
		if bytes.HasPrefix(line, []byte("..")) {
			line = line[1:]
		}
		body = append(body, line...)
	}
	return
}

func captureSMTPSink(t *testing.T, observations <-chan smtpSinkObservation) smtpSinkObservation {
	t.Helper()
	select {
	case observation := <-observations:
		if observation.body == nil {
			t.Fatal("SMTP sink did not read complete DATA")
		}
		return observation
	case <-time.After(2 * time.Second):
		t.Fatal("SMTP sink did not observe a submission")
		return smtpSinkObservation{}
	}
}

func TestSMTPOutcomesAndExactFrozenBytes(t *testing.T) {
	for _, test := range []struct {
		name, reply string
		want        Outcome
	}{
		{"accepted", "250 relay accepted\r\n", Accepted},
		{"negative final reply", "451 fixture rejection\r\n", ProviderRejected},
		{"lost final reply", "", SubmissionUnconfirmed},
		{"invalid final reply", "250 incomplete", SubmissionUnconfirmed},
	} {
		t.Run(test.name, func(t *testing.T) {
			transport, observations := startSMTPSink(t, test.reply)
			adapter, err := NewSMTP(transport, "notice-email", smtpSinkSender)
			if err != nil {
				t.Fatal(err)
			}
			delivery := Delivery{Channel: Email, Profile: "notice-email", Sender: smtpSinkSender,
				Recipient: "\u0639\u0644\u06cc@example.test", Body: []byte("Subject: Fixture\r\n\r\n.\r\n..fixture\r\n")}
			if got := adapter.Submit(t.Context(), delivery); got != test.want {
				t.Fatalf("SMTP outcome = %q, want %q", got, test.want)
			}
			observed := captureSMTPSink(t, observations)
			if observed.sender != delivery.Sender || observed.recipient != delivery.Recipient || !bytes.Equal(observed.body, delivery.Body) {
				t.Fatal("SMTP did not send exact envelope and frozen body")
			}
			select {
			case <-observations:
				t.Fatal("SMTP repeated the submission")
			default:
			}
		})
	}
}

func TestSMTPRejectsMismatchedLaneAndInvalidWireImageBeforeDial(t *testing.T) {
	transport, observations := startSMTPSink(t, "250 accepted\r\n")
	for _, tc := range []struct {
		transport       *smtptransport.Transport
		profile, sender string
	}{
		{nil, "notice-email", smtpSinkSender},
		{&smtptransport.Transport{}, "notice-email", smtpSinkSender},
		{transport, "Notice-email", smtpSinkSender},
		{transport, "notice-email", "NOTICES@example.test"},
	} {
		if adapter, err := NewSMTP(tc.transport, tc.profile, tc.sender); adapter != nil || err == nil || err.Error() != "security notice: invalid SMTP lane" {
			t.Fatal("invalid lane admitted or diagnostic exposed configuration")
		}
	}
	adapter, err := NewSMTP(transport, "notice-email", smtpSinkSender)
	if err != nil {
		t.Fatal(err)
	}
	valid := Delivery{Channel: Email, Profile: "notice-email", Sender: smtpSinkSender, Recipient: "user@example.test", Body: []byte("fixture\r\n")}
	for _, mutate := range []func(*Delivery){
		func(d *Delivery) { d.Channel = SMS },
		func(d *Delivery) { d.Profile = "other" },
		func(d *Delivery) { d.Sender = "other@example.test" },
		func(d *Delivery) { d.Recipient = "a\r\n@example.test" },
		func(d *Delivery) { d.Body = nil },
		func(d *Delivery) { d.Body = []byte("no-final-crlf") },
		func(d *Delivery) { d.Body = []byte("embedded\nlf\r\n") },
		func(d *Delivery) { d.Body = []byte("embedded\rcr\r\n") },
		func(d *Delivery) { d.Body = []byte("embedded\x00NUL\r\n") },
	} {
		delivery := valid
		mutate(&delivery)
		if adapter.Submit(t.Context(), delivery) != ProvedNotSubmitted {
			t.Fatal("expected pre-network rejection of bad delivery")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if adapter.Submit(ctx, valid) != ProvedNotSubmitted {
		t.Fatal("pre-cancelled context was not rejected")
	}
	if adapter.Submit(t.Context(), valid) != Accepted {
		t.Fatal("matching lane was not accepted")
	}
	if got := captureSMTPSink(t, observations); got.recipient != valid.Recipient || !bytes.Equal(got.body, valid.Body) {
		t.Fatal("unexpected SMTP session preceded matching delivery")
	}
}
