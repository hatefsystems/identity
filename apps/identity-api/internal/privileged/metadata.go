// Package privileged verifies privileged WebAuthn evidence without admitting it
// to a session. The primary database must decide whether the evidence is current.
package privileged

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/metadata"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// ErrDenied does not disclose credential identifiers or trust diagnostics.
var ErrDenied = errors.New("privileged hardware evidence denied")

const (
	maxMetadataBytes = 8 << 20
	metadataLifetime = 48 * time.Hour
)

// Snapshot contains only signed metadata that passed validation from a pinned
// trust anchor. It is not an authenticator allowlist.
type Snapshot struct {
	productionSignature bool
	number              int64
	digest              [32]byte
	validated           time.Time
	nextUpdate          time.Time
	validUntil          time.Time
	entries             map[uuid.UUID]metadata.EntryJSON
}

// VerifyMetadata verifies the FIDO Metadata Service BLOB with its pinned
// signing root. Revocation lists are supplied by the controlled importer.
// Certificate URLs from the BLOB never initiate network requests.
func VerifyMetadata(blob []byte, lists []*x509.RevocationList, now time.Time) (Snapshot, error) {
	root, err := parseCertificate(metadata.ProductionMDSRoot)
	if err != nil {
		return Snapshot{}, ErrDenied
	}
	snapshot, err := verifyMetadata(blob, root, lists, now)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot.productionSignature = true
	return snapshot, nil
}

func verifyMetadata(blob []byte, root *x509.Certificate, lists []*x509.RevocationList, now time.Time) (Snapshot, error) {
	if len(blob) == 0 || len(blob) > maxMetadataBytes || root == nil || now.IsZero() {
		return Snapshot{}, ErrDenied
	}
	headerPart, rest, ok := strings.Cut(string(blob), ".")
	if !ok || len(headerPart) > 65536 {
		return Snapshot{}, ErrDenied
	}
	payloadPart, _, ok := strings.Cut(rest, ".")
	if !ok {
		return Snapshot{}, ErrDenied
	}
	headerBytes, err := base64.RawURLEncoding.Strict().DecodeString(headerPart)
	if err != nil || !uniqueJSON(headerBytes) {
		return Snapshot{}, ErrDenied
	}
	var header struct {
		Algorithm string   `json:"alg"`
		Chain     []string `json:"x5c"`
		Type      string   `json:"typ,omitempty"`
	}
	decoder := json.NewDecoder(bytes.NewReader(headerBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&header); err != nil || len(header.Chain) == 0 || len(header.Chain) > 5 {
		return Snapshot{}, ErrDenied
	}
	certs := make([]*x509.Certificate, len(header.Chain))
	for i, wire := range header.Chain {
		certs[i], err = parseCertificate(wire)
		if err != nil {
			return Snapshot{}, ErrDenied
		}
	}
	chainUntil := verifyChain(certs, []*x509.Certificate{root}, lists, now, nil)
	if certs[0].IsCA || certs[0].KeyUsage&x509.KeyUsageDigitalSignature == 0 || chainUntil.IsZero() {
		return Snapshot{}, ErrDenied
	}
	if rsaKey, ok := certs[0].PublicKey.(*rsa.PublicKey); ok && (rsaKey.N == nil || rsaKey.N.BitLen() < 2048) {
		return Snapshot{}, ErrDenied
	}
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"ES256", "RS256"}), jwt.WithStrictDecoding(), jwt.WithTimeFunc(func() time.Time { return now }))
	if _, err := parser.Parse(string(blob), func(*jwt.Token) (any, error) { return certs[0].PublicKey, nil }); err != nil {
		return Snapshot{}, ErrDenied
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(payloadPart)
	if err != nil || !uniqueJSON(payload) {
		return Snapshot{}, ErrDenied
	}
	var body struct {
		Number     int64                `json:"no"`
		NextUpdate string               `json:"nextUpdate"`
		Entries    []metadata.EntryJSON `json:"entries"`
	}
	if json.Unmarshal(payload, &body) != nil || body.Number <= 0 || len(body.Entries) == 0 {
		return Snapshot{}, ErrDenied
	}
	update, err := time.Parse(time.DateOnly, body.NextUpdate)
	if err != nil || !now.Before(update) {
		return Snapshot{}, ErrDenied
	}
	until := now.Add(metadataLifetime)
	if update.Before(until) {
		until = update
	}
	if chainUntil.Before(until) {
		until = chainUntil
	}
	snapshot := Snapshot{number: body.Number, digest: sha256.Sum256(payload), validated: now, nextUpdate: update, validUntil: until, entries: make(map[uuid.UUID]metadata.EntryJSON)}
	for _, entry := range body.Entries {
		if entry.AaGUID == "" {
			continue
		}
		id, err := uuid.Parse(entry.AaGUID)
		if err != nil || id == uuid.Nil || entry.AaGUID != id.String() {
			return Snapshot{}, ErrDenied
		}
		if _, exists := snapshot.entries[id]; exists {
			return Snapshot{}, ErrDenied
		}
		snapshot.entries[id] = entry
	}
	return snapshot, nil
}

func parseCertificate(wire string) (*x509.Certificate, error) {
	if len(wire) == 0 || len(wire) > 16384 {
		return nil, ErrDenied
	}
	der, err := base64.StdEncoding.Strict().DecodeString(wire)
	if err != nil {
		return nil, ErrDenied
	}
	return x509.ParseCertificate(der)
}

func verifyChain(certs, roots []*x509.Certificate, lists []*x509.RevocationList, now time.Time, allowed []x509.SignatureAlgorithm) time.Time {
	anchors, intermediates := x509.NewCertPool(), x509.NewCertPool()
	for _, root := range roots {
		anchors.AddCert(root)
	}
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	chains, err := certs[0].Verify(x509.VerifyOptions{Roots: anchors, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return time.Time{}
	}
	for _, chain := range chains {
		if len(chain) > 1 {
			if until := chainCurrent(chain, lists, now, allowed); !until.IsZero() {
				return until
			}
		}
	}
	return time.Time{}
}

func chainCurrent(chain []*x509.Certificate, lists []*x509.RevocationList, now time.Time, allowed []x509.SignatureAlgorithm) time.Time {
	until := chain[len(chain)-1].NotAfter
	for i, cert := range chain[:len(chain)-1] {
		if len(allowed) != 0 && !slices.Contains(allowed, cert.SignatureAlgorithm) {
			return time.Time{}
		}
		crlUntil := certificateCurrent(cert, chain[i+1], lists, now)
		if crlUntil.IsZero() {
			return time.Time{}
		}
		if crlUntil.Before(until) {
			until = crlUntil
		}
		if cert.NotAfter.Before(until) {
			until = cert.NotAfter
		}
	}
	return until
}

func certificateCurrent(cert, issuer *x509.Certificate, lists []*x509.RevocationList, now time.Time) time.Time {
	var newest *x509.RevocationList
	for _, list := range lists {
		if list == nil || list.Number == nil || list.Number.Sign() < 0 ||
			!bytes.Equal(issuer.RawSubject, list.RawIssuer) || list.CheckSignatureFrom(issuer) != nil {
			continue
		}
		if newest != nil && list.Number.Cmp(newest.Number) == 0 && !bytes.Equal(list.Raw, newest.Raw) {
			return time.Time{}
		}
		if newest == nil || list.Number.Cmp(newest.Number) > 0 {
			newest = list
		}
	}
	if newest == nil || now.Before(newest.ThisUpdate) || !now.Before(newest.NextUpdate) {
		return time.Time{}
	}
	// This importer accepts complete, unscoped CRLs only. Delta, indirect
	// and distribution-point scoped lists cannot establish whole-chain status.
	for _, extension := range newest.Extensions {
		switch extension.Id.String() {
		case "2.5.29.20", "2.5.29.35": // CRL number, authority key identifier.
		default:
			return time.Time{}
		}
	}
	for _, entry := range newest.RevokedCertificateEntries {
		if cert.SerialNumber.Cmp(entry.SerialNumber) == 0 {
			return time.Time{}
		}
	}
	return newest.NextUpdate
}

// UniqueJSON rejects malformed JSON, trailing data, and duplicate or
// case-aliased object keys at any nesting depth.
func UniqueJSON(data []byte) bool {
	return uniqueJSON(data)
}

func uniqueJSON(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if !uniqueValue(d, 0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func uniqueValue(d *json.Decoder, depth int) bool {
	if depth > 32 {
		return false
	}
	value, err := d.Token()
	if err != nil {
		return false
	}
	delim, ok := value.(json.Delim)
	if !ok {
		return true
	}
	keys := make(map[string]struct{})
	for d.More() {
		if delim == '{' {
			token, err := d.Token()
			key, ok := token.(string)
			if err != nil || !ok {
				return false
			}
			folded := strings.ToUpper(key)
			if _, duplicate := keys[folded]; duplicate {
				return false
			}
			keys[folded] = struct{}{}
		}
		if !uniqueValue(d, depth+1) {
			return false
		}
	}
	_, err = d.Token()
	return err == nil
}
