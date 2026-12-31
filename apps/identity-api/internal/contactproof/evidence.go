// Package contactproof authenticates evidence for one exact current contact.
package contactproof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/emailaddress"
)

// Channels and methods are fixed proof categories, never bearer capabilities.
const (
	Email     = "email"
	Phone     = "phone"
	EmailLink = "email_link"
	EmailOTP  = "email_otp"
	SMSOTP    = "sms_otp"
	purposeV1 = "contact_verification_evidence:v1"
	purposeV2 = "contact_verification_evidence:v2"
)

// Origin distinguishes verified ownership at birth from later maintenance.
type Origin string

// Origins classify which ceremony earned the current evidence.
const (
	OriginUnknown      Origin = "" // v1 records did not attest to their origin.
	OriginRegistration Origin = "registration"
	OriginMaintenance  Origin = "maintenance"
)

// ErrInvalid never includes private material or underlying crypto diagnostics.
var ErrInvalid = errors.New("contactproof: invalid evidence or binding")

var errRead = errors.New("contactproof: current evidence unavailable")

var phonePattern = regexp.MustCompile(`^\+[1-9][0-9]{7,14}$`)

// Encryptor uses the existing authenticated envelope implementation.
type Encryptor interface {
	Encrypt(context.Context, []byte) ([]byte, error)
}

// Cipher authenticates envelopes before returning any evidence.
type Cipher interface {
	Encryptor
	Decrypt(context.Context, []byte) ([]byte, error)
}

// Evidence contains only proof binding and original server-recorded time.
type Evidence struct {
	Purpose     string    `json:"purpose"`
	AccountID   uuid.UUID `json:"account_id"`
	Channel     string    `json:"channel"`
	Destination string    `json:"destination"`
	Method      string    `json:"method"`
	VerifiedAt  time.Time `json:"verified_at"`
	Origin      Origin    `json:"origin,omitempty"`
}

func valid(e Evidence) bool {
	if e.AccountID == uuid.Nil || e.VerifiedAt.IsZero() || e.VerifiedAt.Year() < 1 || e.VerifiedAt.Year() > 9999 || e.VerifiedAt.Location() != time.UTC || e.VerifiedAt.Nanosecond()%1000 != 0 {
		return false
	}
	switch {
	case e.Purpose == purposeV1 && e.Origin == OriginUnknown:
	case e.Purpose == purposeV2 && e.Origin == OriginRegistration && (e.Method == EmailLink || e.Method == SMSOTP):
	case e.Purpose == purposeV2 && e.Origin == OriginMaintenance && (e.Method == EmailOTP || e.Method == SMSOTP):
	default:
		return false
	}
	return e.Channel == Email && (e.Method == EmailLink || e.Method == EmailOTP) && emailaddress.ValidCanonicalMailbox(e.Destination) ||
		e.Channel == Phone && e.Method == SMSOTP && phonePattern.MatchString(e.Destination)
}

// Seal binds account/channel/exact canonical destination/method/time/origin inside AEAD.
// There is deliberately no OTP, link token, or reusable proof identifier.
func Seal(ctx context.Context, cipher Encryptor, id uuid.UUID, channel, destination, method string, verifiedAt time.Time, origin Origin) ([]byte, error) {
	e := Evidence{purposeV2, id, channel, destination, method, verifiedAt.UTC().Truncate(time.Microsecond), origin}
	if cipher == nil || !valid(e) {
		return nil, ErrInvalid
	}
	plain, err := json.Marshal(e)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(plain)
	blob, err := cipher.Encrypt(ctx, plain)
	if err != nil || len(blob) < 90 || len(blob) > 4096 {
		return nil, ErrInvalid
	}
	return blob, nil
}

// Open distinguishes absence from unreadable or substituted evidence. A valid
// envelope for another account, purpose, channel or destination never verifies.
func Open(ctx context.Context, cipher Cipher, blob []byte, id uuid.UUID, channel, destination string) (*Evidence, error) {
	return openAt(ctx, cipher, blob, id, channel, destination, time.Now())
}

func openAt(ctx context.Context, cipher Cipher, blob []byte, id uuid.UUID, channel, destination string, now time.Time) (*Evidence, error) {
	if len(blob) == 0 {
		return nil, nil
	}
	if cipher == nil || len(blob) < 90 || len(blob) > 4096 {
		return nil, ErrInvalid
	}
	plain, err := cipher.Decrypt(ctx, blob)
	defer clear(plain)
	if err != nil || len(plain) == 0 || len(plain) > 4007 {
		return nil, ErrInvalid
	}
	var e Evidence
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&e) != nil || decoder.Decode(new(any)) != io.EOF || !valid(e) || e.AccountID != id || e.Channel != channel || e.Destination != destination || e.VerifiedAt.After(now) {
		return nil, ErrInvalid
	}
	canonical, err := json.Marshal(e)
	defer clear(canonical)
	if err != nil || !bytes.Equal(plain, canonical) {
		return nil, ErrInvalid
	}
	return &e, nil
}

// EvidenceReader reads the current contact and its protected evidence together.
type EvidenceReader interface {
	GetCurrentContactEvidence(context.Context, db.GetCurrentContactEvidenceParams) (db.GetCurrentContactEvidenceRow, error)
}

// EmailBinder returns an opaque binding for the exact verified primary email.
// Missing or stale evidence returns an empty binding and confers no authority.
type EmailBinder func(context.Context, EvidenceReader, db.User) (string, error)

// BindPrimaryEmail verifies evidence before deriving a binding from its sealed bytes.
// No address or reusable verification credential enters ceremony storage.
func BindPrimaryEmail(cipher Cipher) EmailBinder {
	return func(ctx context.Context, q EvidenceReader, user db.User) (string, error) {
		if user.Email == nil || user.ID == uuid.Nil || user.Status != "active" || user.DeletedAt.Valid ||
			!emailaddress.ValidCanonicalMailbox(*user.Email) {
			return "", nil
		}
		row, err := q.GetCurrentContactEvidence(ctx, db.GetCurrentContactEvidenceParams{UserID: user.ID, Channel: Email})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return "", nil
			}
			return "", err
		}
		if row.ID != user.ID || row.Email == nil || *row.Email != *user.Email {
			return "", nil
		}
		proof, err := Open(ctx, cipher, row.EvidenceEncrypted, user.ID, Email, *user.Email)
		if err != nil || proof == nil {
			return "", nil
		}
		digest := sha256.Sum256(row.EvidenceEncrypted)
		return hex.EncodeToString(digest[:]), nil
	}
}

// Read checks the protected proof against the contact in the same SQL snapshot.
func Read(ctx context.Context, q *db.Queries, cipher Cipher, id uuid.UUID, channel string) (*Evidence, error) {
	if q == nil || id == uuid.Nil || channel != Email && channel != Phone {
		return nil, ErrInvalid
	}
	row, err := q.GetCurrentContactEvidence(ctx, db.GetCurrentContactEvidenceParams{UserID: id, Channel: channel})
	if err != nil || row.ID != id {
		return nil, errRead
	}
	if len(row.EvidenceEncrypted) == 0 {
		return nil, nil
	}
	destination := ""
	if channel == Email && row.Email != nil {
		destination = *row.Email
	}
	if channel == Phone {
		return OpenPhone(ctx, cipher, row.PhoneEncrypted, row.EvidenceEncrypted, id)
	}
	return Open(ctx, cipher, row.EvidenceEncrypted, id, channel, destination)
}

// OpenPhone compares phone evidence to the encrypted destination in the same snapshot.
func OpenPhone(ctx context.Context, cipher Cipher, encrypted, blob []byte, id uuid.UUID) (*Evidence, error) {
	if len(blob) == 0 {
		return nil, nil
	}
	if cipher == nil || len(encrypted) == 0 {
		return nil, ErrInvalid
	}
	plain, err := cipher.Decrypt(ctx, encrypted)
	defer clear(plain)
	if err != nil {
		return nil, ErrInvalid
	}
	return Open(ctx, cipher, blob, id, Phone, string(plain))
}
