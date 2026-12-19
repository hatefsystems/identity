// Package identification selects ordinary accounts without conferring authority.
package identification

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/emailaddress"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

// Kind identifies the explicit selection policy.
type Kind string

const (
	// Username selects the guarded username namespace.
	Username Kind = "username"
	// Email selects the current verified primary email association.
	Email Kind = "email"
)

// Valid reports whether the explicitly selected kind is supported.
func (k Kind) Valid() bool { return k == Username || k == Email }

// Selection is explicit and is canonicalized only by the selected policy.
type Selection struct {
	Kind  Kind
	Value string
}

// Binding carries the identifier kind and protected association, without storing
// a raw mailbox or username in an authentication attempt.
type Binding struct {
	Kind                Kind   `json:"kind"`
	Digest              []byte `json:"digest"`
	UsernameEpoch       int64  `json:"username_epoch,omitempty"`
	UsernamePolicyID    string `json:"username_policy_id,omitempty"`
	UsernameFingerprint []byte `json:"username_fingerprint,omitempty"`
	UsernameLookupKeyID string `json:"username_lookup_key_id,omitempty"`
}

// Valid checks required and mutually exclusive provenance fields.
func (b Binding) Valid() bool {
	if len(b.Digest) != 32 {
		return false
	}
	if b.Kind == Username {
		return b.UsernameEpoch > 0 && b.UsernamePolicyID != "" && len(b.UsernameFingerprint) == 32 && b.UsernameLookupKeyID != ""
	}
	return b.Kind == Email && b.UsernameEpoch == 0 && b.UsernamePolicyID == "" && len(b.UsernameFingerprint) == 0 && b.UsernameLookupKeyID == ""
}

// BudgetValue canonicalizes the independent quota scope for the chosen kind.
func (s Selection) BudgetValue(names *username.Store) string {
	if s.Kind == Email {
		if v, err := emailaddress.Canonicalize(s.Value); err == nil {
			return "email:" + v
		}
		return "email:invalid"
	}
	if names != nil {
		if v, err := names.NormalizeLookup(s.Value); err == nil {
			return v.SecurityName()
		}
	}
	return " "
}

// LookupTx returns only a candidate lock key. The association must be checked
// again after taking the account lock. The username guard precedes SQL policy.
func (s Selection) LookupTx(ctx context.Context, tx pgx.Tx, names *username.Store) (uuid.UUID, error) {
	switch s.Kind {
	case Username:
		if names == nil {
			return uuid.Nil, username.ErrUnavailable
		}
		id, err := names.LookupTx(ctx, tx, s.Value)
		if errors.Is(err, username.ErrNotFound) || errors.Is(err, username.ErrInvalidUsername) {
			return uuid.Nil, nil
		}
		return id, err
	case Email:
		v, err := emailaddress.Canonicalize(s.Value)
		if err != nil {
			return uuid.Nil, nil
		}
		return emailOwner(ctx, tx, v)
	default:
		return uuid.Nil, nil
	}
}

// emailOwner denies ambiguity even if the expected unique index is missing.
// Include reserved pending-deletion associations in the uniqueness check.
func emailOwner(ctx context.Context, tx pgx.Tx, email string) (uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM public.users WHERE email=$1 AND (deleted_at IS NULL OR status='pending_deletion') LIMIT 2`, email)
	if err != nil {
		return uuid.Nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return uuid.Nil, err
	}
	if len(ids) != 1 {
		return uuid.Nil, nil
	}
	return ids[0], nil
}

// BindTx is called under the account lock; selection must still identify u.
func (s Selection) BindTx(ctx context.Context, tx pgx.Tx, u db.User, names *username.Store, binder contactproof.EmailBinder) (Binding, error) {
	if u.ID == uuid.Nil || u.DeletedAt.Valid || u.Status != "active" || u.PrivilegedGoverned || len(u.UsernameKey) != 32 {
		return Binding{}, nil
	}
	switch s.Kind {
	case Username:
		if names == nil {
			return Binding{}, username.ErrUnavailable
		}
		v, err := names.NormalizeLookup(s.Value)
		if err != nil {
			return Binding{}, nil
		}
		key := v.Key()
		if !bytes.Equal(key[:], u.UsernameKey) || u.UsernamePolicyEpoch == nil || !u.UsernamePolicyID.Valid || u.UsernameLookupKeyID == nil {
			return Binding{}, nil
		}
		return Binding{Kind: Username, Digest: key[:], UsernameEpoch: *u.UsernamePolicyEpoch, UsernamePolicyID: u.UsernamePolicyID.UUID.String(), UsernameFingerprint: u.UsernamePolicyFingerprint, UsernameLookupKeyID: *u.UsernameLookupKeyID}, nil
	case Email:
		v, err := emailaddress.Canonicalize(s.Value)
		if err != nil || u.Email == nil || *u.Email != v {
			return Binding{}, nil
		}
		return currentEmail(ctx, tx, u, binder)
	default:
		return Binding{}, nil
	}
}

func currentEmail(ctx context.Context, tx pgx.Tx, u db.User, binder contactproof.EmailBinder) (Binding, error) {
	if binder == nil {
		return Binding{}, errors.New("identification: email evidence verifier unavailable")
	}
	if u.Email == nil {
		return Binding{}, nil
	}
	id, err := emailOwner(ctx, tx, *u.Email)
	if err != nil || id != u.ID {
		return Binding{}, err
	}
	text, err := binder(ctx, db.New(tx), u)
	if err != nil || text == "" {
		return Binding{}, err
	}
	digest, err := hex.DecodeString(text)
	if err != nil {
		return Binding{}, err
	}
	return Binding{Kind: Email, Digest: digest}, nil
}

// MatchesTx checks exact current provenance after the final lock waits.
func (b Binding) MatchesTx(ctx context.Context, tx pgx.Tx, u db.User, binder contactproof.EmailBinder) (bool, error) {
	if !b.Valid() {
		return false, nil
	}
	if b.Kind == Username {
		return u.UsernamePolicyEpoch != nil && *u.UsernamePolicyEpoch == b.UsernameEpoch && bytes.Equal(b.Digest, u.UsernameKey) && u.UsernamePolicyID.Valid && u.UsernamePolicyID.UUID.String() == b.UsernamePolicyID && bytes.Equal(u.UsernamePolicyFingerprint, b.UsernameFingerprint) && u.UsernameLookupKeyID != nil && *u.UsernameLookupKeyID == b.UsernameLookupKeyID, nil
	}
	current, err := currentEmail(ctx, tx, u, binder)
	return current.Valid() && bytes.Equal(current.Digest, b.Digest), err
}
