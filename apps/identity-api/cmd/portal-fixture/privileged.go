//go:build portalfixture

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type privilegedOperator struct {
	UserID      uuid.UUID    `json:"user_id"`
	DeviceID    uuid.UUID    `json:"device_id"`
	BackupID    uuid.UUID    `json:"backup_device_id"`
	Credentials []credential `json:"credentials"`
}

// Seed synthetic admission facts in a disposable database. Chromium owns
// assertion generation. The enrollment integration suite proves attestation
// and witnessed admission through the actual enrollment services.
func privilegedFixture(ctx context.Context, pool *pgxpool.Pool, runID, action string, input request) (any, error) {
	if action == "privileged-contain" {
		account, accountErr := uuid.Parse(input.UserID)
		device, deviceErr := uuid.Parse(input.DeviceID)
		if accountErr != nil || deviceErr != nil || account == uuid.Nil || device == uuid.Nil {
			return nil, errors.New("invalid owned containment input")
		}
		err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			var owned bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM users WHERE id=$1 AND email LIKE $2 AND privileged_governed)`,
				account, "%@"+runID+".example.test").Scan(&owned); err != nil || !owned {
				return errors.New("containment requires an owned governed account")
			}
			if _, err := tx.Exec(ctx, `SET LOCAL SESSION AUTHORIZATION portal_fixture_containment`); err != nil {
				return err
			}
			var committed bool
			if err := tx.QueryRow(ctx, `SELECT privileged_auth.contain_hardware_v1($1,$2,$3)`, uuid.New(), account, device).Scan(&committed); err != nil || !committed {
				return errors.New("containment was denied")
			}
			return nil
		})
		if err != nil {
			return nil, errors.New("cannot contain owned hardware")
		}
		return map[string]bool{"committed": true}, nil
	}

	if input.Role != "dpo" && input.Role != "moderator" {
		return nil, errors.New("unsupported privileged browser fixture role")
	}
	account, err := seedCredentialAccount(ctx, pool, runID, 0, false)
	if err != nil {
		return nil, err
	}
	result := privilegedOperator{UserID: uuid.MustParse(account.UserID), DeviceID: uuid.New(), BackupID: uuid.New()}
	if err := protectManagementFixture(ctx, pool, result.UserID); err != nil {
		return nil, err
	}
	profile := uuid.New()
	err = pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var admitted bool
		if err := tx.QueryRow(ctx, `SELECT privileged_auth.disposable_enrollment_installation()`).Scan(&admitted); err != nil || !admitted {
			return errors.New("disposable governance policy required")
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.user_roles(user_id,role_id) VALUES ($1,$2)`, result.UserID, input.Role); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT privileged_auth.enter_governance(id,auth_version) FROM public.users WHERE id=$1`, result.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO privileged_auth.metadata(blob_number,blob_digest,checked_at,next_update,valid_until)
			VALUES (1,sha256('portal-browser-fixture'),now(),now()+interval '1 hour',now()+interval '1 hour')
			ON CONFLICT(singleton) DO NOTHING`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO privileged_auth.profile(id,aaguid,format,attestation_root,attestation_batch,firmware,approved_revision)
			VALUES ($1,$2,'packed',sha256('fixture-root'),sha256('fixture-leaf'),1,sha256('fixture-approval'))`, profile, uuid.New()); err != nil {
			return err
		}
		handle := make([]byte, 32)
		if _, err := rand.Read(handle); err != nil {
			return err
		}
		for _, device := range []uuid.UUID{result.DeviceID, result.BackupID} {
			browserCredential, id, cose, err := newCredential(handle)
			if err != nil {
				return err
			}
			der, err := base64.StdEncoding.DecodeString(browserCredential.PrivateKey)
			if err != nil {
				return err
			}
			key, err := x509.ParsePKCS8PrivateKey(der)
			clear(der)
			if err != nil {
				return err
			}
			publicKey, err := x509.MarshalPKIXPublicKey(&key.(*ecdsa.PrivateKey).PublicKey)
			if err != nil {
				return err
			}
			digest := sha256.Sum256(publicKey)
			if _, err := tx.Exec(ctx, `INSERT INTO privileged_auth.hardware
				(id,account,credential_digest,key_digest,asset,custody,dependencies,profile,attestation_leaf,metadata_number,metadata_digest,witnessed_at,chain_until)
				SELECT $1,$2,sha256($3::bytea),$4,$5,$6,ARRAY[$7::uuid],$8,sha256('fixture-leaf'),blob_number,blob_digest,now(),now()+interval '1 hour'
				FROM privileged_auth.metadata WHERE singleton`, device, result.UserID, id, digest[:], uuid.New(), uuid.New(), uuid.New(), profile); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO privileged_auth.credential(device,credential,cose_key,counter) VALUES ($1,$2,$3,0)`,
				device, id, cose); err != nil {
				return err
			}
			browserCredential.IsResidentCredential = false
			browserCredential.UserHandle = ""
			result.Credentials = append(result.Credentials, browserCredential)
		}
		_, err := tx.Exec(ctx, `INSERT INTO privileged_auth.pair(account,generation,primary_device,backup_device,witness,operator,activated_at)
			VALUES ($1,1,$2,$3,$4,$5,now())`, result.UserID, result.DeviceID, result.BackupID, uuid.New(), uuid.New())
		return err
	})
	if err != nil {
		return nil, errors.New("cannot seed owned privileged operator")
	}
	return result, nil
}
