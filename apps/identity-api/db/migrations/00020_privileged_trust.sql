-- +goose Up
-- No approved metadata, model or firmware is seeded. Installing this schema
-- does not open a runtime admission path or grant an installation's logins
-- authority over privileged trust.
CREATE SCHEMA privileged_auth AUTHORIZATION identity_session_owner;
REVOKE ALL ON SCHEMA privileged_auth FROM PUBLIC;
SET ROLE identity_session_owner;

CREATE TABLE privileged_auth.metadata (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    blob_number bigint NOT NULL CHECK (blob_number > 0),
    blob_digest bytea NOT NULL CHECK (octet_length(blob_digest) = 32),
    checked_at timestamptz NOT NULL CHECK (isfinite(checked_at)),
    next_update timestamptz NOT NULL CHECK (isfinite(next_update)),
    valid_until timestamptz NOT NULL CHECK (isfinite(valid_until)),
    CHECK (checked_at < valid_until AND valid_until <= next_update
        AND valid_until <= checked_at + interval '48 hours')
);

-- The metadata publisher cannot write this approval inventory.
CREATE TABLE privileged_auth.profile (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    aaguid uuid NOT NULL CHECK (aaguid <> '00000000-0000-0000-0000-000000000000'::uuid),
    format text NOT NULL CHECK (format IN ('packed', 'tpm')),
    attestation_root bytea NOT NULL CHECK (octet_length(attestation_root) = 32),
    attestation_batch bytea CHECK (octet_length(attestation_batch) = 32),
    firmware numeric(20,0) NOT NULL CHECK (firmware BETWEEN 1 AND 18446744073709551615),
    approved_revision bytea NOT NULL CHECK (octet_length(approved_revision) = 32),
    revoked_at timestamptz CHECK (isfinite(revoked_at)),
    CHECK ((attestation_batch IS NOT NULL) = (format = 'packed'))
);

CREATE TABLE privileged_auth.hardware (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    account uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    credential_digest bytea UNIQUE NOT NULL CHECK (octet_length(credential_digest)=32),
    key_digest bytea UNIQUE NOT NULL CHECK (octet_length(key_digest)=32),
    asset uuid UNIQUE NOT NULL CHECK (asset<>'00000000-0000-0000-0000-000000000000'::uuid),
    custody uuid NOT NULL CHECK (custody<>'00000000-0000-0000-0000-000000000000'::uuid),
    dependencies uuid[] NOT NULL CHECK (cardinality(dependencies) BETWEEN 1 AND 8
        AND array_position(dependencies,NULL) IS NULL
        AND array_position(dependencies,'00000000-0000-0000-0000-000000000000'::uuid) IS NULL),
    profile uuid NOT NULL REFERENCES privileged_auth.profile(id),
    attestation_leaf bytea NOT NULL CHECK (octet_length(attestation_leaf)=32),
    metadata_number bigint NOT NULL CHECK (metadata_number>0),
    metadata_digest bytea NOT NULL CHECK (octet_length(metadata_digest)=32),
    witnessed_at timestamptz NOT NULL CHECK (isfinite(witnessed_at)),
    chain_until timestamptz NOT NULL CHECK (isfinite(chain_until) AND witnessed_at<chain_until),
    revoked_at timestamptz CHECK (isfinite(revoked_at) AND revoked_at>=witnessed_at),
    UNIQUE (account,id)
);

CREATE TABLE privileged_auth.pair (
    account uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    generation bigint NOT NULL CHECK (generation>0),
    primary_device uuid NOT NULL,
    backup_device uuid NOT NULL CHECK (backup_device<>primary_device),
    witness uuid NOT NULL CHECK (witness<>'00000000-0000-0000-0000-000000000000'::uuid AND witness<>account),
    operator uuid NOT NULL CHECK (operator<>'00000000-0000-0000-0000-000000000000'::uuid AND operator<>account AND operator<>witness),
    activated_at timestamptz NOT NULL CHECK (isfinite(activated_at)),
    ended_at timestamptz CHECK (isfinite(ended_at) AND ended_at>=activated_at),
    PRIMARY KEY (account,generation),
    FOREIGN KEY (account,primary_device) REFERENCES privileged_auth.hardware(account,id) ON DELETE CASCADE,
    FOREIGN KEY (account,backup_device) REFERENCES privileged_auth.hardware(account,id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX privileged_pair_active ON privileged_auth.pair(account) WHERE ended_at IS NULL;

REVOKE ALL ON privileged_auth.metadata, privileged_auth.profile,
    privileged_auth.hardware, privileged_auth.pair FROM PUBLIC;

-- Require the resulting independence predicate even for an owner's fixture.
-- Provenance records are bound to immutable asset, key and custody evidence.
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.guard_pair() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP='UPDATE' THEN
        IF (to_jsonb(NEW)-'ended_at') IS DISTINCT FROM (to_jsonb(OLD)-'ended_at')
           OR OLD.ended_at IS NOT NULL OR NEW.ended_at IS NULL THEN
            RAISE EXCEPTION 'privileged pair is immutable apart from retirement' USING ERRCODE='23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NOT EXISTS (
        SELECT FROM privileged_auth.hardware a
        JOIN privileged_auth.hardware b ON b.account=a.account
        JOIN privileged_auth.profile p ON p.id=b.profile
        WHERE a.account=NEW.account AND a.id=NEW.primary_device AND b.id=NEW.backup_device
        AND a.asset<>b.asset AND a.custody<>b.custody AND NOT a.dependencies && b.dependencies
        AND p.format='packed' AND a.revoked_at IS NULL AND b.revoked_at IS NULL
        AND NEW.activated_at >= greatest(a.witnessed_at,b.witnessed_at)
        AND NEW.activated_at < least(a.chain_until,b.chain_until)
    ) THEN RAISE EXCEPTION 'privileged pair lacks independent hardware' USING ERRCODE='23514'; END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER privileged_pair_guard BEFORE INSERT OR UPDATE ON privileged_auth.pair
FOR EACH ROW EXECUTE FUNCTION privileged_auth.guard_pair();

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.guard_hardware() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF (to_jsonb(NEW)-'revoked_at') IS DISTINCT FROM (to_jsonb(OLD)-'revoked_at')
       OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL THEN
        RAISE EXCEPTION 'privileged hardware is immutable apart from revocation' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER privileged_hardware_guard BEFORE UPDATE ON privileged_auth.hardware
FOR EACH ROW EXECUTE FUNCTION privileged_auth.guard_hardware();

-- Uses the CP02 policy guard (internal/session/sql_authority.go) before any
-- per-account work. The scoped publisher passes verified metadata facts only.
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.publish_metadata_v1(
    revision_number bigint, digest bytea, validated_at timestamptz,
    signed_next_update timestamptz, expires_at timestamptz
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE deciding_time timestamptz;
BEGIN
    PERFORM pg_advisory_xact_lock(5400001::bigint);
    deciding_time := clock_timestamp();
    IF validated_at IS NULL OR validated_at > deciding_time OR expires_at IS NULL OR expires_at <= deciding_time THEN
        RETURN false;
    END IF;
    INSERT INTO privileged_auth.metadata AS current_snapshot
        (blob_number, blob_digest, checked_at, next_update, valid_until)
    VALUES (revision_number, digest, validated_at, signed_next_update, expires_at)
    ON CONFLICT (singleton) DO UPDATE SET
        blob_number = EXCLUDED.blob_number, blob_digest = EXCLUDED.blob_digest,
        checked_at = EXCLUDED.checked_at, next_update = EXCLUDED.next_update, valid_until = EXCLUDED.valid_until
    WHERE EXCLUDED.checked_at >= current_snapshot.checked_at
      AND (EXCLUDED.blob_number > current_snapshot.blob_number
        OR (EXCLUDED.blob_number = current_snapshot.blob_number
          AND EXCLUDED.blob_digest = current_snapshot.blob_digest
          AND EXCLUDED.next_update = current_snapshot.next_update));
    RETURN FOUND;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.publish_metadata_v1(bigint,bytea,timestamptz,timestamptz,timestamptz) FROM PUBLIC;
RESET ROLE;

-- A governed subject stays outside consumer authority even if all membership
-- is later removed. The flag has no ordinary API write path.
ALTER TABLE public.users ADD COLUMN privileged_governed boolean NOT NULL DEFAULT false;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.advance_account_auth_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.auth_version < OLD.auth_version THEN
        RAISE EXCEPTION 'account auth version cannot decrease';
    END IF;
    IF NEW.privileged_governed IS DISTINCT FROM OLD.privileged_governed
       AND (NOT NEW.privileged_governed OR current_user <> 'identity_session_owner') THEN
        RAISE EXCEPTION 'privileged governance may only be entered by its owner' USING ERRCODE='42501';
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status
       OR NEW.deleted_at IS DISTINCT FROM OLD.deleted_at
       OR NEW.privileged_governed IS DISTINCT FROM OLD.privileged_governed
       OR NEW.auth_version IS DISTINCT FROM OLD.auth_version THEN
        IF NEW.auth_version = OLD.auth_version THEN
            NEW.auth_version := OLD.auth_version + 1;
        END IF;
        NEW.auth_epoch := pg_catalog.nextval('public.account_auth_epoch_seq'::pg_catalog.regclass);
    ELSE
        NEW.auth_epoch := OLD.auth_epoch;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION public.guard_privileged_governed_insert() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.privileged_governed THEN
        RAISE EXCEPTION 'new accounts cannot declare privileged governance' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.guard_privileged_governed_insert() FROM PUBLIC;
CREATE TRIGGER users_guard_privileged_governed_insert BEFORE INSERT ON public.users
FOR EACH ROW EXECUTE FUNCTION public.guard_privileged_governed_insert();

-- Preserve existing disposable T17 fixtures. The legacy role writer cannot
-- grant authority to a governed subject without the new deciding operation.
-- This trigger does not guard DELETE, so containment revokes stay available.
-- +goose StatementBegin
CREATE FUNCTION public.guard_governed_role_grant() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM public.users WHERE id=NEW.user_id AND privileged_governed) THEN
        RAISE EXCEPTION 'governed role grants require privileged evidence' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.guard_governed_role_grant() FROM PUBLIC;
CREATE TRIGGER user_roles_guard_governed_grant BEFORE INSERT OR UPDATE ON public.user_roles
FOR EACH ROW EXECUTE FUNCTION public.guard_governed_role_grant();

SET ROLE identity_session_owner;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION session_auth.guard_primary() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (
        SELECT FROM session_auth.attempt a
        JOIN session_auth.policy p ON p.singleton=1 AND p.revision=a.policy_revision
        JOIN public.users u ON u.id=NEW.account
        WHERE a.attempt_id=NEW.attempt_id AND a.state='verifying' AND a.reserved IS NOT NULL
          AND a.key=NEW.key AND a.policy_revision=NEW.policy_revision
          AND ((a.account=u.id AND a.version=NEW.version)
               OR (a.flow='discoverable' AND a.account IS NULL AND u.auth_epoch<a.begin_epoch))
          AND ((NEW.method='password' AND a.flow='password') OR
               (NEW.method='passkey' AND a.flow IN ('named','discoverable')))
          AND u.status='active' AND u.deleted_at IS NULL AND u.auth_version=NEW.version
          AND u.is_mfa_enabled=NEW.requires_mfa AND NOT u.privileged_governed
          AND NOT EXISTS (SELECT FROM public.user_roles r WHERE r.user_id=u.id)
          AND NEW.verified>=a.opened AND NEW.verified<=clock_timestamp() AND clock_timestamp()<a.deadline
    ) THEN RETURN NEW; END IF;
    RAISE EXCEPTION 'ineligible primary' USING ERRCODE = '23514';
END $$;
-- +goose StatementEnd
RESET ROLE;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN RAISE EXCEPTION 'migration 20 is forward-only'; END $$;
-- +goose StatementEnd
