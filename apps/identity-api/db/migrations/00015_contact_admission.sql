-- +goose Up
SET LOCAL ROLE identity_session_owner;

-- Keep the existing session floors and extend the same append-only ledger.
ALTER TABLE session_auth.admission_charge
    DROP CONSTRAINT admission_charge_budget_check,
    DROP CONSTRAINT admission_charge_check,
    ADD CONSTRAINT admission_charge_window CHECK (CASE budget
        WHEN 'login-subnet' THEN expires = charged + interval '1 minute'
        WHEN 'login-identifier' THEN expires = charged + interval '1 minute'
        WHEN 'login-nonce' THEN expires = charged + interval '1 minute'
        WHEN 'webauthn-subnet' THEN expires = charged + interval '1 minute'
        WHEN 'contact-minute' THEN expires = charged + interval '1 minute'
        WHEN 'contact-hour' THEN expires = charged + interval '1 hour'
        WHEN 'contact-day' THEN expires = charged + interval '24 hours'
        WHEN 'contact-lockout' THEN expires BETWEEN charged + interval '15 minutes' AND charged + interval '24 hours'
        ELSE false END);
CREATE INDEX admission_contact_expiry ON session_auth.admission_charge(expires, charge_id)
    WHERE budget IN ('contact-minute','contact-hour','contact-day','contact-lockout');

CREATE TABLE session_auth.contact_code (
    domain text NOT NULL CHECK (domain IN ('contact','signup-sms')),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    binding bytea NOT NULL CHECK (octet_length(binding) BETWEEN 29 AND 4124),
    verifier bytea NOT NULL CHECK (octet_length(verifier) = 32),
    lock_tag bytea NOT NULL CHECK (octet_length(lock_tag) = 32),
    lockout_ms integer NOT NULL CHECK (lockout_ms BETWEEN 900000 AND 86400000),
    created timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(created)),
    deadline timestamptz NOT NULL CHECK (isfinite(deadline)),
    max_attempts smallint NOT NULL CHECK (max_attempts BETWEEN 1 AND 3),
    attempts smallint NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND max_attempts),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','active','claimed','spent','exhausted')),
    claim uuid,
    PRIMARY KEY (domain,digest),
    CHECK (deadline > created AND deadline <= created + interval '3 minutes'),
    CHECK ((state IN ('claimed','spent')) = (claim IS NOT NULL)),
    CHECK ((state = 'exhausted') = (attempts = max_attempts)),
    CHECK (state <> 'pending' OR attempts = 0)
);
CREATE INDEX contact_code_expiry ON session_auth.contact_code(deadline,domain,digest);
CREATE INDEX contact_code_pending ON session_auth.contact_code(domain,deadline)
    WHERE state IN ('pending','active');

-- +goose StatementBegin
CREATE FUNCTION session_auth.guard_contact_code() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.deadline <= clock_timestamp() THEN
        RAISE EXCEPTION 'contact proof expired' USING ERRCODE = '23514', CONSTRAINT = 'contact_code_live';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.state = 'pending' AND NEW.claim IS NULL AND NEW.attempts = 0 AND NEW.created <= clock_timestamp() THEN
            RETURN NEW;
        END IF;
    ELSIF (NEW.domain,NEW.digest,NEW.binding,NEW.verifier,NEW.lock_tag,NEW.lockout_ms,NEW.created,NEW.deadline,NEW.max_attempts)
        IS NOT DISTINCT FROM (OLD.domain,OLD.digest,OLD.binding,OLD.verifier,OLD.lock_tag,OLD.lockout_ms,OLD.created,OLD.deadline,OLD.max_attempts) THEN
        IF (OLD.state = 'pending' AND NEW.state = 'active' AND NEW.attempts = 0)
            OR (OLD.state = 'active' AND NEW.state IN ('active','exhausted') AND NEW.attempts = OLD.attempts + 1)
            OR (OLD.state = 'active' AND NEW.state = 'claimed' AND NEW.attempts = OLD.attempts)
            OR (OLD.state = 'claimed' AND NEW.state = 'spent' AND NEW.attempts = OLD.attempts AND NEW.claim = OLD.claim) THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'invalid contact proof transition' USING ERRCODE = '23514';
END $$;
-- +goose StatementEnd
CREATE TRIGGER contact_code_transition BEFORE INSERT OR UPDATE ON session_auth.contact_code
FOR EACH ROW EXECUTE FUNCTION session_auth.guard_contact_code();
REVOKE ALL ON FUNCTION session_auth.guard_contact_code() FROM PUBLIC;

GRANT USAGE,CREATE ON SCHEMA session_auth TO identity_session_expirer;
GRANT SELECT,DELETE ON session_auth.contact_code TO identity_session_expirer;
RESET ROLE;
SET LOCAL ROLE identity_session_expirer;

-- Unattributed code bodies are short-lived encrypted operational state, not
-- the held account evidence. Never remove a live budget or proof.
-- +goose StatementBegin
CREATE FUNCTION session_auth.purge_contact_admission(batch_size integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    cutoff timestamptz := clock_timestamp() - interval '5 minutes';
    removed integer;
    n integer;
BEGIN
    IF batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 200 THEN RAISE EXCEPTION 'invalid purge batch'; END IF;
    -- The session expirer may also select from the shared admission ledger.
    IF NOT pg_try_advisory_xact_lock(5400004::bigint) THEN RETURN 0; END IF;
    DELETE FROM session_auth.contact_code WHERE ctid IN (
        SELECT ctid FROM session_auth.contact_code WHERE deadline < cutoff
        ORDER BY deadline,domain,digest LIMIT greatest(1,batch_size / 2)
    );
    GET DIAGNOSTICS removed = ROW_COUNT;
    DELETE FROM session_auth.admission_charge WHERE ctid IN (
        SELECT ctid FROM session_auth.admission_charge WHERE expires < cutoff
        AND budget IN ('contact-minute','contact-hour','contact-day','contact-lockout')
        ORDER BY expires,charge_id LIMIT batch_size-removed
    );
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN removed+n;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION session_auth.purge_contact_admission(integer) FROM PUBLIC;
RESET ROLE;
SET LOCAL ROLE identity_session_owner;
REVOKE CREATE ON SCHEMA session_auth FROM identity_session_expirer;
RESET ROLE;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'contact admission migration is forward-only';
END $$;
-- +goose StatementEnd
