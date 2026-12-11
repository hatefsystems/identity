-- +goose Up
-- Dormant boundary: no policy, route, role or runtime grant is installed here.
-- +goose StatementBegin
DO $$ BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc p
        WHERE p.oid = 'public.enqueue_security_change(uuid,text,text,timestamptz)'::pg_catalog.regprocedure
          AND pg_catalog.pg_get_userbyid(p.proowner) = current_user
    ) THEN
        RAISE EXCEPTION 'security notices require the security intent migration owner';
    END IF;
END $$;
-- +goose StatementEnd

CREATE TYPE public.security_notice_channel AS ENUM ('email', 'sms');
CREATE TYPE public.security_notice_state AS ENUM (
    'queued', 'submitting', 'accepted', 'delivered', 'failed', 'unknown', 'suppressed'
);
REVOKE ALL ON TYPE public.security_notice_channel, public.security_notice_state FROM PUBLIC;

CREATE TABLE public.security_notice_policies (
    revision integer PRIMARY KEY CHECK (revision > 0),
    admit_new boolean NOT NULL DEFAULT false,
    lease_s integer NOT NULL DEFAULT 60 CHECK (lease_s BETWEEN 1 AND 60),
    send_age_s integer NOT NULL DEFAULT 3600 CHECK (send_age_s BETWEEN lease_s AND 3600),
    preflight_backoff_s integer NOT NULL DEFAULT 10 CHECK (preflight_backoff_s BETWEEN 1 AND LEAST(send_age_s, 10)),
    settle_s integer NOT NULL DEFAULT 120 CHECK (settle_s BETWEEN 1 AND 120),
    -- Also preserve the last possible marker for its account's full rolling hour.
    erase_age_s integer NOT NULL DEFAULT 604800 CHECK (erase_age_s BETWEEN send_age_s::bigint + 3600 AND 604800),
    account_inflight integer NOT NULL DEFAULT 1 CHECK (account_inflight = 1),
    account_per_minute integer NOT NULL DEFAULT 3 CHECK (account_per_minute BETWEEN 1 AND 3),
    account_per_hour integer NOT NULL DEFAULT 12 CHECK (account_per_hour BETWEEN 1 AND 12),
    email_inflight integer NOT NULL DEFAULT 4 CHECK (email_inflight BETWEEN 1 AND 4),
    email_per_minute integer NOT NULL DEFAULT 6 CHECK (email_per_minute BETWEEN 1 AND 6),
    email_per_hour integer NOT NULL DEFAULT 120 CHECK (email_per_hour BETWEEN 1 AND 120),
    email_per_day integer NOT NULL DEFAULT 600 CHECK (email_per_day BETWEEN 1 AND 600),
    sms_inflight integer NOT NULL DEFAULT 2 CHECK (sms_inflight BETWEEN 1 AND 2),
    sms_per_minute integer NOT NULL DEFAULT 3 CHECK (sms_per_minute BETWEEN 1 AND 3),
    sms_per_hour integer NOT NULL DEFAULT 30 CHECK (sms_per_hour BETWEEN 1 AND 30),
    sms_per_day integer NOT NULL DEFAULT 60 CHECK (sms_per_day BETWEEN 1 AND 60)
);
CREATE UNIQUE INDEX security_notice_one_active_policy
    ON public.security_notice_policies (admit_new) WHERE admit_new;

CREATE TABLE public.security_notice_routes (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    policy_revision integer NOT NULL REFERENCES public.security_notice_policies(revision),
    channel public.security_notice_channel NOT NULL,
    locale text NOT NULL CHECK (locale IN ('en', 'fa-IR')),
    profile text NOT NULL CHECK (profile ~ '^[a-z][a-z0-9_-]{0,63}$'),
    worker_role name NOT NULL CHECK (worker_role <> ''),
    reconcile_role name CHECK (reconcile_role IS NULL),
    eai_allowed boolean NOT NULL DEFAULT false CHECK (channel = 'email' OR NOT eai_allowed),
    admit_new boolean NOT NULL DEFAULT false,
    revoked_at timestamptz CHECK (revoked_at IS NULL OR (isfinite(revoked_at) AND NOT admit_new)),
    reconcile_enabled boolean NOT NULL DEFAULT false CHECK (NOT reconcile_enabled),
    UNIQUE (id, policy_revision, channel, locale),
    UNIQUE (policy_revision, channel, locale)
);

CREATE TABLE public.security_notices (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    source_event_id uuid NOT NULL UNIQUE,
    account_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    policy_revision integer NOT NULL REFERENCES public.security_notice_policies(revision),
    kind text NOT NULL CHECK (kind IN (
        'password_added', 'password_changed', 'password_removed',
        'passkey_added', 'passkey_removed', 'totp_enabled', 'totp_replaced', 'totp_disabled',
        'email_added', 'email_replaced', 'email_removed', 'email_verified',
        'mobile_added', 'mobile_replaced', 'mobile_removed', 'mobile_verified',
        'role_granted', 'role_revoked', 'mfa_backup_issued', 'mfa_backup_regenerated',
        'mfa_backup_revoked', 'mfa_backup_used', 'arc_issued', 'arc_regenerated',
        'arc_revoked', 'repair_granted', 'repair_password', 'repair_passkey', 'repair_totp'
    )),
    template_revision smallint NOT NULL CHECK (template_revision = 1),
    created_at timestamptz NOT NULL CHECK (isfinite(created_at)),
    erase_due_at timestamptz NOT NULL CHECK (isfinite(erase_due_at) AND erase_due_at > created_at),
    channel public.security_notice_channel,
    route_id uuid,
    locale text CHECK (locale IN ('en', 'fa-IR')),
    send_until timestamptz CHECK (send_until > created_at AND send_until < erase_due_at),
    evidence_sha256 bytea CHECK (octet_length(evidence_sha256) = 32),
    payload_encrypted bytea CHECK (octet_length(payload_encrypted) BETWEEN 90 AND 32768),
    payload_scrubbed_at timestamptz CHECK (isfinite(payload_scrubbed_at) AND payload_scrubbed_at >= created_at),
    state public.security_notice_state NOT NULL,
    state_at timestamptz NOT NULL CHECK (isfinite(state_at) AND state_at >= created_at),
    reason text,
    next_at timestamptz CHECK (next_at >= created_at AND next_at <= send_until),
    lease_id uuid,
    lease_until timestamptz CHECK (lease_until > created_at AND lease_until <= send_until),
    attempt_id uuid UNIQUE,
    attempt_marked_at timestamptz CHECK (attempt_marked_at >= created_at AND attempt_marked_at <= state_at
        AND attempt_marked_at < send_until),
    outcome_due_at timestamptz CHECK (outcome_due_at > attempt_marked_at AND outcome_due_at <= erase_due_at),
    accepted_at timestamptz CHECK (accepted_at >= attempt_marked_at AND accepted_at <= state_at),
    receipt_encrypted bytea CHECK (receipt_encrypted IS NULL),
    FOREIGN KEY (route_id, policy_revision, channel, locale)
        REFERENCES public.security_notice_routes(id, policy_revision, channel, locale),
    CHECK ((channel IS NULL AND route_id IS NULL AND locale IS NULL AND send_until IS NULL
            AND evidence_sha256 IS NULL AND payload_encrypted IS NULL AND payload_scrubbed_at IS NULL
            AND state = 'suppressed' AND reason IN (
                'subject_ineligible', 'no_verified_contact', 'no_unchanged_contact', 'no_admitted_route'))
        OR (channel IS NOT NULL AND route_id IS NOT NULL AND locale IS NOT NULL AND send_until IS NOT NULL
            AND (reason IS NULL OR reason NOT IN (
                'subject_ineligible', 'no_verified_contact', 'no_unchanged_contact', 'no_admitted_route'))
            AND ((payload_scrubbed_at IS NULL AND evidence_sha256 IS NOT NULL AND payload_encrypted IS NOT NULL)
                OR (payload_scrubbed_at IS NOT NULL AND evidence_sha256 IS NULL AND payload_encrypted IS NULL
                    AND state NOT IN ('queued', 'submitting'))))),
    CHECK ((state = 'queued') = (next_at IS NOT NULL)),
    CHECK ((lease_id IS NULL) = (lease_until IS NULL) AND (lease_id IS NULL OR state = 'queued')),
    CHECK ((attempt_id IS NULL) = (attempt_marked_at IS NULL)),
    CHECK ((attempt_id IS NULL) = (outcome_due_at IS NULL)),
    CHECK ((attempt_id IS NOT NULL) = (state IN ('submitting', 'accepted', 'delivered', 'failed', 'unknown'))),
    CHECK (state <> 'accepted' OR accepted_at IS NOT NULL),
    CHECK (accepted_at IS NULL OR state IN ('accepted', 'delivered', 'failed')),
    CHECK ((state IN ('queued', 'submitting', 'accepted', 'delivered')) = (reason IS NULL)),
    CHECK (state <> 'failed' OR reason IN ('provider_rejected', 'proved_not_submitted')),
    CHECK (state <> 'unknown' OR reason IN ('submission_unconfirmed', 'outcome_not_recorded')),
    CHECK (state <> 'suppressed' OR reason IN (
        'subject_ineligible', 'no_verified_contact', 'no_unchanged_contact', 'no_admitted_route',
        'association_changed', 'subject_no_longer_eligible', 'route_withdrawn', 'send_window_elapsed', 'invalid_snapshot'
    ))
);
CREATE INDEX security_notice_due ON public.security_notices (route_id, next_at, id) WHERE state = 'queued';
CREATE INDEX security_notice_send_expiry ON public.security_notices (send_until, id) WHERE state = 'queued';
CREATE INDEX security_notice_unsettled ON public.security_notices (outcome_due_at, id) WHERE state = 'submitting';
CREATE INDEX security_notice_channel_unsettled ON public.security_notices (channel, outcome_due_at) WHERE state = 'submitting';
CREATE INDEX security_notice_account ON public.security_notices (account_id, attempt_marked_at);
CREATE INDEX security_notice_erase ON public.security_notices (erase_due_at, id);
CREATE INDEX security_notice_scrub ON public.security_notices (state_at, id)
    WHERE state NOT IN ('queued', 'submitting') AND payload_encrypted IS NOT NULL;

-- One time/charge pair per channel marker, with no account, route, notice,
-- attempt or provider identifier. Erasure of a subject cannot refund a charge.
CREATE TABLE public.security_notice_charges (
    channel public.security_notice_channel NOT NULL,
    marked_at timestamptz NOT NULL CHECK (isfinite(marked_at)),
    inflight_until timestamptz CHECK (inflight_until > marked_at AND inflight_until <= marked_at + interval '120 seconds'),
    PRIMARY KEY (channel, marked_at)
);
CREATE INDEX security_notice_charge_expiry ON public.security_notice_charges (marked_at, channel);

REVOKE ALL ON TABLE public.security_notice_policies, public.security_notice_routes,
    public.security_notices, public.security_notice_charges FROM PUBLIC;

-- Admission takes (account, configuration, channel, notice) locks in that order.
-- Configuration writers hold the exclusive guard before touching config rows.
-- +goose StatementBegin
CREATE FUNCTION public.security_notice_config_lock() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(551018, 0);
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_notice_config_lock() FROM PUBLIC;
CREATE TRIGGER security_notice_policy_lock BEFORE INSERT OR UPDATE OR DELETE ON public.security_notice_policies
    FOR EACH STATEMENT EXECUTE FUNCTION public.security_notice_config_lock();
CREATE TRIGGER security_notice_route_lock BEFORE INSERT OR UPDATE OR DELETE ON public.security_notice_routes
    FOR EACH STATEMENT EXECUTE FUNCTION public.security_notice_config_lock();

-- +goose StatementBegin
CREATE FUNCTION public.security_notice_policy_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' OR
        (to_jsonb(NEW) - 'admit_new') IS DISTINCT FROM (to_jsonb(OLD) - 'admit_new') THEN
        RAISE EXCEPTION 'immutable security notice policy' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_notice_policy_guard() FROM PUBLIC;
CREATE TRIGGER security_notice_policy_guard BEFORE UPDATE OR DELETE ON public.security_notice_policies
    FOR EACH ROW EXECUTE FUNCTION public.security_notice_policy_guard();

-- +goose StatementBegin
CREATE FUNCTION public.security_notice_route_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' OR
        ROW(NEW.id, NEW.policy_revision, NEW.channel, NEW.locale, NEW.profile, NEW.worker_role, NEW.eai_allowed)
        IS DISTINCT FROM
        ROW(OLD.id, OLD.policy_revision, OLD.channel, OLD.locale, OLD.profile, OLD.worker_role, OLD.eai_allowed)
        OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at) THEN
        RAISE EXCEPTION 'immutable security notice route' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_notice_route_guard() FROM PUBLIC;
CREATE TRIGGER security_notice_route_guard BEFORE UPDATE OR DELETE ON public.security_notice_routes
    FOR EACH ROW EXECUTE FUNCTION public.security_notice_route_guard();

-- +goose StatementBegin
CREATE FUNCTION public.security_notice_row_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF current_user IS DISTINCT FROM (SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'security notice capability required' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.state NOT IN ('queued', 'suppressed') OR NEW.lease_id IS NOT NULL OR NEW.payload_scrubbed_at IS NOT NULL THEN
            RAISE EXCEPTION 'invalid initial security notice state' USING ERRCODE = '22023';
        END IF;
        RETURN NEW;
    END IF;

    IF ROW(NEW.id, NEW.source_event_id, NEW.account_id, NEW.policy_revision, NEW.kind, NEW.template_revision,
           NEW.created_at, NEW.erase_due_at, NEW.channel, NEW.route_id, NEW.locale, NEW.send_until)
        IS DISTINCT FROM
       ROW(OLD.id, OLD.source_event_id, OLD.account_id, OLD.policy_revision, OLD.kind, OLD.template_revision,
           OLD.created_at, OLD.erase_due_at, OLD.channel, OLD.route_id, OLD.locale, OLD.send_until) THEN
        RAISE EXCEPTION 'immutable security notice identity' USING ERRCODE = '42501';
    END IF;
    IF NEW.state = OLD.state THEN
        IF ROW(NEW.state_at, NEW.reason, NEW.accepted_at) IS DISTINCT FROM ROW(OLD.state_at, OLD.reason, OLD.accepted_at) THEN
            RAISE EXCEPTION 'immutable security notice outcome' USING ERRCODE = '42501';
        END IF;
    ELSIF NEW.state_at < OLD.state_at OR NOT (
        (OLD.state = 'queued' AND NEW.state IN ('submitting', 'suppressed')) OR
        (OLD.state = 'submitting' AND NEW.state IN ('accepted', 'failed', 'unknown'))
    ) THEN
        RAISE EXCEPTION 'invalid security notice transition' USING ERRCODE = '42501';
    END IF;
    IF OLD.attempt_id IS NOT NULL AND
        ROW(NEW.attempt_id, NEW.attempt_marked_at, NEW.outcome_due_at)
        IS DISTINCT FROM ROW(OLD.attempt_id, OLD.attempt_marked_at, OLD.outcome_due_at) THEN
        RAISE EXCEPTION 'immutable security notice marker' USING ERRCODE = '42501';
    END IF;
    IF ROW(NEW.evidence_sha256, NEW.payload_encrypted, NEW.payload_scrubbed_at)
        IS DISTINCT FROM ROW(OLD.evidence_sha256, OLD.payload_encrypted, OLD.payload_scrubbed_at)
        AND NOT (OLD.payload_encrypted IS NOT NULL AND OLD.payload_scrubbed_at IS NULL
            AND NEW.evidence_sha256 IS NULL AND NEW.payload_encrypted IS NULL AND NEW.payload_scrubbed_at IS NOT NULL) THEN
        RAISE EXCEPTION 'immutable security notice snapshot' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_notice_row_guard() FROM PUBLIC;
CREATE TRIGGER security_notice_row_guard BEFORE INSERT OR UPDATE OR DELETE ON public.security_notices
    FOR EACH ROW EXECUTE FUNCTION public.security_notice_row_guard();

-- SECURITY DEFINER changes current_user, not the caller's SET ROLE selection.
-- +goose StatementBegin
CREATE FUNCTION public.security_notice_effective_role() RETURNS name
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE WHEN current_setting('role') = 'none' THEN session_user ELSE current_setting('role')::name END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_notice_effective_role() FROM PUBLIC;

-- Same negative bigint key space and byte order as pglock.LockAccount.
-- +goose StatementBegin
CREATE FUNCTION public.security_notice_account_key(account uuid) RETURNS bigint
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
    SELECT -(('x' || substr(encode(sha256(convert_to('identity:account-lock:v1:', 'UTF8') || uuid_send(account)), 'hex'),
                            1, 16))::bit(64)::bigint & 9223372036854775807) - 1
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_notice_account_key(uuid) FROM PUBLIC;

-- Reading policy clocks alone takes no lock. Route planning keeps the shared
-- configuration lock through the deciding transaction's commit.
-- +goose StatementBegin
CREATE FUNCTION public.security_notice_policy_v1(policy integer) RETURNS TABLE(send_age_s integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT p.send_age_s FROM public.security_notice_policies p WHERE p.revision = policy AND p.admit_new
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_notice_policy_v1(integer) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.security_notice_routes_v1(policy integer)
RETURNS TABLE(id uuid, channel public.security_notice_channel, locale text, profile text, eai_allowed boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    -- The origin holds the account lock before planning. Read in a fresh
    -- statement after any configuration lock wait, including for no-route decisions.
    PERFORM pg_advisory_xact_lock_shared(551018, 0);
    RETURN QUERY SELECT r.id, r.channel, r.locale, r.profile, r.eai_allowed
        FROM public.security_notice_routes r JOIN public.security_notice_policies p ON p.revision = r.policy_revision
        WHERE r.policy_revision = policy AND p.admit_new AND r.admit_new AND r.revoked_at IS NULL
        ORDER BY r.channel, r.locale;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_notice_routes_v1(integer) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.security_notice_worker_route(route uuid)
RETURNS TABLE(channel public.security_notice_channel, profile text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT r.channel, r.profile FROM public.security_notice_routes r
    WHERE r.id = route AND r.worker_role = public.security_notice_effective_role() AND r.revoked_at IS NULL
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_notice_worker_route(uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.record_security_notice_v1(
    event_id uuid, audit_subject text, audit_envelope text, occurred_at timestamptz, notice_id uuid,
    policy integer, notice_kind text, notice_channel public.security_notice_channel, route uuid,
    notice_locale text, proof_sha256 bytea, snapshot bytea, no_recipient text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    wire json;
    fact json;
    operation text;
    expected_kind text;
    account uuid;
    eligible boolean;
    email_ascii boolean;
    email_digest bytea;
    sms_digest bytea;
    alternate public.security_notice_channel;
    p public.security_notice_policies;
    t timestamptz;
    cutoff timestamptz;
    erase_at timestamptz;
    result public.security_notice_state := 'suppressed';
    why text := no_recipient;
BEGIN
    IF public.security_intent_accessible(audit_subject, 'enqueue') IS NOT TRUE THEN
        RAISE EXCEPTION 'security enqueue capability required' USING ERRCODE = '42501';
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' OR
        notice_id IS NULL OR notice_id = '00000000-0000-0000-0000-000000000000' OR
        public.valid_security_change_intent(event_id, audit_subject, audit_envelope, occurred_at) IS NOT TRUE THEN
        RAISE EXCEPTION 'invalid security notice source' USING ERRCODE = '22023';
    END IF;
    wire := audit_envelope::json;
    fact := (wire->>'payload')::json;
    account := (wire->>'subject_id')::uuid;
    operation := fact->>'operation';
    -- Keep an independent allowlist: audit-only facts never gain a notice through
    -- a change to the broader security intent tuple validator.
    expected_kind := CASE wire->>'event_type'
        WHEN 'security.change.password' THEN CASE WHEN operation IN ('added', 'changed', 'removed') THEN 'password_' || operation END
        WHEN 'security.change.passkey' THEN CASE WHEN operation IN ('added', 'removed') THEN 'passkey_' || operation END
        WHEN 'security.change.totp' THEN CASE WHEN operation IN ('enabled', 'replaced', 'disabled') THEN 'totp_' || operation END
        WHEN 'security.change.contact' THEN CASE WHEN fact->>'channel' IN ('email', 'mobile')
            AND operation IN ('added', 'replaced', 'removed', 'verified') THEN (fact->>'channel') || '_' || operation END
        WHEN 'security.change.role' THEN CASE WHEN operation IN ('granted', 'revoked') THEN 'role_' || operation END
        WHEN 'security.change.code_family' THEN CASE
            WHEN fact->>'family' IN ('mfa_backup', 'arc') AND operation IN ('issued', 'regenerated', 'revoked')
                THEN (fact->>'family') || '_' || operation
            WHEN fact->>'family' = 'mfa_backup' AND operation = 'used' THEN 'mfa_backup_used' END
        WHEN 'security.change.arc' THEN CASE
            WHEN operation = 'granted' THEN 'repair_granted'
            WHEN operation = 'repaired' AND fact->>'factor' IN ('password', 'passkey', 'totp') THEN 'repair_' || (fact->>'factor') END
    END;
    IF expected_kind IS NULL OR expected_kind IS DISTINCT FROM notice_kind THEN
        RAISE EXCEPTION 'invalid security notice kind' USING ERRCODE = '22023';
    END IF;
    IF wire->>'event_type' = 'security.change.contact' THEN
        alternate := CASE fact->>'channel' WHEN 'email' THEN 'sms' ELSE 'email' END;
    END IF;

    PERFORM pg_advisory_xact_lock(public.security_notice_account_key(account));
    PERFORM pg_advisory_xact_lock_shared(551018, 0);
    SELECT * INTO p FROM public.security_notice_policies pol WHERE pol.revision = policy AND pol.admit_new;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'security notice policy not admitted' USING ERRCODE = '22023';
    END IF;
    SELECT u.status = 'active' AND u.deleted_at IS NULL, octet_length(u.email) = char_length(u.email)
        INTO eligible, email_ascii FROM public.users u WHERE u.id = account;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'security notice subject unavailable' USING ERRCODE = '22023';
    END IF;
    SELECT sha256(e.evidence_encrypted) INTO email_digest
        FROM public.contact_verification_evidence e WHERE e.user_id = account AND e.channel = 'email';
    SELECT sha256(e.evidence_encrypted) INTO sms_digest
        FROM public.contact_verification_evidence e WHERE e.user_id = account AND e.channel = 'phone';

    t := clock_timestamp();
    erase_at := occurred_at + make_interval(secs => p.erase_age_s);
    IF occurred_at > t OR erase_at <= t THEN
        RAISE EXCEPTION 'security notice source time out of bounds' USING ERRCODE = '22023';
    END IF;
    IF no_recipient IS NOT NULL THEN
        IF notice_channel IS NOT NULL OR route IS NOT NULL OR notice_locale IS NOT NULL OR proof_sha256 IS NOT NULL OR
            snapshot IS NOT NULL OR NOT (CASE no_recipient
                WHEN 'subject_ineligible' THEN eligible IS NOT TRUE
                WHEN 'no_verified_contact' THEN eligible IS TRUE AND alternate IS NULL AND email_digest IS NULL AND sms_digest IS NULL
                -- Only the trusted origin can compare the pre-change evidence or determine destination class.
                WHEN 'no_unchanged_contact' THEN eligible IS TRUE AND alternate IS NOT NULL
                WHEN 'no_admitted_route' THEN eligible IS TRUE AND
                    ((alternate IS DISTINCT FROM 'sms' AND email_digest IS NOT NULL) OR
                     (alternate IS DISTINCT FROM 'email' AND sms_digest IS NOT NULL))
                ELSE false END) THEN
            RAISE EXCEPTION 'invalid security notice suppression' USING ERRCODE = '22023';
        END IF;
    ELSE
        IF eligible IS NOT TRUE OR notice_channel IS NULL OR (alternate IS NOT NULL AND alternate <> notice_channel) OR
            proof_sha256 IS NULL OR proof_sha256 IS DISTINCT FROM (CASE notice_channel WHEN 'email' THEN email_digest ELSE sms_digest END) OR
            snapshot IS NULL OR octet_length(snapshot) NOT BETWEEN 90 AND 32768 OR NOT EXISTS (
                SELECT 1 FROM public.security_notice_routes r
                WHERE r.id = route AND r.policy_revision = policy AND r.channel = notice_channel
                  AND r.locale = notice_locale AND r.admit_new AND r.revoked_at IS NULL
                  AND (r.channel <> 'email' OR (email_ascii IS NOT NULL AND (email_ascii OR r.eai_allowed)))
            ) THEN
            RAISE EXCEPTION 'invalid routed security notice' USING ERRCODE = '22023';
        END IF;
        IF alternate IS NULL AND notice_channel = 'sms' AND email_digest IS NOT NULL AND EXISTS (
            SELECT 1 FROM public.security_notice_routes r
            WHERE r.policy_revision = policy AND r.channel = 'email' AND r.locale = notice_locale
              AND email_ascii IS NOT NULL AND (email_ascii OR r.eai_allowed) AND r.admit_new AND r.revoked_at IS NULL
        ) THEN
            RAISE EXCEPTION 'security notice recipient priority mismatch' USING ERRCODE = '22023';
        END IF;
        cutoff := occurred_at + make_interval(secs => p.send_age_s);
        IF cutoff <= t THEN
            why := 'send_window_elapsed';
        ELSE
            result := 'queued';
        END IF;
    END IF;

    -- The unchanged helper checks the original effective caller's enqueue admission.
    PERFORM public.enqueue_security_change(event_id, audit_subject, audit_envelope, occurred_at);
    INSERT INTO public.security_notices (
        id, source_event_id, account_id, policy_revision, kind, template_revision, created_at, erase_due_at,
        channel, route_id, locale, send_until, evidence_sha256, payload_encrypted, state, state_at, reason, next_at
    ) VALUES (
        notice_id, event_id, account, policy, notice_kind, 1, occurred_at, erase_at,
        notice_channel, route, notice_locale, cutoff, proof_sha256, snapshot, result, t, why,
        CASE WHEN result = 'queued' THEN occurred_at END
    );
    RETURN result::text;
EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'security notice source or identity conflict' USING ERRCODE = '23505';
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.record_security_notice_v1(uuid,text,text,timestamptz,uuid,integer,text,
    public.security_notice_channel,uuid,text,bytea,bytea,text) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.claim_security_notices(route uuid, batch_size integer) RETURNS SETOF public.security_notices
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '2s' AS $$
DECLARE
    lease_s integer;
    t timestamptz;
BEGIN
    IF batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 50 OR route IS NULL OR
        current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'invalid bounded security notice claim' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock_shared(551018, 0);
    SELECT p.lease_s INTO lease_s FROM public.security_notice_routes r
        JOIN public.security_notice_policies p ON p.revision = r.policy_revision
        WHERE r.id = route AND r.worker_role = public.security_notice_effective_role() AND r.revoked_at IS NULL;
    IF NOT FOUND THEN RETURN; END IF;

    t := clock_timestamp();
    RETURN QUERY WITH candidates AS (
        SELECT n.id FROM public.security_notices n
        WHERE n.route_id = route AND n.state = 'queued' AND n.next_at <= t AND n.send_until > t
          AND (n.lease_until IS NULL OR n.lease_until <= t)
        ORDER BY n.next_at, n.id LIMIT batch_size FOR UPDATE SKIP LOCKED
    ), leased AS (
        UPDATE public.security_notices n SET lease_id = gen_random_uuid(),
            lease_until = LEAST(n.send_until, clock_timestamp() + make_interval(secs => lease_s))
        FROM candidates c WHERE n.id = c.id AND n.send_until > clock_timestamp() RETURNING n.*
    ) SELECT l.* FROM leased l ORDER BY l.next_at, l.id;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.claim_security_notices(uuid,integer) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.begin_security_notice(notice uuid, lease uuid)
RETURNS TABLE(attempt_id uuid, budget_us bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '2s' AS $$
DECLARE
    n public.security_notices;
    r public.security_notice_routes;
    p public.security_notice_policies;
    active_policy public.security_notice_policies;
    channel_inflight_limit integer;
    channel_minute_limit integer;
    channel_hour_limit integer;
    channel_day_limit integer;
    account uuid;
    route uuid;
    t timestamptz;
    checked_at timestamptz;
    opens_at timestamptz;
    due_at timestamptz;
    new_attempt uuid;
    why text;
    digest bytea;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'security notice preflight requires read committed' USING ERRCODE = '22023';
    END IF;
    SELECT q.account_id, q.route_id INTO account, route
        FROM public.security_notices q JOIN public.security_notice_routes cfg ON cfg.id = q.route_id
        WHERE q.id = notice AND q.state = 'queued' AND q.lease_id = lease
          AND cfg.worker_role = public.security_notice_effective_role();
    IF NOT FOUND THEN RETURN; END IF;

    PERFORM pg_advisory_xact_lock(public.security_notice_account_key(account));
    PERFORM pg_advisory_xact_lock_shared(551018, 0);
    SELECT * INTO STRICT r FROM public.security_notice_routes cfg WHERE cfg.id = route;
    SELECT * INTO STRICT p FROM public.security_notice_policies pol WHERE pol.revision = r.policy_revision;
    SELECT * INTO active_policy FROM public.security_notice_policies pol WHERE pol.admit_new;
    PERFORM pg_advisory_xact_lock(551018, CASE r.channel WHEN 'email' THEN 1 ELSE 2 END);
    SELECT * INTO n FROM public.security_notices q
        WHERE q.id = notice AND q.account_id = account AND q.route_id = route AND q.state = 'queued' AND q.lease_id = lease
        FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;

    t := clock_timestamp();
    IF n.send_until <= t THEN
        why := 'send_window_elapsed';
    ELSIF n.lease_until <= t THEN
        RETURN;
    ELSIF r.revoked_at IS NOT NULL THEN
        why := 'route_withdrawn';
    ELSIF NOT EXISTS (SELECT 1 FROM public.users u WHERE u.id = account AND u.status = 'active' AND u.deleted_at IS NULL) THEN
        why := 'subject_no_longer_eligible';
    ELSE
        SELECT sha256(e.evidence_encrypted) INTO digest FROM public.contact_verification_evidence e
            WHERE e.user_id = account AND e.channel = CASE r.channel WHEN 'email' THEN 'email' ELSE 'phone' END;
        IF digest IS DISTINCT FROM n.evidence_sha256 THEN why := 'association_changed'; END IF;
    END IF;
    IF why IS NOT NULL THEN
        UPDATE public.security_notices q SET state = 'suppressed', state_at = GREATEST(t, n.state_at), reason = why,
            next_at = NULL, lease_id = NULL, lease_until = NULL WHERE q.id = notice;
        RETURN;
    END IF;

    -- Older work keeps its original clocks, not a looser concurrent quota.
    IF r.channel = 'email' THEN
        channel_inflight_limit := LEAST(p.email_inflight, active_policy.email_inflight);
        channel_minute_limit := LEAST(p.email_per_minute, active_policy.email_per_minute);
        channel_hour_limit := LEAST(p.email_per_hour, active_policy.email_per_hour);
        channel_day_limit := LEAST(p.email_per_day, active_policy.email_per_day);
    ELSE
        channel_inflight_limit := LEAST(p.sms_inflight, active_policy.sms_inflight);
        channel_minute_limit := LEAST(p.sms_per_minute, active_policy.sms_per_minute);
        channel_hour_limit := LEAST(p.sms_per_hour, active_policy.sms_per_hour);
        channel_day_limit := LEAST(p.sms_per_day, active_policy.sms_per_day);
    END IF;

    -- Evaluate the clock inside the quota snapshot so concurrent maintenance
    -- cannot delete a charge that was still live at the sampled boundary.
    WITH sampled AS MATERIALIZED (SELECT clock_timestamp() AS at_time),
    account_quota AS (
        SELECT count(*) FILTER (WHERE q.state = 'submitting') AS pending,
            array_agg(q.attempt_marked_at ORDER BY q.attempt_marked_at DESC)
                FILTER (WHERE q.attempt_marked_at > s.at_time - interval '60 seconds') AS minute_marks,
            array_agg(q.attempt_marked_at ORDER BY q.attempt_marked_at DESC)
                FILTER (WHERE q.attempt_marked_at > s.at_time - interval '3600 seconds') AS hour_marks
        FROM sampled s JOIN public.security_notices q ON q.account_id = account
            AND (q.state = 'submitting' OR q.attempt_marked_at > s.at_time - interval '3600 seconds')
    ), channel_quota AS (
        SELECT count(*) FILTER (WHERE c.inflight_until > s.at_time) AS pending,
            array_agg(c.marked_at ORDER BY c.marked_at DESC)
                FILTER (WHERE c.marked_at > s.at_time - interval '60 seconds') AS minute_marks,
            array_agg(c.marked_at ORDER BY c.marked_at DESC)
                FILTER (WHERE c.marked_at > s.at_time - interval '3600 seconds') AS hour_marks,
            array_agg(c.marked_at ORDER BY c.marked_at DESC) AS day_marks,
            max(c.marked_at) FILTER (WHERE c.marked_at = s.at_time) AS clock_collision
        FROM sampled s JOIN public.security_notice_charges c ON c.channel = r.channel
            AND c.marked_at > s.at_time - interval '86400 seconds'
    ), awaiting_reaper AS (
        -- Live charges include purged accounts; expired linked markers still
        -- occupy a slot until the reaper moves them out of submitting.
        SELECT count(*) AS pending FROM sampled s JOIN public.security_notices q ON q.channel = r.channel
            AND q.state = 'submitting' AND q.outcome_due_at <= s.at_time
    ) SELECT s.at_time, GREATEST(
            CASE WHEN a.pending >= LEAST(p.account_inflight, active_policy.account_inflight)
                      OR c.pending + u.pending >= channel_inflight_limit
                 THEN s.at_time END,
            a.minute_marks[LEAST(p.account_per_minute, active_policy.account_per_minute)] + interval '60 seconds',
            a.hour_marks[LEAST(p.account_per_hour, active_policy.account_per_hour)] + interval '3600 seconds',
            c.minute_marks[channel_minute_limit] + interval '60 seconds',
            c.hour_marks[channel_hour_limit] + interval '3600 seconds',
            c.day_marks[channel_day_limit] + interval '86400 seconds', c.clock_collision)
      INTO t, opens_at FROM sampled s CROSS JOIN account_quota a CROSS JOIN channel_quota c CROSS JOIN awaiting_reaper u;

    checked_at := GREATEST(t, clock_timestamp());
    IF n.send_until <= checked_at THEN
        UPDATE public.security_notices q SET state = 'suppressed', state_at = GREATEST(checked_at, n.state_at),
            reason = 'send_window_elapsed', next_at = NULL, lease_id = NULL, lease_until = NULL WHERE q.id = notice;
        RETURN;
    ELSIF n.lease_until <= checked_at OR t < n.state_at THEN
        RETURN;
    ELSIF opens_at IS NOT NULL THEN
        UPDATE public.security_notices q SET next_at = LEAST(n.send_until,
            GREATEST(opens_at, t + make_interval(secs => p.preflight_backoff_s))), lease_id = NULL, lease_until = NULL
            WHERE q.id = notice;
        RETURN;
    END IF;

    new_attempt := gen_random_uuid();
    due_at := t + make_interval(secs => p.settle_s);
    DELETE FROM public.security_notice_charges c WHERE c.channel = r.channel AND c.marked_at <= t - interval '86400 seconds';
    INSERT INTO public.security_notice_charges (channel, marked_at, inflight_until) VALUES (r.channel, t, due_at);
    UPDATE public.security_notices q SET state = 'submitting', state_at = GREATEST(t, n.state_at),
        lease_id = NULL, lease_until = NULL, next_at = NULL,
        attempt_id = new_attempt, attempt_marked_at = t, outcome_due_at = due_at WHERE q.id = notice;
    RETURN QUERY SELECT new_attempt,
        GREATEST(0, floor(extract(epoch FROM (LEAST(n.send_until, due_at) - GREATEST(checked_at, clock_timestamp()))) * 1000000))::bigint;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.begin_security_notice(uuid,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.security_notice_release_lease(notice uuid, lease uuid, invalid_snapshot boolean) RETURNS boolean
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    n public.security_notices;
    r public.security_notice_routes;
    backoff_s integer;
    t timestamptz;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'security notice lease release requires read committed' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock_shared(551018, 0);
    SELECT q.* INTO n FROM public.security_notices q JOIN public.security_notice_routes cfg ON cfg.id = q.route_id
        WHERE q.id = notice AND q.state = 'queued' AND q.lease_id = lease
          AND cfg.worker_role = public.security_notice_effective_role() FOR UPDATE OF q;
    IF NOT FOUND THEN RETURN false; END IF;
    t := clock_timestamp();
    IF n.lease_until <= t THEN RETURN false; END IF;
    SELECT * INTO STRICT r FROM public.security_notice_routes cfg WHERE cfg.id = n.route_id;
    IF invalid_snapshot OR r.revoked_at IS NOT NULL THEN
        UPDATE public.security_notices q SET state = 'suppressed', state_at = GREATEST(t, n.state_at),
            reason = CASE WHEN r.revoked_at IS NOT NULL THEN 'route_withdrawn' ELSE 'invalid_snapshot' END,
            next_at = NULL, lease_id = NULL, lease_until = NULL WHERE q.id = notice;
    ELSE
        SELECT p.preflight_backoff_s INTO STRICT backoff_s FROM public.security_notice_policies p WHERE p.revision = n.policy_revision;
        UPDATE public.security_notices q SET next_at = LEAST(n.send_until,
            GREATEST(n.next_at, t + make_interval(secs => backoff_s))), lease_id = NULL, lease_until = NULL WHERE q.id = notice;
    END IF;
    RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_notice_release_lease(uuid,uuid,boolean) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.defer_security_notice(notice uuid, lease uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '2s' AS $$
    SELECT public.security_notice_release_lease(notice, lease, false)
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.defer_security_notice(uuid,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.suppress_invalid_security_notice(notice uuid, lease uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '2s' AS $$
    SELECT public.security_notice_release_lease(notice, lease, true)
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.suppress_invalid_security_notice(uuid,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.finish_security_notice(notice uuid, attempt uuid, outcome text, receipt bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '2s' AS $$
DECLARE
    account uuid;
    lane public.security_notice_channel;
    marker_time timestamptz;
    settlement_deadline timestamptz;
    previous_state_at timestamptz;
    t timestamptz;
    result public.security_notice_state;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' OR receipt IS NOT NULL OR outcome IS NULL OR
        outcome NOT IN ('accepted', 'provider_rejected', 'proved_not_submitted', 'submission_unconfirmed') THEN
        RAISE EXCEPTION 'invalid security notice outcome' USING ERRCODE = '22023';
    END IF;
    SELECT n.account_id, n.channel INTO account, lane
        FROM public.security_notices n JOIN public.security_notice_routes r ON r.id = n.route_id
        WHERE n.id = notice AND n.attempt_id = attempt AND n.state = 'submitting'
          AND r.worker_role = public.security_notice_effective_role();
    IF NOT FOUND THEN RETURN false; END IF;

    PERFORM pg_advisory_xact_lock(public.security_notice_account_key(account));
    PERFORM pg_advisory_xact_lock_shared(551018, 0);
    PERFORM pg_advisory_xact_lock(551018, CASE lane WHEN 'email' THEN 1 ELSE 2 END);
    SELECT n.attempt_marked_at, n.outcome_due_at, n.state_at INTO marker_time, settlement_deadline, previous_state_at
        FROM public.security_notices n JOIN public.security_notice_routes r ON r.id = n.route_id
        WHERE n.id = notice AND n.attempt_id = attempt AND n.state = 'submitting'
          AND r.worker_role = public.security_notice_effective_role() FOR UPDATE OF n;
    IF NOT FOUND THEN RETURN false; END IF;

    t := GREATEST(clock_timestamp(), previous_state_at);
    -- After the deadline only the maintenance transition to unknown is allowed.
    IF t >= settlement_deadline THEN RETURN false; END IF;

    result := CASE outcome WHEN 'accepted' THEN 'accepted' WHEN 'submission_unconfirmed' THEN 'unknown' ELSE 'failed' END;
    UPDATE public.security_notices n SET state = result, state_at = t,
        reason = CASE WHEN result <> 'accepted' THEN outcome END,
        accepted_at = CASE WHEN result = 'accepted' THEN t END WHERE n.id = notice;
    UPDATE public.security_notice_charges c SET inflight_until = NULL
        WHERE c.channel = lane AND c.marked_at = marker_time AND c.inflight_until IS NOT NULL;
    RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.finish_security_notice(uuid,uuid,text,bytea) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.read_security_notice_attempt(notice uuid, attempt uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT n.state::text FROM public.security_notices n JOIN public.security_notice_routes r ON r.id = n.route_id
    WHERE n.id = notice AND n.attempt_id = attempt AND r.worker_role = public.security_notice_effective_role()
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.read_security_notice_attempt(uuid,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.maintain_security_notices(batch_size integer)
RETURNS TABLE(suppressed integer, unknown integer, scrubbed integer, erased integer, held integer, charges_erased integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '2s' AS $$
DECLARE
    candidate record;
    n public.security_notices;
    t timestamptz := clock_timestamp();
    observed timestamptz;
    why text;
    has_hold boolean;
BEGIN
    IF batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 50 OR current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'invalid bounded security notice maintenance' USING ERRCODE = '22023';
    END IF;
    suppressed := 0; unknown := 0; scrubbed := 0; erased := 0; held := 0;
    FOR candidate IN
        SELECT due.id, due.account_id FROM (
            SELECT q.id, q.account_id
            FROM public.security_notices q LEFT JOIN public.security_notice_routes r ON r.id = q.route_id
            WHERE (q.state = 'queued' AND (q.send_until <= t OR r.revoked_at IS NOT NULL))
               OR (q.state = 'submitting' AND q.outcome_due_at <= t)
               OR q.erase_due_at <= t
               OR (q.state NOT IN ('queued', 'submitting') AND q.payload_encrypted IS NOT NULL)
            -- Held terminal rows are sampled only after actionable work.
            ORDER BY CASE
                WHEN EXISTS (SELECT 1 FROM public.legal_holds h WHERE h.account_ref = q.account_id AND h.is_active)
                    AND q.state NOT IN ('queued', 'submitting') THEN 2
                WHEN q.erase_due_at <= t THEN 0 ELSE 1 END,
                LEAST(q.outcome_due_at, q.send_until, q.state_at, q.erase_due_at), q.id
            LIMIT batch_size
        ) due ORDER BY due.account_id, due.id
    LOOP
        IF NOT pg_try_advisory_xact_lock(public.security_notice_account_key(candidate.account_id)) THEN CONTINUE; END IF;
        -- Fresh hold facts after the subject lock; a read error aborts the batch.
        SELECT EXISTS (SELECT 1 FROM public.legal_holds h WHERE h.account_ref = candidate.account_id AND h.is_active)
            INTO has_hold;
        SELECT * INTO n FROM public.security_notices q WHERE q.id = candidate.id AND q.account_id = candidate.account_id
            FOR UPDATE SKIP LOCKED;
        IF NOT FOUND THEN CONTINUE; END IF;
        observed := clock_timestamp();

        IF n.state = 'queued' THEN
            why := CASE WHEN n.send_until <= observed THEN 'send_window_elapsed'
                WHEN EXISTS (SELECT 1 FROM public.security_notice_routes r WHERE r.id = n.route_id AND r.revoked_at IS NOT NULL)
                    THEN 'route_withdrawn' END;
            IF why IS NOT NULL THEN
                UPDATE public.security_notices q SET state = 'suppressed', state_at = GREATEST(observed, n.state_at), reason = why,
                    next_at = NULL, lease_id = NULL, lease_until = NULL WHERE q.id = n.id;
                n.state := 'suppressed';
                suppressed := suppressed + 1;
            END IF;
        ELSIF n.state = 'submitting' AND n.outcome_due_at <= observed THEN
            UPDATE public.security_notices q SET state = 'unknown', state_at = GREATEST(observed, n.state_at),
                reason = 'outcome_not_recorded' WHERE q.id = n.id;
            n.state := 'unknown';
            unknown := unknown + 1;
        END IF;

        IF n.state NOT IN ('queued', 'submitting') AND (n.erase_due_at <= observed OR n.payload_encrypted IS NOT NULL) THEN
            IF has_hold THEN
                held := held + 1;
            ELSIF n.erase_due_at <= observed THEN
                DELETE FROM public.security_notices q WHERE q.id = n.id;
                erased := erased + 1;
            ELSE
                UPDATE public.security_notices q SET evidence_sha256 = NULL, payload_encrypted = NULL,
                    payload_scrubbed_at = GREATEST(observed, n.state_at) WHERE q.id = n.id;
                scrubbed := scrubbed + 1;
            END IF;
        END IF;
    END LOOP;

    -- This final statement cannot wait on a shared charge or acquire a subject
    -- afterwards. Active admission prunes its channel even if maintenance lags.
    WITH expired AS (
        SELECT c.channel, c.marked_at FROM public.security_notice_charges c
        WHERE c.marked_at <= t - interval '86400 seconds'
        ORDER BY c.marked_at, c.channel LIMIT batch_size FOR UPDATE SKIP LOCKED
    ) DELETE FROM public.security_notice_charges c USING expired e
      WHERE c.channel = e.channel AND c.marked_at = e.marked_at;
    GET DIAGNOSTICS charges_erased = ROW_COUNT;
    RETURN NEXT;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.maintain_security_notices(integer) FROM PUBLIC;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'security notice migration is forward-only';
END $$;
-- +goose StatementEnd
