-- +goose Up
-- Read old API events and role events with real operator workload attribution.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.valid_security_change_intent(eid uuid, destination text, raw text, at_time timestamptz)
RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog, pg_temp AS $$
DECLARE e json; p json; k text; v json; n integer; distinct_n integer; op text; kind text; rev text; gen text;
BEGIN
 IF eid IS NULL OR eid='00000000-0000-0000-0000-000000000000'::uuid OR destination IS NULL
 OR length(destination)>100 OR destination !~ '^identity[.]audit[.][A-Za-z0-9_-]+([.][A-Za-z0-9_-]+)*$'
 OR raw IS NULL OR octet_length(raw)>4096 OR at_time IS NULL OR NOT isfinite(at_time) OR extract(year FROM at_time) NOT BETWEEN 1 AND 9999 THEN RETURN false; END IF;
 e:=raw::json;
 IF json_typeof(e)<>'object' THEN RETURN false; END IF;
 SELECT count(*),count(DISTINCT key) INTO n,distinct_n FROM json_each(e);
 IF n<>11 OR distinct_n<>11 THEN RETURN false; END IF;
 FOR k,v IN SELECT key,value FROM json_each(e) LOOP
  IF k NOT IN ('event_id','schema_version','occurred_at','event_type','action_status','actor_id','actor_spiffe_id','subject_id','client_ip','user_agent','payload')
  OR (k<>'schema_version' AND json_typeof(v)<>'string') OR (k='schema_version' AND (json_typeof(v)<>'number' OR v::text<>'2')) THEN RETURN false; END IF;
 END LOOP;
 IF e->>'event_id'<>eid::text OR (e->>'actor_id')::uuid::text<>e->>'actor_id'
 OR (e->>'subject_id')::uuid::text<>e->>'subject_id'
 OR e->>'actor_id'='00000000-0000-0000-0000-000000000000'
 OR e->>'subject_id'='00000000-0000-0000-0000-000000000000'
 OR e->>'action_status'<>'success'
 OR (e->>'actor_spiffe_id'<>'system://identity/identity-api' AND
     (e->>'event_type'<>'security.change.role' OR
      e->>'actor_spiffe_id' !~ '^spiffe://[a-z0-9._-]+(/[a-zA-Z0-9._-]+)+$' OR
      e->>'actor_spiffe_id' ~ '/[.][.]?(/|$)' OR octet_length(e->>'actor_spiffe_id')>255))
 OR e->>'client_ip'<>'' OR e->>'user_agent'<>'' OR (e->>'occurred_at')::timestamptz<>at_time
 OR at_time<>date_trunc('microseconds',at_time) OR octet_length(e->>'payload')>512 THEN RETURN false; END IF;
 p:=(e->>'payload')::json;
 IF json_typeof(p)<>'object' THEN RETURN false; END IF;
 SELECT count(*),count(DISTINCT key) INTO n,distinct_n FROM json_each(p);
 IF n<>distinct_n THEN RETURN false; END IF;
 FOR k,v IN SELECT key,value FROM json_each(p) LOOP
  IF json_typeof(v)<>'string' OR k NOT IN ('operation','revision','family','factor','family_generation','channel') THEN RETURN false; END IF;
 END LOOP;
 rev:=p->>'revision'; op:=p->>'operation'; kind:=e->>'event_type'; gen:=p->>'family_generation';
 IF rev IS NULL OR rev !~ '^(0|[1-9][0-9]*)$' OR rev::bigint<0 THEN RETURN false; END IF;
 IF kind='security.change.password' THEN RETURN n=2 AND op IN ('added','changed','removed');
 ELSIF kind='security.change.passkey' THEN RETURN n=2 AND op IN ('added','removed');
 ELSIF kind='security.change.totp' THEN RETURN n=2 AND op IN ('enabled','replaced','disabled');
 ELSIF kind='security.change.contact' THEN RETURN n=3 AND p->>'channel' IN ('email','mobile') AND op IN ('added','replaced','removed','verified','cooldown_started','cooldown_cleared');
 ELSIF kind='security.change.role' THEN RETURN n=2 AND op IN ('granted','revoked');
 ELSIF kind='security.change.authority' THEN RETURN n=2 AND op IN ('issued','revoked');
 ELSIF kind='security.change.code_family' THEN RETURN n=3 AND rev::bigint>0 AND p->>'family' IN ('mfa_backup','arc') AND (op IN ('issued','regenerated','revoked') OR (op='used' AND p->>'family'='mfa_backup'));
 ELSIF kind='security.change.arc' AND op='granted' THEN RETURN n=2 AND rev::bigint>0;
 ELSIF kind='security.change.arc' AND op='repaired' THEN RETURN n=4 AND gen ~ '^[1-9][0-9]*$' AND gen::bigint>0 AND p->>'factor' IN ('password','passkey','totp');
 END IF;
 RETURN false;
EXCEPTION WHEN OTHERS THEN RETURN false;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.valid_security_change_intent(uuid,text,text,timestamptz) FROM PUBLIC;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.enqueue_security_change(eid uuid,destination text,raw text,at_time timestamptz)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog, pg_temp AS $$
BEGIN
 IF NOT public.security_intent_accessible(destination,'enqueue') THEN RAISE EXCEPTION 'security enqueue capability required' USING ERRCODE='42501'; END IF;
 IF NOT COALESCE(public.valid_security_change_intent(eid,destination,raw,at_time),false)
 OR (raw::json)->>'actor_spiffe_id' IS DISTINCT FROM 'system://identity/identity-api' THEN
  RAISE EXCEPTION 'invalid security intent' USING ERRCODE='22023';
 END IF;
 -- This is a live originating decision, not replay of queued historical work.
 -- Presence is not authentication: the business caller still owns authority checks.
 IF NOT EXISTS(SELECT 1 FROM public.users WHERE id=((raw::json)->>'subject_id')::uuid)
 OR NOT EXISTS(SELECT 1 FROM public.users WHERE id=((raw::json)->>'actor_id')::uuid) THEN
  RAISE EXCEPTION 'security intent requires authoritative live account' USING ERRCODE='22023';
 END IF;
 INSERT INTO public.event_outbox(id,subject,payload,created_at,next_attempt_at,security_change)
 VALUES(eid,destination,raw,at_time,at_time,true);
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.enqueue_security_change(uuid,text,text,timestamptz) FROM PUBLIC;

-- The migration begins with no admitted operator. A database owner may install
-- bindings and narrowly grant the wrapper only on approved disposable services.
CREATE TABLE public.operator_role_notice_binding (
    login name PRIMARY KEY,
    actor_id uuid NOT NULL CHECK (actor_id <> '00000000-0000-0000-0000-000000000000'),
    actor_spiffe_id text NOT NULL CHECK (octet_length(actor_spiffe_id) <= 255
        AND actor_spiffe_id ~ '^spiffe://[a-z0-9._-]+(/[a-zA-Z0-9._-]+)+$'
        AND actor_spiffe_id !~ '/[.][.]?(/|$)'),
    audit_subject text NOT NULL CHECK (length(audit_subject) <= 100 AND
        audit_subject ~ '^identity[.]audit[.][A-Za-z0-9_-]+([.][A-Za-z0-9_-]+)*$')
);
REVOKE ALL ON public.operator_role_notice_binding FROM PUBLIC;

-- The scoped writer deliberately excludes public from its search path.
-- Preserve the existing epoch transition with an explicitly bound sequence.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.advance_account_auth_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.auth_version < OLD.auth_version THEN
        RAISE EXCEPTION 'account auth version cannot decrease';
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status
       OR NEW.deleted_at IS DISTINCT FROM OLD.deleted_at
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
CREATE FUNCTION public.apply_operator_role_notice_v1(destination text, wire json, role_id text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    fact json := (wire->>'payload')::json;
    account uuid := (wire->>'subject_id')::uuid;
    operation text := fact->>'operation';
    revision bigint := (fact->>'revision')::bigint;
    previous bigint;
    may_grant boolean;
    affected bigint;
BEGIN
    -- Both the physical login and effective role must be the provisioned
    -- workload. Neither an API role nor SET ROLE can substitute for it.
    PERFORM 1 FROM public.operator_role_notice_binding b
    WHERE b.login = session_user AND current_setting('role') IN ('none', b.login::text)
      AND b.audit_subject = destination AND b.actor_id::text = wire->>'actor_id'
      AND b.actor_spiffe_id = wire->>'actor_spiffe_id'
    FOR SHARE;
    IF NOT FOUND OR wire->>'event_type' <> 'security.change.role' OR
       role_id NOT IN ('super_admin', 'moderator', 'support', 'dpo') THEN
        RAISE EXCEPTION 'operator role notice capability required' USING ERRCODE = '42501';
    END IF;

    SELECT u.auth_version, u.status = 'active' AND u.deleted_at IS NULL
        INTO previous, may_grant FROM public.users u WHERE u.id = account FOR UPDATE;
    IF NOT FOUND OR previous <> revision - 1 OR (operation = 'granted' AND NOT may_grant) THEN
        RAISE EXCEPTION 'operator role revision unavailable' USING ERRCODE = '22023';
    END IF;
    IF operation = 'granted' THEN
        INSERT INTO public.user_roles(user_id, role_id) VALUES(account, role_id) ON CONFLICT DO NOTHING;
    ELSE
        DELETE FROM public.user_roles r WHERE r.user_id = account AND r.role_id = apply_operator_role_notice_v1.role_id;
    END IF;
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 1 THEN
        RAISE EXCEPTION 'role notice requires a real change' USING ERRCODE = '22023';
    END IF;
    UPDATE public.users u SET auth_version = revision, updated_at = now() WHERE u.id = account;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.apply_operator_role_notice_v1(text,json,text) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.record_security_notice_origin_v1(
    event_id uuid, audit_subject text, audit_envelope text, occurred_at timestamptz, notice_id uuid,
    policy integer, notice_kind text, notice_channel public.security_notice_channel, route uuid,
    notice_locale text, proof_sha256 bytea, snapshot bytea, no_recipient text, operator_role text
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
    IF operator_role IS NULL AND public.security_intent_accessible(audit_subject, 'enqueue') IS NOT TRUE THEN
        RAISE EXCEPTION 'security enqueue capability required' USING ERRCODE = '42501';
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' OR
        notice_id IS NULL OR notice_id = '00000000-0000-0000-0000-000000000000' OR
        public.valid_security_change_intent(event_id, audit_subject, audit_envelope, occurred_at) IS NOT TRUE THEN
        RAISE EXCEPTION 'invalid security notice source' USING ERRCODE = '22023';
    END IF;
    wire := audit_envelope::json;
    IF operator_role IS NULL AND wire->>'actor_spiffe_id' <> 'system://identity/identity-api' THEN
        RAISE EXCEPTION 'API security notice attribution required' USING ERRCODE = '42501';
    END IF;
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
    IF operator_role IS NOT NULL THEN
        PERFORM public.apply_operator_role_notice_v1(audit_subject, wire, operator_role);
    END IF;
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

    IF operator_role IS NULL THEN
        PERFORM public.enqueue_security_change(event_id, audit_subject, audit_envelope, occurred_at);
    ELSE
        -- The scoped operator path has checked attribution and applied the exact
        -- membership and revision in this transaction. Grant no generic enqueue.
        INSERT INTO public.event_outbox(id,subject,payload,created_at,next_attempt_at,security_change)
        VALUES(event_id,audit_subject,audit_envelope,occurred_at,occurred_at,true);
    END IF;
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
REVOKE ALL ON FUNCTION public.record_security_notice_origin_v1(uuid,text,text,timestamptz,uuid,integer,text,
    public.security_notice_channel,uuid,text,bytea,bytea,text,text) FROM PUBLIC;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.record_security_notice_v1(
    event_id uuid, audit_subject text, audit_envelope text, occurred_at timestamptz, notice_id uuid,
    policy integer, notice_kind text, notice_channel public.security_notice_channel, route uuid,
    notice_locale text, proof_sha256 bytea, snapshot bytea, no_recipient text
) RETURNS text
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT public.record_security_notice_origin_v1(
        event_id, audit_subject, audit_envelope, occurred_at, notice_id, policy,
        notice_kind, notice_channel, route, notice_locale, proof_sha256, snapshot, no_recipient, NULL);
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION public.record_operator_role_notice_v1(
    event_id uuid, audit_subject text, audit_envelope text, occurred_at timestamptz, notice_id uuid,
    policy integer, notice_kind text, notice_channel public.security_notice_channel, route uuid,
    notice_locale text, proof_sha256 bytea, snapshot bytea, no_recipient text, operator_role text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF operator_role IS NULL THEN
        RAISE EXCEPTION 'operator role required' USING ERRCODE = '22023';
    END IF;
    RETURN public.record_security_notice_origin_v1(
        event_id, audit_subject, audit_envelope, occurred_at, notice_id, policy,
        notice_kind, notice_channel, route, notice_locale, proof_sha256, snapshot, no_recipient, operator_role);
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.record_operator_role_notice_v1(uuid,text,text,timestamptz,uuid,integer,text,
    public.security_notice_channel,uuid,text,bytea,bytea,text,text) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.operator_role_notice_authorized_v1(destination text, actor uuid, workload text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM public.operator_role_notice_binding b
        WHERE b.login = session_user AND current_setting('role') IN ('none', b.login::text)
          AND b.audit_subject = destination AND b.actor_id = actor AND b.actor_spiffe_id = workload
        FOR SHARE);
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.operator_role_notice_authorized_v1(text,uuid,text) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.lock_operator_role_target_v1(destination text, actor uuid, workload text,
    account uuid, requested_role text, read_password boolean)
RETURNS TABLE(version bigint, status text, deleted_at timestamptz, password_hash text,
              passkeys bigint, totp boolean, held boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(public.security_notice_account_key(account));
    IF public.operator_role_notice_authorized_v1(destination, actor, workload) IS NOT TRUE OR
       requested_role IS NULL OR requested_role NOT IN ('super_admin', 'moderator', 'support', 'dpo') THEN
        RAISE EXCEPTION 'operator role target capability required' USING ERRCODE = '42501';
    END IF;
    PERFORM 1 FROM public.users u WHERE u.id = account FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    RETURN QUERY SELECT u.auth_version, u.status::text, u.deleted_at,
        CASE WHEN read_password THEN u.password_hash::text END,
        (SELECT count(*) FROM public.webauthn_credentials k WHERE k.user_id = u.id),
        u.is_mfa_enabled AND COALESCE(octet_length(u.mfa_totp_secret_encrypted), 0) > 0,
        EXISTS (SELECT FROM public.user_roles r WHERE r.user_id = u.id AND r.role_id = requested_role)
    FROM public.users u WHERE u.id = account;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.lock_operator_role_target_v1(text,uuid,text,uuid,text,boolean) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.inspect_operator_role_notice_v1(event_id uuid, notice_id uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM public.operator_role_notice_binding b
        JOIN public.event_outbox o ON o.subject = b.audit_subject AND o.security_change
        JOIN public.security_notices n ON n.source_event_id = o.id
        JOIN public.admin_action_contexts c ON c.action_id = o.id AND c.account_ref = n.account_id
        WHERE b.login = session_user AND current_setting('role') IN ('none', b.login::text)
          AND o.id = event_id AND n.id = notice_id
          AND o.payload::json->>'event_type' = 'security.change.role'
          AND o.payload::json->>'actor_id' = b.actor_id::text
          AND o.payload::json->>'actor_spiffe_id' = b.actor_spiffe_id);
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.inspect_operator_role_notice_v1(uuid,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.check_operator_role_notice_context() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.kind IN ('role_granted', 'role_revoked') AND EXISTS (
        SELECT FROM public.event_outbox o WHERE o.id = NEW.source_event_id
          AND o.payload::json->>'actor_spiffe_id' <> 'system://identity/identity-api'
    ) AND NOT EXISTS (
        SELECT FROM public.admin_action_contexts c
        WHERE c.action_id = NEW.source_event_id AND c.account_ref = NEW.account_id
          AND c.created_at = NEW.created_at AND c.xmin = pg_current_xact_id()::xid
    ) THEN
        RAISE EXCEPTION 'operator role notice requires original transaction context' USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.check_operator_role_notice_context() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER operator_role_notice_context AFTER INSERT ON public.security_notices
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.check_operator_role_notice_context();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'operator role notice migration is forward-only';
END $$;
-- +goose StatementEnd
