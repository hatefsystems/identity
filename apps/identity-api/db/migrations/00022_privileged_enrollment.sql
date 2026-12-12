-- +goose Up
-- Runtime grants and actor bindings are installed separately on disposable
-- services. This migration seeds no designations, trust, or writable logins.
SET ROLE identity_session_owner;

CREATE TABLE privileged_auth.enrollment_designation (
    account uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    role_id text NOT NULL CHECK (role_id IN ('super_admin','moderator','support','dpo')),
    PRIMARY KEY (account,role_id)
);

CREATE TABLE privileged_auth.enrollment_verifier (
    login name PRIMARY KEY,
    actor uuid NOT NULL UNIQUE CHECK (actor <> '00000000-0000-0000-0000-000000000000')
);

CREATE TABLE privileged_auth.enrollment (
    operation uuid PRIMARY KEY CHECK (operation <> '00000000-0000-0000-0000-000000000000'),
    account uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    role_id text NOT NULL CHECK (role_id IN ('super_admin','moderator','support','dpo')),
    version bigint NOT NULL CHECK (version >= 0),
    policy_revision bigint NOT NULL CHECK (policy_revision > 0),
    contact_channel text NOT NULL CHECK (contact_channel IN ('email','phone')),
    contact_digest bytea NOT NULL CHECK (octet_length(contact_digest)=32),
    operator_login name NOT NULL,
    operator uuid NOT NULL CHECK (operator <> account),
    audit_subject text NOT NULL,
    workload text NOT NULL,
    authorization_hash bytea NOT NULL UNIQUE CHECK (octet_length(authorization_hash)=32),
    opened timestamptz NOT NULL CHECK (isfinite(opened)),
    deadline timestamptz NOT NULL CHECK (isfinite(deadline) AND deadline > opened AND deadline <= opened+interval '30 minutes'),
    browser_key bytea CHECK (octet_length(browser_key)=32),
    redeemed timestamptz CHECK (redeemed>=opened AND redeemed<deadline),
    replaces_generation bigint CHECK (replaces_generation>0),
    replacement_slot smallint CHECK (replacement_slot IN (1,2)),
    retained_device uuid,
    retained_verified timestamptz CHECK (retained_verified>=opened AND retained_verified<deadline),
    verifier uuid CHECK (verifier<>account AND verifier<>operator),
    approved timestamptz CHECK (approved>=redeemed AND approved<deadline),
    grant_event uuid UNIQUE,
    consumed timestamptz CHECK (consumed>=approved AND consumed<deadline),
    UNIQUE (operation,account),
    CHECK ((redeemed IS NULL) = (browser_key IS NULL)),
    CHECK ((approved IS NULL) = (verifier IS NULL)),
    CHECK ((consumed IS NULL) = (grant_event IS NULL)),
    CHECK ((replaces_generation IS NULL) = (retained_device IS NULL)),
    CHECK ((replaces_generation IS NULL) = (replacement_slot IS NULL)),
    CHECK (retained_verified IS NULL OR replaces_generation IS NOT NULL)
);
CREATE INDEX enrollment_account ON privileged_auth.enrollment(account,deadline);
CREATE INDEX enrollment_designated_role ON privileged_auth.enrollment_designation(role_id,account);

CREATE TABLE privileged_auth.enrollment_device (
    operation uuid NOT NULL,
    account uuid NOT NULL,
    slot smallint NOT NULL CHECK (slot IN (1,2)),
    device uuid NOT NULL UNIQUE CHECK (device <> '00000000-0000-0000-0000-000000000000'),
    credential bytea NOT NULL CHECK (octet_length(credential) BETWEEN 1 AND 1024),
    credential_digest bytea GENERATED ALWAYS AS (sha256(credential)) STORED,
    cose_key bytea NOT NULL CHECK (octet_length(cose_key) BETWEEN 1 AND 2048),
    key_digest bytea NOT NULL CHECK (octet_length(key_digest)=32),
    profile uuid NOT NULL REFERENCES privileged_auth.profile(id),
    leaf bytea NOT NULL CHECK (octet_length(leaf)=32),
    metadata_number bigint NOT NULL CHECK (metadata_number>0),
    metadata_digest bytea NOT NULL CHECK (octet_length(metadata_digest)=32),
    chain_until timestamptz NOT NULL CHECK (isfinite(chain_until)),
    counter bigint NOT NULL CHECK (counter BETWEEN 0 AND 4294967295),
    registered timestamptz NOT NULL CHECK (isfinite(registered) AND registered<chain_until),
    possessed timestamptz CHECK (possessed>=registered AND possessed<chain_until),
    -- Physical identity, custody and dependency references are bound by the
    -- independently authenticated verifier after seeing both ceremonies.
    asset uuid,
    custody uuid,
    dependencies uuid[],
    asserted timestamptz CHECK (asserted>=possessed AND asserted<chain_until),
    assertion_until timestamptz CHECK (assertion_until>asserted AND assertion_until<=asserted+interval '5 minutes'),
    PRIMARY KEY (operation,slot),
    UNIQUE (operation,credential_digest),
    UNIQUE (operation,key_digest),
    FOREIGN KEY (operation,account) REFERENCES privileged_auth.enrollment(operation,account) ON DELETE CASCADE,
    CHECK ((asset IS NULL AND custody IS NULL AND dependencies IS NULL) OR
        (asset IS NOT NULL AND custody IS NOT NULL AND dependencies IS NOT NULL AND possessed IS NOT NULL
          AND asset<>'00000000-0000-0000-0000-000000000000' AND custody<>'00000000-0000-0000-0000-000000000000'
          AND cardinality(dependencies) BETWEEN 1 AND 8
          AND array_position(dependencies,NULL) IS NULL
          AND array_position(dependencies,'00000000-0000-0000-0000-000000000000'::uuid) IS NULL)),
    CHECK ((asserted IS NULL) = (assertion_until IS NULL)),
    CHECK (asserted IS NULL OR asset IS NOT NULL)
);

-- Credential material is separate from the immutable witnessed hardware
-- record. It is private to the verifier and retained only for assertions.
CREATE TABLE privileged_auth.credential (
    device uuid PRIMARY KEY REFERENCES privileged_auth.hardware(id) ON DELETE CASCADE,
    credential bytea NOT NULL CHECK (octet_length(credential) BETWEEN 1 AND 1024),
    cose_key bytea NOT NULL CHECK (octet_length(cose_key) BETWEEN 1 AND 2048),
    counter bigint NOT NULL CHECK (counter BETWEEN 0 AND 4294967295)
);

CREATE TABLE privileged_auth.enrollment_attempt (
    challenge_hash bytea PRIMARY KEY CHECK (octet_length(challenge_hash)=32),
    operation uuid NOT NULL REFERENCES privileged_auth.enrollment(operation) ON DELETE CASCADE,
    slot smallint NOT NULL CHECK (slot IN (1,2)),
    purpose text NOT NULL CHECK (purpose IN ('register','possess','grant','survivor')),
    opened timestamptz NOT NULL CHECK (isfinite(opened)),
    deadline timestamptz NOT NULL CHECK (isfinite(deadline) AND deadline>opened AND deadline<=opened+interval '5 minutes'),
    reserved uuid UNIQUE,
    finished timestamptz CHECK (finished>=opened AND finished<deadline),
    UNIQUE (operation,slot,purpose),
    CHECK (finished IS NULL OR reserved IS NOT NULL)
);

REVOKE ALL ON privileged_auth.enrollment_designation, privileged_auth.enrollment_verifier,
    privileged_auth.enrollment, privileged_auth.enrollment_device, privileged_auth.credential,
    privileged_auth.enrollment_attempt FROM PUBLIC;
CREATE TRIGGER enrollment_designation_policy BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
ON privileged_auth.enrollment_designation FOR EACH STATEMENT EXECUTE FUNCTION privileged_auth.lock_profile_policy();
CREATE TRIGGER enrollment_verifier_policy BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
ON privileged_auth.enrollment_verifier FOR EACH STATEMENT EXECUTE FUNCTION privileged_auth.lock_profile_policy();
RESET ROLE;

GRANT SELECT (id,privileged_governed,auth_version,status,deleted_at),
    UPDATE (privileged_governed) ON public.users TO identity_session_owner;
SET ROLE identity_session_owner;
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.enter_governance(subject uuid, expected_version bigint) RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    UPDATE public.users u SET privileged_governed=true
    WHERE u.id=subject AND u.auth_version=expected_version AND NOT u.privileged_governed
        AND u.status='active' AND u.deleted_at IS NULL
    RETURNING u.auth_version;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.enter_governance(uuid,bigint) FROM PUBLIC;
RESET ROLE;
GRANT EXECUTE ON FUNCTION privileged_auth.enter_governance(uuid,bigint) TO CURRENT_USER;

-- Lock policy and account before inspecting any enrollment state; the live
-- checks and clock sample run after the locks in READ COMMITTED.
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.lock_enrollment_account(subject uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF subject IS NULL OR current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'enrollment requires a primary transaction' USING ERRCODE='42501';
    END IF;
    PERFORM pg_advisory_xact_lock_shared(5400001::bigint);
    PERFORM pg_advisory_xact_lock(public.security_notice_account_key(subject));
    PERFORM 1 FROM public.users u WHERE u.id=subject FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'enrollment account unavailable' USING ERRCODE='42501';
    END IF;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.lock_enrollment_account(uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.disposable_enrollment_installation() RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM public.legal_governance_baseline b
        JOIN public.legal_governance_policies p ON p.id=b.policy_id
        WHERE b.singleton AND p.installed_environment='test' AND p.artifact->>'fixture'='true'
    )
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.disposable_enrollment_installation() FROM PUBLIC;

-- Contact evidence is decrypted by the controlled operator process. This
-- accessor exposes it only for the designated target under its current lock.
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.lock_enrollment_contact_v1(subject uuid, requested_role text, expected_version bigint)
RETURNS TABLE(channel text, email text, phone_encrypted bytea, evidence bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    IF NOT privileged_auth.disposable_enrollment_installation() OR NOT EXISTS (
        SELECT FROM public.operator_role_notice_binding b
        WHERE b.login=session_user AND current_setting('role') IN ('none',b.login::text) AND b.actor_id<>subject FOR SHARE
    ) THEN RETURN; END IF;
    RETURN QUERY SELECT c.channel,u.email::text,u.phone_encrypted,c.evidence_encrypted
    FROM public.users u
    JOIN public.contact_verification_evidence c ON c.user_id=u.id
    JOIN privileged_auth.enrollment_designation d ON d.account=u.id AND d.role_id=requested_role
    WHERE u.id=subject AND u.auth_version=expected_version AND u.status='active' AND u.deleted_at IS NULL
    ORDER BY c.channel;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.lock_enrollment_contact_v1(uuid,text,bigint) FROM PUBLIC;

-- The operator must use the exact T17 launcher binding. An installed
-- designation permits the transition into permanently governed status.
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.authorize_enrollment_v1(operation_id uuid, subject uuid, requested_role text,
    expected_version bigint, contact text, digest bytea, invitation_digest bytea) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    binding public.operator_role_notice_binding;
    current_version bigint;
    policy_version bigint;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    SELECT b.* INTO binding FROM public.operator_role_notice_binding b
    WHERE b.login=session_user AND current_setting('role') IN ('none',b.login::text) FOR SHARE;
    IF NOT FOUND OR binding.actor_id=subject OR NOT privileged_auth.disposable_enrollment_installation() OR
       NOT EXISTS (SELECT FROM privileged_auth.enrollment_designation d WHERE d.account=subject AND d.role_id=requested_role FOR SHARE) OR
       NOT EXISTS (SELECT FROM public.contact_verification_evidence c
          WHERE c.user_id=subject AND c.channel=contact AND sha256(c.evidence_encrypted)=digest) OR
       EXISTS (SELECT FROM privileged_auth.pair p WHERE p.account=subject) OR
       EXISTS (SELECT FROM public.user_roles r WHERE r.user_id=subject AND r.role_id=requested_role) THEN
        RETURN false;
    END IF;

    SELECT u.auth_version INTO current_version FROM public.users u
    WHERE u.id=subject AND u.status='active' AND u.deleted_at IS NULL AND u.auth_version=expected_version;
    IF NOT FOUND THEN RETURN false; END IF;
    IF NOT EXISTS (SELECT FROM public.users u WHERE u.id=subject AND u.privileged_governed) THEN
        current_version := privileged_auth.enter_governance(subject,expected_version);
        IF current_version IS NULL THEN RETURN false; END IF;
    END IF;
    SELECT revision INTO STRICT policy_version FROM session_auth.policy WHERE singleton=1;
    deciding_time := clock_timestamp();
    INSERT INTO privileged_auth.enrollment(operation,account,role_id,version,policy_revision,contact_channel,
        contact_digest,operator_login,operator,audit_subject,workload,authorization_hash,opened,deadline)
    VALUES(operation_id,subject,requested_role,current_version,policy_version,contact,digest,binding.login,
        binding.actor_id,binding.audit_subject,binding.actor_spiffe_id,invitation_digest,deciding_time,deciding_time+interval '30 minutes');
    RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.authorize_enrollment_v1(uuid,uuid,text,bigint,text,bytea,bytea) FROM PUBLIC;

-- A replacement can earn scoped enrollment with one still admitted
-- authenticator. Pair checks for sessions continue to require both.
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.replacement_survivor_live(subject uuid, pair_generation bigint, device_id uuid,
    deciding_time timestamptz) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM privileged_auth.pair p
        JOIN privileged_auth.hardware h ON h.account=p.account AND h.id=device_id AND h.id IN (p.primary_device,p.backup_device)
        JOIN privileged_auth.credential c ON c.device=h.id AND sha256(c.credential)=h.credential_digest
        JOIN privileged_auth.profile profile ON profile.id=h.profile
        JOIN privileged_auth.metadata m ON m.singleton
        WHERE p.account=subject AND p.generation=pair_generation AND p.ended_at IS NULL
          AND h.revoked_at IS NULL AND profile.revoked_at IS NULL
          AND (profile.format<>'packed' OR profile.attestation_batch=h.attestation_leaf)
          AND m.blob_number=h.metadata_number AND m.blob_digest=h.metadata_digest
          AND deciding_time>=m.checked_at AND deciding_time<least(m.valid_until,h.chain_until)
    )
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.replacement_survivor_live(uuid,bigint,uuid,timestamptz) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.live_enrollment(operation_id uuid, subject uuid, deciding_time timestamptz)
RETURNS privileged_auth.enrollment
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT e FROM privileged_auth.enrollment e
    JOIN privileged_auth.enrollment_designation d ON d.account=e.account AND d.role_id=e.role_id
    JOIN public.users u ON u.id=e.account AND u.auth_version=e.version AND u.status='active'
        AND u.deleted_at IS NULL AND u.privileged_governed
    JOIN public.contact_verification_evidence c ON c.user_id=u.id AND c.channel=e.contact_channel
        AND sha256(c.evidence_encrypted)=e.contact_digest
    JOIN public.operator_role_notice_binding o ON o.login=e.operator_login AND o.actor_id=e.operator
        AND o.actor_spiffe_id=e.workload AND o.audit_subject=e.audit_subject
    JOIN session_auth.policy p ON p.singleton=1 AND p.revision=e.policy_revision
    WHERE e.operation=operation_id AND e.account=subject AND e.consumed IS NULL
        AND privileged_auth.disposable_enrollment_installation()
        AND deciding_time>=e.opened AND deciding_time<e.deadline
        AND ((e.replaces_generation IS NULL AND NOT EXISTS (
              SELECT FROM public.user_roles r WHERE r.user_id=subject AND r.role_id=e.role_id))
             OR (e.replaces_generation IS NOT NULL AND EXISTS (
              SELECT FROM public.user_roles r WHERE r.user_id=subject AND r.role_id=e.role_id)
              AND privileged_auth.replacement_survivor_live(subject,e.replaces_generation,e.retained_device,deciding_time)))
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.live_enrollment(uuid,uuid,timestamptz) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.redeem_enrollment_v1(operation_id uuid, subject uuid, invitation_digest bytea, jkt bytea)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    e privileged_auth.enrollment;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time := clock_timestamp();
    SELECT * INTO e FROM privileged_auth.live_enrollment(operation_id,subject,deciding_time);
    IF e.operation IS NULL OR e.redeemed IS NOT NULL OR jkt IS NULL OR invitation_digest IS DISTINCT FROM e.authorization_hash THEN
        RETURN false;
    END IF;
    UPDATE privileged_auth.enrollment x SET redeemed=deciding_time, browser_key=jkt WHERE x.operation=e.operation;
    RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.redeem_enrollment_v1(uuid,uuid,bytea,bytea) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.begin_enrollment_attempt_v1(operation_id uuid, subject uuid, jkt bytea,
    device_slot smallint, attempt_purpose text, challenge bytea)
RETURNS TABLE(opened timestamptz, deadline timestamptz, credential bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    e privileged_auth.enrollment;
    d privileged_auth.enrollment_device;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time := clock_timestamp();
    SELECT * INTO e FROM privileged_auth.live_enrollment(operation_id,subject,deciding_time);
    IF e.redeemed IS NULL OR jkt IS DISTINCT FROM e.browser_key THEN RETURN; END IF;
    IF e.replaces_generation IS NOT NULL AND (device_slot<>e.replacement_slot OR
        e.retained_verified IS NULL OR deciding_time>=e.retained_verified+interval '5 minutes' OR
        attempt_purpose NOT IN ('register','possess')) THEN RETURN; END IF;
    SELECT x.* INTO d FROM privileged_auth.enrollment_device x WHERE x.operation=e.operation AND x.slot=device_slot;
    IF (attempt_purpose='register' AND d.device IS NULL AND e.approved IS NULL) OR
       (attempt_purpose='possess' AND d.device IS NOT NULL AND d.possessed IS NULL AND e.approved IS NULL) OR
       (attempt_purpose='grant' AND e.approved IS NOT NULL AND d.asserted IS NULL) THEN
        RETURN QUERY
        WITH inserted AS (
            INSERT INTO privileged_auth.enrollment_attempt AS a
                (challenge_hash,operation,slot,purpose,opened,deadline)
            VALUES(challenge,e.operation,device_slot,attempt_purpose,deciding_time,
                least(e.deadline,deciding_time+interval '5 minutes',coalesce(d.chain_until,e.deadline),
                    coalesce(e.retained_verified+interval '5 minutes',e.deadline)))
            ON CONFLICT DO NOTHING
            RETURNING a.opened,a.deadline
        )
        SELECT i.opened,i.deadline,d.credential FROM inserted i;
    END IF;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.begin_enrollment_attempt_v1(uuid,uuid,bytea,smallint,text,bytea) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.reserve_enrollment_attempt_v1(operation_id uuid, subject uuid, jkt bytea,
    challenge bytea, attempt_purpose text, reservation uuid)
RETURNS TABLE(opened timestamptz, deadline timestamptz, credential bytea, cose_key bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    e privileged_auth.enrollment;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time := clock_timestamp();
    SELECT * INTO e FROM privileged_auth.live_enrollment(operation_id,subject,deciding_time);
    IF e.redeemed IS NULL OR reservation IS NULL OR jkt IS DISTINCT FROM e.browser_key THEN RETURN; END IF;
    RETURN QUERY
    WITH reserved AS (
        UPDATE privileged_auth.enrollment_attempt a SET reserved=reservation
        WHERE a.challenge_hash=challenge AND a.operation=e.operation AND a.purpose=attempt_purpose
            AND a.reserved IS NULL AND deciding_time BETWEEN a.opened AND a.deadline
            AND deciding_time<a.deadline
        RETURNING a.slot,a.opened,a.deadline
    )
    SELECT a.opened,a.deadline,coalesce(d.credential,c.credential),coalesce(d.cose_key,c.cose_key)
    FROM reserved a
    LEFT JOIN privileged_auth.enrollment_device d ON d.operation=e.operation AND d.slot=a.slot AND attempt_purpose<>'survivor'
    LEFT JOIN privileged_auth.credential c ON c.device=e.retained_device AND attempt_purpose='survivor';
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.reserve_enrollment_attempt_v1(uuid,uuid,bytea,bytea,text,uuid) FROM PUBLIC;

-- This private helper runs only within the deciding function after the account
-- lock. Profile and metadata publication take the matching exclusive guard.
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.live_staged_device(d privileged_auth.enrollment_device, deciding_time timestamptz)
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM privileged_auth.profile p CROSS JOIN privileged_auth.metadata m
        WHERE p.id=d.profile AND m.singleton AND p.revoked_at IS NULL
          AND (p.format<>'packed' OR p.attestation_batch=d.leaf)
          AND m.blob_number=d.metadata_number AND m.blob_digest=d.metadata_digest
          AND deciding_time>=m.checked_at AND deciding_time<least(m.valid_until,d.chain_until)
    )
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.live_staged_device(privileged_auth.enrollment_device,timestamptz) FROM PUBLIC;

-- Verified creation and assertion facts can only be submitted by the
-- separately scoped verifier service login, using a reserved SQL challenge.
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.stage_enrollment_device_v1(operation_id uuid, subject uuid, jkt bytea,
    reservation uuid, verified_at timestamptz, device_id uuid, credential_id bytea, public_key bytea,
    key_identity bytea, profile_id uuid, aaguid uuid, format text, root bytea, leaf bytea, firmware numeric,
    metadata_number bigint, metadata_digest bytea, chain_until timestamptz, sign_count bigint)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    e privileged_auth.enrollment;
    a privileged_auth.enrollment_attempt;
    d privileged_auth.enrollment_device;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time := clock_timestamp();
    SELECT * INTO e FROM privileged_auth.live_enrollment(operation_id,subject,deciding_time);
    IF e.redeemed IS NULL OR e.approved IS NOT NULL OR jkt IS DISTINCT FROM e.browser_key THEN RETURN false; END IF;
    SELECT x.* INTO a FROM privileged_auth.enrollment_attempt x
    WHERE x.reserved=reservation AND x.operation=e.operation AND x.purpose='register' AND x.finished IS NULL
      AND verified_at>=x.opened AND verified_at<=deciding_time AND deciding_time<x.deadline;
    IF NOT FOUND OR NOT EXISTS (
        SELECT FROM privileged_auth.profile p WHERE p.id=profile_id AND p.aaguid=stage_enrollment_device_v1.aaguid
          AND p.format=stage_enrollment_device_v1.format AND p.attestation_root=root AND p.firmware=stage_enrollment_device_v1.firmware
          AND (a.slot=1 OR p.format='packed')
    ) THEN RETURN false; END IF;
    INSERT INTO privileged_auth.enrollment_device(operation,account,slot,device,credential,cose_key,key_digest,
        profile,leaf,metadata_number,metadata_digest,chain_until,counter,registered)
    VALUES(e.operation,subject,a.slot,device_id,credential_id,public_key,key_identity,
        profile_id,leaf,metadata_number,metadata_digest,chain_until,sign_count,verified_at)
    RETURNING * INTO d;
    IF NOT privileged_auth.live_staged_device(d,deciding_time) THEN
        RAISE EXCEPTION 'staged authenticator trust unavailable' USING ERRCODE='42501';
    END IF;
    UPDATE privileged_auth.enrollment_attempt x SET finished=deciding_time WHERE x.challenge_hash=a.challenge_hash;
    RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.stage_enrollment_device_v1(uuid,uuid,bytea,uuid,timestamptz,uuid,bytea,bytea,
    bytea,uuid,uuid,text,bytea,bytea,numeric,bigint,bytea,timestamptz,bigint) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.stage_enrollment_assertion_v1(operation_id uuid, subject uuid, jkt bytea,
    reservation uuid, verified_at timestamptz, credential_identity bytea, key_identity bytea, sign_count bigint)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    e privileged_auth.enrollment;
    a privileged_auth.enrollment_attempt;
    d privileged_auth.enrollment_device;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time := clock_timestamp();
    SELECT * INTO e FROM privileged_auth.live_enrollment(operation_id,subject,deciding_time);
    IF e.redeemed IS NULL OR jkt IS DISTINCT FROM e.browser_key THEN RETURN false; END IF;
    SELECT x.* INTO a FROM privileged_auth.enrollment_attempt x
    WHERE x.reserved=reservation AND x.operation=e.operation AND x.purpose IN ('possess','grant','survivor') AND x.finished IS NULL
      AND verified_at>=x.opened AND verified_at<=deciding_time AND deciding_time<x.deadline;
    IF NOT FOUND THEN RETURN false; END IF;
    IF a.purpose='survivor' THEN
        IF e.retained_device IS NULL OR e.retained_verified IS NOT NULL OR NOT EXISTS (
            SELECT FROM privileged_auth.hardware h WHERE h.id=e.retained_device AND h.account=subject
              AND h.credential_digest=credential_identity AND h.key_digest=key_identity
        ) THEN RETURN false; END IF;
        UPDATE privileged_auth.credential c SET counter=sign_count
        WHERE c.device=e.retained_device AND (sign_count>c.counter OR (sign_count=0 AND c.counter=0));
        IF NOT FOUND THEN RETURN false; END IF;
        UPDATE privileged_auth.enrollment x SET retained_verified=verified_at WHERE x.operation=e.operation;
        UPDATE privileged_auth.enrollment_attempt x SET finished=deciding_time WHERE x.challenge_hash=a.challenge_hash;
        RETURN true;
    END IF;
    SELECT x.* INTO d FROM privileged_auth.enrollment_device x WHERE x.operation=e.operation AND x.slot=a.slot;
    IF NOT FOUND OR credential_identity IS DISTINCT FROM d.credential_digest OR key_identity IS DISTINCT FROM d.key_digest
       OR sign_count IS NULL OR (sign_count<=d.counter AND (sign_count<>0 OR d.counter<>0))
       OR NOT privileged_auth.live_staged_device(d,deciding_time) THEN RETURN false; END IF;
    IF a.purpose='possess' AND d.possessed IS NULL AND e.approved IS NULL AND verified_at>=d.registered
       AND deciding_time<d.registered+interval '5 minutes' THEN
        UPDATE privileged_auth.enrollment_device x SET possessed=verified_at,counter=sign_count
        WHERE x.operation=e.operation AND x.slot=d.slot;
    ELSIF a.purpose='grant' AND d.asserted IS NULL AND e.approved IS NOT NULL AND verified_at>=e.approved THEN
        UPDATE privileged_auth.enrollment_device x SET asserted=verified_at,assertion_until=a.deadline,counter=sign_count
        WHERE x.operation=e.operation AND x.slot=d.slot;
    ELSE
        RETURN false;
    END IF;
    UPDATE privileged_auth.enrollment_attempt x SET finished=deciding_time WHERE x.challenge_hash=a.challenge_hash;
    RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.stage_enrollment_assertion_v1(uuid,uuid,bytea,uuid,timestamptz,bytea,bytea,bigint) FROM PUBLIC;

-- Bind witnesses to the physical login and the exact staged device IDs.
-- Runtime login roles receive no access to this independent operator entry.
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.approve_enrollment_v1(operation_id uuid, subject uuid,
    primary_device uuid, primary_asset uuid, primary_custody uuid, primary_dependencies uuid[],
    backup_device uuid, backup_asset uuid, backup_custody uuid, backup_dependencies uuid[]) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    e privileged_auth.enrollment;
    a privileged_auth.enrollment_device;
    b privileged_auth.enrollment_device;
    witness uuid;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time := clock_timestamp();
    SELECT * INTO e FROM privileged_auth.live_enrollment(operation_id,subject,deciding_time);
    IF e.redeemed IS NULL OR e.approved IS NOT NULL OR e.replaces_generation IS NOT NULL THEN RETURN false; END IF;
    SELECT v.actor INTO witness FROM privileged_auth.enrollment_verifier v
    WHERE v.login=session_user AND current_setting('role') IN ('none',v.login::text) FOR SHARE;
    IF NOT FOUND OR witness IN (e.account,e.operator) OR session_user=e.operator_login OR
       primary_asset IS NULL OR backup_asset IS NULL OR primary_asset=backup_asset OR
       primary_custody IS NULL OR backup_custody IS NULL OR primary_custody=backup_custody OR
       primary_dependencies IS NULL OR backup_dependencies IS NULL OR primary_dependencies && backup_dependencies THEN
        RETURN false;
    END IF;
    SELECT x.* INTO a FROM privileged_auth.enrollment_device x
    WHERE x.operation=e.operation AND x.slot=1 AND x.device=primary_device;
    SELECT x.* INTO b FROM privileged_auth.enrollment_device x
    WHERE x.operation=e.operation AND x.slot=2 AND x.device=backup_device;
    IF a.possessed IS NULL OR b.possessed IS NULL OR NOT privileged_auth.live_staged_device(a,deciding_time)
       OR NOT privileged_auth.live_staged_device(b,deciding_time) THEN RETURN false; END IF;
    UPDATE privileged_auth.enrollment_device x
    SET asset=primary_asset,custody=primary_custody,dependencies=primary_dependencies WHERE x.device=a.device;
    UPDATE privileged_auth.enrollment_device x
    SET asset=backup_asset,custody=backup_custody,dependencies=backup_dependencies WHERE x.device=b.device;
    UPDATE privileged_auth.enrollment x SET verifier=witness,approved=deciding_time WHERE x.operation=e.operation;
    RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.approve_enrollment_v1(uuid,uuid,uuid,uuid,uuid,uuid[],uuid,uuid,uuid,uuid[]) FROM PUBLIC;

-- Called only from inside the existing operator notice transaction. The
-- deferred guard below requires that exact transaction to apply T17's role,
-- advance the account version and record its audit and notification intents.
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.prepare_role_admission_v1(operation_id uuid, event_id uuid, subject uuid, requested_role text)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    e privileged_auth.enrollment;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time := clock_timestamp();
    SELECT * INTO e FROM privileged_auth.live_enrollment(operation_id,subject,deciding_time);
    IF e.approved IS NULL OR e.replaces_generation IS NOT NULL OR e.role_id IS DISTINCT FROM requested_role OR session_user<>e.operator_login OR
       current_setting('role') NOT IN ('none',e.operator_login::text) OR
       EXISTS (SELECT FROM privileged_auth.pair p WHERE p.account=subject) OR
       (SELECT count(*) FROM privileged_auth.enrollment_device d
        WHERE d.operation=e.operation AND deciding_time>=d.asserted AND deciding_time<d.assertion_until
          AND privileged_auth.live_staged_device(d,deciding_time))<>2 THEN
        RETURN false;
    END IF;
    INSERT INTO privileged_auth.hardware(id,account,credential_digest,key_digest,asset,custody,dependencies,
        profile,attestation_leaf,metadata_number,metadata_digest,witnessed_at,chain_until)
    SELECT d.device,d.account,d.credential_digest,d.key_digest,d.asset,d.custody,d.dependencies,
        d.profile,d.leaf,d.metadata_number,d.metadata_digest,e.approved,d.chain_until
    FROM privileged_auth.enrollment_device d WHERE d.operation=e.operation ORDER BY d.slot;

    INSERT INTO privileged_auth.credential(device,credential,cose_key,counter)
    SELECT d.device,d.credential,d.cose_key,d.counter FROM privileged_auth.enrollment_device d WHERE d.operation=e.operation;

    INSERT INTO privileged_auth.pair(account,generation,primary_device,backup_device,witness,operator,activated_at)
    SELECT subject,1,a.device,b.device,e.verifier,e.operator,deciding_time
    FROM privileged_auth.enrollment_device a JOIN privileged_auth.enrollment_device b
        ON a.operation=b.operation AND a.slot=1 AND b.slot=2
    WHERE a.operation=e.operation;

    UPDATE privileged_auth.enrollment x SET grant_event=event_id,consumed=deciding_time WHERE x.operation=e.operation;
    RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.prepare_role_admission_v1(uuid,uuid,uuid,text) FROM PUBLIC;

-- The previous role writer remains closed for governed grants unless the
-- approved pair was activated by the exact operator in the current transaction.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.guard_governed_role_grant() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM public.users WHERE id=NEW.user_id AND privileged_governed)
       AND (TG_OP<>'INSERT' OR NOT EXISTS (
          SELECT FROM privileged_auth.enrollment e
          JOIN public.users u ON u.id=e.account AND u.auth_version=e.version
          WHERE e.account=NEW.user_id AND e.role_id=NEW.role_id AND e.consumed IS NOT NULL AND e.replaces_generation IS NULL
            AND e.operator_login=session_user AND current_setting('role') IN ('none',e.operator_login::text)
            AND e.xmin=pg_current_xact_id()::xid
       )) THEN
        RAISE EXCEPTION 'governed role grants require privileged evidence' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.check_enrollment_commit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    deciding_time timestamptz := clock_timestamp();
BEGIN
    IF deciding_time>=NEW.deadline OR
       (SELECT count(*) FROM privileged_auth.enrollment_device d
        WHERE d.operation=NEW.operation AND deciding_time<d.assertion_until
          AND privileged_auth.live_staged_device(d,deciding_time))<>2 OR
       NOT EXISTS (
        SELECT FROM public.users u
        JOIN public.user_roles r ON r.user_id=u.id AND r.role_id=NEW.role_id
        JOIN public.event_outbox o ON o.id=NEW.grant_event AND o.subject=NEW.audit_subject AND o.security_change
        JOIN public.security_notices n ON n.source_event_id=o.id AND n.account_id=u.id AND n.kind='role_granted'
        JOIN public.admin_action_contexts c ON c.action_id=o.id AND c.account_ref=u.id
        WHERE u.id=NEW.account AND u.auth_version=NEW.version+1
          AND c.created_at=o.created_at AND n.created_at=o.created_at AND o.created_at>=NEW.consumed
          AND o.payload::json->>'event_type'='security.change.role'
          AND o.payload::json->>'subject_id'=NEW.account::text
          AND o.payload::json->>'actor_id'=NEW.operator::text
          AND o.payload::json->>'actor_spiffe_id'=NEW.workload
          AND (o.payload::json->>'payload')::json->>'revision'=(NEW.version+1)::text
          -- The T17 notice function writes in a PL/pgSQL subtransaction.
          -- Its own deferred trigger requires the same original context.
          AND c.xmin=pg_current_xact_id()::xid
       ) THEN
        RAISE EXCEPTION 'invalid governed role commit' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.check_enrollment_commit() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER enrollment_role_commit AFTER UPDATE ON privileged_auth.enrollment
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.consumed IS NULL AND NEW.consumed IS NOT NULL AND NEW.replaces_generation IS NULL)
EXECUTE FUNCTION privileged_auth.check_enrollment_commit();


-- A governed login uses the existing CP02 attempt, primary, independent
-- factor completion and browser session graph. The extension pins the
-- selected device and the complete pair without changing ordinary evidence.
SET ROLE identity_session_owner;
ALTER TABLE session_auth.attempt DROP CONSTRAINT attempt_flow_check,
    ADD CHECK (flow IN ('password','named','discoverable','decoy','privileged')),
    ADD CHECK (flow<>'privileged' OR account IS NOT NULL AND challenge_hash IS NOT NULL);
ALTER TABLE session_auth.primary_evidence DROP CONSTRAINT primary_evidence_category_check,
    ADD CHECK (category IN ('ordinary','privileged'));

CREATE TABLE privileged_auth.login_source (
    attempt uuid PRIMARY KEY REFERENCES session_auth.attempt(attempt_id) ON DELETE CASCADE,
    account uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation>0),
    device uuid NOT NULL,
    credential_digest bytea NOT NULL CHECK (octet_length(credential_digest)=32),
    key_digest bytea NOT NULL CHECK (octet_length(key_digest)=32),
    approved_profile_revision bytea NOT NULL CHECK (octet_length(approved_profile_revision)=32),
    metadata_number bigint NOT NULL CHECK (metadata_number>0),
    metadata_digest bytea NOT NULL CHECK (octet_length(metadata_digest)=32),
    verified timestamptz CHECK (isfinite(verified)),
    FOREIGN KEY (account,generation) REFERENCES privileged_auth.pair(account,generation) ON DELETE CASCADE,
    FOREIGN KEY (account,device) REFERENCES privileged_auth.hardware(account,id) ON DELETE CASCADE
);
CREATE INDEX privileged_login_pair ON privileged_auth.login_source(account,generation);
CREATE INDEX privileged_login_device ON privileged_auth.login_source(account,device);
REVOKE ALL ON privileged_auth.login_source FROM PUBLIC;
RESET ROLE;

-- Only the exact asserted device earns UV. The other device must have live
-- independent admission in the same pair. Both are decided in one snapshot.
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.live_login_pair(source privileged_auth.login_source, deciding_time timestamptz)
RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
   SELECT EXISTS (
      SELECT FROM privileged_auth.pair p
      JOIN privileged_auth.hardware a ON a.account=p.account AND a.id=p.primary_device
      JOIN privileged_auth.hardware b ON b.account=p.account AND b.id=p.backup_device
      JOIN privileged_auth.credential ca ON ca.device=a.id AND sha256(ca.credential)=a.credential_digest
      JOIN privileged_auth.credential cb ON cb.device=b.id AND sha256(cb.credential)=b.credential_digest
      JOIN privileged_auth.hardware selected ON selected.account=p.account AND selected.id=source.device
      JOIN privileged_auth.profile pa ON pa.id=a.profile
      JOIN privileged_auth.profile pb ON pb.id=b.profile
      JOIN privileged_auth.profile selected_profile ON selected_profile.id=selected.profile
      JOIN privileged_auth.metadata m ON m.singleton
      JOIN public.users u ON u.id=p.account AND u.privileged_governed AND u.status='active' AND u.deleted_at IS NULL
      WHERE p.account=source.account AND p.generation=source.generation AND p.ended_at IS NULL
        AND EXISTS (SELECT FROM public.user_roles r WHERE r.user_id=u.id)
        AND (selected.id=a.id OR selected.id=b.id)
        AND source.credential_digest=selected.credential_digest AND source.key_digest=selected.key_digest
        AND source.approved_profile_revision=selected_profile.approved_revision
        AND a.revoked_at IS NULL AND b.revoked_at IS NULL AND pa.revoked_at IS NULL AND pb.revoked_at IS NULL
        AND a.asset<>b.asset AND a.custody<>b.custody AND NOT a.dependencies && b.dependencies
        AND (pa.format<>'packed' OR a.attestation_leaf=pa.attestation_batch)
        AND pb.format='packed' AND b.attestation_leaf=pb.attestation_batch
        AND a.metadata_number=m.blob_number AND b.metadata_number=m.blob_number AND source.metadata_number=m.blob_number
        AND a.metadata_digest=m.blob_digest AND b.metadata_digest=m.blob_digest AND source.metadata_digest=m.blob_digest
        AND deciding_time>=greatest(p.activated_at,m.checked_at)
        AND deciding_time<least(m.valid_until,a.chain_until,b.chain_until)
   )
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.live_login_pair(privileged_auth.login_source,timestamptz) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.begin_login_v1(attempt_id uuid, subject uuid, device_id uuid, jkt bytea,
    challenge bytea, request_identity bytea)
RETURNS TABLE(opened timestamptz, deadline timestamptz, credential bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    source privileged_auth.login_source;
    version_number bigint;
    policy_number bigint;
    deciding_time timestamptz;
BEGIN
    IF NOT privileged_auth.disposable_enrollment_installation() THEN RETURN; END IF;
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time := clock_timestamp();
    SELECT attempt_id,u.id,p.generation,h.id,h.credential_digest,h.key_digest,profile.approved_revision,
        h.metadata_number,h.metadata_digest,NULL INTO source
    FROM public.users u JOIN privileged_auth.pair p ON p.account=u.id AND p.ended_at IS NULL
    JOIN privileged_auth.hardware h ON h.account=u.id AND h.id=device_id AND h.id IN (p.primary_device,p.backup_device)
    JOIN privileged_auth.profile profile ON profile.id=h.profile
    WHERE u.id=subject;
    IF NOT FOUND OR NOT privileged_auth.live_login_pair(source,deciding_time) THEN RETURN; END IF;
    SELECT auth_version INTO STRICT version_number FROM public.users WHERE id=subject;
    SELECT revision INTO STRICT policy_number FROM session_auth.policy WHERE singleton=1;
    INSERT INTO session_auth.attempt(attempt_id,request_hash,challenge_hash,flow,account,version,policy_revision,key,binding,opened,deadline)
    VALUES(attempt_id,request_identity,challenge,'privileged',subject,version_number,policy_number,jkt,uuid_send(device_id),
        deciding_time,deciding_time+interval '5 minutes');
    INSERT INTO privileged_auth.login_source SELECT source.*;
    RETURN QUERY SELECT deciding_time,deciding_time+interval '5 minutes',c.credential
    FROM privileged_auth.credential c WHERE c.device=device_id;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.begin_login_v1(uuid,uuid,uuid,bytea,bytea,bytea) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.reserve_login_v1(attempt_id uuid, subject uuid, jkt bytea, challenge bytea, reservation uuid)
RETURNS TABLE(opened timestamptz, deadline timestamptz, credential bytea, cose_key bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    source privileged_auth.login_source;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time := clock_timestamp();
    SELECT x.* INTO source FROM privileged_auth.login_source x WHERE x.attempt=attempt_id AND x.account=subject;
    IF NOT FOUND OR NOT privileged_auth.live_login_pair(source,deciding_time) THEN RETURN; END IF;
    RETURN QUERY
    WITH claimed AS (
        UPDATE session_auth.attempt a SET state='verifying',reserved=reservation
        FROM public.users u, session_auth.policy pol
        WHERE a.attempt_id=reserve_login_v1.attempt_id AND a.account=u.id AND u.id=subject
          AND a.version=u.auth_version AND pol.singleton=1 AND pol.revision=a.policy_revision
          AND a.flow='privileged' AND a.state='open' AND a.challenge_hash=challenge
          AND a.key=jkt AND deciding_time<a.deadline AND reservation IS NOT NULL
        RETURNING a.opened,a.deadline
    )
    SELECT a.opened,a.deadline,c.credential,c.cose_key FROM claimed a
    CROSS JOIN privileged_auth.credential c WHERE c.device=source.device;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.reserve_login_v1(uuid,uuid,bytea,bytea,uuid) FROM PUBLIC;

-- Caller holds the CP02 policy, optional capacity and account guards. The
-- counter change commits only if the source disposition also commits.
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.record_login_assertion_v1(attempt_id uuid, subject uuid, reservation uuid, jkt bytea,
    challenge bytea, verified_at timestamptz, credential_identity bytea, key_identity bytea, sign_count bigint)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    source privileged_auth.login_source;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time := clock_timestamp();
    SELECT x.* INTO source FROM privileged_auth.login_source x WHERE x.attempt=attempt_id AND x.account=subject;
    IF NOT FOUND OR source.verified IS NOT NULL OR credential_identity IS DISTINCT FROM source.credential_digest
       OR key_identity IS DISTINCT FROM source.key_digest OR NOT privileged_auth.live_login_pair(source,deciding_time)
       OR NOT EXISTS (
        SELECT FROM session_auth.attempt a
        JOIN public.users u ON u.id=a.account AND u.auth_version=a.version
        JOIN session_auth.policy p ON p.singleton=1 AND p.revision=a.policy_revision
        WHERE a.attempt_id=record_login_assertion_v1.attempt_id AND a.account=subject AND a.flow='privileged'
          AND a.state='verifying' AND a.reserved=reservation AND a.key=jkt AND a.challenge_hash=challenge
          AND verified_at>=a.opened AND verified_at<=deciding_time AND deciding_time<a.deadline
       ) THEN RETURN false; END IF;
    UPDATE privileged_auth.credential c SET counter=sign_count
    WHERE c.device=source.device AND (sign_count>c.counter OR (sign_count=0 AND c.counter=0));
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE privileged_auth.login_source x SET verified=verified_at WHERE x.attempt=attempt_id;
    RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.record_login_assertion_v1(uuid,uuid,uuid,bytea,bytea,timestamptz,bytea,bytea,bigint) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.check_login_evidence_v1(source_id uuid, subject uuid, verified_at timestamptz,
    credential_identity bytea)
RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM privileged_auth.login_source l
        CROSS JOIN LATERAL (SELECT clock_timestamp() AS at_time OFFSET 0) d
        WHERE l.attempt=source_id AND l.account=subject AND l.verified=verified_at AND l.credential_digest=credential_identity
          AND d.at_time>=verified_at AND d.at_time<verified_at+interval '5 minutes'
          AND privileged_auth.live_login_pair(l,d.at_time)
    )
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.check_login_evidence_v1(uuid,uuid,timestamptz,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION privileged_auth.check_login_evidence_v1(uuid,uuid,timestamptz,bytea) TO identity_session_owner;

SET ROLE identity_session_owner;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION session_auth.guard_primary() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.category='privileged' THEN
        IF NOT privileged_auth.check_login_evidence_v1(NEW.attempt_id,NEW.account,NEW.verified,NEW.credential_ref) THEN
            RAISE EXCEPTION 'ineligible privileged primary' USING ERRCODE='23514';
        END IF;
    END IF;
    IF EXISTS (
        SELECT FROM session_auth.attempt a
        JOIN session_auth.policy p ON p.singleton=1 AND p.revision=a.policy_revision
        JOIN public.users u ON u.id=NEW.account
        WHERE a.attempt_id=NEW.attempt_id AND a.state='verifying' AND a.reserved IS NOT NULL
          AND a.key=NEW.key AND a.policy_revision=NEW.policy_revision
          AND ((a.account=u.id AND a.version=NEW.version)
               OR (a.flow='discoverable' AND a.account IS NULL AND u.auth_epoch<a.begin_epoch))
          AND ((NEW.category='ordinary' AND NOT u.privileged_governed
                AND NOT EXISTS (SELECT FROM public.user_roles r WHERE r.user_id=u.id)
                AND ((NEW.method='password' AND a.flow='password') OR
                     (NEW.method='passkey' AND a.flow IN ('named','discoverable'))))
               OR (NEW.category='privileged' AND u.privileged_governed AND a.flow='privileged'
                   AND NEW.method='passkey' AND NEW.uv))
          AND u.status='active' AND u.deleted_at IS NULL AND u.auth_version=NEW.version
          AND u.is_mfa_enabled=NEW.requires_mfa
          AND NEW.verified>=a.opened AND NEW.verified<=clock_timestamp() AND clock_timestamp()<a.deadline
    ) THEN RETURN NEW; END IF;
    RAISE EXCEPTION 'ineligible primary' USING ERRCODE = '23514';
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION session_auth.check_graph() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    id uuid := coalesce(NEW.attempt_id, OLD.attempt_id);
    a session_auth.attempt%ROWTYPE;
    p session_auth.primary_evidence%ROWTYPE;
    h session_auth.preauth%ROWTYPE;
    c session_auth.completion%ROWTYPE;
    s session_auth.browser_session%ROWTYPE;
BEGIN
    SELECT * INTO a FROM session_auth.attempt WHERE attempt_id = id;
    IF a.attempt_id IS NULL AND TG_OP = 'DELETE' AND current_user = 'identity_session_expirer' THEN RETURN NULL; END IF;
    IF a.attempt_id IS NULL THEN RAISE EXCEPTION 'missing source' USING ERRCODE = '23514'; END IF;
    SELECT * INTO p FROM session_auth.primary_evidence WHERE attempt_id = id;
    IF a.state IN ('open','verifying','rejected') AND p.attempt_id IS NULL THEN RETURN NULL; END IF;
    IF p.attempt_id IS NULL OR a.account IS DISTINCT FROM p.account OR a.version IS DISTINCT FROM p.version
        OR a.key <> p.key OR a.policy_revision <> p.policy_revision
        OR NOT (p.verified >= a.opened AND p.verified < a.deadline)
        OR NOT ((p.category='ordinary' AND ((a.flow='password' AND p.method='password') OR
                (a.flow IN ('named','discoverable') AND p.method='passkey')))
             OR (p.category='privileged' AND a.flow='privileged' AND p.method='passkey' AND p.uv)) THEN
        RAISE EXCEPTION 'invalid primary lineage' USING ERRCODE = '23514';
    END IF;
    SELECT * INTO h FROM session_auth.preauth WHERE attempt_id = id;
    SELECT * INTO c FROM session_auth.completion WHERE attempt_id = id;
    SELECT * INTO s FROM session_auth.browser_session WHERE attempt_id = id;
    IF p.requires_mfa THEN
        IF h.attempt_id IS NULL OR h.issued < p.verified OR h.issued >= a.deadline
           OR h.expires > least(h.issued + interval '5 min',p.verified + interval '24 hours') THEN
            RAISE EXCEPTION 'invalid pending lineage' USING ERRCODE = '23514';
        END IF;
        IF a.state = 'pending' AND h.state <> 'spent' AND c.attempt_id IS NULL AND s.sid IS NULL THEN RETURN NULL; END IF;
        IF a.state <> 'mfa_done' OR h.state <> 'spent' OR c.mechanism IS DISTINCT FROM 'totp'
            OR c.claim IS DISTINCT FROM h.spent_claim
            OR c.completed <> h.ended OR c.completed >= h.expires OR c.factor_at < p.verified
            OR NOT EXISTS (SELECT FROM session_auth.accepted_step f
                WHERE f.account = p.account AND f.generation = c.factor_generation AND f.step = c.step
                  AND f.purpose = 'login' AND f.source_id = id AND f.accepted = c.factor_at AND c.completed < f.valid_through
                  AND (TG_TABLE_NAME <> 'completion' OR TG_OP <> 'INSERT' OR f.xmin = pg_current_xact_id()::xid))
            THEN RAISE EXCEPTION 'invalid MFA completion' USING ERRCODE = '23514'; END IF;
    ELSIF a.state <> 'direct' OR h.attempt_id IS NOT NULL OR c.mechanism IS DISTINCT FROM 'none'
        OR c.completed >= a.deadline THEN RAISE EXCEPTION 'invalid direct completion' USING ERRCODE = '23514';
    END IF;
    IF s.sid IS NULL OR c.completed < p.verified OR s.issued < c.completed
       OR s.absolute_until <> p.verified + interval '24 hours' THEN
        RAISE EXCEPTION 'invalid normal lineage' USING ERRCODE = '23514';
    END IF;
    IF p.category='privileged' AND TG_OP<>'DELETE' THEN
        IF NOT privileged_auth.check_login_evidence_v1(p.attempt_id,p.account,p.verified,p.credential_ref) THEN
            RAISE EXCEPTION 'privileged authority changed during completion' USING ERRCODE='23514';
        END IF;
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
RESET ROLE;


-- +goose StatementBegin
CREATE FUNCTION privileged_auth.begin_replacement_v1(operation_id uuid, subject uuid, surviving_device uuid, jkt bytea, challenge bytea)
RETURNS TABLE(opened timestamptz, deadline timestamptz, credential bytea, replacement_slot smallint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    origin privileged_auth.enrollment;
    pair_row privileged_auth.pair;
    deciding_time timestamptz;
    u_version bigint;
    p_revision bigint;
    slot smallint;
BEGIN
    IF NOT privileged_auth.disposable_enrollment_installation() THEN RETURN; END IF;
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time := clock_timestamp();
    SELECT p.* INTO pair_row FROM privileged_auth.pair p WHERE p.account=subject AND p.ended_at IS NULL;
    IF NOT FOUND OR NOT privileged_auth.replacement_survivor_live(subject,pair_row.generation,surviving_device,deciding_time) THEN
        RETURN;
    END IF;
    SELECT e.* INTO origin FROM privileged_auth.enrollment e
    JOIN public.user_roles r ON r.user_id=subject AND r.role_id=e.role_id
    JOIN privileged_auth.enrollment_designation d ON d.account=e.account AND d.role_id=e.role_id
    JOIN public.contact_verification_evidence c ON c.user_id=subject AND c.channel=e.contact_channel
        AND sha256(c.evidence_encrypted)=e.contact_digest
    WHERE e.account=subject AND e.consumed IS NOT NULL AND e.replaces_generation IS NULL
    ORDER BY e.consumed DESC LIMIT 1;
    IF NOT FOUND THEN RETURN; END IF;
    SELECT u.auth_version INTO u_version FROM public.users u
    WHERE u.id=subject AND u.privileged_governed AND u.status='active' AND u.deleted_at IS NULL;
    IF NOT FOUND THEN RETURN; END IF;
    SELECT revision INTO STRICT p_revision FROM session_auth.policy WHERE singleton=1;
    slot := CASE WHEN surviving_device=pair_row.primary_device THEN 2 ELSE 1 END;
    INSERT INTO privileged_auth.enrollment(operation,account,role_id,version,policy_revision,contact_channel,contact_digest,
        operator_login,operator,audit_subject,workload,authorization_hash,opened,deadline,browser_key,redeemed,
        replaces_generation,replacement_slot,retained_device)
    VALUES(operation_id,subject,origin.role_id,u_version,p_revision,origin.contact_channel,origin.contact_digest,
        origin.operator_login,origin.operator,origin.audit_subject,origin.workload,challenge,deciding_time,
        deciding_time+interval '5 minutes',jkt,deciding_time,pair_row.generation,slot,surviving_device);
    INSERT INTO privileged_auth.enrollment_attempt(challenge_hash,operation,slot,purpose,opened,deadline)
    VALUES(challenge,operation_id,slot,'survivor',deciding_time,deciding_time+interval '5 minutes');
    RETURN QUERY SELECT deciding_time,deciding_time+interval '5 minutes', c.credential, slot
    FROM privileged_auth.credential c WHERE c.device=surviving_device;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.begin_replacement_v1(uuid,uuid,uuid,bytea,bytea) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.approve_replacement_v1(operation_id uuid, subject uuid, new_device uuid,
    asset_id uuid, custody_id uuid, dependency_ids uuid[]) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    e privileged_auth.enrollment;
    d privileged_auth.enrollment_device;
    witness uuid;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time := clock_timestamp();
    SELECT * INTO e FROM privileged_auth.live_enrollment(operation_id,subject,deciding_time);
    IF e.retained_verified IS NULL OR e.approved IS NOT NULL
       OR deciding_time>=e.retained_verified+interval '5 minutes' THEN RETURN false; END IF;
    SELECT v.actor INTO witness FROM privileged_auth.enrollment_verifier v
    WHERE v.login=session_user AND current_setting('role') IN ('none',v.login::text) FOR SHARE;
    IF NOT FOUND OR witness IN (e.account,e.operator) OR session_user=e.operator_login THEN RETURN false; END IF;
    SELECT x.* INTO d FROM privileged_auth.enrollment_device x
    WHERE x.operation=e.operation AND x.slot=e.replacement_slot AND x.device=new_device;
    IF d.possessed IS NULL OR NOT privileged_auth.live_staged_device(d,deciding_time)
       OR asset_id IS NULL OR custody_id IS NULL OR dependency_ids IS NULL
       OR EXISTS (SELECT FROM privileged_auth.hardware h WHERE h.asset=asset_id
           OR h.credential_digest=d.credential_digest OR h.key_digest=d.key_digest)
       OR EXISTS (SELECT FROM privileged_auth.hardware h WHERE h.id=e.retained_device
           AND (h.custody=custody_id OR h.dependencies && dependency_ids)) THEN RETURN false; END IF;
    UPDATE privileged_auth.enrollment_device x SET asset=asset_id,custody=custody_id,dependencies=dependency_ids WHERE x.device=d.device;
    UPDATE privileged_auth.enrollment x SET verifier=witness,approved=deciding_time WHERE x.operation=e.operation;
    RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.approve_replacement_v1(uuid,uuid,uuid,uuid,uuid,uuid[]) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.commit_replacement_v1(operation_id uuid, subject uuid, jkt bytea)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    e privileged_auth.enrollment;
    d privileged_auth.enrollment_device;
    current_pair privileged_auth.pair;
    removed uuid;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time := clock_timestamp();
    SELECT * INTO e FROM privileged_auth.live_enrollment(operation_id,subject,deciding_time);
    IF e.approved IS NULL OR e.retained_verified IS NULL OR jkt IS DISTINCT FROM e.browser_key
       OR deciding_time>=e.retained_verified+interval '5 minutes' THEN RETURN false; END IF;
    SELECT x.* INTO d FROM privileged_auth.enrollment_device x WHERE x.operation=e.operation AND x.slot=e.replacement_slot;
    IF NOT FOUND OR NOT privileged_auth.live_staged_device(d,deciding_time) THEN RETURN false; END IF;
    UPDATE privileged_auth.pair p SET ended_at=deciding_time
    WHERE p.account=subject AND p.generation=e.replaces_generation AND p.ended_at IS NULL RETURNING p.* INTO current_pair;
    IF NOT FOUND THEN RETURN false; END IF;
    removed := CASE WHEN e.replacement_slot=1 THEN current_pair.primary_device ELSE current_pair.backup_device END;
    UPDATE privileged_auth.hardware h SET revoked_at=deciding_time WHERE h.account=subject AND h.id=removed AND h.revoked_at IS NULL;
    INSERT INTO privileged_auth.hardware(id,account,credential_digest,key_digest,asset,custody,dependencies,
        profile,attestation_leaf,metadata_number,metadata_digest,witnessed_at,chain_until)
    VALUES(d.device,subject,d.credential_digest,d.key_digest,d.asset,d.custody,d.dependencies,
        d.profile,d.leaf,d.metadata_number,d.metadata_digest,e.approved,d.chain_until);
    INSERT INTO privileged_auth.credential(device,credential,cose_key,counter)
    VALUES(d.device,d.credential,d.cose_key,d.counter);
    INSERT INTO privileged_auth.pair(account,generation,primary_device,backup_device,witness,operator,activated_at)
    VALUES(subject,current_pair.generation+1,
        CASE WHEN e.replacement_slot=1 THEN d.device ELSE e.retained_device END,
        CASE WHEN e.replacement_slot=2 THEN d.device ELSE e.retained_device END,
        e.verifier,e.operator,deciding_time);

    UPDATE public.users u SET auth_version=u.auth_version+1,updated_at=deciding_time WHERE u.id=subject;
    INSERT INTO public.event_outbox(id,subject,payload,created_at,next_attempt_at,admin_action)
    VALUES(e.operation,e.audit_subject,
        json_build_object(
            'event_id',e.operation,'schema_version',2,'occurred_at',deciding_time,
            'event_type','admin.privileged.hardware.replaced','action_status','success',
            'actor_id',subject,'actor_spiffe_id','system://identity/identity-api','subject_id',subject,
            'client_ip','','user_agent','',
            'payload',json_build_object('action_id',e.operation,'new_auth_version',e.version+1)::text
        )::text,deciding_time,deciding_time,true);
    UPDATE privileged_auth.enrollment x SET consumed=deciding_time,grant_event=e.operation WHERE x.operation=e.operation;
    IF clock_timestamp()>=least(e.deadline,e.retained_verified+interval '5 minutes',d.chain_until)
       OR NOT privileged_auth.live_staged_device(d,clock_timestamp())
       OR NOT privileged_auth.replacement_survivor_live(subject,current_pair.generation+1,e.retained_device,clock_timestamp()) THEN
        RAISE EXCEPTION 'replacement authorization expired' USING ERRCODE='42501';
    END IF;
    RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.commit_replacement_v1(uuid,uuid,bytea) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.confirm_replacement_v1(operation_id uuid, subject uuid, jkt bytea) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM privileged_auth.enrollment e
        WHERE e.operation=operation_id AND e.account=subject AND e.browser_key=jkt
          AND e.replaces_generation IS NOT NULL AND e.grant_event=operation_id AND e.consumed IS NOT NULL
    )
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.confirm_replacement_v1(uuid,uuid,bytea) FROM PUBLIC;


SET ROLE identity_session_owner;
CREATE TABLE privileged_auth.reauthentication (
    attempt uuid PRIMARY KEY CHECK (attempt<>'00000000-0000-0000-0000-000000000000'),
    sid uuid NOT NULL REFERENCES session_auth.browser_session(sid) ON DELETE CASCADE,
    source uuid NOT NULL REFERENCES privileged_auth.login_source(attempt) ON DELETE CASCADE,
    challenge bytea NOT NULL UNIQUE CHECK (octet_length(challenge)=32),
    opened timestamptz NOT NULL CHECK (isfinite(opened)),
    deadline timestamptz NOT NULL CHECK (isfinite(deadline) AND deadline>opened AND deadline<=opened+interval '5 minutes'),
    reserved uuid UNIQUE,
    verified timestamptz CHECK (verified IS NULL OR (isfinite(verified) AND verified>=opened AND verified<deadline AND reserved IS NOT NULL))
);
CREATE INDEX privileged_reauthentication_parent ON privileged_auth.reauthentication(sid,verified);
CREATE INDEX privileged_reauthentication_source ON privileged_auth.reauthentication(source);
REVOKE ALL ON privileged_auth.reauthentication FROM PUBLIC;
RESET ROLE;

-- Reauthentication can use a still-live parent after hardware freshness
-- lapses. It cannot restore a different generation, account revision, expired
-- session, withdrawn trust, or missing independent factor.
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.reauthentication_parent(subject uuid, session_id uuid, digest bytea, jkt bytea,
    deciding_time timestamptz) RETURNS privileged_auth.login_source
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT l FROM session_auth.browser_session s
    JOIN session_auth.primary_evidence p USING (attempt_id,account)
    JOIN session_auth.completion c USING (attempt_id,account)
    JOIN session_auth.policy pol ON pol.singleton=1 AND pol.revision=p.policy_revision
    JOIN public.users u ON u.id=s.account AND u.auth_version=p.version
    JOIN privileged_auth.login_source l ON l.attempt=p.attempt_id AND l.account=p.account
        AND l.verified=p.verified AND l.credential_digest=p.credential_ref
    WHERE s.account=subject AND s.sid=session_id AND s.cookie_hash=digest AND p.key=jkt AND p.category='privileged' AND p.uv
      AND u.privileged_governed AND u.status='active' AND u.deleted_at IS NULL AND u.is_mfa_enabled=p.requires_mfa
      AND s.revoked IS NULL AND deciding_time<least(s.idle_until,s.absolute_until)
      AND ((NOT p.requires_mfa AND c.mechanism='none') OR (p.requires_mfa AND c.mechanism='totp' AND EXISTS (
        SELECT FROM session_auth.factor_generation f WHERE f.account=u.id AND f.enabled AND f.generation=c.factor_generation)))
      AND privileged_auth.live_login_pair(l,deciding_time)
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.reauthentication_parent(uuid,uuid,bytea,bytea,timestamptz) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.begin_reauthentication_v1(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, challenge_digest bytea)
RETURNS TABLE(opened timestamptz, deadline timestamptz, credential bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    parent privileged_auth.login_source;
    deciding_time timestamptz;
    expires timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time:=clock_timestamp();
    SELECT * INTO parent FROM privileged_auth.reauthentication_parent(subject,session_id,digest,jkt,deciding_time);
    IF parent.attempt IS NULL THEN RETURN; END IF;
    SELECT least(s.idle_until,s.absolute_until,deciding_time+interval '5 minutes')
    INTO expires FROM session_auth.browser_session s WHERE s.sid=session_id;
    INSERT INTO privileged_auth.reauthentication(attempt,sid,source,challenge,opened,deadline)
    VALUES(attempt_id,session_id,parent.attempt,challenge_digest,deciding_time,expires);
    RETURN QUERY SELECT deciding_time,expires,c.credential
    FROM privileged_auth.credential c WHERE c.device=parent.device;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.begin_reauthentication_v1(uuid,uuid,uuid,bytea,bytea,bytea) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.reserve_reauthentication_v1(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, challenge_digest bytea, reservation uuid)
RETURNS TABLE(opened timestamptz, deadline timestamptz, credential bytea, cose_key bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    parent privileged_auth.login_source;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time:=clock_timestamp();
    SELECT * INTO parent FROM privileged_auth.reauthentication_parent(subject,session_id,digest,jkt,deciding_time);
    IF parent.attempt IS NULL OR reservation IS NULL THEN RETURN; END IF;
    RETURN QUERY
    WITH claimed AS (
        UPDATE privileged_auth.reauthentication x SET reserved=reservation
        WHERE x.attempt=attempt_id AND x.sid=session_id AND x.source=parent.attempt
          AND x.challenge=challenge_digest AND x.reserved IS NULL AND deciding_time<x.deadline
        RETURNING x.opened,x.deadline
    )
    SELECT x.opened,x.deadline,c.credential,c.cose_key FROM claimed x
    CROSS JOIN privileged_auth.credential c WHERE c.device=parent.device;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.reserve_reauthentication_v1(uuid,uuid,uuid,bytea,bytea,bytea,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.complete_reauthentication_v1(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, reservation uuid, verified_at timestamptz, credential_digest bytea,
    key_identity bytea, sign_count bigint) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    parent privileged_auth.login_source;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time:=clock_timestamp();
    SELECT * INTO parent FROM privileged_auth.reauthentication_parent(subject,session_id,digest,jkt,deciding_time);
    IF parent.attempt IS NULL OR credential_digest IS DISTINCT FROM parent.credential_digest
       OR key_identity IS DISTINCT FROM parent.key_digest OR NOT EXISTS (
        SELECT FROM privileged_auth.reauthentication x WHERE x.attempt=attempt_id AND x.sid=session_id
          AND x.source=parent.attempt AND x.reserved=reservation AND x.verified IS NULL
          AND verified_at>=x.opened AND verified_at<=deciding_time AND deciding_time<x.deadline
       ) THEN RETURN false; END IF;
    UPDATE privileged_auth.credential c SET counter=sign_count
    WHERE c.device=parent.device AND (sign_count>c.counter OR (sign_count=0 AND c.counter=0));
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE privileged_auth.reauthentication x SET verified=verified_at WHERE x.attempt=attempt_id;
    RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.complete_reauthentication_v1(uuid,uuid,uuid,bytea,bytea,uuid,timestamptz,bytea,bytea,bigint) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.fresh_parent_v1(subject uuid, session_id uuid, digest bytea, jkt bytea)
RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM (SELECT clock_timestamp() AS at_time OFFSET 0) at
        CROSS JOIN LATERAL privileged_auth.reauthentication_parent(subject,session_id,digest,jkt,at.at_time) parent
        WHERE parent.attempt IS NOT NULL AND (at.at_time<parent.verified+interval '5 minutes'
          OR EXISTS (
            SELECT FROM privileged_auth.reauthentication r WHERE r.sid=session_id AND r.source=parent.attempt
              AND r.verified<=at.at_time AND r.verified+interval '5 minutes'>at.at_time
        ))
    )
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.fresh_parent_v1(uuid,uuid,bytea,bytea) FROM PUBLIC;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN RAISE EXCEPTION 'migration 22 is forward-only'; END $$;
-- +goose StatementEnd
