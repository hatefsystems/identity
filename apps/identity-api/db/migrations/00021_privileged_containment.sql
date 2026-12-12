-- +goose Up
-- An admission refers to the exact approved profile. A changed model,
-- firmware, attestation root or approval must get a new profile ID.
SET ROLE identity_session_owner;
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.lock_profile_policy() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(5400001::bigint);
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.lock_profile_policy() FROM PUBLIC;
CREATE TRIGGER privileged_profile_policy_guard BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON privileged_auth.profile
FOR EACH STATEMENT EXECUTE FUNCTION privileged_auth.lock_profile_policy();

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.guard_profile() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF (to_jsonb(NEW)-'revoked_at') IS DISTINCT FROM (to_jsonb(OLD)-'revoked_at')
       OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL THEN
        RAISE EXCEPTION 'privileged profile is immutable apart from revocation' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.guard_profile() FROM PUBLIC;
CREATE TRIGGER privileged_profile_guard BEFORE UPDATE ON privileged_auth.profile
FOR EACH ROW EXECUTE FUNCTION privileged_auth.guard_profile();
RESET ROLE;

-- Store only the retained binding needed to reconcile a committed denial.
-- The operator receives no table privileges and cannot restore a device.
CREATE TABLE privileged_auth.containment_receipt (
    operation uuid PRIMARY KEY CHECK (operation <> '00000000-0000-0000-0000-000000000000'::uuid),
    account uuid NOT NULL,
    device uuid NOT NULL,
    operator_login name NOT NULL,
    operator_id uuid NOT NULL,
    operator_workload text NOT NULL,
    committed_at timestamptz NOT NULL CHECK (isfinite(committed_at)),
    FOREIGN KEY (account,device) REFERENCES privileged_auth.hardware(account,id) ON DELETE CASCADE
);
CREATE INDEX containment_receipt_device ON privileged_auth.containment_receipt(account,device);
REVOKE ALL ON privileged_auth.containment_receipt FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.contain_hardware_v1(operation_id uuid, subject_id uuid, device_id uuid) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    binding public.operator_role_notice_binding;
    version_after bigint;
    changed_at timestamptz;
BEGIN
    IF operation_id IS NULL OR operation_id='00000000-0000-0000-0000-000000000000'::uuid
       OR subject_id IS NULL OR device_id IS NULL OR current_setting('transaction_isolation') <> 'read committed' THEN
        RETURN false;
    END IF;
    -- CP02 policy, account advisory and user row locks precede subordinate rows.
    -- No valid metadata, profile or live pair is required for containment.
    PERFORM pg_advisory_xact_lock_shared(5400001::bigint);
    PERFORM pg_advisory_xact_lock(public.security_notice_account_key(subject_id));
    PERFORM 1 FROM public.users u WHERE u.id=subject_id AND u.privileged_governed FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;

    SELECT b.* INTO binding FROM public.operator_role_notice_binding b
    WHERE b.login=session_user AND current_setting('role') IN ('none',b.login::text) FOR SHARE;
    IF NOT FOUND OR binding.actor_id=subject_id THEN RETURN false; END IF;

    changed_at := clock_timestamp();
    UPDATE privileged_auth.hardware h SET revoked_at=changed_at
    WHERE h.account=subject_id AND h.id=device_id AND h.revoked_at IS NULL AND h.witnessed_at<=changed_at;
    IF NOT FOUND THEN RETURN false; END IF;

    -- The established account trigger advances auth_epoch in the same write.
    UPDATE public.users u SET auth_version=u.auth_version+1, updated_at=changed_at
    WHERE u.id=subject_id RETURNING u.auth_version INTO version_after;

    INSERT INTO privileged_auth.containment_receipt(operation,account,device,operator_login,operator_id,operator_workload,committed_at)
    VALUES(operation_id,subject_id,device_id,binding.login,binding.actor_id,binding.actor_spiffe_id,changed_at);

    -- Use the existing Class C admin outbox. Retain no device identifier,
    -- attestation, custody attributes or caller-supplied text in its payload.
    INSERT INTO public.event_outbox(id,subject,payload,created_at,next_attempt_at,admin_action)
    VALUES(operation_id,binding.audit_subject,
        json_build_object(
            'event_id',operation_id,'schema_version',2,'occurred_at',changed_at,
            'event_type','admin.privileged.hardware.revoked','action_status','success',
            'actor_id',binding.actor_id,'actor_spiffe_id',binding.actor_spiffe_id,
            'subject_id',subject_id,'client_ip','','user_agent','',
            'payload',json_build_object('action_id',operation_id,'new_auth_version',version_after)::text
        )::text,changed_at,changed_at,true);
    RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.contain_hardware_v1(uuid,uuid,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.confirm_containment_v1(operation_id uuid, subject_id uuid, device_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM privileged_auth.containment_receipt r
        JOIN public.operator_role_notice_binding b ON b.login=r.operator_login AND b.actor_id=r.operator_id
            AND b.actor_spiffe_id=r.operator_workload
        WHERE r.operation=operation_id AND r.account=subject_id AND r.device=device_id
            AND b.login=session_user AND current_setting('role') IN ('none',b.login::text)
    )
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.confirm_containment_v1(uuid,uuid,uuid) FROM PUBLIC;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN RAISE EXCEPTION 'migration 21 is forward-only'; END $$;
-- +goose StatementEnd
