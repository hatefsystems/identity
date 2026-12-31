-- +goose Up
-- No historical inference. The generation is a fingerprint of the randomized
-- authenticated T14 envelope, never of the low-entropy destination itself.
CREATE TABLE public.contact_associations (
    association_id uuid PRIMARY KEY DEFAULT gen_random_uuid() CHECK (association_id <> '00000000-0000-0000-0000-000000000000'),
    user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    channel text NOT NULL CHECK (channel IN ('email','phone')),
    verification_sha256 bytea NOT NULL UNIQUE CHECK (octet_length(verification_sha256)=32),
    associated_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(associated_at)),
    verified_at timestamptz NOT NULL CHECK (isfinite(verified_at) AND verified_at <= associated_at),
    method text NOT NULL,
    initial_registration boolean NOT NULL DEFAULT false,
    recovery_eligible_at timestamptz NOT NULL CHECK (isfinite(recovery_eligible_at)),
    auth_version bigint NOT NULL CHECK (auth_version >= 0),
    ended_at timestamptz,
    end_reason text,
    CHECK (method = CASE WHEN channel='phone' THEN 'sms_otp'
                        WHEN initial_registration THEN 'email_link' ELSE 'email_otp' END),
    CHECK (CASE WHEN initial_registration THEN auth_version=0 AND recovery_eligible_at=verified_at
                ELSE recovery_eligible_at=verified_at + interval '24 hours' END),
    CHECK ((ended_at IS NULL AND end_reason IS NULL) OR
           (ended_at IS NOT NULL AND isfinite(ended_at) AND ended_at >= associated_at
            AND end_reason IS NOT NULL AND end_reason IN ('removed','replaced','revoked')))
);
CREATE UNIQUE INDEX contact_associations_current ON public.contact_associations(user_id,channel) WHERE ended_at IS NULL;
CREATE UNIQUE INDEX contact_associations_birth ON public.contact_associations(user_id,channel) WHERE initial_registration;
CREATE INDEX contact_associations_history ON public.contact_associations(user_id,channel,associated_at);
REVOKE ALL ON public.contact_associations FROM PUBLIC;

-- Only the completed birth transaction can stamp exemptions. The receipt can
-- expire without taking the independently retained history with it.
-- +goose StatementBegin
CREATE FUNCTION public.record_registration_contacts_v1(subject_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    inserted integer;
BEGIN
    INSERT INTO public.contact_associations
        (user_id,channel,verification_sha256,verified_at,method,initial_registration,recovery_eligible_at,auth_version)
    SELECT u.id,e.channel,sha256(e.evidence_encrypted),
           CASE e.channel WHEN 'email' THEN r.email_verified_at ELSE r.phone_verified_at END,
           CASE e.channel WHEN 'email' THEN 'email_link' ELSE 'sms_otp' END,true,
           CASE e.channel WHEN 'email' THEN r.email_verified_at ELSE r.phone_verified_at END,u.auth_version
    FROM public.users u JOIN public.registration_attempts r ON r.result_user_id=u.id
    JOIN public.contact_verification_evidence e ON e.user_id=u.id
    WHERE u.id=subject_id AND r.state='completed' AND u.status='active' AND u.deleted_at IS NULL
      AND u.created_at=transaction_timestamp() AND u.auth_version=0 AND u.email IS NOT NULL AND u.phone_encrypted IS NOT NULL
      AND u.xmin=pg_current_xact_id()::xid AND e.xmin=u.xmin AND r.xmin=u.xmin;
    GET DIAGNOSTICS inserted = ROW_COUNT;
    IF inserted <> 2 THEN
        RAISE EXCEPTION 'contact birth evidence unavailable' USING ERRCODE='23514';
    END IF;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.record_registration_contacts_v1(uuid) FROM PUBLIC;

-- The maintenance role has no history DML or registration capability.
-- +goose StatementBegin
CREATE FUNCTION public.record_maintenance_contact_v1(subject_id uuid, target text, verified timestamptz) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO public.contact_associations
        (user_id,channel,verification_sha256,verified_at,method,recovery_eligible_at,auth_version)
    SELECT u.id,e.channel,sha256(e.evidence_encrypted),verified,
           CASE e.channel WHEN 'email' THEN 'email_otp' ELSE 'sms_otp' END,
           verified + interval '24 hours',u.auth_version
    FROM public.users u JOIN public.contact_verification_evidence e ON e.user_id=u.id
    WHERE u.id=subject_id AND e.channel=target AND u.status='active' AND u.deleted_at IS NULL
      AND u.auth_version>0 AND u.xmin=pg_current_xact_id()::xid AND e.xmin=u.xmin
      AND verified > clock_timestamp() - interval '3 minutes'
      AND CASE target WHEN 'email' THEN u.email IS NOT NULL ELSE u.phone_encrypted IS NOT NULL END;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'contact maintenance evidence unavailable' USING ERRCODE='23514';
    END IF;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.record_maintenance_contact_v1(uuid,text,timestamptz) FROM PUBLIC;

-- T14 invalidates on destination edits. Also retire on direct evidence loss
-- or substitution so restoring old bytes cannot resurrect an association.
-- +goose StatementBegin
CREATE FUNCTION public.retire_contact_association() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    present boolean;
BEGIN
    IF TG_OP='UPDATE' AND NEW IS NOT DISTINCT FROM OLD THEN
        RETURN NULL;
    END IF;
    SELECT CASE OLD.channel WHEN 'email' THEN email IS NOT NULL ELSE phone_encrypted IS NOT NULL END
      INTO present FROM public.users WHERE id=OLD.user_id;
    IF FOUND THEN
        UPDATE public.contact_associations SET ended_at=clock_timestamp(),
            end_reason=CASE WHEN NOT present THEN 'removed'
                            WHEN TG_OP='DELETE' AND pg_trigger_depth()>1 THEN 'replaced'
                            ELSE 'revoked' END
        WHERE user_id=OLD.user_id AND channel=OLD.channel AND ended_at IS NULL;
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.retire_contact_association() FROM PUBLIC;
CREATE TRIGGER contact_association_retirement AFTER UPDATE OR DELETE ON public.contact_verification_evidence
    FOR EACH ROW EXECUTE FUNCTION public.retire_contact_association();

-- The existing saved-code ceremony retains its opaque Redis transaction and
-- restricted session. Neither can authorize without its SQL counterpart.
CREATE TABLE public.contact_recovery_fences (
    digest bytea PRIMARY KEY CHECK (octet_length(digest)=32),
    association_id uuid NOT NULL REFERENCES public.contact_associations(association_id) ON DELETE CASCADE,
    purpose text NOT NULL CHECK (purpose IN ('saved_code','restricted_enrollment')),
    binding bytea NOT NULL CHECK (octet_length(binding)=32),
    deadline timestamptz NOT NULL CHECK (isfinite(deadline))
);
CREATE INDEX contact_recovery_expiry ON public.contact_recovery_fences(deadline,digest);
CREATE INDEX contact_recovery_subject ON public.contact_recovery_fences(association_id);
REVOKE ALL ON public.contact_recovery_fences FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.reserve_recovery_fence_v1(handle bytea, subject_id uuid, basis bytea, enrollment boolean)
RETURNS timestamptz LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    expires timestamptz := clock_timestamp() + interval '10 minutes';
BEGIN
    DELETE FROM public.contact_recovery_fences WHERE digest IN
        (SELECT digest FROM public.contact_recovery_fences WHERE deadline<=clock_timestamp()
         ORDER BY deadline,digest LIMIT 32 FOR UPDATE SKIP LOCKED);
    INSERT INTO public.contact_recovery_fences(digest,association_id,purpose,binding,deadline)
    SELECT handle,a.association_id,CASE WHEN enrollment THEN 'restricted_enrollment' ELSE 'saved_code' END,basis,expires
    FROM public.contact_associations a WHERE a.user_id=subject_id AND a.channel='email' AND a.ended_at IS NULL;
    IF NOT FOUND THEN RETURN NULL; END IF;
    RETURN expires;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.reserve_recovery_fence_v1(bytea,uuid,bytea,boolean) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.take_recovery_fence_v1(handle bytea, subject_id uuid, basis bytea, enrollment boolean, consume boolean)
RETURNS timestamptz LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    expires timestamptz;
BEGIN
    SELECT f.deadline INTO expires FROM public.contact_recovery_fences f
    JOIN public.contact_associations a USING(association_id)
    WHERE f.digest=handle AND a.user_id=subject_id AND a.ended_at IS NULL AND f.binding=basis
      AND f.purpose=CASE WHEN enrollment THEN 'restricted_enrollment' ELSE 'saved_code' END
    FOR UPDATE OF f;
    IF expires IS NULL OR expires<=clock_timestamp() THEN RETURN NULL; END IF;
    IF consume THEN DELETE FROM public.contact_recovery_fences WHERE digest=handle; END IF;
    RETURN expires;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.take_recovery_fence_v1(bytea,uuid,bytea,boolean,boolean) FROM PUBLIC;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'contact association history is forward-only';
END $$;
-- +goose StatementEnd
