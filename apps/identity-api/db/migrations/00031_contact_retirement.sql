-- +goose Up
-- Only the users row has both destinations. Trigger depth cannot distinguish
-- replacement from T14 invalidating evidence after an index-only change.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.retire_contact_association() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_RELID = 'public.users'::regclass THEN
        -- Keep the evidence-before-history lock order of a direct revocation.
        UPDATE public.contact_associations a SET ended_at=clock_timestamp(),
            end_reason=CASE WHEN e.channel='email' AND NEW.email IS NULL THEN 'removed'
                            WHEN e.channel='phone' AND NEW.phone_encrypted IS NULL THEN 'removed'
                            ELSE 'replaced' END
        FROM (SELECT channel FROM public.contact_verification_evidence
              WHERE user_id=OLD.id AND
                    ((channel='email' AND OLD.email IS DISTINCT FROM NEW.email) OR
                     (channel='phone' AND OLD.phone_encrypted IS DISTINCT FROM NEW.phone_encrypted))
              ORDER BY channel FOR UPDATE) e
        WHERE a.user_id=OLD.id AND a.channel=e.channel AND a.ended_at IS NULL;
    ELSIF TG_OP='DELETE' OR NEW IS DISTINCT FROM OLD THEN
        -- Remaining evidence losses are revocations. Leave account erasure to CASCADE.
        UPDATE public.contact_associations SET ended_at=clock_timestamp(), end_reason='revoked'
        WHERE user_id=OLD.user_id AND channel=OLD.channel AND ended_at IS NULL
          AND EXISTS (SELECT FROM public.users WHERE id=OLD.user_id);
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.retire_contact_association() FROM PUBLIC;

-- PostgreSQL runs like-kind triggers alphabetically. Classify actual destination
-- changes before users_invalidate_contact_verification_evidence deletes the proof.
CREATE TRIGGER users_contact_association_retirement
    AFTER UPDATE OF email, phone_encrypted ON public.users
    FOR EACH ROW EXECUTE FUNCTION public.retire_contact_association();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'contact retirement classification is forward-only';
END $$;
-- +goose StatementEnd
