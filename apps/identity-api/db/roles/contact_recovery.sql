-- Existing combined portal contact and saved-code runtime only. Never
-- apply to the SQL login-only, cleanup, or privileged runtime roles.
BEGIN;
GRANT USAGE ON SCHEMA session_auth TO :"api_role";
GRANT SELECT ON public.contact_associations,session_auth.policy TO :"api_role";
GRANT EXECUTE ON FUNCTION public.record_maintenance_contact_v1(uuid,text,timestamptz),
    public.reserve_recovery_fence_v1(bytea,uuid,bytea,boolean),
    public.take_recovery_fence_v1(bytea,uuid,bytea,boolean,boolean) TO :"api_role";
COMMIT;
