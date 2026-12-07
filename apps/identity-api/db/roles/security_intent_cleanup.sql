-- Existing separate LOGIN, NOINHERIT, no memberships/table/sequence privileges.
-- Supply cleanup_role and exact audit_subject. This grants no signed-record DELETE.
BEGIN;
GRANT USAGE ON SCHEMA public TO :"cleanup_role";
GRANT EXECUTE ON FUNCTION public.list_security_copies(text,integer),public.cleanup_security_change(uuid,text,bytea,integer),public.defer_security_cleanup(uuid,text,text),public.inspect_security_change(uuid,text,bytea),public.security_change_backlog(text) TO :"cleanup_role";
INSERT INTO public.security_intent_access(role_name,subject,capability)
VALUES(:'cleanup_role',:'audit_subject','cleanup') ON CONFLICT DO NOTHING;
COMMIT;
