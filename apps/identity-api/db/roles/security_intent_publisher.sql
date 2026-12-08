-- Existing separate LOGIN, NOINHERIT, no memberships/table/sequence privileges.
-- Supply publisher_role and the exact configured audit_subject as deployment owner.
BEGIN;
GRANT USAGE ON SCHEMA public TO :"publisher_role";
GRANT EXECUTE ON FUNCTION public.claim_security_changes(text,integer),public.update_security_delivery(uuid,text,boolean,timestamptz,text),public.inspect_security_change(uuid,text,bytea),public.security_change_backlog(text) TO :"publisher_role";
INSERT INTO public.security_intent_access(role_name,subject,capability)
VALUES(:'publisher_role',:'audit_subject','publish') ON CONFLICT DO NOTHING;
COMMIT;
