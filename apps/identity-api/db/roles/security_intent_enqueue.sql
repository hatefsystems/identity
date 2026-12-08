-- Run only as the deployment schema owner after migration 17. No role or secret
-- is created here. Supply an existing restricted api_role and exact audit_subject.
BEGIN;
GRANT USAGE ON SCHEMA public TO :"api_role";
GRANT EXECUTE ON FUNCTION public.enqueue_security_change(uuid,text,text,timestamptz) TO :"api_role";
GRANT EXECUTE ON FUNCTION public.security_enqueue_ready(text) TO :"api_role";
INSERT INTO public.security_intent_access(role_name,subject,capability)
VALUES(:'api_role',:'audit_subject','enqueue') ON CONFLICT DO NOTHING;
COMMIT;
