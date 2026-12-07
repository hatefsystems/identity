-- Existing audit signer login; adds only temporary intent-observation capability.
-- Supply signer_role and exact audit_subject. No table UPDATE/DELETE is granted.
BEGIN;
GRANT EXECUTE ON FUNCTION public.record_security_inclusion(uuid,bigint,bytea),public.security_wire_conflict(uuid,bytea) TO :"signer_role";
INSERT INTO public.security_intent_access(role_name,subject,capability)
VALUES(:'signer_role',:'audit_subject','sign') ON CONFLICT DO NOTHING;
COMMIT;
