-- Apply only to an explicitly provisioned disposable containment login.
-- Install its exact operator_role_notice_binding separately. This grant
-- confers no role changes, session issuance, hardware admission or read access.
BEGIN;
GRANT USAGE ON SCHEMA privileged_auth TO :"containment_role";
GRANT EXECUTE ON FUNCTION privileged_auth.contain_hardware_v1(uuid,uuid,uuid),
    privileged_auth.confirm_containment_v1(uuid,uuid,uuid) TO :"containment_role";
COMMIT;
