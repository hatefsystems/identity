-- Apply with psql as the deployment migrator after migration 29. Supply
-- api_role and cleanup_role as distinct, existing, restricted LOGIN roles.
BEGIN;
GRANT USAGE ON SCHEMA session_auth TO :"api_role", :"cleanup_role";
-- Redis-mode human sessions and tokens can only deny repair-era authority.
GRANT SELECT (account, reset_attempt) ON session_auth.repair_barrier TO :"api_role";
GRANT SELECT, INSERT (domain, digest, binding, verifier, lock_tag, lockout_ms, deadline, max_attempts),
    UPDATE (state, attempts, claim) ON session_auth.contact_code TO :"api_role";
GRANT SELECT, INSERT (charge_id, budget, scope_hash, charged, expires)
    ON session_auth.admission_charge TO :"api_role";
GRANT EXECUTE ON FUNCTION session_auth.purge_contact_admission(integer) TO :"cleanup_role";
COMMIT;
