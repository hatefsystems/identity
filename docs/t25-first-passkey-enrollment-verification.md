# T25 first-passkey enrollment verification

## Scope and implementation gaps

[Task record](../.github/tasks/registration-single-contract-tasks.md#t25) ·
[Development authorization](pre-launch-development-authorization.md) ·
[Authority decision](adr/0001-authentication-recovery-and-security-state-authority.md)

Development started from [main f33f5e7](https://github.com/hatefsystems/identity/actions/runs/52688626011).
The [T24](t24-password-management-verification.md) writer pattern,
[T22A](t22a-deciding-transaction-verification.md) action transactions,
[T23](t23-resulting-state-verification.md) management policy,
[T23A](t23a-repair-barrier-verification.md) durable barrier and
[T41A](t41a-notification-foundation.md) notice contract are available for
isolated use. Their independent acceptance and activation conditions still apply.

| Existing capability                                       | Gap and change                                                                                                  | Verification                                                    |
| --------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| T22 password and contact proof, T22A pending SQL ceremony | Distinguish existing verifier from login route, narrow zero-key grants, recheck source and attestation bindings | Registration unit vectors and T25 HTTP cases                    |
| Deferred random handle and policy-guarded writes          | Verify real zero-key TOTP, preservation and one winner across replicas                                          | Enrollment and slot integration                                 |
| Audit-only SQL key addition                               | Use the shared transactional origin and notice writer                                                           | Suppression, synthetic route, rollback and lost acknowledgement |
| PortalClient private phases                               | Expose a minimal security dialog, require separate native and save actions and strict invalidation              | Client specs and bilingual virtual authenticator journeys       |
| Existing key-list API                                     | SQL action router lacked the authorized read for reconciliation                                                 | Revoked read denial and fresh-session list                      |

## Authorization

| Account and current state                                                                                      | Permitted start                                                                                                                                                                               |
| -------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Ordinary, active, nondeleted, supported password, zero stored keys, no enabled MFA or configured TOTP material | Exact existing password bytes plus a code for one current server-evidenced email or phone. Only the fixed first_passkey_enrollment proof may start this path, independently of LOGIN_ENABLED. |
| Ordinary password with required independent TOTP and zero keys                                                 | Fresh eligible TOTP Step-up. The new credential cannot prove a previous factor. Subsequent primary login still requires MFA.                                                                  |
| Existing key rows                                                                                              | Existing eligible additional-key Step-up only. UV requires an existing eligible key. Any stored row rules out fallback.                                                                       |
| Privileged, suspended, deleted, restricted, preauth, recovery or barrier set                                   | No ordinary enrollment. CP03 hardware and independent backup requirements remain separate. T29B restricted repair is outside this flow.                                                       |

Require a live ordinary session with exact account, SID, browser JKT, original
admission, version, policy, contact evidence, immutable username and resulting
factor state. Contact alone, ARC, backup codes, unrelated purposes, stale or
spent tokens and generic password authority grant nothing.

## Wire and storage contract

The four [POST contracts](api-design.md#first-passkey-on-a-password-account-t25)
use exact Origin, strict cookie, DPoP, X-Portal-Session, bounded UTF-8 JSON,
no-store and existing admission budgets. Under /api/v1/auth, the fixed
action-proofs/first-passkey/challenge accepts password and channel (202).
Its verify operation accepts the original challenge and code (200) and keeps
the original deadline. webauthn/register/generate-options accepts an optional
name and exactly one appropriate X-Action-Proof or X-Step-Up-Auth (200).
Reject malformed, duplicate, mixed or empty headers before consumption.
webauthn/register/verify takes the native creation response and neither start
header. Only a strictly decoded 201 with actual user_verified true and
X-Identity-Auth-Invalidated true confirms success.

1. BeginSQLRegistration uses the T22A primary transaction and existing budgets.
   Take management username and identifier guards, session policy, account
   advisory lock, user, repair barrier, normal SID and contact evidence before
   the action-specific locks. Validate the proposed T23 state. Serialize on the
   account and refuse another live first slot at this version (409).
   Spend one proof or grant with its immutable reference and open the exact
   ordinary_registration attempt atomically. Publish options only after commit.
2. Use the immutable username for both native names. Freeze the normalized
   cosmetic label, existing eight-byte opaque handle or random candidate,
   challenge, parent, RP, browser key and required UV. The exclusive first
   deadline is the earliest applicable session, authority, provider and
   ceremony bound rounded down to milliseconds. Options never assign a handle.
3. FinishSQLRegistration locks and reserves the matching open row once with a
   unique owner. The committed verifying state consumes the attempt for replay
   purposes even on refusal. It cannot return to open. Existing retention applies.
   Outside long locks, verify with go-webauthn and check creation type, exact
   permitted origin, RP hash, challenge, actual UP and UV, backup flags, canonical
   credential ID matching attestation and usable public key. Discoverability
   policy stays intact. No hardware or backup assurance follows from metadata.
4. Repeat the lock preamble. Match reservation owner, immutable binding, original
   spent source and unexpired session. Check live category, contacts, role, zero
   stored rows for a first key, barrier and full resulting state. Only this owner
   may commit the handle, globally unique credential, one auth-version cutoff
   and mandatory intents. Check the primary clock after writes and lock waits.
   Preserve password, MFA, username, contacts and lifecycle revision. No new
   session or restamped evidence is issued.
5. The shared writer links one passkey/added security origin to one passkey_added
   notice under the immutable recipient and event policy. A verified admitted
   route queues encrypted work. Policy suppression records an explicit outcome.
   A mandatory failure rolls back the change. The separate Class B recorder and
   compatible readers remain. No migration, privilege expansion or real delivery.

Redis cannot authorize this SQL operation. Historical non-SQL activation uses
a separate Redis exclusion slot after SQL proof spend and can spend competing
proofs before slot arbitration. Never cross stores to continue a ceremony.

## Browser and uncertainty

The [typed phases](client-integration.md#first-passkey-on-a-password-account-t25)
separate delivery, proof, preparation, native creation and submission. A code
may have been sent despite transport failure. Unknown proof or start does not
authorize reuse. Native creation alone cannot save an account key. Unknown
finish, including a lost COMMIT acknowledgement or HTTP response, may have
saved one. Discard private state, never resubmit, and use authorized GET
/api/v1/auth/webauthn/keys after fresh login when required. Only an identified
pre-handler DPoP nonce rejection permits the existing single fresh-proof retry.

The dialog resets inputs and cancels pending work on dismissal. The client
binds transient state to the account, session, key and wall and monotonic
limits. Neither preferences nor late responses extend authority. A false
platform probe does not filter USB or hybrid alternatives. The application
never asks for a device PIN or biometrics. The broader management UI remains T38C.

## Evidence and limits

| Criterion        | Executable evidence and invariant                                                                                                                                                                                                                                                                                                                |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| T25-F01, T25-I01 | TestT25FirstEnrollmentIntegration uses restricted production composition, email, SMS, required TOTP, deferred or preserved handle, subsequent password and passkey login, synthetic queued and suppressed notices. SEC01 and SEC02.                                                                                                              |
| T25-S01, T25-U01 | TestRegistrationGrantCategory, TestRegistrationAttestationBindings, existing name, handle, deadline, purpose, header and client vectors. TestT25FirstDecisionIntegration covers invalid RP, origin, UP-only, duplicate ownership and stale state. SEC02, SEC04 and SEC07.                                                                        |
| T25-X01          | TestT25FirstSlotIntegration races starts and finishes, checks wrong account, SID, JKT and challenge, and observes expiry under a notice lock. Decision tests cover reservation, revocation, version, repair, witnessed role/contact locks, writer failure and both commit outcomes. T22A retains additional-key and start-fault coverage. SEC10. |
| T25-B01          | SQL browser maintenance runs cancel, unsupported, expiry, late, UP-only, lost 201 and success after API restart with Redis down. Both locales, varied sizes and themes, keyboard, focus, masked captures and privacy checks complement shared no-JS coverage. SEC15.                                                                             |
| T25-D01          | API, client, policy, storage, operations, localization, pages and readiness records distinguish SQL authority and ordinary enrollment from repair.                                                                                                                                                                                               |
| T25-C01          | Require the final PR evidence, independent security and correctness review, and outstanding manual observations. No merge or release approval here.                                                                                                                                                                                              |

GATE01 requires matching head, tested merge parents, source and generated
identities, all applicable workflow jobs, complete aggregate inventories and
teardown. Check the separate sql-action-decisions.json inventory and both
sql-session-evidence.json maintenance entries in portal-browser-evidence.
The draft PR carries observed run identities and counts to avoid changing
the revision under test. GATE02 covers the transaction, bindings, budgets,
privacy and denial assertions above. Automated GATE03 evidence is limited to
the tested configurations. Physical authenticators, Windows Hello, native
screen readers, zoom and history restoration, qualified Persian security and
legal review, provider receipt and deployed ingress require independent
observations. No upstream C01, CP04, CP05 or production gate is waived.
