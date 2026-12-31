# T27A contact recovery provenance and cooldown

## CP04 development design review

Reviewed against [the ADR](adr/0001-authentication-recovery-and-security-state-authority.md),
[SEC01 and SEC08–10, SEC12](authentication-and-recovery-policy.md),
[T22A](t22a-deciding-transaction-verification.md), [T23](t23-resulting-state-verification.md),
[T23A CP04](t23a-repair-barrier-verification.md) and [T27](t27-contact-management-verification.md)
before enabling the development writers. PR #35 merged at
`b17ccd678a45edd1b0c820dedbaee288a2b4ee99`, tree identical to the accepted
`a8764f1b6886955ebfefc18b364d54e67e2abe55`. The December 19 Phase 1 review
describes an earlier baseline. The [standing decision](pre-launch-development-authorization.md)
permits isolated implementation. Independent CP04 acceptance remains open.

### Transition matrix

| Input and decision | Current association and eligibility | Committed facts |
| --- | --- | --- |
| Successful original registration | Per channel bind the exact protected evidence and original verified instant to the new account and completed receipt in the same transaction. Exempt immediately at birth. | Existing added and verified. Receipt replay changes nothing. |
| Add to empty slot or first verification of a populated slot with no evidence | New identity and generation. Fresh ownership claim time plus 24 elapsed hours. | Added if applicable, verified, cooldown_started. |
| Replace a value | Terminate old identity and start a full new cooldown. Preserve the opposite slot. Never destroy the sole eligible destination. | Replaced, verified, cooldown_started. |
| Reverify identical evidenced value | Keep identity, sealed evidence, provenance, restriction and original time even when history is unknown. | Consume proof and advance security version only. |
| Present mobile removal | Require a verified email under T23 and an independently eligible email under T27A. Terminate mobile. | Removed. |
| Absent removal or present email removal | Authorized absence spends once. Present email always returns 409 email_removal_unavailable, including with eligible mobile. | No mutation facts. Only T41C can retire this gate. |
| Re-add after removal | New identity, proof and 24 hours, including the same canonical value. | As for addition. |
| Unreadable, mismatched, missing, revoked or historical | Never eligible. Unreadable evidence aborts a contact write. Genuinely absent evidence can earn fresh maintenance evidence. | No inferred fact or backfill. |
| Time reaches boundary | Current exact evidence passes the time condition on the next primary read. | No write, job, notice or passive cooldown_cleared. |

A zero-eligible account can add a missing contact, verify an unevidenced value
or replace a destination without destroying an eligible one. Existing unknown
evidence cannot be upgraded by repeating it. No present removal until a survivor
is eligible. An initial verification may precede account creation. For a claim
at 2026-03-07T15:00:00.123456Z the maintenance boundary is
2026-03-08T15:00:00.123456Z. At .123455Z deny, at .123456Z and .123457Z the
time condition passes. DST, browser time, Redis and calendars have no input.

### Endpoint and pending authority matrix

| Consumer | Captured state and invalidation |
| --- | --- |
| Registration completion | Existing attempt, exact two ownership times, capability, JKT, credential and receipt. Only successful account birth can exempt. |
| Authenticated current contacts | Read-only ownership and recovery projection. No generation, association ID or bearer material leaves the server. |
| Login identification, contact login codes, MFA, scoped action proofs, notification routing | Continue using T14 ownership for their specific purposes. T19A charges and claims are irreversible. Changed evidence or security version fences prior contact-bound evidence. |
| T27 send, verify and delete | Preserve exact SID, JKT, account, version, policy, method, purpose, target, old evidence, pending destination, original deadline and original contact state. Check again after waits. Replace or remove invalidates stale work even on re-add. |
| Existing saved-code start and verify | Same opaque decoy response for unavailable subjects. Require exact eligible email at both operations. Freeze generation and version, recheck under account lock before destructive code use. Existing restricted enrollment stays version-bound. No normal session or Step-up. |
| T28A issuance and T28C ARC, T29 repair (future) | Recheck eligible association at admission and mutation under the same locks. Bind account, channel, identity, generation, current security version, purpose, factor target, policy, latest cleared repair fence, JKT and original expiry. Require independent saved-code and factor proofs. Privileged, governed, expired, mismatched and active-barrier cases deny. T29 alone sets the barrier with its mutation. |
| Deletion, cancellation and reclamation | No ARC or cooldown substitution. /recover-account stays deletion-only. Legal holds and the original 30-day grace remain binding. |

### Transaction review

Primary SQL owns the decision. Follow CP02 for applicable username and session
policy guards, account advisory mutex, user row, barrier, live source and
session, contact evidence in channel order, operation-specific claims, pending
rows, credentials and intents. Absence is serialized by the same mutex and
user row. The evidence lock protects the attached history transition. Check
current role, status, credentials, mandatory MFA, login identifier, live earning
basis and protected evidence under those locks. Evaluate eligibility against
the database clock after waits. Preserve final deferred constraints and
deadline checks. The repair barrier denies use until fresh complete-policy
login clears it. No provider work under the transaction.

Primary association change, evidence invalidation, history, proof spend,
version, applicable email lifecycle projection and mandatory T40B/T41B audit
and T41A notice outcome commit together. Only the unchanged verified opposite
channel can receive the one primary alert. Missing recipient or route uses
the existing durable suppression. Determination, audit or intent failure rolls
back the decision. A terminal association loses authority, never clears into
eligibility. No early clearance operation exists. Keep the reserved
cooldown_cleared for an actual explicit clearance. The separate claim and
admission budgets survive rollback. Unknown COMMIT, activation or submission
releases no tentative authority and permits no automatic retry or refund.
Inspect committed state after fresh login. Preserve history until physical
account erasure under existing hold and deletion guards.

## Authoritative data and release order

Migration `00030_contact_associations.sql` is additive and forward-only.
An opaque UUID distinguishes successive associations even for identical
canonical values. One partial unique index covers the current slot and
another prevents repeat birth. A unique SHA-256 fingerprint of the randomized
authenticated T14 envelope identifies the verification generation without
duplicating a destination or storing an address hash. Keep the association
instant, original proof instant, method, birth flag (otherwise maintenance),
absolute eligibility instant and establishing security version. The terminal
instant and reason distinguish replacement, removal and independent revocation.
A change to the protected evidence itself retires the generation. Old evidence
cannot be reinserted to resume it. No history DML is needed by the runtime.

The birth function requires the new active version-zero user, both new
envelopes and completed receipt in the birth transaction. It takes the
verification instants from that receipt. The maintenance function accepts
only the current transaction's user and envelope with a recent successful
claim and advanced version. Both are fixed-search-path, schema-qualified
definer functions. Database checks enforce finite times, order, method and
deadline. A timestamp alone cannot establish authority.

`contactproof.RecoveryTx` reads the primary under caller locks. It requires
an active ordinary user with no current role or active barrier, exact current
version, current evidence and history. It authenticates the envelope for the
account, channel and canonical value and checks generation, original UTC
instant, method, origin, chronology and deadline. SQL clock equality is
inclusive for maturity and exclusive for authorization expiry. A cooling
target with no eligible survivor imposes an additional upper bound on a
replacement decision. If it matures during a later write wait, roll back.
The decision's opaque binding changes on association, evidence, security
version or policy revision changes. Only an eligible result has a binding.
Future consumers must compare it under lock, combine it with their purpose,
target, JKT, original deadline and T23A reset fence and spend their independent
proof in the same transaction. It grants no authentication or repair by itself.

The mounted T27 writer and registration completion own positive transitions.
The separate internal SMS enrollment adapter has no production route and
refuses accounts with managed history. Primary contact edits invalidate T14
evidence through the existing trigger. T14 email identification, MFA options,
first-key enrollment, Step-up alternatives and opposite-channel notification
selection retain their exact ownership checks. No mobile login is added.
Saved-code generation and status continue to require their own authority.

The existing anonymous saved-code transaction uses a ten-minute SQL fence
in addition to Redis GETDEL. A matching claim commits independently before
the code decision. The restricted enrollment SID is reserved with code
destruction, then a distinct cookie secret is issued only on known success.
Registration options check the SID and current eligibility. The UV-required
finish rechecks and consumes its fence with the credential mutation, subject
to the original challenge, session and SQL deadlines. A restored Redis record
cannot spend a claimed fence. A valid saved code remains intact on rollback.
These checks do not activate saved-code families, ARC, a T29 grant writer or
additional routes in SQL session mode.

Drain pre-change writers and pending ceremonies before switching. Install
migration 30, regenerate SQLC, provision registration EXECUTE separately,
apply the SQL action role delta and apply the combined contact role file
only to the existing combined runtime. Keep login-only, cleanup, privileged
and notification roles separate. Do not give the maintenance role birth
EXECUTE. Require all replicas to enforce current checks before admitting
traffic. On failure stop affected admissions and roll forward. Keep capable
readers, history, spend records, original deadlines and queued notification
versions. Never downgrade the schema or route to an earlier recovery writer.
No migration derives history from existing timestamps or receipts.

Expired SQL fences are unusable immediately and removed in bounded batches
on reserve. Association history lives with the account through deletion
grace, reclamation and active legal holds. Existing physical purge cascades
through history to dependent fences. No expanded purge privileges. Separately
retained audit and security notice records keep their own lifecycle. No
clear destination, generation or private handle belongs in telemetry.

## Verification and acceptance boundary

| Criterion | Reproducible evidence |
| --- | --- |
| F01, U01 | Go TestRecoveryEligibility covers both channels across a DST change at microsecond precision. TestRegistrationCreationProofAtomicAndReplayTimeIntegration and the production registration browser inspect both exemptions. TestT27ContactTransitionsIntegration and TestT27AReverificationIntegration check fresh versus preserved evidence and exact audit counts. |
| S01, I01 | TestT27ALastContactIntegration distinguishes unavailable evidence, missing evidence, final verification and final eligibility through restricted HTTP. TestT27ASavedCodeFencesIntegration exercises real Redis eviction, restored state, service reconstruction, wrong purpose, expiry, revocation, cooldown and repair. TestUsernamePurgeAdapterHoldAndReclaimIntegration exercises release and physical deletion. |
| X01 | TestT27AWaitAndReAddIntegration observes PostgreSQL blocking before maturity, then removal and same-number re-addition. The two T27 contention suites cover distinct replacements, removal, session and version changes, roles, repair and spends. T27 decision rollback adds failure of the cooldown audit. T22A and contact-manager unknown-COMMIT and ambiguous submission tests retain their assertions. |
| B01 | The SQL-session browser uses actual replicas, both locales, explicit keyboard activation, display preferences, responsive layouts, structurally masked captures and history clearing. The existing cache disruption journey also compares cooling history through restart, flush and loss. Jest checks the minimal in-memory projection and malformed responses. |
| D01, C01 | This CP04 review, the endpoint and transition matrices and the [readiness record](security-testing-and-readiness.md) define the boundary. Final SHA and run-specific inventories belong in the draft PR so recording CI cannot change its tested tree. |

The [reviewed T27 run](https://github.com/hatefsystems/identity/actions/runs/52824213713)
passed. The [post-merge run](https://github.com/hatefsystems/identity/actions/runs/52929684656)
failed in SQL browser password verification and the admin cell's concurrent
repair/reset test. Preserve those failures separately from T27A evidence.
The race inventory in `.github/scripts/t22a-decisions.mjs` requires all four
T27A entries, every prior entry and zero skips. Use the repository verification
skill for final-source local checks, the automatic PR run, merge parents,
generated-input fingerprints, acceptance image checksum, exact suite inventories
and teardown. No historical or partial pass substitutes for that run.

F01 distinguishes corrupt from absent evidence. F02 keeps admitted routes
synthetic. Production still needs reviewed sender and route policy, least
privilege provisioning, keys, compatible readers, delivery receipts and
independent activation. F03 proves the distinct last-verification conflict.
Independent CP04, manual accessibility and bfcache, professional Persian
security and legal review, hardware, ingress, provider and launch acceptance
remain open. T41C alone may retire the present-email refusal. T28A still
requires its own artifact handling decision and dependency review.
