# T41A Verified-Destination Notification Foundation

**Planning checkpoint, 2026-12-09. Implementation blocked on owner prerequisites.**
This proposal is not an approved runtime contract. No writers, providers, queue
formats, roles, templates or retention rules change at this checkpoint.

## Baseline and Dependencies

The assessment is based on `origin/main` at
`deff0fea1290960fb502e215d4952f6de6a609c1`. Its
[main run 48261650529](https://github.com/hatefsystems/identity/actions/runs/48261650529)
was cancelled: one job passed, 30 were cancelled and three inventory jobs failed.
The last green [main run 48172707366](https://github.com/hatefsystems/identity/actions/runs/48172707366)
passed all 34 jobs on `3eb4ef62ed3fb008bd35fabd360d6e4eac0b9673`.
The intervening [PR #22](https://github.com/hatefsystems/identity/pull/22) changed
only the T41B closeout documentation. Runtime, schema, test and workflow source
are unchanged. This is baseline context, not a passing run on current main or
T41A.

| Input                                                                    | Repository Status                                                                                                                                                                                                                                                                                  |
| ------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [T40B](../.github/tasks/registration-single-contract-tasks.md#t40b)      | C01 complete for in-repository lifecycle v1/v2 and reserved audit-v2 readers, not named deployed consumers or any new notification body.                                                                                                                                                           |
| [T13](optional-email-readers.md)                                         | Technical nullable-email contract verified, including optional wire presence and no empty-email digest. Pre-launch C01 remains open.                                                                                                                                                               |
| [T14](data-architecture.md#current-contact-evidence-t14)                 | C01 complete. Authenticated current evidence binds account, channel, canonical bytes, method, original time and, in v2, origin. Replacement/removal invalidates it.                                                                                                                                |
| [T19A](security-testing-and-readiness.md#t19a-durable-contact-admission) | C01 complete. Primary SQL owns critical admission and exact one-use proof decisions. Notices do not acquire that authority.                                                                                                                                                                        |
| [T41B](t41b-audit-attribution.md#t41b-c01-closeout-2026-12-09)           | C01 complete for its approved scope. [Migration 17](../apps/identity-api/db/migrations/00017_security_change_intent.sql) and its scoped helpers preserve transactional audit intent and separate PubAck, signer receipt and chain inclusion. That approval does not cover notification processing. |

The [T41A backlog](../.github/tasks/registration-single-contract-tasks.md#t41a)
and [T41B handoff](t41b-audit-attribution.md#final-implementation-acceptance-after-ci-repairs)
require approved selected providers, templates and data processing before
implementation. The [notification policy](authentication-and-recovery-policy.md#notifications-deletion-and-privacy)
and [SEC05/08/10/11/12/14/15](authentication-and-recovery-policy.md#stable-invariants)
remain controlling. A disabled writer is not a substitute for those approvals.

## Existing Architecture and Gaps

| Boundary               | Reusable Capability                                                                                                                                                                                                                                                            | Gap for T41A                                                                                                                                                                                                                                                                                                                               |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Recipients             | T13 optional email, T14 current email/mobile proof and T19/T19A independent, purpose-bound proof senders.                                                                                                                                                                      | [Deletion selection](../apps/identity-api/internal/privacy/notification_payload.go#L45-L77) takes a parseable primary and decryptable configured backup mailbox without exact T14 proof. No mobile notice path or mounted backup verification exists.                                                                                      |
| SQL and broker         | [Privacy initiation](../apps/identity-api/internal/privacy/service.go#L363-L453) commits the deletion token hash, per-recipient ciphertext and lifecycle intent with the status change. T40B/T41B use SQL-owned metadata lanes delivered to JetStream.                         | No ordinary security-notification intent tied to a source event. The SQL-polled deletion queue is request-specific; audit/lifecycle consumers do not accept or authorize notification content. T30A retains exact final deletion authority checks; the current transaction is not evidence of that later contract.                         |
| Delivery and recovery  | [Deletion worker](../apps/identity-api/internal/privacy/notification_worker.go) has bounded claims, leases, locked live-request checks and hold-aware payload cleanup.                                                                                                         | It records relay acceptance/failure, not delivered/unknown. Lost SMTP acknowledgement or a crash after submission can cause another attempt. The [delivery role](devops-operations.md#restricted-delivery-role) can update ciphertext and status/lease columns directly, rather than using database-enforced transitions.                  |
| Encryption and readers | Identity-bound encrypted deletion payloads freeze recipient, original token and deadline. [Localization](localization.md#notification-language-and-compatibility) records v1 English/template 1, v2 locale/template, bounded rendering and staged rollout.                     | [SMTP rendering](../apps/identity-api/internal/privacy/smtp/smtp.go#L104-L119) takes the `Date`, trusted origin and sender/Message-ID domain from the runtime clock or configuration. The formats are deletion-specific. The current environment-injected wrapper is shared with the API, not a scoped multi-version delivery key service. |
| Provider adapters      | [SMTP transport](../apps/identity-api/internal/smtptransport/transport.go) supports verified TLS and strict EAI. [SMS.ir VERIFY](../apps/identity-api/internal/smsotp/smsir/sender.go) bounds the Iranian mobile destination and sends one configured six-digit OTP parameter. | SMTP needs phase-aware outcomes. SMS.ir VERIFY is not a general bilingual notice adapter. The deletion SMS proof is pre-decision OTP work, not a scheduled-deletion notice or reclaim.                                                                                                                                                     |

**Static findings:** High for T41A admission: mailbox configuration is not exact
verification, and the current worker cannot safely distinguish lost acknowledgement
from non-submission. Medium for T41A adoption: mutable transport/render inputs can
break exact retry identity, and direct delivery role updates do not enforce
transition/cleanup isolation. The missing SMS notice path is a capability gap, not
an observed incident. No deployed role, provider credentials or receipt was used.

## Owner Decisions Before Implementation

| Decision                             | Alternatives and Trade-Offs                                                                                                                                                                                                             | Recommendation and Required Record                                                                                                                                                                                                                                                                                                                                                                                      |
| ------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Event, recipient and template policy | Multi-destination notices can improve awareness but increase exposure, toll and duplicate reporting. Single destination minimizes processing but requires a rule when none qualify. A departed contact may no longer be safe to notify. | Approve exact per-operation/channel `en` and `fa-IR` template revisions, eligibility snapshot, recipient priority, backup/fan-out, revocation and no-recipient behavior. Start with one eligible current destination per ordinary alert. No fallback after dispatch, unproven backup or departed destination by default. Approve any pre-change exception explicitly; obtain independent Persian security/legal review. |
| Selected providers and receipts      | Reuse SMTP for admitted notices; SMS.ir VERIFY supports OTP only. Deferring mobile avoids unapproved processing but cannot satisfy selected-channel acceptance.                                                                         | Identify the actual approved relay and an approved in-scope SMS notice capability for the required events/locales or keep mobile blocked. Record allowed template/parameters, size, budget, operators, outcome/receipt guarantees and processor approvals. Do not use a fake OTP or infer delivery from success-shaped sandbox responses. External receipt tests require separate target/access/billing approval.       |
| Class A processing                   | Current deletion cleanup does not automatically govern general alerts, unknown attempts or provider copies. Adding an arbitrary storage period or relying on indefinite uncertainty creates a new privacy decision.                     | Approve the purpose, processing/legal basis, processor terms/transfers, key custody, copy and receipt inventory, hold/erasure rules, escalation and provider-side handling. Prefer bounded, hold-aware operational copies with no new permanent identifiers; do not invent a time period or an exception. See [vendor governance](compliance-and-data-governance.md#15-vendor--sub-processor-management).               |
| Storage and transport                | SQL polling follows the existing notifier. A new JetStream wake-up lane could reduce polling latency but adds ACLs, a broker dependency for the wake-up and another lifecycle to govern.                                                | Approve a separate Class A SQL delivery capability in the existing worker pattern. Poll committed work; keep existing audit/lifecycle JetStream lanes. No new subject, broker credential or production infrastructure.                                                                                                                                                                                                  |

Record approval references, scope and owners, not credentials, recipient values,
raw agreements or actual message content in Git.

## Event and Recipient Coverage

The [T40B inventory](api-design.md#security-event-obligations-t40b) defines event
facts; the [T41B inventory](t41b-audit-attribution.md#coverage-matrix) identifies
actual producers. Neither authorizes delivery. The following is a proposed policy
boundary, not an activated mapping. Each admitted operation and selected channel
must resolve to an exact approved template or no delivery.

| Event Family                                                                          | Current Path                                                                                     | Proposed Notification Boundary                                                                                                                                                                                                      |
| ------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Password added/changed/removed, passkey added/removed, TOTP enabled/disabled/replaced | T41B metadata covers current factor changes; TOTP replacement is reserved.                       | Token-free alert to the affected account's eligible current contact under an approved rule. No credentials, labels or factor material.                                                                                              |
| Email/mobile added/replaced/removed/verified and cooldown changes                     | Current association/verification facts have T41B writers. Future T27A owns cooldown transitions. | Prefer an unchanged verified contact for a change warning. Apply the approved pre/post-state rule, never assume the removed or simply entered destination is eligible. No notice from resend, passive expiry or broker consumption. |
| Role granted/revoked, normal authority issued/revoked                                 | Existing admin-role audit lane and T41B SQL normal-authority intents.                            | T17 owns real role-change subject intent, not actor/operator delivery or no-op notice. Authority events require explicit delivery decisions; audit coverage is not blanket login/refresh fan-out.                                   |
| MFA Backup Code/ARC family transitions, backup use, ARC grant/repair                  | Reserved readers; T28/T29 own producers.                                                         | Approved metadata-only alerts, never the saved code, grant or credential material. No issuance, repair or recovery writer added to T41A.                                                                                            |
| Deletion request/cancel/purge                                                         | Lifecycle v1 facts and existing mailbox-only scheduled-deletion notice.                          | Preserve queued v1/v2 bytes and original reclaim token/deadline. T30 owns new deletion/reclaim writers, including mobile; T41C owns activation. Do not create cancellation/final-erasure mail without a policy.                     |

The producer selects for the affected human account under its advisory/user locks
after final operation checks, reading current contact and evidence in the same
primary SQL snapshot. Check account, channel, canonical bytes, association,
proof method/purpose and original timestamp. Supported exact T14 v1 can prove
current ownership without proving initial-registration origin or recovery
eligibility. Reject unreadable, unknown, stale, revoked or mismatched evidence.
`NULL` is absence, not a placeholder: use mobile only if the policy permits and
its proof matches. Backup would need separate admitted exact evidence, not the
primary proof, blind index or configured field. If none qualify, fail closed on
delivery; the per-event rule must specify abort versus an explicit no-recipient
outcome. Failure to persist mandatory intent always aborts the deciding operation.

Read any approved pre-change contact proof before invalidation under the same
lock, and define the separate post-change revocation rule before granting that
exception. A newly verified destination is not the only destination for a warning
about its own addition/replacement. Do not use a generic changed HTTP response as
a committed event: current reverification can advance a version without a new
association fact. Deletion selection occurs before the soft-delete boundary;
T30 must keep any subsequent authorization purpose-specific, not reselect from a
current-contact query which excludes soft-deleted accounts.

Keep T27A recovery cooldown, initial-registration exemptions and last-eligible
protection separate from notice selection. No caller-supplied destination, locale,
broker event or provider result can grant authentication, recovery or other authority.

## Transaction and Data Model

1. Extend existing notifier/SQL outbox patterns. Use a notification-only Class A
   boundary because deletion storage is tied to reclaim requests and `event_outbox`
   is metadata-only. Keep one authoritative record for each work item, not a
   mirror of existing queued work or a second audit platform.
2. Pass the exact producer-owned source-event identity, admitted operation and
   locked affected account into a caller-owned transaction helper. Recheck final
   versions, evidence and deadline after waits in the documented lock order.
   Persist the immutable notice with the actual mutation and applicable
   audit/lifecycle intent. No nested commit, broker, provider or remote key call
   under deciding locks. Rollback yields no new committed work.
3. Bind stable notice and source-event IDs, account, recipient slot/association,
   exact address, channel, created time, immutable template/locale version and
   provider routing-policy revision. Freeze rendered bytes or deterministic
   inputs (including date, sender, Message-ID domain and trusted link origin).
   Bind exact token identity and original deadline only for an approved purpose.
   Enforce the same source subject and unique event/recipient slot in storage.
   Reject different work with the same identity; never silently ignore conflicts,
   upsert or reselect recipients on replay. After an unknown deciding commit,
   observe original facts read-only without replay, proof refund or replacing a
   token.
4. Reuse authenticated envelope encryption with scoped key custody and context
   bound to row/event/channel. Encrypt address, content, any approved token and
   sensitive provider receipt. Do not place plaintext or ciphertext on audit or
   lifecycle subjects. Do not use mailbox hashes as notification identities.
5. Use function-scoped producer enqueue, fenced per-channel claim/preflight/outcome,
   and separate hold-aware scrub/erasure capabilities. No direct queue updates or
   worker identity administration. For preflight, use a locked check against the
   original association evidence identity (for example, a fingerprint of the
   authenticated ciphertext, not the address) and return only an admission
   verdict, not general contact reads or T14 keys. Reuse migration 17's
   function-ownership and startup privilege-probe pattern, not its audit grants
   or transport retry policy. Test real role inheritance, PUBLIC grants, direct
   DML and cross-lane denials. Preserve existing audit, lifecycle, signer, ledger,
   authority and hold permissions.

## Delivery and Provider Semantics

| State        | Required Evidence or Transition                                                                                                                                                                                                                  |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `queued`     | Committed SQL intent. A bounded fenced claim is internal; an expired pre-submit lease can be reclaimed only if no submission marker exists.                                                                                                      |
| `submitting` | Durably mark the exact live claim after rechecking the frozen association, policy, revocation and deadline under locks. Egress only after a known admitted commit, outside SQL with a bounded context.                                           |
| `accepted`   | Valid provider protocol evidence bound to that attempt. Not `delivered`, broker PubAck, a worker ACK or a security decision.                                                                                                                     |
| `delivered`  | Matching trustworthy provider delivery evidence. Unsupported providers never transition here; independent mailbox/SMS testing is separate from per-message runtime status.                                                                       |
| `failed`     | Definitive rejection or bounded exhaustion of provable non-submission. Retry only explicitly classified retryable non-submission with identical bytes, identity, route policy and original deadline.                                             |
| `unknown`    | Ambiguous egress, lost provider ACK, crash after the submission marker, or lost outcome commit ACK without conclusive read-back. Never automatically resubmit, fail over or regenerate; reconcile only the exact attempt with approved evidence. |
| `suppressed` | Known pre-submit expiry, revocation or policy denial. Preserve the snapshot. Unavailable evidence is not proof of revocation, and expiry cannot relabel submitted/unknown work as definitive failure.                                            |

Use bounded `SKIP LOCKED` claims and release claim locks before acquiring the
account-dependent preflight locks in the global order. Recheck leases and expiry
using database time after waits. A committed preflight is the authorization
point, not an atomic external send: it cannot recall already admitted in-flight
work. Do not start egress past the approved cutoff or submit after an uncertain
preflight commit. When post-submit bookkeeping is uncertain, read the attempt
rather than repeat it. Stale lease holders cannot overwrite the outcome. Matching
late provider evidence may resolve the original attempt without reopening delivery
or recreating a purged row. Unknown and invalid work require bounded sanitized
handling, not auto-redrive from a dead-letter queue containing private payloads.

| Adapter                              | Acceptance Evidence                                                                                                                                                      | Delivery and Idempotency Limits                                                                                                                           |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Existing authenticated SMTP over TLS | A valid positive final `DATA` reply proves relay acceptance; classify known rejection and provable pre-submission separately from uncertainty. Require SMTPUTF8 for EAI. | No confirmed inbox receipt or deduplication contract. Stable RFC Message-ID correlates but is not idempotency. Do not retain raw relay replies.           |
| Existing SMS.ir VERIFY               | Bounded exact provider response fields validate OTP acceptance shape, not HTTP success alone.                                                                            | No established notice/locale/receipt or idempotency guarantee. Sandbox success sends nothing. No mobile notice route until approved support is evidenced. |
| Disposable SMTP/SMS sinks            | Observe bounded submission, exact expected content and controlled rejection/lost ACK.                                                                                    | Technical evidence only; cannot prove external mailbox/handset receipt.                                                                                   |

Resolve only the selected channel/routing-policy revision. Unrelated provider
unavailability must not block admitted work; unknown is never a routing fallback.
Observe bounded counts, age, latency, lease expiry, uncertainty and suppression by
coarse channel/reason only. No account/provider IDs in metric labels; no private
values, raw replies or parser errors in logs, traces or evidence. Scope any
authenticated reconciliation to the original attempt and make transitions monotonic.

## Readers, Rollout and Rollback

1. After approval use a forward-only migration, lineage/restore tests and scoped
   capabilities. Do not edit migration 17, backfill T14 evidence or widen the
   existing v1/v2 readers to interpret an unrelated notice as a deletion token.
2. Verify the existing readers and exact bounded formats for new notices. Reject
   unknown versions, duplicates, malformed rows, mixed bound values and excess
   sizes without private parser output. Keep English typed and Persian complete,
   with UTF-8, RTL and LTR technical isolation, escaped HTML, plain text, no caller
   HTML or remote assets. Freeze trusted links. Keep the SMTP 16 KiB ceiling and
   the approved SMS size contract; do not invent legal/security wording.
3. Test readers with owned SQL and sinks before any dependent writer; inventory
   actual compatible consumers. New writes are default-off until separately
   authorized. This does not provision production or enable T17/T28/T29/T30.
4. On rollback close new writes before replacing writers. Keep compatible
   readers, keys, frozen routes, live work and recovery. Do not schedule older
   readers over new work, rewrite queued bytes, renew tokens, remove a hold,
   downgrade storage or replay from a stale restore. Reconcile original work
   before reopening restored queues; T42D remains separate.

## Threat and Verification Plan

| Risk                                                               | Evidence Required on Implementation Source                                                                                                                                                                                                                                                                                                           |
| ------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Spoofed destination, stale proof, backup guessing or PII injection | Table-driven email/mobile/NULL/backup/current-evidence and event rules. Prove cross-account/channel/purpose denial, replacement and re-add, preflight races and expired/revoked tokens with real SQL and sink assertions on exact original work.                                                                                                     |
| Work substitution, incompatible read or markup injection           | Preserve v1/v2 golden vectors, test conflicting ID and authenticated context/ciphertext swaps, malformed versions/templates/locales, limits and bilingual HTML isolation. Probe real least-privilege roles and credentials across notification/audit/identity/hold boundaries.                                                                       |
| Double submission, false success or uncertain commit               | Real rollback on mandatory intent failure and both lost-COMMIT outcomes; deterministic overlap on separate connections, lease expiry before/after submission marker, duplicate work, worker and PostgreSQL restart, provider rejection/timeout/lost ACK. Inspect committed SQL and sink observations; no duplicate authorized work or token renewal. |
| Broker loss or lane confusion                                      | Use existing authenticated JetStream paths with broker restart and duplicates; prove separate PostgreSQL notification intent survives and broker events neither contain notification content nor trigger egress. No claim of notification broker ACK evidence when not using a notification consumer.                                                |
| Retention, privilege or private-artifact exposure                  | Prove approved hold-aware scrub, unknown/held preservation and purge with actual non-owner logins. Run existing audit, retention and legal-hold regressions; verify key separation and redacted summaries, not bodies or tokens in artifacts.                                                                                                        |

Use the [task verification procedure](../.agents/skills/task-verification/SKILL.md).
Run focused fresh Go tests, targeted race and vet via `nx exec`, SQL vet and
generation, and the live-tree documentation reference check. Reuse the existing
[real COMMIT fault fixtures](../apps/identity-api/internal/server/t22_integration_test.go),
[SQL notification lease/hold fixtures](../apps/identity-api/internal/privacy/notification_integration_test.go)
and [SMTP lost-ACK sink](../apps/identity-api/internal/smtptransport/transport_test.go).
Assert outcomes in the worker as well as the transport. Add cases to a mandatory
owned suite or an explicit new fail-on-skip gate. Do not reduce the existing
eight integration or thirteen race inventories. Use the hosted backend,
generation, image, frontend, browser and Compose jobs. Record exact toolchains,
commands, counts, failures/skips, head and tested source, generated/image/artifact
digests, effective grants and teardown. No disposable services or provider tests
were started locally for this documentation checkpoint.

## Acceptance and Handoff

| Criterion | Planning Checkpoint                                                                                                                   |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| T41A-F01  | Open. Reusable primitives assessed; verified selection, full immutable work and truthful delivery states not implemented.             |
| T41A-S01  | Open. Existing deletion selection and ambiguous submission do not meet T41A. No new adversarial/privacy evidence.                     |
| T41A-U01  | Not run on T41A code. No new event/channel/template, backup or compatibility logic.                                                   |
| T41A-I01  | Not run on T41A code. No new restricted-role, SQL, worker or sink results.                                                            |
| T41A-X01  | Not run on T41A code. No new lease/crash/rollback/ambiguity/contact-change results.                                                   |
| T41A-B01  | N/A for the worker. Independent Persian security/legal review and actual selected mailbox/SMS receipt remain unobserved.              |
| T41A-D01  | Partial. Current inventory and proposed design recorded; actual approved policies, implemented roles and outcomes remain to document. |
| T41A-C01  | Open: owner prerequisites, final implementation GATE01/GATE02, independent review and actual selected-channel receipt outstanding.    |

No technical merge readiness for T41A or production activation is established.
[T17](../.github/tasks/registration-single-contract-tasks.md#t17) directly depends
on the T41A foundation and requires real-change notification intent. The exception
for the verified T16A foundation does not waive T41A; T17 cannot begin as an
executable dependent task at this checkpoint. T13 pre-launch, T16A, T20,
T21/T21A, T22 and other independent gates retain their status. T27 stays enforced;
no T41C or production SQL session activation is authorized.
