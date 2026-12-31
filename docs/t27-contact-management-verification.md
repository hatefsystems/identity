# T27: Change or Remove Contacts Safely

Development under the [pre-launch decision](pre-launch-development-authorization.md)
uses `bca07ddbcc4bd50c70566fc382bff6379762a414` (merged T25, PR #34).
The [original backlog record](../.github/tasks/registration-single-contract-tasks.md#t27)
and its 2026-11-23 verification-in-progress history are not acceptance evidence
for this revision. The [main run](https://github.com/hatefsystems/identity/actions/runs/52800111943)
had cancelled jobs before runner assignment. Do not infer a passing merge.

The baseline already had a unified manager, scoped proofs, exact pending
bindings, current reads, resulting-state protection, SQL sessions, audit facts
and the email gate. The remaining audit-only mutation paths now use the same
T41A writer as T24 and T25. The channel ceiling starts before SQL waits. A
changed blind index alone no longer classifies an unchanged phone as replaced.
No migration, role expansion, provider activation, new endpoint or UI is needed.

## Authority and endpoints

The [wire contract](api-design.md#primary-contact-maintenance-t27) requires an
ordinary live session, strict cookie, Origin and DPoP protections. `target`
is `email` or `phone`. The proof channel is separately `email` or `sms`.

| Route                                                                | Authority and result                                                                                                                                                          |
| -------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /api/v1/users/me/contacts`                                      | Neither authority header. One snapshot; each key is JSON null or a value with exact verification status and nullable UTC timestamp.                                           |
| `POST /api/v1/auth/action-proofs/contact-change/{challenge,verify}`  | Fresh password and current verified old contact; issue only `contact_change` for the frozen target.                                                                           |
| `POST /api/v1/auth/action-proofs/contact-removal/{challenge,verify}` | Same restrictions, only `contact_remove`; refuse present email before avoidable password work or delivery.                                                                    |
| `POST /api/v1/users/me/{target}/send-code`                           | Canonical proposed value and exactly one `X-Step-Up-Auth` or matching `X-Action-Proof`. Commit pending state only, then submit once and activate before returning the handle. |
| `POST /api/v1/users/me/{target}/verify`                              | Exact handle and code only; `contact_ownership` is not authorization. Successful completion invalidates prior authority.                                                      |
| `DELETE /api/v1/users/me/{target}`                                   | Exactly one strong grant or matching removal proof. Empty 204 on removal or authorized absence. Only a real removal invalidates the session.                                  |

Shared Step-up requires actual WebAuthn UV or enrolled TOTP. It is single-use,
not a purpose-specific token. The default-off alternative requires usable
password login, admitted immutable username, password-only category, no
independent MFA, no roles and exact current old evidence. Duplicate, mixed,
misplaced or malformed headers fail without fallback. Signup, login, recovery,
repair and unrelated action codes cannot substitute for either proof.

**Present email is never removed.** The deciding transaction repeats the
gate: HTTP 409 `{"error":"email_removal_unavailable"}` even with a verified
phone, backup, username, passkey and MFA. No switch disables it. An absent
email is valid; authorized absence spends authority but writes no association,
version, lifecycle, audit or notice. Only T41C may retire this restriction.

## Decision and invariants

| Dependency                                                                                            | Decision                                                                                                                                                                                       |
| ----------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| T14, [T23](t23-resulting-state-verification.md), SEC01                                                | Require a surviving verified contact, viable identifier and primary method, and applicable MFA. Never count a populated field, backup or unreadable envelope. Preserve the immutable username. |
| T19A, [T22](t22-action-proof-verification.md)                                                         | Independent SQL charges and irreversible claims survive restart, Redis loss and rollback. Validate purpose, exact target, account, session, JKT, version and old evidence.                     |
| [T22A](t22a-deciding-transaction-verification.md), [T23A](t23a-repair-barrier-verification.md), SEC10 | Use the primary, clear repair barrier and caller-owned transaction. A pending attempt retains its exact earning basis, not a reusable grant.                                                   |
| T40B, [T41A](t41a-notification-foundation.md), SEC14                                                  | Keep stable subject/actor IDs, nullable email and metadata-only lifecycle/audit facts. Pair each primary event with one durable notice outcome.                                                |
| SEC08, SEC12                                                                                          | Fence stale authority and preserve original evidence. Do not grant recovery eligibility, change deletion/reclaim, or authorize mobile-only activation.                                         |

1. Acquire username and identifier guards, account advisory lock, user row,
   repair/credential/role and contact evidence locks in the established order.
   Read ordinary eligibility and resulting-state inputs after waits. Lock the
   applicable pending/proof state and recheck the exact live session. At start
   spend the applicable SQL grant once, supersede the target slot and bind the
   encrypted canonical destination and original state to a digest-only handle.
2. After known commit reserve quotas, revalidate the exact pending decision
   and live authority and release locks before submission. Never extend the
   minimum of original grant, captured/live idle and absolute deadlines and
   the channel ceiling (at most three minutes). Submission is not receipt.
3. At finish check foreign bindings before charging the code. Claim once,
   then lock and authenticate the exact pending row and revalidate the frozen
   authorization without spending the grant again. Confirm the resulting
   state. Capture the before-image in the same transaction before mutation.
4. Write the canonical value before fresh evidence so the invalidation trigger
   runs first. Bind UTC microsecond verification time, `maintenance` and
   `email_otp` or `sms_otp` to the exact destination. Preserve matching
   historical `email_link`, `email_otp` and `sms_otp` bytes on reverification.
   Never synthesize registration origin. Spend the claim and retire the
   attempt. A phone removal instead retires its pending slot and evidence.
5. Advance security version exactly once for successful verification (even
   unchanged) or actual removal. Only an email value change advances lifecycle
   revision and queues one metadata-only email update. Write all required
   intents, force deferred constraints and compare the original deadline
   with the database clock before COMMIT. Release no tentative success.

## Contact events

| Committed transition                                 | Audit facts                               | Only possible notice recipient             |
| ---------------------------------------------------- | ----------------------------------------- | ------------------------------------------ |
| Email added or replaced                              | Association and companion verification    | Unchanged verified mobile via admitted SMS |
| Mobile added or replaced                             | Association and companion verification    | Unchanged verified email via admitted mail |
| Mobile removed                                       | Removal                                   | Unchanged verified email via admitted mail |
| First verification of a populated, unevidenced value | Independent verification only             | Unchanged verified opposite channel only   |
| Already evidenced canonical value reverified         | No new fact; preserve original provenance | None                                       |

`CaptureContactChange` and `Record` use the same transaction. Only the primary
fact has a notice. Pin the selected locale, route, evidence digest, recipient
and deadline. Persist `no_unchanged_contact` or `no_admitted_route` only for
definitive absence. Invalid recipient evidence, failed decryption, missing
policy, database errors or a failed mandatory write abort the decision.
No real provider is contacted by this writer.

Known rollback restores transactional writes, not a separately durable claim
or budget. Unknown COMMIT, submission or activation returns bounded 503
`outcome_unknown` without a handle, replacement authority or refreshed
session. Do not replay or refund. Use explicit fresh login and current-state
inspection, then fresh authority for any new attempt.

## Verification

Production Git blobs relative to `apps/identity-api/` identify the implementation:

- `internal/contactmanager/service.go`: `beadabe2bdbb7d768ed7a9af1ac15a97371f0dc9`
- `internal/server/phone.go`: `8f99c01b6f9481c88681247601d284c9b5fb6ee2`
- `cmd/server/contact_management.go`: `1be7e182e7630170e91c349fd5aa83e9d3d25439`
- `cmd/server/sql_actions.go`: `9dde33c40595a3c57d6f1b7a17aebc7b2fc929b5`

| Criteria     | Required evidence                                                                                                                                                                                                                                                                                             |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| T27-F01, I01 | `TestT27ContactTransitionsIntegration`: restricted SQL HTTP, synthetic delivery, exact association, reads after fresh login, event cardinality, alternate recipient decryption and suppressions.                                                                                                              |
| T27-S01, U01 | `TestT27OwnershipOperation`, strict header, proof, contact-code and resulting-state matrices; `TestT27SupersessionIntegration` rebuilds the replica and rejects old handles and ownership as authority.                                                                                                       |
| T27-X01      | Both `TestT27Contention*` tests observe SQL blocking. `TestT27OwnershipDecisionRollbackIntegration`, `TestT27RemovalNoticeRollbackIntegration`, `TestT27ScopedAuthorityAndAmbiguousSubmissionIntegration` and T22A maintenance tests cover intent failures, expiry, revocation and both lost COMMIT outcomes. |
| T27-D01, B01 | Linked API, storage, client, operations, policy and readiness contracts. B01 N/A; retain browser regressions. T38C owns the UI.                                                                                                                                                                               |
| T27-C01      | Require GATE01 and GATE02 on matching source and independent technical review. No upstream C01 or production gate is closed here.                                                                                                                                                                             |

Use `portal-browser-evidence/sql-action-decisions.json` for the exact race
inventory including all seven T27 tests. Require zero failures/skips and
teardown, plus the eight-suite and fourteen-package aggregates and browser
evidence. The draft PR records the final head, synthetic merge and parents,
run attempt, generated fingerprints, counts and observations without changing
the tested revision. Test definitions alone are not passes.

[T27A](../.github/tasks/registration-single-contract-tasks.md#t27a) owns
association history, the absolute 24-hour recovery cooldown and last
recovery-eligible destination protection. GATE03 manual observations,
physical devices, provider receipt and deployed ingress remain independent.
No release, production policy, delivery or mobile-only launch is authorized.
