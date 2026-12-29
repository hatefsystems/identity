# T24 password management

The [owner decision](pre-launch-development-authorization.md#t24-authorization)
authorizes this disposable implementation from
`c9e65e42c188bef7ce8d9400a70a959f639f9df3`. The [base workflow](https://github.com/hatefsystems/identity/actions/runs/52275191776)
passed all 35 jobs, including publication. T15 and T23 are accepted. The T22A
deciding transaction, T23A repair barrier, T40B audit and T41A paired notice
writer provide the runtime foundations. T22A-C01, T23A-C01, CP04, CP05,
T41A-C01 and independent production and readiness criteria retain their own
evidence requirements.

## Endpoints and outcomes

| Request | Authority | Current state and outcome |
| --- | --- | --- |
| `PUT /api/v1/users/me/password`, `operation=add` | Normal parent plus fresh UV or TOTP Step-up earned for `password_add` | Eligible account has no verifier. A real add installs the shared Argon2id verifier. An existing verifier yields a state conflict. |
| Same PUT, `operation=change` | Fresh `password_change` UV or TOTP Step-up, or the existing exact password-and-verified-contact change proof | An eligible current verifier is required. An equal candidate spends the proof and preserves version and session. A different candidate replaces the verifier. |
| `DELETE /api/v1/users/me/password` with an empty body | Fresh `password_remove` UV or TOTP Step-up | Absent verifier is an authorized no-op. Removal requires an eligible surviving primary and unchanged required policy. |

The existing Step-up challenge and verification endpoints accept the optional
`purpose` field for these three scoped values. A native UV challenge stores
that value with the original SQL parent and checks it before reservation.
Earning commits the scope to the exact durable proof identity for UV and TOTP.
Generic Step-up and the three password purposes have distinct spend
identities. Current password plus admitted contact proof remains a change-only
path. Contact-only, ARC and repair authority do not enter these routes.

Eligible password-only users can authenticate normally, subject to required
MFA. Sign-in is not authorization to manage a password. The disposable panel
supports scoped native UV or enrolled TOTP. With neither factor the user sees
the no-supported-factor message; the separately enabled password plus current
verified-contact change API has no panel journey. T38C owns the comprehensive
management interface. T29A restricted repair is not ordinary management.

All successful decisions return `204`. The existing invalidation header and
cookie behavior distinguish a committed mutation from a no-op. Invalid inputs,
ineligible states and authorization failures preserve the committed state. A
contained `503 outcome_unknown` carries no tentative result.

## Deciding transaction

T15 validates 15 Unicode code points and at most 1024 UTF-8 bytes for new
passwords and applies the existing blocklist. Exact bytes reach shared bounded
verification and hashing. The preflight reads the policy and expected verifier,
then releases its transaction before native work. The final primary transaction
takes the identifier-policy guard, account and user locks, normal parent and
ceremony locks and the applicable proof and credential locks. It rechecks the
original parent, browser JKT, current account, version, policy, exact verifier,
repair barrier, earned factor and original deadline. It evaluates the full
resulting policy while serialized against other factor writers. Version and
deadline checks stay within the deciding transaction.

A real decision stages the proof spend, verifier and metadata change, one
security version transition, authority fences, and the joined T40B audit and
T41A notice. Notifications use the existing password kinds and verified
destination rules. The disposable runtime policy has no admitted delivery
route and stores a suppression with the audit origin. The PostgreSQL tests
also admit a synthetic Persian email route and inspect its encrypted queued
intent without a provider. A notice-policy or intent-write error rolls back
the proof spend and password decision. The role delta grants only the existing
origin functions for notices and no worker privileges. No schema migration is
required. Saved-code handling follows the existing lifecycle table, including
retention of eligible unrelated codes and fencing of derived authority on real
mutations. T29A owns restricted password repair.

## Browser confirmation and reconciliation

The existing Security page uses the authenticated profile's optional
`password_configured` boolean. The backend includes it only in the disposable
SQL password-management composition. The form fixes one action before
Step-up, opens a separate confirmation stage under the original grant deadline
and uses transient `new-password` fields. Closing, expiry and submission clear
the fields. The browser uses the existing session and browser-key binding and
only repeats a pre-handler DPoP nonce challenge.

After a transport loss or ambiguous reply the form offers a read-only profile
check. It displays the current password configuration and does not claim
the lost operation succeeded. A rejected session requires regular fresh
sign-in. A confirmed real mutation invalidates the session and routes through
the existing security-change outcome. No reconciliation acquires, restores
or spends proof.

## Verification inventory

The repository's verification workflow supplies the exact-source build,
integration and race inventories and the production-binary browser suite. The
T24-specific additions and inherited evidence are tracked below.

| Criterion | Verification |
| --- | --- |
| T24-F01 | TOTP and native UV HTTP add, change, remove, equal and absent matrices, resulting state, version, paired metadata and notice. |
| T24-S01 | Scope substitution and cross-purpose native ceremony rejection, session and credential bindings, policy, last primary, repair barrier and proof matrices. |
| T24-U01 | Exact-byte and shared hasher coverage, rejection boundaries, scope separation and original deadlines. |
| T24-I01 | Restricted replicas, real HTTP and primary transactions, encrypted queued and dormant suppressed notices, role grants and explicit rollback. |
| T24-X01 | Competing primary removals, post-admission revocation, barrier activation, expiry during PostgreSQL waits, rollback and lost COMMIT acknowledgement. |
| T24-B01 | Bilingual production-binary browser path, password paste and autocomplete, explicit confirmation, stale field clearing, lost reply and read-only reconciliation. |
| T24-D01 | This record, the owner decision, backlog, API and readiness references. |
| T24-C01 | Independent review and applicable GATE01, GATE02 and GATE03 evidence remain required. |

## Independent review remediation

The review of `4011fcdefd7069604f33a504fce66657d67e0a71` found two browser
defects and gaps in durable evidence. The following focused diagnostics ran on
the correction worktree using disposable services. They are not final hosted
evidence or independent acceptance of the corrections.

| Finding | Change and focused observation |
| --- | --- |
| R01: passkey copy on password denial | Password removal maps `last_credential` locally. In English and Persian a password plus TOTP account without a passkey received the password-specific denial, kept its version and password and still required MFA at fresh login. |
| R02: focus lost after verification | Add/change focus the new password; removal and pending submission focus Cancel. Keyboard assertions cover mismatch feedback linked to confirmation, Escape, expiry, cleared fields, late response after cancellation and the confirmed outcome heading. The add dialog runs at the four shared viewports in dark mode; committed loss runs on a phone in light mode. |
| R03: only a no-op reply was lost | `passwordNoopUncertainty` and `passwordCommittedUncertainty` are separate per-locale observations. After an API restart Chromium drops the real invalidating response (Redis also stopped in Persian). One version increment and one linked audit/suppression persist. Only an explicit profile read follows; `401` withdraws private UI without success or replay. A separate normal login verifies the new password. |
| R04: non-SQL hash-time evidence | `TestT24SQLHashTimeAuthorityIntegration` uses restricted SQL HTTP replicas and the real hasher. An integration-only service copy synchronizes independent lock probes and writers at derivation boundaries. The live control commits; session revocation, version drift, policy epoch change, expiry at the original database deadline and repair deny the obsolete decision with no password spend or intent. Only the independent winner's effects remain. |
| R05: implicit saved-code retention | `TestT24PasswordSavedCodeLifecycleIntegration` exercises add, change, removal, equal and absent. Two retained untyped codes remain redeemable once; prior restricted enrollment is fenced on real changes and preserved on no-ops. This uses the existing recovery service and enrollment session store, not future typed families, generations, ARC grants or T28/T29 repair flows. |
| R06: password-only scope unclear | The [page inventory](frontend-pages.md), [API](api-design.md) and [readiness record](security-testing-and-readiness.md) distinguish login, scoped management, API-only change and deferred UI/repair. |
| R07: historical local timeout | Unresolved operational observation, not a pass. The earlier [reviewed-head portal cell](https://github.com/hatefsystems/identity/actions/runs/52516783055/job/162477076469) passed 5,100 tests in 21 packages with teardown on its own source only. Keep the existing budgets, sanitized stage and timing diagnostics, exact inventory and teardown requirements. |

Both new integration tests passed all eleven subcases under `-race` with owned
teardown. They also join the existing `t22a-decisions.mjs` inventory. Browser
diagnostics used production binaries with virtual authenticators, not physical
hardware or actual password-manager save prompts. Require a fresh automatic
PR workflow, source-bound artifacts and independent review before closing
T24-C01. No activation, provider receipt or upstream checkpoint is inferred.

## Historical evidence

The focused production-binary maintenance diagnostic passed in `en` and
`fa-IR` with owned-service teardown. It observed password paste, transient
field clearing, a confirmed equal-password decision whose reply Chromium
discarded, explicit read-only reconciliation without replay, and a subsequent
keyboard-confirmed change. The diagnostic ran on `1605a2bc0acdaa5d681499b26f0c3d3a08f53720`
with the final browser corrections in the working tree and live source digest
`203d2d5330a8d3072388ad09bf95bd6e3a18907abead71d377059c8a8cf779b4`
before this documentation addition. The local full portal integration attempt
reached the harness deadline and completed teardown. The earlier hosted
portal integration job passed 5,100 tests across 21 packages with zero
failures or skips and completed teardown. That job tested merge revision
`cf61a75cdaddb2050c811b5a85dd04343defedda` with source digest
`e5de09792fe5b3fd9f499a2775f26547c284bbb763f1643145c408cba5198e81`.
[Initial hosted portal integration](https://github.com/hatefsystems/identity/actions/runs/52511589656/job/162459550403)

[Draft PR #33 and hosted checks](https://github.com/hatefsystems/identity/pull/33)
track the final head and the source-bound acceptance evidence.

Native password manager, independent accessibility and Persian security review,
and deployed-ingress observations remain separate. Production ordinary SQL
management, real notification delivery and downstream task activation require
their own authorization.
