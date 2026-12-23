# T22 scoped action-proof delivery

Date: 2026-12-06 (Asia/Tehran). Branch: `t22`.
T22-C01 remains open for final verification and the inherited session-lock
boundary conflict documented below.
This record does not complete T22A, T16A, T20, T21, T21A or production activation.

## Initial state and prerequisites

The clean task branch and fetched `origin/main` initially both pointed to
`d13e4aa2200d598cc4361d117e23282013b626bb`. No user changes were present.
T14, T15 and T19A have completed prerequisite records. The approved
[CP02 dependency policy](t16a-cp02-session-authority-review.md#capability-and-dependency-map)
permits dependent development against the identified verified T16A foundation;
T16A-C01 remains open. Merged T20/T21/T21A implementation is not full acceptance.

The latest [baseline workflow](https://github.com/hatefsystems/identity/actions/runs/47653595324)
failed in the production portal job's SQL-session browser handoff step, at
`web-portal.browser.mjs:244:45`. Its other verification jobs passed; publication
was skipped. This historical result cannot satisfy any final T22 gate.

## Admitted inventory and account categories

No new action purpose or authentication method is admitted by this delivery.

| Purpose                    | Immutable target and consumption                                                                                                                   | Additional existing admission                                                                                                                                |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `account_deletion`         | The earning account's deletion action; dedicated proof table and `ConsumeTx`                                                                       | Proof service only. Actual deletion-specific integration remains T30A.                                                                                       |
| `password_change`          | The earning account's existing password slot at the earned security version; `ConsumePasswordChangeTx` in the actual password mutation transaction | Change only; add/remove require stronger authority. An authorized no-op still spends the proof.                                                              |
| `first_passkey_enrollment` | One first-passkey enrollment start for the earning account; `ConsumeFirstPasskeyStartTx`                                                           | Zero passkeys and supported existing password. Existing contract is independent of `LOGIN_ENABLED`. Pending enrollment freezes its own credential challenge. |
| `mfa_enrollment`           | One MFA-enrollment start for the earning account; `ConsumeMFAEnrollmentStartTx`                                                                    | Usable enabled password login, protected admitted username, no enabled/configured TOTP, no passkeys.                                                         |
| `contact_change`           | Earning account plus exactly `email` or `phone`; `ConsumeContactStartTx`                                                                           | Usable password login/username. Separate SQL operation freezes and verifies the proposed new destination.                                                    |
| `contact_remove`           | Earning account plus exactly `email` or `phone`; removal-specific `ConsumeContactStartTx`                                                          | Present-email removal remains blocked by T27.                                                                                                                |

The first four fixed purposes are separate from the contact-management inventory.
The target is not an arbitrary client-supplied account or factor. Contact target
selection is frozen at challenge time. Selecting an existing contact's delivery
channel never lets a client supply a replacement old-contact destination.

All password/contact purposes require an active, nondeleted ordinary account,
an existing password, fresh exact-byte verification, zero passkeys, no enabled or
configured independent TOTP, no privileged role, a normal SID/JKT/version-bound
live session, and exact protected current contact evidence. Suspended, banned,
deleted, restricted/recovery, preauthentication, wrong-session/key/version and
expired/revoked authority are denied. Stronger requirements of the operation
still apply. A populated contact field is not verification evidence.

Existing actual-UV/TOTP Step-up retains its operation-specific scopes and
single-use checks. This service neither issues Step-up nor downgrades its scopes.
Registration links/codes, contact-login records, new-contact ownership, ARC,
MFA Backup Codes, repair proofs and another action's proof cannot substitute.
Saved-code family issuance/regeneration requires T28A's dedicated purpose;
none of the six purposes above grants it.

## Assessment and changes

The existing service already used random 32-byte canonical base64url proof
handles, digest-only purpose-specific SQL tables, account/SID/JKT/version checks,
complete typed contact-evidence HMACs, original OTP expiry on proof insertion,
and caller-owned READ COMMITTED consumption. Existing actual password, WebAuthn,
MFA and contact-manager transactions are reused. No second service, database
migration, new grant or retention policy is introduced.

Confirmed findings and their fixes:

| Severity         | Finding at the initial revision                                                                                                                                                                                            | Resolution and current source                                                                                                                                                                                                                                                                                                                                 |
| ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Medium           | Fixed-purpose `challenge` verified the password and waited for account locks before `contactcode.requestAction` started a fresh code TTL. A later session touch could allow the proof beyond the earlier session deadline. | Freeze the existing purpose/channel ceiling before password/admission work and take the minimum with both supplied and live session deadlines. `RequestBoundAction` can only preserve or shorten it. [Coordinator](../apps/identity-api/internal/actionproof/service.go#L298), [bounded delivery](../apps/identity-api/internal/contactcode/service.go#L315). |
| Medium           | Shared `eligible` rejected the enabled-MFA flag but did not reject configured TOTP secret material; MFA/contact paths already applied that stricter check.                                                                 | Reject configured independent-factor material throughout shared challenge/issuance/consumption. [Eligibility](../apps/identity-api/internal/actionproof/service.go#L230). This does not certify T17A's future privileged policy.                                                                                                                              |
| Low              | Private fixed-purpose dispatch defaulted unknown values to deletion. Public endpoints used constants, so no external purpose-substitution exploit was established.                                                         | Close the private challenge, verification and consumption inventories explicitly. [Purpose admission](../apps/identity-api/internal/actionproof/service.go#L391).                                                                                                                                                                                             |
| Low              | The fixed constructors accepted an all-zero contact binding key; MFA/contact constructors already rejected it.                                                                                                             | Apply the same zero-key refusal to fixed constructors. [Construction](../apps/identity-api/internal/actionproof/service.go#L109).                                                                                                                                                                                                                             |
| Medium           | The four older fixed-purpose paths used a durable claim but omitted its final SQL spend with proof issuance. A later lockout or expiry after the account wait was not checked at that spend boundary.                      | `VerifyBoundAction` requires the SQL claim interface and the exact claim is spent after the proof INSERT, in the same caller-owned issuance transaction. Redis-only codes cannot mint an action proof.                                                                                                                                                        |
| Verification gap | The standalone fixed-purpose SQL integration fixture still backed OTPs and password budgets with Redis; the HTTP password fixture likewise used Redis contact codes.                                                       | Use the actual T19A SQL ledger and durable password budgets in both fixtures, with narrow runtime grants in the standalone fixture. [SQL fixture](../apps/identity-api/internal/actionproof/integration_test.go#L277), [HTTP fixture](../apps/identity-api/internal/server/passwords_integration_test.go#L84).                                                |

The coordinator reuses one validated live-session snapshot when freezing the
deadline, avoiding a second preliminary lookup. Password hashing and delivery
remain outside account transactions. The first-passkey start also checks that
DELETE RETURNING preserves the exact row expiry, as MFA/contact start already do.

## Authority, lifetime and transaction contract

The proof preserves account identity, fixed purpose, target, parent SID, browser
JKT, earned security version, current verified channel/destination and complete
typed T14 evidence MAC. The durable contact-code record binds its original
challenge identity and deadline to the same context. Version changes invalidate
password evidence; current contact comparison invalidates changed associations
and provenance. Raw passwords, OTPs and proof secrets are not persisted in proof
rows, diagnostics or this evidence record.

Expiry is the original minimum of the existing channel/purpose TTL and the
earning session's supplied/live absolute and idle bounds, truncated to the
existing millisecond encoding. Verification, proof insertion, enrollment start,
session touches and consumption cannot restamp that deadline. There is no resend
or generation-reset operation in the fixed-purpose API: another challenge needs
another fresh password verification and pays the same durable budgets. Existing
generation-bearing new-contact/signup mechanisms retain T19A's own fences.

Runtime construction in [the server builder](../apps/identity-api/cmd/server/action_proofs.go#L118)
uses `contactcode.NewSQLStore(admission)` and the durable admission limiter.
Standalone unit fixtures explicitly inject a private verifier to test
cryptographic and dispatch behavior using Redis; those fixtures are not
PostgreSQL-authority evidence. The default verifier always requires SQL claims. Redis contact
state is not a runtime source of action authority or authoritative budget reset.
Legacy live sessions and generic Step-up remain their existing authority modes;
this delivery does not activate production SQL sessions.

The deciding consumer spends the exact proof in the caller's transaction with
the matching mutation or pending start. It never starts or finalizes another
account transaction. Global ordering remains username guard where required,
account advisory lock, user row, then child proof/operation state. Account and
contact checks use the supplied transaction. A known rollback preserves the
original proof and discards the mutation. A committed mutation spends the proof
even when acknowledgement is lost. Unknown issuance releases no handle; its
already committed contact-code claim cannot be replayed to mint another proof.
Unknown mutation does not retry, recreate a row or imply rollback. An independent
SQL witness can establish the actual result; it does not itself grant authority.

**Open boundary conflict.** The existing `locked` method calls `live`, which
uses `session.Manager.LookupByID` and `RedisStore.GetByID` in the retained session
mode. That is Redis network I/O while an account transaction/lock is held.
Hashing and providers remain outside those locks, but the request's broader
no-network-under-account-lock requirement is not satisfied at this inherited
session boundary. Removing that recheck would weaken revocation; replacing it
with the complete deciding primary-SQL session check is T22A integration, which
the task explicitly excludes. No such waiver, fallback or activation is added.
See `actionproof/service.go:211-227`, `session/manager.go:315-329` and
`session/redis.go:117` for that call chain. T22-C01 therefore stays open and the
PR remains draft even if the automated
workflow passes, pending an approved resolution of that boundary.

**T22A note, 2026-12-20.** The SQL action path now rechecks the primary
session inside the caller-owned transaction and does not call Redis
`LookupByID` under the account lock. The historical finding above remains the
baseline record. T22-C01 is not closed by that replacement. See
[the T22A record](t22a-deciding-transaction-verification.md).

T22A still owns comprehensive final primary-SQL session/grant/policy/target,
version, contact/evidence and deadline checks after every applicable lock wait
across all sensitive consumers. Existing frozen contact/enrollment authorization
retains its exact bindings and expiry for that integration. T22's focused checks
do not complete that downstream acceptance, T23A's repair barrier, T28A issuance,
T30A deletion authority, T38C UI, T42D failover or T41C activation.

## Verification checkpoint

Local toolchain: Node `24.18.0`, npm `11.21.0`, Go `1.26.5` with
`GOTOOLCHAIN=local`, Nx `23.1.0`, Linux amd64, CGO and GCC
`13.3.0` (Ubuntu `13.3.0-6ubuntu2~24.04.1`). The host default Go
`1.27.3` was not used. Full pinned golangci-lint runs in the hosted quality job;
the discovered host linter was not the required version and was not substituted.

The focused checks use Nx with `CI=true NX_DAEMON=false
NEXT_TELEMETRY_DISABLED=1` and the verified Node/Go directories on `PATH`:

```sh
git diff --check
npm exec -- nx exec -p schemas -- go -C "$PWD/apps/identity-api" test -race -json -count=1 ./internal/actionproof ./internal/contactcode
npm exec -- nx exec -p schemas -- go -C "$PWD/apps/identity-api" vet -tags=integration ./internal/actionproof ./internal/contactcode ./internal/server
npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/check-documentation.mjs" --references-only
```

The extra final fixture selection replaced the test filter with
`TestT22|TestFirstPasskeyRealHTTPEmailSMSIntegration|TestMFAIndependentSMSAndEmailChannelsCompleteEnrollmentAndDisableIntegration`.

Task-specific integration uses `startPortalServices` from the allowlisted portal
harness, creates fresh owned services, passes their private environment directly
to the child process and verifies `close().completed` in `finally`. Credentials
and raw JSON event logs remain outside Git. The selected Go invocation is:

```sh
go -C "$PWD/apps/identity-api" test -json -tags=integration -count=1 -timeout=15m ./internal/actionproof ./internal/server -run 'TestT22|TestPasswordHTTP'
```

`schemas` is the Nx execution anchor for these absolute `go -C` invocations so
the command runs once; `identity-api` also selects its dependency and repeats the
same command. Diagnostic repetitions are not additional unique-test coverage.

New tests include exact original session/TTL preservation, private purpose
refusal, malformed exact-byte input, configured-MFA denial, two actual HTTP
listeners with independent SQL/Redis connections, one concurrent authorized
password no-op, and real PostgreSQL connection loss before/after issuance and
mutation COMMIT. Primary-SQL synchronization observes actual advisory lock waits
before competing version/contact/lifecycle changes or proof expiry are released.

The pre-claim-spend checkpoint passed 69 unique tests/subtests across actionproof and
server, zero failures/skips, including all selected actual password HTTP tests.
The owned run `09fe37eac4521027584a25b059108f22` confirmed complete teardown.
After the claim-spend correction, the next focused pass passed 71
unique tests/subtests with zero failures/skips and complete owned teardown
(run `81d4deec05afc833996f21e60012b834`). Integration-tagged vet passed for
actionproof, contactcode and server. The final fixture/lockout/Redis-forgery pass passed 30 unique tests/subtests
with zero failures/skips and complete teardown (run `6cacd2df47ad52940355e67954c5be47`). It
also verified the existing first-passkey and MFA email/SMS success paths against
SQL claims. The final focused unit/race pass had 212 unique tests/subtests, zero
failures/skips.

The final hosted workflow must provide the unchanged full unit/race/lint/vet,
generated inputs, eight integration suites, thirteen race packages, retention,
browser regression, container and Compose inventories. Task-branch publication
is the sole expected skipped job. See the [verification skill](../.agents/skills/task-verification/SKILL.md).

| Criterion | Current acceptance status                                                                                                                                                                                            |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| T22-F01   | Implementation present; focused binding/deadline and real one-use evidence; final workflow pending.                                                                                                                  |
| T22-S01   | Existing substitution/category coverage plus new configured-MFA and closed-inventory tests; final workflow pending.                                                                                                  |
| T22-U01   | Final production-code unit/race pass: 212 unique tests/subtests, zero failures/skips across actionproof and contactcode. Dedicated saved-code issuance remains denied and owned by T28A; full hosted matrix pending. |
| T22-I01   | Real password HTTP mutation, no-op, rollback and existing enrollment/contact consumers; final workflow pending.                                                                                                      |
| T22-X01   | HTTP replica one-winner, real wire-level uncertain outcomes and deterministic SQL lock-wait matrix passed locally; full hosted matrix pending.                                                                       |
| T22-B01   | N/A for the service. T38C owns pinned-target/fresh-confirmation/uncertain-replay UI. Browser regressions still require hosted evidence.                                                                              |
| T22-D01   | Inventory, scope, API/data/operations and T22A/T28A boundaries recorded in this delivery.                                                                                                                            |
| T22-C01   | Open. Final hosted verification and the inherited network-under-account-lock boundary conflict need resolution before closure.                                                                                       |

## Source-bound checkpoint and delivery

Implementation checkpoint: `3bdd05a35de84df4abe107f4d7b6967a8e9ddd70`.
Pushed remote identity was confirmed. [Draft PR #19](https://github.com/hatefsystems/identity/pull/19)
targets `main`; merge and deployment are not authorized.

The shared T19A fault gate ran on that clean checkpoint with
`ACCEPTANCE_RUN_ID=t22-3bdd05a-contact-faults`:

```sh
npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/t19a-faults.mjs"
```

It passed one race-enabled test, zero failures/skips, observing all eight planned
transitions: Redis flush, corruption, eviction, restart, partition, failover,
PostgreSQL stop and recovery. SQL proof and budget state were preserved;
`cleanup.completed=true` and absence of the owned Docker resources were observed.
This is shared-admission infrastructure evidence. It does not turn the retained
legacy session mode into SQL authority or certify T42D recovery safety.

| Input                         | Files                | SHA-256                                                            |
| ----------------------------- | -------------------- | ------------------------------------------------------------------ |
| Source inventory              | Repository inventory | `24899fd9702816ea0e257279ed82145f613fcc1df4229f4d62ab087cb5992a47` |
| SQL generated Go              | 34                   | `bf1f44d0686e3b283f2e9aad6576814a4d2557319a49bab8b01b807422d039cb` |
| Protobuf generated Go         | 4                    | `75587d9200428ef0535ad7a880a20f341929b111b2be2db397629dd3118f5c2a` |
| Protobuf generated TypeScript | 3                    | `c13d5649d6d94d8a873d085c565d777ded166ae7647a5bc09c00e16f0eb90c50` |

The first [PR run](https://github.com/hatefsystems/identity/actions/runs/47657536704)
and [exact-SHA dispatch](https://github.com/hatefsystems/identity/actions/runs/47657602192)
failed integration-tagged lint: `staticcheck QF1001` on the new HTTP one-winner
assertion. Its correction sorts the two response statuses and still requires
exactly one `204` and one `403`. No production behavior or assertion is relaxed.
These failed runs remain historical evidence, not final acceptance. Other jobs
are allowed to finish; final verification of the correction is pending. The
corrected assertion passed its focused real HTTP race again. All six HTTP
replica/commit-fault tests and subtests also passed with `-race`, zero failures
or skips, and complete teardown (run `59ca7c0897ab95a739ce44b6ce2733b8`).

The Markdown formatter warned on all six pre-existing edited documents at both
the baseline and checkpoint. The new T22 record is formatted; `git diff --check`
and the live-tree documentation reference checker passed. Historical tables were
not reformatted wholesale. No lint gate or suppression was changed.

Next dependency work: assess T23 against its exact `T13, T14, T16` inputs.
T22A is not an unconditional next executable task: its dependency cell also
requires T17A, whose approved hardware/backup policy and actual device evidence
remain separate prerequisites. The session-lock conflict requires an approved
scope/dependency resolution; it is not silently assigned to an unready task.

No capacity or production-performance certification is claimed. No production
data was accessed; no deployment, merge, recovery activation or shared Redis
flush is authorized by these checks. Progress is delivered only to `origin/t22`
and a draft PR until the remaining mandatory evidence is resolved.
