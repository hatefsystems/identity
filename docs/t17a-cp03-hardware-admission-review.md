# T17A CP03 Hardware Admission and Independent Backup

## Recorded owner approval

On 2026-12-12 the owner approved D1–D6 as written at
`38ffb3a34a3ee043e8efa4007e092c7eb49eba7d`. The proposal text below records
the design at that revision. The owner separately authorized runtime
implementation and technical verification on `t17a` using repository-owned
disposable services and synthetic data. Start with an empty real-hardware
allowlist. Individual models, trust profiles, firmware and Windows Hello
configurations need required evidence and explicit approval. Synthetic trust
and virtual authenticators are restricted to disposable verification.

T17A-C01 stays open while independent device or other mandatory evidence is
outstanding. T41A-C01, T16A-C01 and T17-C01 stay open. T27 remains enforced and
T41C remains blocked. The approval does not authorize production activation,
real privileged provisioning, external notification delivery, shared database
migrations, merge or T18 implementation.

## Approval scope

Final proposal for owner approval, dated 2026-12-12. The [T17A backlog record](../.github/tasks/registration-single-contract-tasks.md#t17a)
and [approved development handoff](security-testing-and-readiness.md#approved-t17a-development-handoff)
identify the verified foundation and the disposable scope. This proposal covers
the privileged part of CP03. Ordinary primary authentication, independent MFA
and consumer code issuance retain their current owners and approvals.

Review baseline: `22d17ead9608afd94c22fe76de0cb728addf60e3` on main.
The T17 and closeout PRs are merged and the workflow succeeded on that revision.
Reuse that evidence for the foundation. T17-C01 stays open for independent
acceptance. CP03 design and applicable runtime implementation approvals are
pending. No model, firmware, browser, Windows deployment or hardware pair has
been admitted by this review. [PR #24](https://github.com/hatefsystems/identity/pull/24)
· [PR #25](https://github.com/hatefsystems/identity/pull/25)
· [Exact main workflow](https://github.com/hatefsystems/identity/actions/runs/48936143203)

## Implementation-level assessment

| Boundary at the verified revision        | Finding and proposed extension                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| WebAuthn ceremony and credential storage | The RP and origin checks, SQL challenge reservation, actual assertion UV and locked credential/key/counter checks are reusable. Current ordinary settings and persisted credential fields carry flags, AAGUID and attestation type without a retained trusted provenance decision. Add an explicitly privileged attested enrollment and assertion policy. Ordinary registration and existing credentials cannot mint privileged admission. [WebAuthn configuration](../apps/identity-api/internal/webauthn/webauthn.go) · [SQL login](../apps/identity-api/internal/webauthn/challenge_sql.go) · [Credential mapping](../apps/identity-api/internal/webauthn/credentials.go) |
| Account management and role grants       | The generic protection rule uses eligible credential count or configured TOTP. Management denies privileged self-service and production grants are closed. Preserve the launcher-backed operator, account locks, real-change revision fence, no-op semantics, audit attribution and transactional notices. Before any future grant, add a verified pair decision within that transaction. [Account protection](../apps/identity-api/internal/accountpolicy/policy.go) · [Management](../apps/identity-api/internal/accountpolicy/management.go) · [Role writer](../apps/identity-api/internal/rbac/operator.go)                                                              |
| Session and privileged use               | SQL issuance and normal authority are ordinary-only. Production admin startup and user-token paths keep the privileged category closed. Add a typed privileged completion and parent decision to the T16A SQL authority. Preserve browser binding and action-specific checks, and keep unsupported handlers closed. [CP02 contract](t16a-cp02-session-authority-review.md#capability-and-dependency-map) · [SQL authority](../apps/identity-api/internal/session/sql_authority.go) · [Account state](../apps/identity-api/internal/session/account.go) · [Admin startup](../apps/identity-api/cmd/server/admin.go)                                                           |
| gRPC and token consumers                 | Token validation checks live parent and account authority. The existing workload-gated permission lookup reports membership and permission data, which is insufficient for privileged human authorization. Preserve its wire contract and require an admitted consumer and an exact live privileged parent wherever privileged human authorization is used. Leave incompatible consumers closed under T42C. [gRPC service](../apps/identity-api/internal/identitygrpc/service.go) · [Token service](../apps/identity-api/internal/oidc/token/service.go)                                                                                                                     |
| Recovery                                 | The recovery and ordinary factor routes already have category fences. Apply the same authoritative exclusion to pending governed subjects and all alternate paths, including challenges and artifacts issued before an account's category changed. T28A still owns revocation of both saved consumer code families in the deciding transaction. [Recovery service](../apps/identity-api/internal/recovery/service.go) · [Security policy](authentication-and-recovery-policy.md#stable-invariants) · [T17 evidence](security-testing-and-readiness.md#t17-operator-attribution-and-role-fence)                                                                               |

## Proposed CP03 decisions

### D1. Hardware and actual user verification

- An eligible credential has cryptographically verified provenance for a
  non-exportable credential key generated and protected by approved hardware.
  The policy must identify the model/profile, key protection, approved
  local UV methods and firmware constraints. Accept physical FIDO2 security keys
  with a supported local PIN or biometric and permit Windows Hello only under
  D6. Physical touch alone is user presence. Browser or OS labels, AAGUID,
  authenticator attachment, transports, historical verification, signature
  counters, credential counts and backup flags do not establish provenance.
- Require actual signed UP and UV on enrollment, possession checks and every
  privileged WebAuthn assertion. Verify the challenge, ceremony type, exact
  allowed origin and RP ID hash, credential/account association, signature, and
  user handle where applicable. Bind the assertion to the server-held account,
  purpose, browser JKT, original deadline and applicable session or operation.
  Disallow cross-origin privileged ceremonies. A local PIN or biometric stays
  on the authenticator. The service records the signed UV result and the
  admitted profile, without claiming which UV method actually ran unless
  verified signed data establishes it.
- Require single-device credentials with BE=0 and BS=0 at creation and assertion.
  Reject inconsistent or changed flags, UP-only keys, synced credentials,
  software-only keys, virtual authenticators in the real trust policy and
  unknown or insufficient provenance. Consumer passwords, contact codes, TOTP
  and saved backup codes confer no privileged hardware evidence. Any other
  independently required factor and stronger operation rule remains in force.
  [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/)

### D2. Attestation and trust lifecycle

- Request direct attestation for approved profiles. Permit enterprise attestation
  only for an expressly approved managed profile and RP with any required privacy
  review and client configuration. Missing, stripped, `none`, self-attested,
  unsupported or untrusted results fail admission. Start with an empty
  allowlist. Candidate formats are certificate-backed `packed` for approved
  physical keys and `tpm` for a proven Windows profile. The conveyance preference
  and format name are inputs to verification.
- Verify bounded WebAuthn attestation parsing, statement signature and
  format-specific key/challenge binding, signed authenticator data, algorithms
  and certificate profile/path against approved attestation roots. For TPM
  require the certified public key to match the registered credential, with
  verified key origin and non-migratable hardware attributes under the approved
  profile. Constrain account credentials initially to ES256 or RS256 with RSA
  keys of at least 2048 bits. Each approved profile specifies allowed statement
  and chain algorithms. Use the existing pinned WebAuthn library for protocol
  verification and check its format-specific guarantees with fixtures. Require
  assurance from a trusted statement and the matching approved metadata. A
  chain to a generic OS or public TLS root alone is insufficient.
- Proposed trust source is the signed FIDO Metadata Service 3.1 BLOB. An equivalent
  manufacturer or managed-platform source requires explicit owner approval of
  the exact trust anchors, signatures, status and update rules. Pin the metadata
  signing trust independently of the authenticator attestation roots. Validate
  signature and chain, BLOB sequence, dates and status, and pin the selected entry
  and its verified root/batch or device binding against the approved profile.
  Update at least daily. Expire the usable snapshot by the earlier of its signed
  next-update bound or 48 hours since authenticated validation. Repeat use of the
  same signed revision cannot bypass its signed expiry. Reject rollback and
  different content at the same revision. Invalid imports do not replace a good
  snapshot. With no current trusted snapshot or mandatory status information,
  deny affected privileged decisions.
- Separate signed-feed validation from approval of models, roots and policy.
  An authorized publisher writes a verified snapshot and monotonic revision to
  PostgreSQL. Admission requires an owner-approved profile in that revision.
  The profile lists required current assurance statuses and verifiable
  firmware or configuration bounds. Deny when required status, update or
  revocation material cannot be validated.
  Effective revocation, UV bypass, compromise, loss report or withdrawal blocks
  matching credentials at admission and use. Scope by reliably attested batch,
  device or firmware where possible. Quarantine the whole affected profile if
  scope cannot be established. Unknown status relevant to eligibility requires
  review before use. Trust becoming available again does not clear individual
  revocations. Re-admission of affected hardware requires fresh evidence and
  explicit review on a newer approved revision. [FIDO Metadata Service](https://fidoalliance.org/specs/mds/fido-metadata-service-v3.1-ps-20250521.html)
  · [WebAuthn attestation verification](https://www.w3.org/TR/webauthn-3/)

### D3. Independent backup and initial enrollment

- Require one admitted primary and one separately admitted backup. Both keys
  meet D1 and D2, have separate credential keys and registration challenges, and
  are verified by separate actual-UV assertions. Bind both to distinct issued
  physical assets and independent custody. The backup stays accessible to the
  enrolled person if the primary device, its host or its normal storage is lost.
  It cannot depend on the same TPM, synced vault, cloud restore, or possession or
  unlock of the primary. Keep the devices separately stored. Two keys of the same
  approved model can satisfy physical independence, with the documented shared
  exposure to model, firmware and attestation-root revocation.
- Approve identity and custody through a governed enrollment operation with a
  verifier distinct from the enrollee and the role-grant actor. Record separate
  device identities through verified per-device attestation where available, or
  through witnessed enrollment on the known physical assets under controlled
  custody. A batch certificate ties an authenticator to a class or batch. For
  batch evidence require the verifier to observe each physical authenticator
  participating in its own ceremony on a controlled setup and operation of the
  backup with the primary absent. Bind that observation and separate custody
  record to both exact credential references and the operation. Registry asset
  identities are opaque, unique and verified by the enrollment process. Self-
  asserted inventory, two IDs on one device, repeated use of one asset and
  unverifiable custody fail.
- Start with a named, active, designated account with one current verified
  contact and native enrollment limited by a one-time scoped authorization.
  Operators may authorize enrollment for that exact subject and purpose. The
  subject must actually register and prove possession of both devices. Pending
  enrollment can stage only the two verified admissions. It grants no privileged
  session, role, token, generic Step-up or management capability. Bind the
  enrollment authorization to account/version and exact role. It expires
  after at most 30 minutes. Bind the final verified approval to the exact
  staged pair within that same deadline. Each ceremony and fresh proof expires
  at the earliest of five minutes, the parent deadline or an existing tighter
  bound. Require fresh assertions from both devices at initial role grant and
  consume the approval and exact pair evidence with the existing T17
  role/version/audit transaction. A role grant cannot upgrade an ordinary
  session. Require a new privileged login. The same grant rule applies to later
  privilege increases.

### D4. Issuance, use, replacement and loss

| Operation                            | Required authority                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Privileged login                     | Require one fresh actual-UV assertion from either member of the active pair and live admission of both, plus the account, contact and any independently required factor policy. Record the exact authenticator used and the current pair. Presence of the backup is continuously enforced as enrolled policy. Record no backup assertion unless it occurred.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Privileged session and use           | Bind the browser session to the exact typed SQL completion, original authentication time, account, JKT and original expiry. Recheck live admission of the asserted hardware and independent pair, contact/category/versions, primary availability and operation policy at protected HTTP bootstrap, admin/legal reads and mutations, capability or proof issuance/consumption, gRPC privileged user authorization and every applicable user-token boundary, including code issuance, exchange, refresh, and validation. Privileged use requires session-bound hardware UV from login or dedicated reauthentication no older than five minutes, subject to tighter limits. Require an additional one-use assertion for the exact purpose and target on privileged mutations and sensitive disclosures. Reauthentication and purpose proofs cannot extend original authority deadlines. |
| Consumer contracts                   | Keep user and workload principals distinct and retain RBAC, workload identity, exact audience, scope and binding checks. T42A/T42B and T42C own grants, interactive issuance and privileged consumer admission. No offline token, role claim, permission lookup, ordinary session or cached response can authorize privileged use once its live parent or pair fails. Privileged paths lacking the complete contract stay closed, including while admin HTTP is disabled.                                                                                                                                                                                                                                                                                                                                                                                                             |
| Planned replacement or removal       | Require a fresh actual-UV proof from one admitted retained member and a separately witnessed, attested and verified replacement under D3. Keep the old valid pair until the atomic swap. A voluntary removal may commit only if the resulting pair is independently admitted. Reassign a surviving backup to primary only as part of a fully verified swap, with an updated pair and new login. No interrupted or expired ceremony leaves a partial pair active.                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Loss, compromise or trust revocation | Allow immediate revocation through authorized incident handling even if it leaves no valid pair. Invalidate affected pending evidence and privilege immediately. One surviving trusted key can prove possession in the same narrowly scoped and witnessed replacement process. It alone cannot issue a privileged session, use an old session or open consumer recovery. A disabled/revoked hardware credential can never serve as that proof.                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Total loss and consumer exclusion    | With no surviving admitted hardware proof, lock out the governed account. Allow denial actions such as suspend, revoke and remove role only for containment. Pending and existing governed accounts, including an unresolved loss case after role removal, cannot use ARC, contact or password reset, backup-code issuance or redemption, or alternate enrollment, API, support or administrative operations to regain access. Never reclassify, reset, rebind, or issue a replacement account as a recovery shortcut. Any future total-loss procedure needs its own policy and independent approval. Keep production closed until T28A's required saved-family revocation is integrated.                                                                                                                                                                                             |

### D5. PostgreSQL decision and concurrency

- Reuse CP02 as the single source of authority for attempts, evidence,
  completion, parent sessions, replay, budgets and expiry. Add typed privileged
  records that link the immutable credential and key digest, verified attestation
  format/profile, approved trust revision and relevant chain references,
  admission validity and disposition, opaque asset and custody evidence, pair
  and generation. Session and purpose evidence must identify the actual
  assertion, selected credential and the exact pair/generation plus
  account/security/policy revisions and original deadlines. Foreign keys,
  uniqueness and lifecycle constraints must bind the same subject, distinct
  assets and credential IDs and committed evidence. Scope writers by role.
  Keep restricted audit references and the minimum chain information needed for
  revocation and review. No raw attestation, device identifiers, PINs,
  biometrics or credentials in browser artifacts, routine logs or public
  responses. Preserve legal holds and controlled retention.
- Privileged policy and trust revisions fence privileged evidence without
  making ordinary admission depend on the health of hardware metadata. On
  entering governed enrollment, fence the account's older consumer recovery
  authority in the account transaction. Require consumer issue, redemption
  and repair commits to recheck that boundary after taking the same account
  lock. Keep the separate T28A saved-family revocation requirement.
- Parse cryptography, verify hardware proof and fetch metadata outside the
  deciding transaction. Only staged bounded evidence crosses the transaction
  boundary. Extend the existing CP02 lock order: existing governance and
  username guards where applicable, the shared SQL policy guard, existing
  capacity guard where needed, account advisory lock, user row and then
  existing subordinate authority locks. Acquire any added pair and credential
  locks in the same deterministic order across writers. Extend T17 role grants
  to take the policy guard before account locks. Use an exclusive matching
  policy guard for policy/metadata publication so global revocation requires
  no per-account fan-out to take effect. Never upgrade that guard after an
  account lock is held. Denial-only changes need an authenticated, authorized
  actor and a healthy primary. They must be able to commit while the pair or
  trust snapshot is invalid, independently of any asynchronous notice or
  account sweep.
- After waits, re-read primary SQL for current policy, applicable status,
  pair/credential/counter, account/category, exact session or proof and
  original expiry before committing a grant, use or mutation. For read-only
  responses apply the live non-renewing decision in the same primary snapshot
  as the private projection. Commit resulting-state checks, evidence
  consumption, epoch/generation fences and audit with the mutation. A role or
  pair no-op preserves existing no-op rules. Unknown commit authorizes no
  success response or automatic retry of the mutation. Reconcile the original
  operation read-only, using its bounded evidence and caller binding. Test
  both orders of admission and revocation, concurrent removals, cross-replica
  promotion and replacement, stale policy, lock-wait expiry and uncertain
  outcomes.
- PostgreSQL unavailability or unsafe topology denies privileged issuance and
  use. Redis and replicas cannot bless a positive decision. Rollback closes
  affected admission before draining old writers and preserves policy versions,
  revocations, audit and replay fences. Restored state stays quarantined under
  CP02 and T42D. No restoration may resurrect withdrawn trust or a spent proof.
  [CP02 transaction protocol](t16a-cp02-session-authority-review.md#transaction-protocol)

### D6. Physical security keys and Windows Hello

- First candidate for admission is a pair with a physical FIDO2 security key
  as the backup. Exercise two distinct physical FIDO2 devices on the exact
  supported browser/OS, RP and configured transport, with real native PIN or
  biometric prompts, network and SQL authority. Witness separate registration,
  valid attestation paths and fresh UV, then operate the backup with the
  primary absent. Exercise cancel, no UV, software/sync denial, lost-primary
  revocation, replacement, stale session clearing and total-loss denial.
- Windows Hello is eligible as a primary only for an explicit managed Windows,
  browser and TPM profile whose actual WebAuthn response supplies trusted
  credential-bound evidence of hardware generation and protection, with live
  local UV for the RP. The backup must be a separate approved physical security
  key. A TPM inventory report, Windows Hello prompt, Microsoft/Entra profile,
  platform UV, a known AAGUID or a software implementation using the same
  UI cannot establish the key's provenance for Identity. If the exact tested
  path supplies no usable attestation or an insufficient attestation format,
  require observed denial and leave the profile disabled. Enabling Windows
  Hello needs positive observed proof on the exact supported path.
  [Windows WebAuthn APIs](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/webauthn-apis)
  · [Microsoft Entra Windows passkey profiles](https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-entra-passkeys-on-windows)
- An independent reviewer records the exact source/generated/image identities
  where applicable, policy revision and trust snapshot, device class/model and
  reliably observed firmware/TPM and OS/browser versions, attestation format
  and sanitized chain references, result, UV observation and witnessed custody
  with opaque test assets. Use synthetic accounts and controlled services.
  Record separately the physical key and Windows Hello outcomes, including
  combinations unavailable for observation. Mandatory unobserved hardware
  results keep the corresponding criterion open. Synthetic attestation vectors
  and virtual browser results supply automated coverage only.

## Acceptance and owner decision

The table records the proposal's acceptance state at approval. See the
[runtime implementation and evidence record](security-testing-and-readiness.md#t17a-trust-and-governance-foundation)
for subsequent verification and remaining work.

| Item                            | Required final-source evidence                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Current state                                                  |
| ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| GATE01 and T17A-F01/U01/I01/X01 | Run focused policy/format vectors, real PostgreSQL cross-replica and HTTP/gRPC/session/token cases, and the applicable Nx/hosted suites required by task-verification. Include signed trusted and invalid chains, missing/stale/rolled-back metadata, software/sync and same-hardware rejection, independently admitted pair, spent and replaced evidence, admin feature disabled, deterministic lock races and commit faults. Record exact source, commands, toolchains, artifact identities, counts, zero mandatory skips and owned cleanup. | Executable hosted evidence is recorded for delivery head `fbd413b`. Disclosure remediation needs its own workflow. Independent hardware evidence remains open. |
| GATE02 and T17A-S01/X01         | Demonstrate fail-closed authority across all mounted or alternative endpoints and applicable feature combinations. Preserve same-origin and secure cookie behavior, request/session/browser JKT and purpose bindings, one-use checks, privacy/redaction, original absolute deadlines, SQL-only decisions and unchanged stricter protections. Include consumer recovery/code exclusions, lockout with no surviving hardware, Redis loss/corruption, SQL outage and safe rollback.                                                               | Disposable hosted denial and fault evidence is recorded. The three confirmed disclosure defects are remediated on the following head. Physical and production acceptance remain open. |
| GATE03 and T17A-B01             | Show truthful denied/unavailable/locked outcomes, privacy clearing after pair loss or role revocation, and correct independent ordinary sessions. Verify typed English and Persian, keyboard/focus/status, light/dark and responsive views, no-JavaScript safety and structural masks. Record independent native screen reader/zoom/bfcache and qualified Persian/security/legal/ingress observations wherever required. Run D6 on real devices with independent review following the existing gate requirements.                              | Virtual bilingual browser evidence is recorded. Native, device and deployed acceptance remain open. |
| T17A-D01/C01                    | Record approved policy and actual provider/profile/backup evidence, link the implemented contracts and complete all conjunctive criteria and applicable independent gates. No AAL3, FAL or general conformance claim follows from this package or a green workflow.                                                                                                                                                                                                                                                                            | CP03 D1–D6 are approved. T17A-C01 stays open. |

The owner can approve D1–D6 as one package by naming the reviewed document
revision and recording any amendments. Separately record authorization for
bounded runtime implementation on `t17a`, restricted to owned disposable
services and synthetic data. Open model profiles only on their explicitly
approved attestations and verification evidence. T41A-C01, T16A-C01 and
T17-C01 stay open. T27 remains enforced and T41C remains blocked. Production
activation, real privileged provisioning and merge need separate owner
authorization. [CP03 and shared gate definitions](../.github/tasks/registration-single-contract-tasks.md#per-record-delivery-rules)
· [Readiness matrix](security-testing-and-readiness.md#required-test-matrix)


## Technical closeout scope

The disposable implementation covers scoped administrative and legal action
proofs, protected consumer denial, and live virtual-authenticator browser
checks. Its [technical acceptance record](security-testing-and-readiness.md#t17a-technical-acceptance)
binds workflow 49101983801 to delivery head
`fbd413b30614723913c0ea9fe78d68edf05ead52` and tested merge
`fbeefff9dc84e6ed484e202725eb22367145bd42`. The hardware allowlist remains
empty. Independent physical-device, native accessibility, Persian security
and legal, and deployed-ingress review remain open under T17A-C01.

The independent review of that delivery head confirmed three D4 disclosure
defects. Migration 26 and the privileged hold-history, filtered-hold and
transparency-review gates close them. That remediation has its own automatic
workflow and does not close T17A-C01.

The owner approved the [limited T18 dormant-foundation handoff](security-testing-and-readiness.md#approved-limited-t18-dormant-foundation-handoff)
on 2026-12-13. It does not start T18 implementation.
