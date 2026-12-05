# T20 GATE03 review and manual acceptance record

Review date: 2026-12-05 (Asia/Tehran). **T20-C01 remains open.** This is an
AI source review and an executable manual checklist, not independent human
Persian or accessibility acceptance. No runtime defect was confirmed or changed.

## Source and reused evidence

Reviewed implementation: `f896b4d30cd5c77af89880e6e30364b6b8644985` on `t20`.
The [existing successful workflow](https://github.com/hatefsystems/identity/actions/runs/47488547272)
tested merge checkout `97950271507c46a09af6c7cf9396cdeb2e8fc06e`, whose Git
tree equals the implementation head. Its 33 applicable jobs passed; publication
was the single expected skip. Its acceptance source SHA-256 is
`42d90e0077d879d7a5f53853e3f05b8828f9c815d1a576b2dcd6dccd58591b3e`.
These results are reused for the unchanged runtime, not relabeled as new native
observations or a run on a later documentation commit.

| Reviewed file                                   | SHA-256 at the implementation head                                 |
| ----------------------------------------------- | ------------------------------------------------------------------ |
| `apps/web/messages/auth.ts`                     | `9e28873bee6a956bf87f25d67bfd591d763ca601e0e3d64ff709954e74cdfb48` |
| `apps/web/messages/errors.ts`                   | `023b779c09023484a10cbaf6208264644e5f72098af6d831ff00d462b012a3c5` |
| `apps/web/app/_components/login.tsx`            | `97965aa1a8ea85b918f1cf5a73760a0143876f29a9f5ac8debfb02770d97e787` |
| `apps/web/app/_lib/portal/login-coordinator.ts` | `ee1b36c10b21f61428762b37dda6977c2ba7863bda6fed420edbb6674abeca83` |

The prior bilingual login reports contain six primary-login journeys and six
retirement layout/theme cases per locale, no-JavaScript checks, keyboard names,
privacy clearing and no bootstrap/fallback. Their actual automated back
navigation is useful evidence, but neither it nor injected page events prove
native bfcache admission, Orca speech, or native browser zoom.

## Current observation status

| Requirement                                              | This review                                  | Evidence and limitation                                                                                                                                                                    |
| -------------------------------------------------------- | -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Persian source semantics                                 | Reviewed by AI; no confirmed blocking defect | 84 catalog leaves below, their English meanings, live route/component selection, and the 17 retired login keys. Human sign-off is still missing.                                           |
| Qualified independent Persian review                     | NOT RUN                                      | No qualified human reviewer or signed findings were provided.                                                                                                                              |
| Native screen reader                                     | NOT RUN / tooling blocked                    | `orca --version` returned 46.1; `firefox --version` returned 161.0. A Wayland desktop session exists, but native-app control is disabled in this chat. Installation is not an observation. |
| Native 200% / 400% zoom                                  | NOT RUN / tooling blocked                    | The supported browser inventory returned `The browser access host is unavailable`. No browser zoom action or percentage was observed.                                                      |
| Actual native back/forward and bfcache                   | NOT RUN / tooling blocked                    | No interactive browser was available. No `pageshow.persisted=true` transition was observed.                                                                                                |
| Retired contact flow through native AT/cache interaction | NOT RUN                                      | Existing server/browser denials are reused; no new native interaction result is claimed.                                                                                                   |

No desktop-control workaround, synthetic accessibility pass, emulated zoom, or
dispatched lifecycle event was used to substitute for these observations.

## Persian source findings

The reviewed vocabulary distinguishes `گذرواژه` (password), `کلید عبور`
(passkey), `نام کاربری` (username), `برنامهٔ رمزساز` (authenticator app),
`نشست` (session), and `بازنشانی گذرواژه` (password reset). No retained live
instruction offers delivered email/SMS codes as a primary login method.

- `auth.login.ordinaryMethods` admits username/password or passkey. The disabled
  password feature uses `auth.pages.login.description` instead; its statement
  that password login is unavailable is conditional, not contradictory copy.
- `auth.login.mfaRequired` requires the current six-digit authenticator code
  and says no session has been issued. The retained field hint explicitly
  excludes email/SMS codes. The SQL-mode unavailable message does not imply an
  unfinished MFA path works.
- Expired, closed and unconfirmed messages require a deliberate fresh sign-in.
  Unconfirmed copy preserves the possibility that issuance already happened;
  it does not promise failure, restoration, retry, or recovery.
- The actual forgot/reset routes mount `UnavailableAuthScreen`, not the dormant
  generic reset forms. Their Persian page descriptions explicitly deny reset
  email requests, link verification and password changes. The link back to
  `/login` offers an explicit choice; it is not automatic authentication.
- TOTP numeric normalization preserves ASCII wire digits; the field hint and
  validation message do not admit a delivered contact OTP as independent MFA.
- Passkey pending/cancelled/unconfirmed messages distinguish a local cancellation
  before verification is sent from an uncertain result after it may have been
  sent. Neither promises portal access before session verification.
- Field labels, password visibility names, form labels, error/status text and
  metadata have Persian equivalents. Source associations and live regions were
  inspected; pronunciation, focus announcements and virtual-buffer behavior
  require the native human checks below.

The wording `تلاش دوبارهٔ صریح` is somewhat formal but retains the deliberate
retry meaning; this is a human editorial question, not a confirmed security
defect. No stylistic catalog rewrite was made during acceptance review.

The following `auth.login` keys are absent in both live catalogs after T20:
`description`, `methods`, `passwordMethod`, `contactMethod`, `contactLabel`,
`channel`, `email`, `sms`, `destinationHint`, `requestCode`, `deliveredLabel`,
`deliveredCode`, `deliveredHint`, `emailRequested`, `smsRequested`,
`verifyDelivered`, `codeFailure`. The coordinator has no delivered-code state
or request/verify operation. Static absence does not certify a native browser's
cache behavior.

## Manual setup and evidence requirements

Use an isolated, disposable local acceptance environment owned by the existing
portal harness, with `login: true`, `admin: false`, and no production data.
Build the existing `web:build-login-acceptance` target so the password/TOTP T20
surface is actually present. Use the existing API/fixture/notifier build targets
and `startPortalHarness` lifecycle; this checklist does not authorize adopting
the development Compose databases or changing global browser/system settings.
The default-off build alone does not exercise the enabled login form.

Use ordinary password-only and password-plus-required-TOTP fixtures supplied
privately by the run owner. A software authenticator fixture is sufficient;
physical authenticator qualification is outside this review. Do not put fixture
credentials, TOTP seeds/codes, preauthentication handles, cookies, browser keys,
private profile fields, HARs or raw storage/audio dumps into the evidence file.
The harness owner must keep the environment alive for the manual session and
then call its close lifecycle and retain the sanitized completed-teardown result.
Use the run-owned HTTPS certificate through an approved isolated-browser setup;
do not weaken the application's CSP, origin/cookie protections or cache policy.

Record before and after: reviewer name/role, date/time zone, checkout SHA and
dirty status, runtime/image/build identity, browser/version/profile, Linux desktop
and display server, Orca/version, selected Persian-capable speech engine/voice,
physical window size and desktop scaling. Record only sanitized observations.
A human Persian reviewer and a native AT reviewer may be different people.
Do not describe either as independent unless that independence is established.

For each item record **PASS / FAIL / NOT RUN / NOT OBSERVED**, actual steps,
expected versus observed behavior, and a redacted evidence reference. An empty
checkbox is not a pass. New findings must identify whether copy, runtime,
browser/AT support, or environment caused the problem.

## Owner checklist

### P: independent Persian review

- [ ] P01: A qualified Persian reviewer reads every inventory leaf below against
      its English source and the stated runtime context. Record per-key exceptions,
      terminology and naturalness findings, identity/role and an explicit sign-off.
- [ ] P02: In the actual Persian UI, review password-enabled and disabled login,
      required-MFA instructions, errors, expired/closed/unconfirmed feedback,
      password-loss guidance, titles, hints and accessible names. Confirm that
      contact ownership, login, MFA and recovery are never conflated.
- [ ] P03: Confirm that dormant reset-template claims and the 17 retired contact
      login messages are not exposed through live routes, keyboard traversal,
      screen-reader links/forms lists, history or restored pages.

### A: actual native Orca/browser acceptance

- [ ] A01: Start Orca in the Linux desktop and use its normal speech/browse/focus
      modes in a supported native Chromium or Firefox profile. Confirm that speech
      is actually audible and the Persian voice reads meaningful Persian. An AX
      dump, installed package, English pronunciation fallback or silent speech
      dispatcher is insufficient.
- [ ] A02: In en and fa-IR, traverse `/login` using only keyboard and screen-reader
      headings, links and forms lists. Confirm page language, one task heading,
      correct username/password labels and hints, password masking and show/hide
      state announcements, visible focus, logical order, no trap and no contact-code
      login selector/action. Do not record spoken fixture values.
- [ ] A03: Submit empty/invalid credentials. Confirm the first invalid field is
      focused, its error is associated and understandable, pending/status/error
      announcements are not lost, and navigation or language changes create no
      automatic login request or fallback.
- [ ] A04: Complete only the password primary for a required-MFA fixture. Confirm
      the original MFA instruction is announced, the field is named `Authenticator
code` / `کد رمزساز`, and its hint excludes email/SMS. Confirm there is no normal
      portal/session before complete policy. Navigate away and return; entered code
      and obsolete pending authority must not be read, restored or submitted.
- [ ] A05: Follow password-loss guidance and Back/Forward with Orca. Confirm the
      unavailable-reset heading/description and explicit login link, no reset form
      or contact-code login, no private data in the virtual buffer and no silent
      alternative authentication. Review cancellation/uncertain/expired feedback
      using run-owned conditions, without automatically replaying authentication.

### Z: native browser zoom and reflow

- [ ] Z01: At a recorded desktop window width around 1280 pixels and fixed OS
      scaling, use the browser's own menu/shortcut to set **100%, 200%, then 400%**.
      Record the percentage displayed by the browser. Do not use CSS zoom, transforms,
      font resizing, device-scale-factor or viewport emulation as a substitute.
- [ ] Z02: At each zoom, both locales and light/dark appearances, inspect login,
      password-loss guidance, validation and required-MFA/terminal feedback. Confirm
      all labels, messages, links, focus outlines and actions remain readable and
      reachable, with no clipping/overlap, hidden action, two-dimensional page
      scrolling or keyboard trap. Around 400%, record actual effective content
      width rather than assuming it equals 320 CSS pixels.
- [ ] Z03: Repeat keyboard/Orca navigation at 200% and 400%, including error focus
      and explicit restart. Restore the isolated browser profile to its initial zoom.

### N: real navigation, private clearing and cache behavior

- [ ] N01: Type only disposable draft identifiers/passwords, then use actual
      browser Back/Forward buttons or Alt+Left/Right across login and password-loss
      pages. Repeat while primary authentication is pending and while MFA is
      pending. Observe the earliest visible restored frame and Orca's virtual buffer:
      no credentials, entered codes, contact-login controls, old success state or
      automatic API replay may reappear.
- [ ] N02: Observe actual `pageshow` / `pagehide` events during those native
      traversals, recording only the event name, `persisted` boolean and a coarse
      timestamp. Do not dispatch events. A navigation timing entry of `back_forward`
      alone does not prove bfcache. A small read-only diagnostic listener may observe
      real events; record whether developer tools were open, since tools can affect
      cache eligibility. Persisted restoration requires `pageshow.persisted=true`.
- [ ] N03: If no persisted restoration occurs, record browser-reported exclusion
      reasons and successful ordinary native navigation separately. Leave bfcache
      **NOT OBSERVED**; do not force eligibility by changing no-store/CSP/cookies,
      disable security protections or silently mark the case N/A.
- [ ] N04: In a disposable password-authenticated session, show private portal
      content, navigate away, revoke/sign out from a second tab through the real UI,
      and return using native history. Confirm old private content is absent both
      visually and in Orca, and the protected request denies obsolete authority.
      Repeat after the original preauth deadline expires. Record status/counts only,
      not request bodies, handles or cookies.
- [ ] N05: Use Orca headings/links/forms lists after each return/reload. There must
      be no delivered-code primary action, hidden contact-login form or recovery
      promise. Do not recreate an old vulnerable issuer to manufacture a cached page.
      Historical Redis/contact-token denial remains backed by the existing real
      service tests; native observation must not be overstated as new server proof.
- [ ] N06: Confirm teardown of only the manual run's browsers, API processes,
      containers, volumes and certificate material. Preserve unrelated desktop apps
      and development services.

## Policy, task acceptance and merge status

[GATE03](../.github/tasks/registration-single-contract-tasks.md#per-record-delivery-rules)
requires independent observations, and T20-C01 explicitly requires GATE03.
The task's [readiness record](security-testing-and-readiness.md#t20-contact-ownership-without-login)
also says not to close T20-C01 on a green shared workflow alone. This review does
not waive or reclassify those requirements.

[AGENTS.md](../AGENTS.md) separates merges from implementation authorization and says never to
merge without explicit authorization. It supplies no standing acceptance-open
technical-merge exception for T20. An owner wishing to merge technically with
acceptance still open would need an explicit, recorded merge-only exception
acknowledging the unmet gates, preserving C01 open and production blocks. Such
an exception is not granted or established by this review; a ready-for-review
button or GitHub's clean mergeability is not that approval.

The owner marked PR #16 ready for review at 2026-12-05 06:42:58 UTC; the observed
metadata is non-draft. That deliberate state is preserved. **Implementation is
technically verified; mandatory T20 acceptance is incomplete; no unconditional
merge recommendation is issued.** No merge or deployment was requested here or
performed. Physical authenticators, provider delivery, deployed ingress and
downstream activation gates are outside this review.

## Reviewed Persian inventory

These 84 leaves are AI-reviewed source text, not human approval. The inventory
includes the directly changed T20 messages and supporting login/MFA/error
instructions and accessible labels. Some generic form messages are not mounted
by the live route; source presence is not a runtime capability claim.

| Catalog key                         | Persian source text                                                                                                                                                                                                         |
| ----------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `auth.home.signIn`                  | ورود                                                                                                                                                                                                                        |
| `auth.home.register`                | ایجاد حساب                                                                                                                                                                                                                  |
| `auth.pages.login.metadata`         | ورود \| هویت هاتف                                                                                                                                                                                                           |
| `auth.pages.login.title`            | ورود به هاتف                                                                                                                                                                                                                |
| `auth.pages.login.description`      | با کلید عبور وارد حساب خود شوید. ورود با گذرواژه هنوز در دسترس نیست.                                                                                                                                                        |
| `auth.pages.login.new`              | تازه به هاتف پیوسته‌اید؟                                                                                                                                                                                                    |
| `auth.pages.forgot.metadata`        | بازنشانی گذرواژه در دسترس نیست \| هویت هاتف                                                                                                                                                                                 |
| `auth.pages.forgot.title`           | بازنشانی گذرواژه در دسترس نیست                                                                                                                                                                                              |
| `auth.pages.forgot.description`     | بازنشانی گذرواژه در دسترس نیست. در اینجا نمی‌توان ایمیل بازنشانی درخواست کرد.                                                                                                                                               |
| `auth.pages.reset.metadata`         | بازنشانی گذرواژه در دسترس نیست \| هویت هاتف                                                                                                                                                                                 |
| `auth.pages.reset.title`            | بازنشانی گذرواژه در دسترس نیست                                                                                                                                                                                              |
| `auth.pages.reset.description`      | بازنشانی گذرواژه در دسترس نیست. این صفحه نمی‌تواند پیوند بازنشانی را تأیید کند یا گذرواژه را تغییر دهد.                                                                                                                     |
| `auth.pages.totp.metadata`          | ورود با رمزساز در دسترس نیست \| هویت هاتف                                                                                                                                                                                   |
| `auth.pages.totp.title`             | ورود با رمزساز در دسترس نیست                                                                                                                                                                                                |
| `auth.pages.totp.description`       | این صفحه تأیید ورود فعالی ندارد. به صفحهٔ ورود بازگردید؛ اگر حساب شما به کد رمزساز نیاز دارد، پس از مرحلهٔ نخست ورود، کد را همان‌جا وارد کنید. در اینجا کدی وارد نکنید.                                                     |
| `auth.pages.passkey.metadata`       | ورود با کلید عبور \| هویت هاتف                                                                                                                                                                                              |
| `auth.pages.passkey.title`          | ورود با کلید عبور                                                                                                                                                                                                           |
| `auth.pages.passkey.description`    | از کلید عبوری که از قبل روی دستگاه یا کلید امنیتی خود ذخیره کرده‌اید استفاده کنید.                                                                                                                                          |
| `auth.pages.returnSignIn`           | بازگشت به ورود                                                                                                                                                                                                              |
| `auth.fields.password`              | گذرواژه                                                                                                                                                                                                                     |
| `auth.fields.code`                  | کد رمزساز                                                                                                                                                                                                                   |
| `auth.fields.codeHint`              | کد شش‌رقمی برنامهٔ رمزساز خود را وارد کنید، نه کد ایمیل یا پیامک.                                                                                                                                                           |
| `auth.fields.showPassword`          | نمایش گذرواژه                                                                                                                                                                                                               |
| `auth.fields.hidePassword`          | پنهان‌کردن گذرواژه                                                                                                                                                                                                          |
| `auth.availability.notice`          | برای ورود به حساب موجود از کلید عبور استفاده کنید، یا با تأیید ایمیل، تلفن و کلید عبور حساب بسازید.                                                                                                                         |
| `auth.login.username`               | نام کاربری                                                                                                                                                                                                                  |
| `auth.login.usernameHint`           | از نام کاربری حساب خود استفاده کنید، نه نشانی ایمیل یا شمارهٔ همراه.                                                                                                                                                        |
| `auth.login.usernameRequired`       | نام کاربری خود را وارد کنید.                                                                                                                                                                                                |
| `auth.login.usernameInvalid`        | نام کاربری معتبری وارد کنید.                                                                                                                                                                                                |
| `auth.login.pending`                | در حال پردازش مرحلهٔ ورود...                                                                                                                                                                                                |
| `auth.login.failure`                | این مرحلهٔ ورود کامل نشد. پیش از تلاش دوبارهٔ صریح، اطلاعات خود را بررسی کنید.                                                                                                                                              |
| `auth.login.ordinaryMethods`        | با نام کاربری و گذرواژه یا کلید عبور وارد شوید.                                                                                                                                                                             |
| `auth.login.mfaUnavailable`         | ورود با کد برنامهٔ رمزساز در حال حاضر در دسترس نیست.                                                                                                                                                                        |
| `auth.login.mfaRequired`            | ورود را همین‌جا با کد شش‌رقمی فعلی برنامهٔ رمزساز خود تکمیل کنید. هنوز نشستی صادر نشده است.                                                                                                                                 |
| `auth.login.checkingSession`        | در حال بررسی نشست پیش از بازکردن درگاه...                                                                                                                                                                                   |
| `auth.login.expired`                | این تأیید دیگر قابل استفاده نیست. هنگامی که آماده هستید ورود جدیدی آغاز کنید.                                                                                                                                               |
| `auth.login.closed`                 | این صفحه تأیید ورود را پاک کرده است. هنگامی که آماده هستید ورود جدیدی آغاز کنید.                                                                                                                                            |
| `auth.login.unconfirmed`            | نتیجهٔ این مرحلهٔ ورود تأیید نشده است. ممکن است ورود انجام شده باشد. درخواست تکرار نشده و تأیید آن پاک شده است. ورود جدید را فقط هنگامی که آماده هستید آغاز کنید.                                                           |
| `auth.login.restart`                | آغاز ورود جدید                                                                                                                                                                                                              |
| `auth.login.noScript`               | برای ورود امن، جاوااسکریپت لازم است. بدون آن هیچ گذرواژه یا کدی ارسال نمی‌شود.                                                                                                                                              |
| `auth.validation.passwordRequired`  | گذرواژهٔ خود را وارد کنید.                                                                                                                                                                                                  |
| `auth.validation.code`              | دقیقاً شش رقم انگلیسی (0-9) وارد کنید.                                                                                                                                                                                      |
| `auth.forms.rateLimited`            | تعداد تلاش‌ها بیش از حد است. بعداً دوباره تلاش کنید.                                                                                                                                                                        |
| `auth.forms.login.label`            | ورود با گذرواژه                                                                                                                                                                                                             |
| `auth.forms.login.submit`           | ورود با گذرواژه                                                                                                                                                                                                             |
| `auth.forms.login.pending`          | در حال ورود...                                                                                                                                                                                                              |
| `auth.forms.login.success`          | ورود انجام شد.                                                                                                                                                                                                              |
| `auth.forms.login.error`            | ورود انجام نشد. اطلاعات خود را بررسی و دوباره تلاش کنید.                                                                                                                                                                    |
| `auth.forms.login.separator`        | یا از گذرواژهٔ خود استفاده کنید                                                                                                                                                                                             |
| `auth.forms.login.forgot`           | گذرواژه را فراموش کرده‌اید؟                                                                                                                                                                                                 |
| `auth.forms.totp.label`             | تأیید با رمزساز                                                                                                                                                                                                             |
| `auth.forms.totp.submit`            | تأیید کد                                                                                                                                                                                                                    |
| `auth.forms.totp.pending`           | در حال تأیید کد شما...                                                                                                                                                                                                      |
| `auth.forms.totp.success`           | تأیید کد انجام شد.                                                                                                                                                                                                          |
| `auth.forms.totp.error`             | کد تأیید نشد. از کد فعلی برنامهٔ رمزساز خود استفاده و دوباره تلاش کنید.                                                                                                                                                     |
| `auth.passkey.continue`             | ادامه با کلید عبور                                                                                                                                                                                                          |
| `auth.passkey.use`                  | استفاده از کلید عبور                                                                                                                                                                                                        |
| `auth.passkey.intro`                | برای حساب موجود از اثر انگشت، تشخیص چهره، پین دستگاه یا کلید امنیتی استفاده کنید. دستگاه شما حساب را انتخاب می‌کند؛ نیازی به ایمیل نیست.                                                                                    |
| `auth.passkey.pending`              | درخواست کلید عبور را تکمیل کنید. پیش از بازشدن درگاه، نشست شما بررسی می‌شود.                                                                                                                                                |
| `auth.passkey.verifying`            | در حال تأیید کلید عبور...                                                                                                                                                                                                   |
| `auth.passkey.cancel`               | لغو ورود                                                                                                                                                                                                                    |
| `auth.passkey.cancelled`            | ورود در این صفحه پیش از ارسال تأیید کلید عبور لغو شد. هنگامی که آماده هستید دوباره آغاز کنید.                                                                                                                               |
| `auth.passkey.notCompleted`         | ورود کامل نشد. ممکن است درخواست کلید عبور بسته شده، مهلتش پایان یافته یا در دسترس نبوده باشد. هنگامی که آماده هستید دوباره آغاز کنید.                                                                                       |
| `auth.passkey.unconfirmed`          | نتیجهٔ ورود تأیید نشده است. ممکن است تأیید هویت انجام شده باشد، اما این صفحه نتوانست نشست شما را تأیید کند. درخواست تکرار نشده است. ورود جدید را فقط هنگامی که آماده هستید آغاز کنید.                                       |
| `auth.passkey.noScript`             | برای ورود امن با کلید عبور، جاوااسکریپت لازم است. بدون آن هیچ اطلاعات ورودی ارسال نمی‌شود.                                                                                                                                  |
| `errors.uncertain`                  | پاسخ دریافت نشد. ممکن است عملیات پیش‌تر انجام شده باشد. پیش از آغاز عملیات جدید، وضعیت ذخیره‌شده را تازه‌سازی کنید.                                                                                                         |
| `errors.keyUnavailable`             | فضای امن نگهداری کلید مرورگر در دسترس نیست. دسترسی به IndexedDB و Web Crypto را فعال کنید و دوباره وارد شوید. اگر فضای ذخیره‌سازی سایت آسیب دیده است، پیش از ورود آن را پاک کنید. ادامهٔ دسترسی بدون کلید مرورگر ممکن نیست. |
| `errors.unsupported`                | کلیدهای عبور به مرورگر پشتیبانی‌شده و اتصال امن نیاز دارند. برای ادامه از مرورگر پشتیبانی‌شده استفاده کنید.                                                                                                                 |
| `errors.cancelled`                  | درخواست کلید عبور لغو شد یا مهلت آن پایان یافت. برای تلاش دوباره، تأیید هویت جدیدی آغاز کنید.                                                                                                                               |
| `errors.authenticatorSecurity`      | استفاده از کلید عبور در این مبدأ ممکن نشد. نشانی امن سایت را بررسی کنید و دوباره تلاش کنید.                                                                                                                                 |
| `errors.invalidCredentialsWebauthn` | تأیید هویت ناموفق بود یا منقضی شد. تأیید جدید با کلید عبور و پین دستگاه یا زیست‌سنجی را آغاز کنید.                                                                                                                          |
| `errors.challengeInvalid`           | فرایند کلید عبور منقضی شد یا قابل تأیید نبود. با تأیید هویت تازه دوباره آغاز کنید.                                                                                                                                          |
| `errors.userVerificationWebauthn`   | این عملیات به کلید عبور همراه با تأیید پین دستگاه یا زیست‌سنجی نیاز دارد.                                                                                                                                                   |
| `errors.noFactorWebauthn`           | این عملیات به کلید عبور همراه با تأیید پین دستگاه یا زیست‌سنجی نیاز دارد. روش مناسب تأیید با کلید عبور در دسترس نیست. می‌توانید کلیدهای عبور را در بخش امنیت مدیریت کنید.                                                   |
| `errors.sessionChanged`             | نشست مرورگر تغییر کرده است. داده‌های خصوصی پاک شدند. پیش از ادامه، نشست فعلی را تأیید کنید.                                                                                                                                 |
| `errors.sessionRequired`            | نشست شما دیگر در دسترس نیست. برای ادامه دوباره وارد شوید.                                                                                                                                                                   |
| `errors.rateLimitedSeconds`         | تعداد تلاش‌ها بیش از حد مجاز است. پیش از تلاش دوباره {seconds, plural, one {# ثانیه} other {# ثانیه}} صبر کنید.                                                                                                             |
| `errors.rateLimited`                | تعداد تلاش‌ها بیش از حد مجاز است. بعداً دوباره تلاش کنید.                                                                                                                                                                   |
| `errors.nonce`                      | درخواست امن مجاز شناخته نشد. برای تلاش دوباره، عملیات جدیدی آغاز کنید.                                                                                                                                                      |
| `errors.network`                    | اتصال به سرویس ممکن نشد. اتصال خود را بررسی کنید و دوباره تلاش کنید.                                                                                                                                                        |
| `errors.temporarilyUnavailable`     | سرویس موقتاً در دسترس نیست. نشست شما قابل تأیید نبود. بعداً دوباره تلاش کنید.                                                                                                                                               |
| `errors.invalidResponse`            | سرویس پاسخی نامعتبر یا بیش از اندازه بزرگ برگرداند. هیچ نتیجه‌ای قابل اعتماد نیست.                                                                                                                                          |
| `errors.requestFailed`              | درخواست انجام نشد. دوباره تلاش کنید.                                                                                                                                                                                        |
| `security.stepUp.code`              | کد رمزساز                                                                                                                                                                                                                   |
