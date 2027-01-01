import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdir, rm, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { chromium } from 'playwright';
import { acceptanceIdentity, assertIdentity } from './acceptance-report.mjs';
import { firstPasskeyJourneys, maintenanceJourneys, passwordJourneys, sqlSessionActions } from './sql-session-actions.mjs';
import {
  browserFailure,
  guardBrowserFailures,
  portalCleanup,
  startPortalHarness,
} from './portal-harness.mjs';
import {
  browserLocale,
  browserLocales,
  browserViewports,
  exercisePreferenceSwitch,
  localizedText,
  setBrowserLocale,
  setBrowserTheme,
} from './browser-localization.mjs';
import {
  addAuthenticator,
  signIn,
  freshTOTP,
  clean,
  newContext,
  noJavaScript,
  portalDocumentState,
  visit,
} from './web-portal.browser.mjs';

const sessionRoute = '/api/v1/users/me';
const loginRoute = '/api/v1/auth/login';
const passkeyOptions = '/api/v1/auth/webauthn/login/generate-options';
const passkeyVerify = '/api/v1/auth/webauthn/login/verify';
const ready = async (page) => {
  try {
    await page.getByTestId('portal-ready').waitFor();
  } catch (error) {
    const state = await page.evaluate(portalDocumentState).catch(() => null);
    console.error(JSON.stringify({ check: 'sql-session-document', state }));
    throw error;
  }
};
const fixtureAccount = (harness) =>
  harness.fixture('login-seed', { scenario: 'password-only', totp: false, role: 'ordinary' });

// A run-owned SQL fixture for the unimplemented T29 writer. The replacement
// verifier originates from a different synthetic account and is never logged.
// The real API binaries must clear this exact barrier through normal admission.
function seedRepairBarrier(harness, account) {
  const donor = fixtureAccount(harness);
  for (const id of [account.user_id, donor.user_id]) assert.match(id, /^[0-9a-f-]{36}$/);
  const repair = randomUUID();
  const witness = harness.sqlControl.query(`BEGIN;
    SELECT pg_advisory_xact_lock_shared(5400001::bigint);
    SELECT pg_advisory_xact_lock(-(('x'||substr(encode(sha256(convert_to('identity:account-lock:v1:', 'UTF8')||uuid_send('${account.user_id}'::uuid)), 'hex'),1,16))::bit(64)::bigint & 9223372036854775807)-1);
    UPDATE public.users u SET password_hash=d.password_hash,auth_version=u.auth_version+1
      FROM public.users d WHERE u.id='${account.user_id}' AND d.id='${donor.user_id}' AND u.password_hash<>d.password_hash;
    INSERT INTO session_auth.repair_barrier(repair_id,account,factor,generation,repair_version,repair_epoch,policy_revision,requires_mfa,totp_generation)
      SELECT '${repair}',u.id,'password',u.auth_version,u.auth_version,u.auth_epoch,p.revision,u.is_mfa_enabled,f.generation
      FROM public.users u CROSS JOIN session_auth.policy p LEFT JOIN session_auth.factor_generation f ON f.account=u.id AND f.enabled
      WHERE u.id='${account.user_id}' AND p.singleton=1;
    COMMIT;
    SELECT count(*) FROM session_auth.repair_barrier WHERE repair_id='${repair}' AND reset_attempt IS NULL;`);
  assert.equal(witness, '1', 'Synthetic repair barrier did not commit');
  return { ...account, password: donor.password, repair };
}

function assertRepairState(harness, account, active, sid) {
  assert.match(account.repair, /^[0-9a-f-]{36}$/);
  if (sid) assert.match(sid, /^[0-9a-f-]{36}$/);
  assert.equal(
    harness.sqlControl.query(`SELECT count(*) FROM session_auth.repair_barrier
    WHERE repair_id='${account.repair}' AND account='${account.user_id}' AND (reset_attempt IS NULL)=${active}
      ${sid ? `AND reset_sid='${sid}'` : ''}`),
    '1',
    'Incorrect durable repair-barrier transition'
  );
}

async function mfaCompletion(browser, harness, locale, account, uncertain, loseRedis = false) {
  console.log(JSON.stringify({ sqlSessionStage: 'mfa-primary', locale, uncertain, loseRedis }));
  setBrowserLocale(locale);
  const { context, observed } = await newContext(browser, harness);
  let redisDown = false;
  const cooling = loseRedis
    ? harness.fixture('login-seed', { scenario: 'contact-cooldown', totp: false, role: 'ordinary' })
    : null;
  const history = () => {
    if (!cooling) return null;
    assert.match(cooling.user_id, /^[0-9a-f-]{36}$/);
    const snapshot = harness.sqlControl.query(`SELECT md5(a::text) FROM public.contact_associations a
      JOIN public.contact_verification_evidence e USING(user_id,channel)
      WHERE a.user_id='${cooling.user_id}' AND a.channel='email' AND a.ended_at IS NULL
      AND a.verification_sha256=sha256(e.evidence_encrypted) AND a.recovery_eligible_at>clock_timestamp()
      AND a.recovery_eligible_at=a.verified_at+interval '24 hours'`);
    assert(/^[a-f0-9]{32}$/.test(snapshot));
    return snapshot;
  };
  const original = history();
  try {
    const page = await context.newPage();
    let privateReads = 0;
    page.on('request', (req) => {
      if (new URL(req.url()).pathname === sessionRoute && ['HEAD', 'GET'].includes(req.method()))
        privateReads++;
    });
    await watchPrivateMount(page);
    await visit(page, harness.origin, '/login');
    await page.getByLabel(localizedText('Username'), { exact: true }).fill(account.username);
    await page.getByLabel(localizedText('Password'), { exact: true }).fill(account.password);
    const primary = page.waitForResponse(
      (r) => new URL(r.url()).pathname === loginRoute && r.status() === 200
    );
    await page
      .getByRole('button', { name: localizedText('Sign in with password'), exact: true })
      .click();
    await primary;
    assertRepairState(harness, account, true);
    assert.equal(privateReads, 0, 'Repaired primary attempted normal bootstrap before MFA');
    assert.equal(await page.getByTestId('portal-ready').count(), 0);
    await harness.restartAPIs();
    assertRepairState(harness, account, true);
    const code = await freshTOTP(harness, account);
    if (loseRedis) {
      assert(history() === original);
      harness.sqlControl.setCache('flush');
      assert(history() === original);
      assertRepairState(harness, account, true);
      harness.sqlControl.setCache('down');
      redisDown = true;
    }
    await page.getByLabel(localizedText('Authenticator code'), { exact: true }).fill(code.code);
    let calls = 0;
    let interceptionFailed = false;
    const interceptions = [];
    const cdp = await context.newCDPSession(page);
    cdp.on('Fetch.requestPaused', (event) => {
      const task = (async () => {
        try {
          if (event.responseStatusCode === 204) {
            calls++;
            if (uncertain)
              await cdp.send('Fetch.failRequest', {
                requestId: event.requestId,
                errorReason: 'Failed',
              });
            else await cdp.send('Fetch.continueRequest', { requestId: event.requestId });
          } else {
            if (event.responseStatusCode !== 401) interceptionFailed = true;
            await cdp.send('Fetch.continueRequest', { requestId: event.requestId });
          }
        } catch {
          interceptionFailed = true;
        }
      })();
      interceptions.push(task);
    });
    await cdp.send('Fetch.enable', {
      patterns: [{ urlPattern: '*/api/v1/auth/login/mfa', requestStage: 'Response' }],
    });
    await page.getByRole('button', { name: localizedText('Verify code'), exact: true }).click();
    if (uncertain) {
      await page
        .getByLabel(localizedText('Authenticator code'), { exact: true })
        .waitFor({ state: 'hidden' });
      await page
        .getByRole('button', { name: localizedText('Start a new sign-in'), exact: true })
        .waitFor();
      assert.equal(
        await page.getByLabel(localizedText('Authenticator code'), { exact: true }).count(),
        0
      );
      assert.equal(await page.getByTestId('portal-ready').count(), 0);
      assert.equal(privateReads, 0, 'Uncertain MFA attempted private bootstrap');
      await page
        .getByRole('button', { name: localizedText('Start a new sign-in'), exact: true })
        .click();
      await page.getByLabel(localizedText('Username'), { exact: true }).waitFor();
      assert.equal(
        privateReads,
        0,
        'Explicit restart bootstrapped before fresh primary verification'
      );
    } else {
      await page.waitForURL(harness.origin + '/dashboard');
      await ready(page);
      console.log(JSON.stringify({ sqlSessionStage: 'mfa-api-restart', locale }));
      await harness.restartAPIs();
      await page.reload();
      await ready(page);
      console.log(JSON.stringify({ sqlSessionStage: 'mfa-db-down', locale }));
      const priorDocument = await page.evaluate(() => performance.timeOrigin);
      const faultResponses = [];
      const recordFaultResponse = (response) => {
        if (new URL(response.url()).pathname !== sessionRoute || faultResponses.length >= 12) return;
        const method = response.request().method();
        if (method === 'HEAD' || method === 'GET')
          faultResponses.push({ method, status: response.status() });
      };
      page.on('response', recordFaultResponse);
      harness.sqlControl.setDatabase(false);
      try {
        const unavailable = page.waitForResponse(
          (r) => r.request().method() === 'HEAD' && r.status() === 503
        );
        unavailable.catch(() => {});
        const documentResponse = await page.reload();
        try {
          await unavailable;
        } catch (error) {
          const state = await page.evaluate(portalDocumentState).catch(() => null);
          const documentChanged = await page
            .evaluate((prior) => performance.timeOrigin !== prior, priorDocument)
            .catch(() => null);
          console.error(JSON.stringify({
            check: 'sql-mfa-denial', locale, documentChanged,
            documentStatus: documentResponse?.status() ?? null, state, responses: faultResponses,
          }));
          throw error;
        }
        await withheld(page, observed);
      } finally {
        page.off('response', recordFaultResponse);
        harness.sqlControl.setDatabase(true);
        await harness.waitForAPIs();
      }
      await page.reload();
      console.log(JSON.stringify({ sqlSessionStage: 'mfa-db-recovered', locale }));
      await ready(page);
    }
    await Promise.all(interceptions);
    assert.equal(interceptionFailed, false, 'MFA response interception failed');
    await cdp.send('Fetch.disable');
    assert.equal(calls, 1, 'MFA was retransmitted');
    assertRepairState(harness, account, false);
    if (loseRedis) assert(history() === original);
    assert.equal(
      harness.sqlControl.query(`SELECT count(*) FROM session_auth.repair_barrier b
      JOIN session_auth.completion c ON c.attempt_id=b.reset_attempt AND c.account=b.account
      WHERE b.repair_id='${account.repair}' AND c.mechanism='totp' AND c.factor_generation=b.reset_factor_generation`),
      '1',
      'Reset did not retain the independent MFA completion'
    );
    await clean(page, observed);
  } finally {
    if (redisDown) {
      harness.sqlControl.setCache('up');
      await harness.sqlControl.restoreFixtureCacheOwner();
    }
    await context.close();
  }
}

async function passkeyMFA(browser, harness, locale, account) {
  console.log(JSON.stringify({ sqlSessionStage: 'passkey-mfa', locale }));
  setBrowserLocale(locale);
  const { context, observed } = await newContext(browser, harness);
  try {
    const page = await context.newPage();
    await addAuthenticator(page, account.credentials[0]);
    await signIn(page, harness.origin, '/login/webauthn', { harness, fixture: account, mfa: true });
    assert.equal(
      harness.sqlControl.query(
        `SELECT count(*) FROM session_auth.primary_evidence p JOIN session_auth.completion c USING(attempt_id,account) WHERE p.account='${account.user_id}' AND p.method='passkey' AND p.uv AND p.credential_ref IS NOT NULL AND c.mechanism='totp' AND p.verified<=c.factor_at`
      ),
      '1',
      'Actual assertion UV and original primary were not preserved'
    );
    await clean(page, observed);
  } finally {
    await context.close();
  }
}

// Both locales share one subnet. Options, verify and their nonce challenges
// all count, so let the previous locale's SQL charges expire between journeys.
async function waitForPasskeyWindow(harness) {
  const remaining = () =>
    Number(
      harness.sqlControl.query(`
        SELECT greatest(0, ceil(extract(epoch FROM max(expires) - clock_timestamp()) * 1000))
        FROM session_auth.admission_charge WHERE budget = 'webauthn-subnet'`)
    );
  const ms = remaining();
  assert(Number.isInteger(ms) && ms >= 0 && ms <= 60_000, 'Unexpected WebAuthn admission window');
  if (ms > 0) await delay(ms);
  assert.equal(remaining(), 0, 'Previous locale still has live WebAuthn charges');
}

async function waitForPasskeyDenial(page) {
  await page
    .getByRole('alert')
    .filter({
      hasText: localizedText(
        'Verification failed or expired. Use a current authenticator code or start a new passkey verification.'
      ),
    })
    .waitFor();
}

async function observePasskeyPrompts(page) {
  // Capture only the public policy, never a challenge, descriptor or assertion.
  const prompts = [];
  await page.exposeFunction('__recordPromptPolicy', (compliant) => prompts.push(compliant));
  await page.addInitScript(() => {
    const get = navigator.credentials.get.bind(navigator.credentials);
    navigator.credentials.get = (options) => {
      const key = options.publicKey;
      void globalThis
        .__recordPromptPolicy(
          key?.userVerification === 'required' && key.allowCredentials === undefined
        )
        .then(() => {
          globalThis.__t18PromptStarted = Boolean(key);
        });
      return get(options);
    };
  });
  return prompts;
}

async function explicitPasskey(browser, harness, locale, account) {
  setBrowserLocale(locale);
  const { context, observed } = await newContext(browser, harness);
  try {
    const page = await context.newPage();
    await watchPrivateMount(page);
    const prompts = await observePasskeyPrompts(page);
    const small = locale === 'fa-IR';
    const { cdp, authenticatorId } = await addAuthenticator(page, account.credentials[0]);
    await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: false });
    const requested = [];
    page.on('request', (request) => {
      const path = new URL(request.url()).pathname;
      if (path.startsWith('/api/v1/auth/')) requested.push(path);
    });
    await visit(page, harness.origin, '/login/webauthn');
    assert.equal(await page.locator('html').getAttribute('dir'), small ? 'rtl' : 'ltr');
    for (const theme of ['light', 'dark']) {
      await setBrowserTheme(page, theme);
      for (const viewport of browserViewports) {
        await page.setViewportSize(viewport);
        assert(
          await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
          'Passkey sign-in layout overflow'
        );
      }
    }
    await page.setViewportSize(small ? { width: 390, height: 844 } : { width: 1280, height: 800 });
    await setBrowserTheme(page, small ? 'dark' : 'light');
    const button = page.getByRole('button', { name: localizedText('Use a passkey'), exact: true });
    await button.waitFor();
    assert.deepEqual(requested, [], 'Passkey authentication started without an explicit action');
    const optionsBody = harness.captureJSON(passkeyOptions, 'POST', 200);
    const options = page.waitForResponse((response) =>
      new URL(response.url()).pathname === passkeyOptions && response.status() === 200);
    await button.press('Enter');
    await options;
    assert(!Object.hasOwn((await optionsBody).publicKey, 'allowCredentials'));
    await page.waitForFunction(() => globalThis.__t18PromptStarted === true);
    assert.deepEqual(prompts, [true], 'Expected a descriptor-free UV prompt');
    await page.getByRole('button', { name: localizedText('Cancel sign in'), exact: true }).press('Enter');
    await page.getByRole('status').filter({
      hasText: localizedText('Sign-in cancelled here before passkey verification was sent. Start again when you are ready.'),
    }).waitFor();
    await page.waitForFunction(() => document.activeElement?.getAttribute('data-testid') === 'passkey-login');
    assert(requested.every((path) => path === passkeyOptions), 'Cancellation attempted verification or fallback');
    assert(!(await context.cookies(harness.origin)).some((cookie) => cookie.name === '__Host-session'));
    assert.equal(await page.evaluate(() => globalThis.__sqlPrivateMount), false);

    // Expired passkey challenge fails cleanly without issuing a cookie or triggering fallback.
    await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: true });
    let expiredOnce = false;
    const expireAttempt = async (route) => {
      if (!expiredOnce) {
        expiredOnce = true;
        harness.sqlControl.query(
          "BEGIN; SET LOCAL session_replication_role=replica; UPDATE session_auth.attempt SET deadline=opened+interval '1 millisecond' WHERE state='open'; COMMIT;"
        );
      }
      await route.continue();
    };
    await page.route(harness.origin + passkeyVerify, expireAttempt);
    try {
      const expiredVerify = page.waitForResponse((response) =>
        new URL(response.url()).pathname === passkeyVerify &&
        response.status() === 401 &&
        !response.headers()['dpop-nonce']);
      await button.press('Enter');
      await expiredVerify;
    } finally {
      await page.unroute(harness.origin + passkeyVerify, expireAttempt);
    }
    await waitForPasskeyDenial(page);
    assert(
      requested.every((path) => path === passkeyOptions || path === passkeyVerify),
      'Expired passkey triggered implicit fallback'
    );
    assert(!(await context.cookies(harness.origin)).some((cookie) => cookie.name === '__Host-session'));
    assert.equal(await page.evaluate(() => globalThis.__sqlPrivateMount), false);

    const completed = page.waitForResponse((response) =>
      new URL(response.url()).pathname === passkeyVerify && response.status() === 204);
    await button.focus();
    await button.press('Enter');
    const response = await completed;
    assert.equal((await response.allHeaders())['x-portal-subject'], account.user_id);
    await page.waitForURL(harness.origin + '/dashboard');
    await ready(page);
    await clean(page, observed);
    assert.deepEqual(prompts, [true, true, true], 'Discoverable prompt policy changed');
    return {
      locale,
      cancelledWithoutFallback: true,
      descriptorFreePrompts: true,
      expiredChallengeDenied: true,
      actualUV: true,
      normalSession: true,
      themes: 2,
      viewports: browserViewports.length,
    };
  } finally {
    await context.close();
  }
}

async function explicitIdentification(browser, harness, locale, account, other) {
  setBrowserLocale(locale);
  const password = await newContext(browser, harness);
  try {
    const page = await password.context.newPage();
    await watchPrivateMount(page);
    await visit(page, harness.origin, '/login');
    const selector = page.getByRole('combobox', {
      name: localizedText('Password sign-in identifier'),
      exact: true,
    });
    await selector.selectOption('email');
    const email = page.getByLabel(localizedText('Verified email address'), { exact: true });
    assert.equal(await email.getAttribute('inputmode'), 'email');
    assert.equal(await email.getAttribute('autocomplete'), 'username');
    const secret = page.getByLabel(localizedText('Password'), { exact: true });
    const submit = page.getByRole('button', {
      name: localizedText('Sign in with password'),
      exact: true,
    });
    const selections = [];
    page.on('request', (request) => {
      const path = new URL(request.url()).pathname;
      if (path.startsWith('/api/v1/auth/')) {
        selections.push(path === loginRoute && request.postDataJSON().identifier_type === 'email');
      }
    });
    await email.fill(account.username);
    await secret.fill(account.password);
    const denied = page.waitForResponse(
      (r) => new URL(r.url()).pathname === loginRoute && !r.headers()['dpop-nonce']
    );
    await submit.press('Enter');
    assert.equal((await denied).status(), 401);
    await page
      .getByRole('alert')
      .filter({
        hasText: localizedText(
          'This sign-in step could not be completed. Check your details before explicitly trying again.'
        ),
      })
      .waitFor();
    assert.equal(await selector.inputValue(), 'email');
    assert(
      !(await password.context.cookies(harness.origin)).some((c) => c.name === '__Host-session')
    );
    assert.equal(await page.evaluate(() => globalThis.__sqlPrivateMount), false);
    await email.fill(account.email);
    await secret.fill(account.password);
    const complete = page.waitForResponse(r => new URL(r.url()).pathname === loginRoute && !r.headers()['dpop-nonce']);
    await submit.press('Enter');
    const response = await complete;
    assert.equal(response.status(), 204);
    assert(response.request().postDataJSON().identifier_type === 'email', 'Password selected wrong identifier kind');
    assert((await response.allHeaders())['x-portal-subject'] === account.user_id, 'Email password selected wrong account');
    await page.waitForURL(harness.origin + '/dashboard');
    await ready(page);
    await clean(page, password.observed);
    assert(
      selections.length >= 2 && selections.every(Boolean),
      'Password login switched kind or method'
    );
  } finally { await password.context.close(); }

  const named = await newContext(browser, harness);
  try {
    const page = await named.context.newPage();
    await watchPrivateMount(page);
    const prompts = await observePasskeyPrompts(page);
    await addAuthenticator(page, account.credentials[0]);
    await visit(page, harness.origin, '/login/webauthn');
    const selector = page.getByRole('combobox', {
      name: localizedText('Passkey sign-in identifier'),
      exact: true,
    });
    const kind = locale === 'en' ? 'username' : 'email';
    await selector.selectOption(kind);
    const identifier = page.getByLabel(localizedText(kind === 'username' ? 'Username' : 'Verified email address'), { exact: true });
    const button = page.getByRole('button', { name: localizedText('Use a passkey'), exact: true });
    const run = async (value, status) => {
      await identifier.fill(value);
      // Automatic authenticator presence can finish sign-in and navigate away
      // before Chromium permits the options response body to be read.
      const optionsBody = harness.captureJSON(passkeyOptions, 'POST', 200);
      const options = page.waitForResponse(r => new URL(r.url()).pathname === passkeyOptions && r.status() === 200);
      const verified = page.waitForResponse(r => new URL(r.url()).pathname === passkeyVerify && !r.headers()['dpop-nonce']);
      await button.press('Enter');
      const supplied = await options;
      const body = supplied.request().postDataJSON();
      assert(body.identifier_type === kind && body.identifier === value, 'Named options changed the explicit selection');
      assert(!Object.hasOwn((await optionsBody).publicKey, 'allowCredentials'), 'Anonymous options exposed descriptors');
      const response = await verified;
      assert.equal(response.status(), status, 'Named passkey disposition');
      return response;
    };
    await run(other[kind], 401);
    await waitForPasskeyDenial(page);
    assert(await selector.inputValue() === kind, 'Denial changed the identifier kind');
    assert(!(await named.context.cookies(harness.origin)).some(cookie => cookie.name === '__Host-session'));
    assert.equal(await page.evaluate(() => globalThis.__sqlPrivateMount), false);
    const response = await run(account[kind], 204);
    assert((await response.allHeaders())['x-portal-subject'] === account.user_id, 'Named passkey selected wrong account');
    await page.waitForURL(harness.origin + '/dashboard');
    await ready(page);
    await clean(page, named.observed);
    assert.deepEqual(prompts, [true, true], 'Expected descriptor-free named UV prompts');
  } finally { await named.context.close(); }
  return {
    locale,
    emailPassword: true,
    wrongKindDenied: true,
    namedPasskey: true,
    substitutionDenied: true,
    descriptorsAbsent: true,
    descriptorFreePrompts: true,
  };
}

async function watchPrivateMount(page) {
  await page.addInitScript(() => {
    const selector = '[data-testid="portal-ready"]';
    globalThis.__sqlPrivateMount = false;
    new MutationObserver((records) => {
      for (const record of records) {
        for (const node of record.addedNodes) {
          if (node instanceof Element && (node.matches(selector) || node.querySelector(selector))) {
            globalThis.__sqlPrivateMount = true;
          }
        }
      }
    }).observe(document, { childList: true, subtree: true });
  });
}

async function withheld(page, observed) {
  await page.locator('main a[href^="/login"]').waitFor();
  assert.equal(await page.getByTestId('portal-ready').count(), 0);
  assert.equal(
    await page.evaluate(() => globalThis.__sqlPrivateMount),
    false,
    'A denied bootstrap briefly rendered a private view'
  );
  await clean(page, observed);
}

async function login(page, harness, account, expectPrivate = true, { mode = 'paste', checkFailure = false } = {}) {
  await visit(page, harness.origin, '/login');
  assert.equal(
    await page.locator('html').getAttribute('lang'),
    browserLocale(),
    'Login document locale'
  );
  assert.equal(
    await page.locator('html').getAttribute('dir'),
    browserLocale() === 'fa-IR' ? 'rtl' : 'ltr',
    'Login document direction'
  );
  if (checkFailure) {
    for (const theme of ['light', 'dark']) {
      await setBrowserTheme(page, theme);
      for (const viewport of browserViewports) {
        await page.setViewportSize(viewport);
        assert(
          await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
          'Password login layout overflow'
        );
      }
    }
    await setBrowserTheme(page, browserLocale() === 'fa-IR' ? 'dark' : 'light');
    await page.setViewportSize(
      browserLocale() === 'en' ? { width: 1280, height: 800 } : { width: 390, height: 844 }
    );
  }
  const username = page.getByLabel(localizedText('Username'), { exact: true });
  const password = page.getByLabel(localizedText('Password'), { exact: true });
  const submit = page.getByRole('button', { name: localizedText('Sign in with password'), exact: true });
  assert.equal(await username.getAttribute('autocomplete'), 'username');
  assert.equal(await password.getAttribute('autocomplete'), 'current-password');
  if (checkFailure) {
    const authRequests = [];
    const track = (request) => {
      const path = new URL(request.url()).pathname;
      if (path.startsWith('/api/v1/auth/')) authRequests.push(path);
    };
    page.on('request', track);
    try {
      await username.fill(account.username);
      await password.fill('wrong-fixture-secret-value');
      const denied = page.waitForResponse(
        (r) =>
          new URL(r.url()).pathname === loginRoute &&
          r.request().method() === 'POST' &&
          r.status() === 401 &&
          !r.headers()['dpop-nonce']
      );
      await submit.press('Enter');
      await denied;
      await page.getByRole('alert').filter({
        hasText: localizedText('This sign-in step could not be completed. Check your details before explicitly trying again.'),
      }).waitFor();
      assert.equal(await password.inputValue(), '', 'Failed password input was not cleared');
      assert(authRequests.every((path) => path === loginRoute), 'Failed password login triggered implicit fallback');
      assert(!(await page.context().cookies(harness.origin)).some((cookie) => cookie.name === '__Host-session'));
      assert.equal(await page.evaluate(() => globalThis.__sqlPrivateMount), false);
    } finally {
      page.off('request', track);
    }
  }
  if (mode === 'autofill') {
    await page.evaluate(({ name, secret }) => {
      const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      const userInput = document.querySelector('input[autocomplete="username"]');
      const passInput = document.querySelector('input[autocomplete="current-password"]');
      set.call(userInput, name);
      set.call(passInput, secret);
    }, { name: account.username, secret: account.password });
  } else {
    await username.fill(account.username);
    await page.keyboard.press('Tab');
    assert(await password.evaluate((field) => field === document.activeElement));
    await page.context().grantPermissions(['clipboard-read', 'clipboard-write'], { origin: harness.origin });
    await page.evaluate((value) => navigator.clipboard.writeText(value), account.password);
    try {
      await password.press('ControlOrMeta+V');
      assert(await password.inputValue() === account.password, 'Password paste changed the input');
    } finally {
      await page.evaluate(() => navigator.clipboard.writeText(''));
    }
  }
  const completed = page.waitForResponse(
    (r) =>
      new URL(r.url()).pathname === loginRoute &&
      r.request().method() === 'POST' &&
      !r.headers()['dpop-nonce']
  );
  await submit.press('Enter');
  const response = await completed;
  assert.equal(response.status(), 204, 'Expected a successful explicit password login');
  const headers = await response.allHeaders();
  assert(headers['x-portal-subject'] === account.user_id, 'Incorrect warm subject binding');
  assert.match(headers['x-portal-session'], /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/);
  if (expectPrivate) {
    await page.waitForURL(harness.origin + '/dashboard');
    await ready(page);
  }
  return headers['x-portal-session'];
}

// The response has already passed through Chromium's pinned TLS connection.
// Pause delivery to the app while another tab replaces the shared cookie.
async function substituteAfterResponse(page, path, method, status, change) {
  await page.exposeBinding('swapFixtureCookie', change);
  await page.addInitScript(
    ({ path, method, status }) => {
      const original = window.fetch;
      let used = false;
      window.fetch = async (...args) => {
        const result = await original.apply(window, args);
        const verb = args[1]?.method ?? args[0]?.method ?? 'GET';
        if (
          !used &&
          verb === method &&
          result.status === status &&
          new URL(result.url).pathname === path
        ) {
          used = true;
          await window.swapFixtureCookie();
        }
        return result;
      };
    },
    { path, method, status }
  );
}

async function journey(browser, harness, locale, { first, second }) {
  setBrowserLocale(locale);
  const { context, observed } = await newContext(browser, harness);
  const activity = (sid) =>
    harness.sqlControl.query(
      `SELECT last_seen=issued FROM session_auth.browser_session WHERE sid='${sid}'`
    );
  try {
    const page = await context.newPage();
    await watchPrivateMount(page);
    await page.setViewportSize(
      locale === 'en' ? { width: 1280, height: 800 } : { width: 390, height: 844 }
    );
    const methods = [];
    page.on('request', (req) => {
      if (new URL(req.url()).pathname === sessionRoute) methods.push(req.method());
    });
    console.log(JSON.stringify({ sqlSessionStage: 'first-login', locale }));
    assertRepairState(harness, first, true);
    const sid = await login(page, harness, first, true, { mode: 'autofill', checkFailure: true });
    assertRepairState(harness, first, false, sid);
    assert(
      methods.includes('GET') && !methods.includes('HEAD'),
      'Warm handoff unexpectedly learned the current identity'
    );
    assert.equal(activity(sid), 't', 'Warm handoff renewed activity');
    await clean(page, observed);
    methods.length = 0;
    for (const theme of ['light', 'dark']) {
      await setBrowserTheme(page, theme);
      for (const viewport of browserViewports) {
        await page.setViewportSize(viewport);
        assert(
          await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
          'Private shell overflow'
        );
        if (process.env.PORTAL_BROWSER_ARTIFACT_DIR) {
          const dir = resolve(process.env.PORTAL_BROWSER_ARTIFACT_DIR);
          await page.screenshot({
            path: resolve(
              dir,
              `sql-session-${locale}-${theme}-${viewport.width}x${viewport.height}.png`
            ),
            animations: 'disabled',
            mask: [
              page.locator(
                '#overview-profile, main dd, main .font-mono, input, textarea, [data-username-private], [data-legal-private], [data-recovery-private]'
              ),
            ],
          });
        }
      }
    }
    assert.equal(methods.length, 0, 'Layout or theme repeated bootstrap');
    await page.setViewportSize(
      locale === 'en' ? { width: 1280, height: 800 } : { width: 390, height: 844 }
    );
    await noJavaScript(browser, context, harness, {});
    const cookieA = (await context.cookies(harness.origin)).find(
      (c) => c.name === '__Host-session'
    );
    assert(cookieA?.secure && cookieA.httpOnly && cookieA.sameSite === 'Strict');
    methods.length = 0;
    await exercisePreferenceSwitch(page);
    assert.equal(methods.length, 0, 'Preferences repeated bootstrap');
    // Observe the real cold response at the owned ingress while Chromium reloads.
    const cold = harness.captureJSON(sessionRoute, 'GET', 200);
    const received = page.waitForResponse(
      (r) =>
        r.request().method() === 'GET' &&
        new URL(r.url()).pathname === sessionRoute &&
        r.status() === 200
    );
    const [coldSubject] = await Promise.all([cold, received, page.reload()]);
    await ready(page);
    assert(coldSubject.id === first.user_id, 'Cold tab did not display the live subject');
    await clean(page, observed);
    assert(
      methods.indexOf('HEAD') >= 0 && methods.indexOf('HEAD') < methods.indexOf('GET'),
      'Cold bootstrap order'
    );
    assert.equal(activity(sid), 't', 'Cold bootstrap renewed activity');
    console.log(JSON.stringify({ sqlSessionStage: 'replacement-login', locale }));
    const sidB = await login(page, harness, second, true, { mode: 'paste' });
    const cookieB = (await context.cookies(harness.origin)).find(
      (c) => c.name === '__Host-session'
    );
    assert(cookieB && sid !== sidB);
    await context.addCookies([cookieA]);
    const switched = await context.newPage();
    await watchPrivateMount(switched);
    let changed = false,
      heads = 0;
    switched.on('request', (req) => {
      if (req.method() === 'HEAD' && new URL(req.url()).pathname === sessionRoute) heads++;
    });
    await substituteAfterResponse(switched, sessionRoute, 'HEAD', 200, async () => {
      changed = true;
      await context.addCookies([cookieB]);
    });
    const refused = switched.waitForResponse(
      (r) =>
        r.request().method() === 'GET' &&
        new URL(r.url()).pathname === sessionRoute &&
        r.status() === 409
    );
    await switched.goto(harness.origin + '/dashboard');
    await refused;
    await withheld(switched, observed);
    assert(changed && heads === 2, 'Cold switch did not use one nonce-challenged HEAD');
    await switched.close();
    const warm = await context.newPage();
    await watchPrivateMount(warm);
    let warmHeads = 0;
    warm.on('request', (req) => {
      if (req.method() === 'HEAD' && new URL(req.url()).pathname === sessionRoute) warmHeads++;
    });
    await substituteAfterResponse(warm, loginRoute, 'POST', 204, () =>
      context.addCookies([cookieB])
    );
    const warmDenied = warm.waitForResponse(
      (r) =>
        r.request().method() === 'GET' &&
        new URL(r.url()).pathname === sessionRoute &&
        r.status() === 409
    );
    console.log(JSON.stringify({ sqlSessionStage: 'warm-handoff', locale }));
    await Promise.all([warmDenied, login(warm, harness, first, false)]);
    await withheld(warm, observed);
    assert.equal(warmHeads, 0, 'Warm mismatch issued discovery');
    await warm.close();
    assert.match(first.user_id, /^[0-9a-f-]{36}$/);
    const promoted = harness.sqlControl.query(`WITH granted AS (
      INSERT INTO public.user_roles(user_id,role_id) VALUES('${first.user_id}','dpo')
      RETURNING user_id
    ) UPDATE public.users u SET auth_version=u.auth_version+1
      FROM granted WHERE u.id=granted.user_id RETURNING u.id`);
    assert.equal(promoted, first.user_id, 'Role fence fixture did not commit for the first account');
    for (const state of ['forged', 'flush', 'down', 'up']) {
      harness.sqlControl.setCache(state, cookieB.value, first.user_id, sid);
      if (state === 'up') await harness.sqlControl.waitForBrowserNetwork();
      await page.reload();
      await ready(page);
      assert.equal(activity(sidB), 't', 'Cache state affected SQL activity');
      await clean(page, observed);
    }
    await harness.restartAPIs();
    await page.reload();
    await ready(page);
    harness.sqlControl.setDatabase(false);
    try {
      const unavailable = page.waitForResponse(
        (r) => r.request().method() === 'HEAD' && r.status() === 503
      );
      await page.reload();
      await unavailable;
      await withheld(page, observed);
    } finally {
      harness.sqlControl.setDatabase(true);
      await harness.waitForAPIs();
    }
    await page.reload();
    await ready(page);
    assert.equal(activity(sidB), 't', 'SQL restart changed the session');
    await clean(page, observed);
    const retired = await context.newPage();
    try {
      await watchPrivateMount(retired);
      await context.addCookies([cookieA]);
      const denied = retired.waitForResponse((response) =>
        response.request().method() === 'HEAD' && new URL(response.url()).pathname === sessionRoute &&
        response.status() === 401 && !response.headers()['dpop-nonce']
      );
      await Promise.all([denied, retired.goto(harness.origin + '/dashboard')]);
      await withheld(retired, observed);
    } finally {
      await retired.close();
      await context.addCookies([cookieB]);
    }
    const newKeys = await browser.newContext();
    try {
      await newKeys.addCookies([cookieB]);
      const keyless = await newKeys.newPage();
      await keyless.goto(harness.origin + '/dashboard');
      await keyless.locator('a[href^="/login"]').last().waitFor();
      assert.equal(await keyless.getByTestId('portal-ready').count(), 0);
      assert.equal(
        await keyless.evaluate(
          async () =>
            new Promise((resolve, reject) => {
              const open = indexedDB.open('hatef-portal-dpop');
              open.onsuccess = () => {
                const db = open.result;
                const count = db.transaction('keys').objectStore('keys').count();
                count.onsuccess = () => {
                  db.close();
                  resolve(count.result);
                };
                count.onerror = () => reject(new Error('Cannot inspect proof-key count'));
              };
              open.onerror = () => reject(new Error('Cannot open proof-key store'));
            })
        ),
        0,
        'Cold view created a proof key'
      );
    } finally {
      await newKeys.close();
    }
    return {
      locale,
      warm: true,
      cold: true,
      warmSwitchDenied: true,
      coldSwitchDenied: true,
      noScript: true,
      missingKeyDenied: true,
      redisStates: 4,
      apiRestart: true,
      sqlRestart: true,
      roleFenceSurvivedRestart: true,
      themes: 2,
      viewports: browserViewports.length,
    };
  } finally {
    await context.close();
  }
}

let harness, browser, releaseGuard;
const evidenceDir = process.env.PORTAL_BROWSER_ARTIFACT_DIR;
const reportFile = evidenceDir && resolve(evidenceDir, 'sql-session-evidence.json');
const close = portalCleanup([
  async () => {
    try {
      await browser?.close();
    } finally {
      if (harness) assert((await harness.close()).completed, 'Incomplete service teardown');
    }
  },
]);
try {
  if (reportFile) {
    await mkdir(resolve(evidenceDir), { recursive: true });
    await rm(reportFile, { force: true });
  }
  const identity = await acceptanceIdentity();
  assertIdentity(identity);
  harness = await startPortalHarness({ login: true, sqlSessions: true });
  releaseGuard = guardBrowserFailures(close);
  browser = await chromium.launch({
    channel: 'chromium',
    args: [`--ignore-certificate-errors-spki-list=${harness.tlsSPKI}`],
  });
  // Seed before the first destructive cache test. The fixture CLI itself
  // requires its ownership marker in Redis on every invocation.
  const cases = browserLocales.map((locale) => ({
    locale,
    first: seedRepairBarrier(harness, fixtureAccount(harness)),
    second: fixtureAccount(harness),
    passkey: harness.fixture('login-seed', { scenario: 'passkey-only', totp: false, role: 'ordinary' }),
    explicit: harness.fixture('login-seed', { scenario: 'dual', totp: false, role: 'ordinary' }),
    passkeyMFA: harness.fixture('login-seed', { scenario: 'dual', totp: true, role: 'ordinary' }),
    mfa: seedRepairBarrier(
      harness,
      harness.fixture('login-seed', { scenario: 'password-only', totp: true, role: 'ordinary' })
    ),
    uncertainMFA: seedRepairBarrier(
      harness,
      harness.fixture('login-seed', {
        scenario: 'password-only',
        totp: true,
        role: 'ordinary',
      })
    ),
  }));
  const locales = [];
  const primaryPasskey = [];
  const explicit = [];
  const actions = [];
  // Run against these same production SQL replicas while the fixture owner
  // marker is still live. Leave the full subnet budget for existing journeys.
  for (const { locale } of cases) {
    actions.push(await sqlSessionActions(browser, harness, locale));
    await waitForPasskeyWindow(harness);
  }
  for (const test of cases) {
    if (primaryPasskey.length > 0) await waitForPasskeyWindow(harness);
    primaryPasskey.push(await explicitPasskey(browser, harness, test.locale, test.passkey));
    explicit.push(await explicitIdentification(browser, harness, test.locale, test.explicit, test.second));
    await mfaCompletion(browser, harness, test.locale, test.mfa, false);
    await passkeyMFA(browser, harness, test.locale, test.passkeyMFA);
    await mfaCompletion(
      browser,
      harness,
      test.locale,
      test.uncertainMFA,
      true,
      test.locale === 'fa-IR'
    );
  }
  for (const test of cases) {
    locales.push(await journey(browser, harness, test.locale, test));
  }
  harness.assertHealthy();
  harness.assertPrivateLogs();
  const requests = harness.routeEvidence.get('GET ' + sessionRoute);
  assert(
    requests?.length === 2 && requests.every((n) => n > 0),
    'Both API replicas must serve profile requests'
  );
  await close();
  releaseGuard?.();
  releaseGuard = undefined;
  // Isolate the restart/cache-loss cases and preserve all real admission
  // charges for the duration of each suite. Never reset a live quota.
  async function runMaintenance(locale, journey, smsCount) {
    let owned, client, guard;
    const contexts = [];
    const finish = portalCleanup([
      async () => { if (owned) assert((await owned.close()).completed); },
      async () => { await client?.close(); },
    ]);
    try {
      owned = await startPortalHarness({ login: true, sqlSessions: true, sqlSMS: true });
      guard = guardBrowserFailures(finish);
      client = await chromium.launch({ channel: 'chromium', args: [`--ignore-certificate-errors-spki-list=${owned.tlsSPKI}`] });
      const result = await journey(client, owned, contexts, locale);
      if (journey === maintenanceJourneys) {
        const { recoveryContacts: core, recoveryContactsStale: control } = result;
        const expected = [];
        for (const language of browserLocales)
          for (const calendar of ['auto', 'gregory', 'persian'])
            for (const zone of ['UTC', 'Asia/Tehran'])
              for (const theme of ['light', 'dark'])
                expected.push(`${language}/${calendar}/${zone}/${theme}`);
        const actual = core.preferences.map(
          ({ locale, calendar, timeZone, theme }) => `${locale}/${calendar}/${timeZone}/${theme}`
        );
        assert.deepEqual(actual.sort(), expected.sort(), 'Incomplete recovery display matrix');
        assert.equal(core.viewports, 5);
        assert(core.reads === 1 && control.reads === 1 && control.staleResponseDiscarded);
        const contacts = owned.routeEvidence.get('GET /api/v1/users/me/contacts');
        assert(
          contacts?.length === 2 && contacts[0] + contacts[1] === core.reads + control.reads,
          'Ingress contact reads differed from the core and stale-response control'
        );
      }
      owned.sms.assertComplete(smsCount);
      owned.assertHealthy();
      owned.assertPrivateLogs();
      await finish();
      return result;
    } catch (error) {
      owned?.diagnostics();
      throw error;
    } finally { try { await finish(); } finally { guard?.(); } }
  }
  const maintenance = [];
  for (const locale of browserLocales) {
    const actions = await runMaintenance(locale, maintenanceJourneys, 1);
    const passwords = await runMaintenance(locale, passwordJourneys, 0);
    const passkeys = await runMaintenance(locale, firstPasskeyJourneys, 0);
    maintenance.push({ ...actions, ...passwords, ...passkeys, teardown: 'completed' });
  }
  assertIdentity(await acceptanceIdentity(), identity);
  const evidence = {
    identity,
    locales,
    primaryPasskey,
    explicitIdentification: explicit,
    actions,
    maintenance,
    repairBarrier: cases.map(({ locale }) => ({
      locale,
      passwordOnly: true,
      requiredMFA: true,
      restartWhileActive: true,
      uncertainResponseNoReplay: true,
      redisFlushAndLoss: locale === 'fa-IR',
      cooldownUnchangedAcrossCacheLoss: locale === 'fa-IR',
    })),
    profileRequestsByReplica: requests,
    status: 'passed',
    teardown: 'completed',
  };
  if (reportFile)
    await writeFile(reportFile, JSON.stringify(evidence, null, 2) + '\n', {
      flag: 'wx',
      mode: 0o600,
    });
  console.log(JSON.stringify(evidence));
} catch (error) {
  harness?.diagnostics();
  console.error(browserFailure(error, 'sql-session-browser'));
  process.exitCode = 1;
} finally {
  try {
    await close();
  } finally {
    releaseGuard?.();
  }
}
