import assert from 'node:assert/strict';
import { randomBytes, randomUUID, generateKeyPairSync } from 'node:crypto';
import { mkdir, rm, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { chromium } from 'playwright';
import { acceptanceIdentity, assertIdentity } from './acceptance-report.mjs';
import { browserFailure, guardBrowserFailures, startPortalHarness } from './portal-harness.mjs';

const authBase = '/api/v1/auth/privileged/';
const reference = 'e905dc25-d5ff-4072-944a-3509788ffaf6';
const other = 'e905dc25-d5ff-4072-944a-3509788ffaf7';
const third = 'e905dc25-d5ff-4072-944a-3509788ffaf8';
const labels = {
  en: {
    noScript: 'Privileged access requires JavaScript to use browser-bound hardware verification.',
    login: 'Sign in with enrolled hardware',
    account: 'Account reference',
    device: 'Enrolled device reference',
    next: 'Continue',
    fresh: 'Verify this session again with its security device',
    freshAccepted: 'Fresh hardware verification accepted for this session.',
    lost: 'I cannot use my security devices',
    denied: 'This step was denied.',
    total: 'If neither enrolled device is available',
    enroll: 'Start governed enrollment',
    operation: 'Enrollment operation reference',
    secret: 'One-time enrollment authorization',
    profile: 'Approved hardware profile reference',
    replacement: 'Replace a security device',
  },
  'fa-IR': {
    noScript: 'برای تأیید سخت‌افزاری وابسته به مرورگر، دسترسی ممتاز به جاوااسکریپت نیاز دارد.',
    login: 'ورود با سخت‌افزار ثبت‌شده',
    account: 'شناسه حساب',
    device: 'شناسه دستگاه ثبت‌شده',
    next: 'ادامه',
    fresh: 'تأیید دوباره این نشست با دستگاه امنیتی آن',
    freshAccepted: 'تأیید تازه سخت‌افزاری برای این نشست پذیرفته شد.',
    lost: 'به دستگاه‌های امنیتی دسترسی ندارم',
    denied: 'این مرحله رد شد.',
    total: 'اگر به هیچ‌یک از دستگاه‌های ثبت‌شده دسترسی ندارید',
    enroll: 'آغاز ثبت تحت نظارت',
    operation: 'شناسه عملیات ثبت',
    secret: 'مجوز یک‌بارمصرف ثبت',
    profile: 'شناسه نمایه سخت‌افزاری تأییدشده',
    replacement: 'جایگزینی دستگاه امنیتی',
  },
};
async function selectLocale(context, locale) {
  const small = locale === 'fa-IR';
  await context.addCookies([
    {
      name: '__Host-hatef-ui',
      value: small ? '2~fa-IR~persian~Asia/Tehran~dark' : '2~en~auto~UTC~light',
      domain: 'localhost',
      path: '/',
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
    },
  ]);
}

// Chromium virtual authenticators cannot present the independently approved
// attestation chain. Keep enrollment/replacement receipt UI checks explicitly
// labelled as contract tests in separate browser contexts.
async function contractUI(browser, origin) {
  const results = [];
  for (const locale of Object.keys(labels)) {
    const words = labels[locale];
    const small = locale !== 'en';
    const context = await browser.newContext({
      viewport: small ? { width: 375, height: 812 } : { width: 1280, height: 830 },
    });
    await selectLocale(context, locale);
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'usb',
        hasResidentKey: false,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
    const initial = randomBytes(32);
    const signing = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    await cdp.send('WebAuthn.addCredential', {
      authenticatorId,
      credential: {
        credentialId: initial.toString('base64'),
        isResidentCredential: false,
        rpId: 'localhost',
        privateKey: signing.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
        signCount: 1,
      },
    });
    let selected = initial.toString('base64url');
    let revoked = false,
      assertions = 0,
      mutations = 0;
    const received = [];
    const options = () => ({
      challenge: randomBytes(32).toString('base64url'),
      timeout: 10000,
      rpId: 'localhost',
      userVerification: 'required',
      allowCredentials: [{ type: 'public-key', id: selected }],
    });
    const deadline = () => new Date(Date.now() + 60000).toISOString();
    const nonce = randomBytes(32).toString('base64url');
    await page.route('**/api/v1/auth/privileged/**', async (route) => {
      const request = route.request();
      const id = new URL(request.url()).pathname.slice(authBase.length);
      const body = request.postDataJSON();
      const presented = request.headers().dpop;
      assert.equal(request.method(), 'POST');
      const proof = JSON.parse(Buffer.from(presented.split('.')[1], 'base64url').toString());
      assert.equal(proof.htu, request.url());
      const json = (wire, status = 200, headers = {}) =>
        route.fulfill({
          status,
          headers,
          contentType: 'application/json',
          body: JSON.stringify(wire),
        });
      if (!proof.nonce) return json({ error: 'use_dpop_nonce' }, 401, { 'DPoP-Nonce': nonce });
      assert.equal(proof.nonce, nonce);
      received.push(id);
      if (id === 'login/options' || id === 'reauthentication/options') {
        if (revoked) return json({ error: 'privileged_authority_denied' }, 403);
        return json({ attempt: third, assertion: options(), deadline: deadline() });
      }
      if (id === 'enrollment/options') {
        if (body.purpose === 'register')
          return json({
            deadline: deadline(),
            creation: {
              challenge: randomBytes(32).toString('base64url'),
              timeout: 10000,
              rp: { id: 'localhost', name: 'Fixture' },
              user: {
                id: randomBytes(16).toString('base64url'),
                name: 'fixture',
                displayName: 'Fixture',
              },
              pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
              authenticatorSelection: { userVerification: 'required' },
              attestation: 'direct',
            },
          });
        return json({ deadline: deadline(), assertion: options() });
      }
      if (id === 'enrollment/register') {
        selected = body.response.rawId;
        assert.ok(body.response.response.attestationObject);
        return json({ device: other });
      }
      if (id === 'replacement/options')
        return json({ slot: 2, deadline: deadline(), assertion: options() });
      if (['login/verify', 'reauthentication/verify', 'enrollment/assert'].includes(id)) {
        const data = Buffer.from(body.response.response.authenticatorData, 'base64url');
        assert.equal(data[32] & 5, 5);
        assertions++;
      }
      if (id === 'login/verify')
        return route.fulfill({
          status: 204,
          headers: { 'X-Portal-Session': other, 'X-Portal-Subject': reference },
        });
      if (id === 'session')
        return json({
          session_id: other,
          authenticated_at: new Date().toISOString(),
          expires_at: deadline(),
        });
      if (id === 'replacement/commit') {
        mutations++;
        return json({ error: 'outcome_unknown' }, 503);
      }
      if (id === 'replacement/receipt') return json({ committed: true });
      return route.fulfill({ status: 204 });
    });
    const visit = await page.goto(origin + '/privileged', { timeout: 90_000 });
    assert.equal(visit.status(), 200);
    assert.equal(await page.locator('html').getAttribute('lang'), locale);
    assert.equal(await page.locator('html').getAttribute('dir'), small ? 'rtl' : 'ltr');
    assert.equal(
      await page.locator('html').evaluate((html) => html.classList.contains('dark')),
      small
    );
    const click = async (name) =>
      page.getByRole('button', { name, exact: true }).click({ timeout: 10_000 });
    const next = async () => click(words.next);
    const enter = async (label, value) => page.getByLabel(label, { exact: true }).fill(value);
    const button = page.getByRole('button', { name: words.login, exact: true });
    await button.focus();
    await button.press('Enter');
    assert.equal(await page.evaluate(() => document.activeElement.tagName), 'H2');
    await enter(words.account, reference);
    await enter(words.device, other);
    await next();
    await page.getByRole('button', { name: words.fresh, exact: true }).waitFor({ timeout: 20_000 });
    await click(words.fresh);
    await page
      .getByRole('status')
      .getByText(words.freshAccepted, { exact: true })
      .waitFor({ timeout: 20000 });
    revoked = true;
    await click(words.fresh);
    await button.waitFor({ timeout: 15_000 });
    assert.match(
      await page.locator('main').getByRole('status').textContent(),
      new RegExp(words.denied)
    );
    revoked = false;
    await click(words.enroll);
    await enter(words.account, reference);
    await enter(words.operation, third);
    await enter(words.secret, 'a'.repeat(43));
    await next();
    await enter(words.profile, other);
    await next();
    await next();
    await enter(words.profile, other);
    await next();
    await next();
    await next();
    await next();
    await button.waitFor({ timeout: 20_000 });
    await click(words.replacement);
    await enter(words.account, reference);
    await enter(words.device, other);
    await next();
    await enter(words.profile, other);
    await next();
    await next();
    await next();
    const receipt =
      locale === 'en'
        ? 'Check the original replacement receipt'
        : 'بررسی رسید عملیات اصلی جایگزینی';
    const receiptForm = page.getByRole('form', { name: receipt, exact: true });
    await receiptForm.getByRole('button', { name: receipt, exact: true }).click({ timeout: 20000 });
    await button.waitFor({ timeout: 10000 });
    assert.equal(mutations, 1);
    assert.equal(received.filter((id) => id === 'replacement/receipt').length, 1);
    assert.equal(assertions, 8);
    await click(words.lost);
    assert.match(await page.locator('main').textContent(), new RegExp(words.total));
    assert.equal(await page.locator('main form').count(), 0);
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    assert(!page.url().includes(reference));
    results.push({
      locale,
      viewport: small ? 'mobile' : 'desktop',
      assertions,
      mutations,
      noOverflow: true,
      nativeVirtualAuthenticator: true,
      api: 'isolated-browser-contract-fixture',
    });
    await context.close();
  }
  return results;
}

// The UI owns the browser key. The test requests additional protected
// operations with the same nonextractable key and session, entirely in Chromium.
async function operation(page, { method = 'POST', path, body, sid, headers = {} }) {
  return page.evaluate(
    async ({ method, path, body, sid, headers }) => {
      const key = await new Promise((resolve, reject) => {
        const open = indexedDB.open('hatef-portal-dpop', 1);
        open.onerror = reject;
        open.onsuccess = () => {
          const db = open.result;
          const read = db.transaction('keys').objectStore('keys').get('active');
          read.onerror = reject;
          read.onsuccess = () => {
            db.close();
            resolve(read.result);
          };
        };
      });
      const encode = (bytes) =>
        btoa(String.fromCharCode(...new Uint8Array(bytes)))
          .replaceAll('+', '-')
          .replaceAll('/', '_')
          .replace(/=+$/, '');
      const wire = (value) => encode(new TextEncoder().encode(JSON.stringify(value)));
      const url = new URL(path, location.origin);
      const send = async (nonce) => {
        const jwt =
          wire({ typ: 'dpop+jwt', alg: 'ES256', jwk: key.publicJwk }) +
          '.' +
          wire({
            htu: url.origin + url.pathname,
            htm: method,
            jti: crypto.randomUUID(),
            iat: Math.floor(Date.now() / 1000),
            ...(nonce ? { nonce } : {}),
          });
        const signature = await crypto.subtle.sign(
          { name: 'ECDSA', hash: 'SHA-256' },
          key.privateKey,
          new TextEncoder().encode(jwt)
        );
        return fetch(url, {
          method,
          redirect: 'error',
          cache: 'no-store',
          headers: {
            DPoP: jwt + '.' + encode(signature),
            'X-Portal-Session': sid,
            ...(body ? { 'Content-Type': 'application/json' } : {}),
            ...headers,
          },
          body: body ? JSON.stringify(body) : undefined,
          signal: AbortSignal.timeout(20_000),
        });
      };
      let response = await send();
      const nonce = response.headers.get('DPoP-Nonce');
      if (response.status === 401 && nonce) response = await send(nonce);
      const text = await response.text();
      return { status: response.status, body: text ? JSON.parse(text) : undefined };
    },
    { method, path, body, sid, headers }
  );
}

async function actionProof(page, sid, account, purpose, target) {
  const scope = { account, purpose, target };
  const options = await operation(page, {
    path: authBase + 'action-proof/options',
    sid,
    body: scope,
  });
  assert.equal(options.status, 200, 'Scoped hardware challenge was denied');
  const response = await page.evaluate(async (assertion) => {
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(assertion);
    return (await navigator.credentials.get({ publicKey })).toJSON();
  }, options.body.assertion);
  const verified = await operation(page, {
    path: authBase + 'action-proof/verify',
    sid,
    body: { ...scope, response, operation: options.body.attempt },
  });
  assert.equal(verified.status, 204, 'Scoped hardware assertion was denied');
  return options.body.attempt;
}

async function liveUI(browser, harness, locale) {
  const small = locale === 'fa-IR';
  const words = labels[locale];
  const {
    user_id: account,
    device_id: device,
    backup_device_id: backup,
    credentials,
  } = harness.fixture('privileged-seed', { role: 'dpo' });
  const { user_id: target } = harness.fixture('seed');
  const context = await browser.newContext({
    viewport: small ? { width: 375, height: 812 } : { width: 1280, height: 830 },
  });
  try {
    await selectLocale(context, locale);
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'usb',
        hasResidentKey: false,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
    const [primary] = credentials;
    await cdp.send('WebAuthn.addCredential', {
      authenticatorId,
      credential: {
        credentialId: primary.credentialId,
        isResidentCredential: false,
        rpId: primary.rpId,
        privateKey: primary.privateKey,
        signCount: primary.signCount,
      },
    });
    await page.goto(harness.origin + '/privileged', { timeout: 30_000 });
    assert.equal(await page.locator('html').getAttribute('lang'), locale);
    assert.equal(await page.locator('html').getAttribute('dir'), small ? 'rtl' : 'ltr');
    assert.equal(await page.locator('html').evaluate((el) => el.classList.contains('dark')), small);
    const button = (name) => page.getByRole('button', { name, exact: true });
    const start = button(words.login);
    await start.focus();
    await start.press('Enter');
    assert.equal(await page.evaluate(() => document.activeElement.tagName), 'H2');
    await page.getByLabel(words.account, { exact: true }).fill(account);
    await page.getByLabel(words.device, { exact: true }).fill(device);
    const successful = (path) =>
      page.waitForResponse((r) => new URL(r.url()).pathname === path && r.ok());
    const login = successful(authBase + 'login/verify');
    await button(words.next).click();
    const sid = (await login).headers()['x-portal-session'];
    assert(/^[0-9a-f-]{36}$/.test(sid), 'Browser login returned no session binding');
    await button(words.fresh).waitFor({ timeout: 20_000 });
    const reauth = successful(authBase + 'reauthentication/verify');
    await button(words.fresh).click();
    assert.equal((await reauth).status(), 204);
    await page
      .getByRole('status')
      .getByText(words.freshAccepted, { exact: true })
      .waitFor({ timeout: 10_000 });
    const bootstrap = () => operation(page, { path: authBase + 'session', sid, body: { account } });
    const first = await bootstrap();
    const second = await bootstrap();
    for (const state of [first, second]) {
      assert.equal(state.status, 200, 'Cross-replica bootstrap failed');
      assert(state.body.session_id === sid, 'Bootstrap changed the session binding');
      assert(
        state.body.expires_at === first.body.expires_at,
        'Bootstrap changed the absolute deadline'
      );
    }
    const userRead = await operation(page, {
      method: 'GET',
      path: '/api/v1/admin/audit-logs/verify',
      sid,
    });
    if (userRead.status !== 200 && /^[a-z_]{1,40}$/.test(userRead.body?.error ?? ''))
      console.error(
        JSON.stringify({ checkpoint: 'protected-admin-read', code: userRead.body.error })
      );
    assert.equal(userRead.status, 200, 'Protected admin read failed');
    const holds = '/api/v1/admin/legal-holds';
    const apply = (proof, idempotency) =>
      operation(page, {
        path: holds,
        sid,
        body: {
          account_ref: target,
          reason: 'Disposable browser acceptance',
          requesting_authority: 'Fixture authority',
          legal_basis: 'Fixture legal basis',
          review_at: new Date(Date.now() + 86400_000).toISOString(),
        },
        headers: { 'X-Privileged-Action-Proof': proof, 'Idempotency-Key': idempotency },
      });
    const proof = await actionProof(page, sid, account, 'legal.holds.apply', target);
    const result = await apply(proof, randomUUID());
    assert.equal(result.status, 201, 'Protected legal hold mutation failed');
    assert.equal(
      (await apply(proof, randomUUID())).status,
      403,
      'Scoped action proof replay was accepted'
    );
    assert.equal(
      harness.sqlControl.query(
        `SELECT count(*) FROM public.legal_holds WHERE account_ref='${target}' AND is_active`
      ),
      '1',
      'Legal hold was not committed exactly once on the primary'
    );
    await harness.waitForAdminDelivery();

    harness.sqlControl.setCache('down');
    try {
      assert.equal(
        (await bootstrap()).status,
        200,
        'Redis outage prevented SQL session verification'
      );
    } finally {
      harness.sqlControl.setCache('up');
      await harness.sqlControl.restoreFixtureCacheOwner();
    }
    harness.sqlControl.setDatabase(false);
    try {
      assert.equal((await bootstrap()).status, 503, 'PostgreSQL outage did not fail closed');
    } finally {
      harness.sqlControl.setDatabase(true);
    }
    await harness.waitForAPIs();
    assert.equal(
      (await bootstrap()).status,
      200,
      'Original session did not recover after PostgreSQL restart'
    );

    for (const id of [device, backup]) {
      assert.equal(
        harness.fixture('privileged-contain', { user_id: account, device_id: id }).committed,
        true
      );
    }
    assert.equal((await bootstrap()).status, 403, 'Contained session remained available');
    await button(words.fresh).click();
    await start.waitFor({ timeout: 15_000 });
    const denial = await page.locator('main').getByRole('status').textContent();
    assert(denial.includes(words.denied), 'Missing localized containment denial');
    await button(words.lost).click();
    const main = page.locator('main');
    assert(
      (await main.textContent()).includes(words.total),
      'Missing localized total-loss outcome'
    );
    assert.equal(await main.locator('form').count(), 0);
    assert(
      await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      'Page overflowed'
    );
    assert(!page.url().includes(account), 'Fixture account appeared in browser URL');
    return {
      locale,
      viewport: small ? 'mobile' : 'desktop',
      theme: small ? 'dark' : 'light',
      login: true,
      reauthentication: true,
      protectedAdminAndLegal: true,
      sqlCommit: true,
      redisUnavailable: true,
      sqlUnavailableAndRecovered: true,
      containmentAndTotalLoss: true,
    };
  } finally {
    await context.close();
  }
}

let harness,
  browser,
  stage = 'startup';
const close = async () => {
  try {
    await browser?.close();
  } finally {
    if (harness) assert((await harness.close()).completed, 'Incomplete harness teardown');
  }
};
const release = guardBrowserFailures(close);
try {
  const identity = await acceptanceIdentity();
  assertIdentity(identity);
  const directory = process.env.PORTAL_BROWSER_ARTIFACT_DIR;
  const report = directory && resolve(directory, 'privileged-browser.json');
  if (report) {
    await mkdir(directory, { recursive: true });
    await rm(report, { force: true });
  }
  const locales = [];
  let ceremonyUI;
  for (const locale of Object.keys(labels)) {
    // A separate owned installation gives each locale its own production
    // admission budget and proof that cleanup ran for its service inventory.
    stage = `startup-${locale}`;
    harness = await startPortalHarness({ sqlSessions: true, privileged: true, admin: true });
    browser = await chromium.launch({
      channel: 'chromium',
      args: [
        '--host-resolver-rules=MAP localhost 127.0.0.1',
        `--ignore-certificate-errors-spki-list=${harness.tlsSPKI}`,
      ],
    });
    stage = `no-javascript-${locale}`;
    const noJS = await browser.newContext({ javaScriptEnabled: false });
    await selectLocale(noJS, locale);
    const publicPage = await noJS.newPage();
    assert.equal((await publicPage.goto(harness.origin + '/privileged')).status(), 200);
    assert.equal(await publicPage.locator('form, input').count(), 0);
    assert.equal(await publicPage.locator('html').getAttribute('lang'), locale);
    assert.equal(await publicPage.locator('noscript').textContent(), labels[locale].noScript);
    await noJS.close();
    if (locale === 'en') {
      stage = 'enrollment-replacement-contract';
      ceremonyUI = await contractUI(browser, harness.origin);
    }
    stage = `live-${locale}`;
    const result = await liveUI(browser, harness, locale);
    const sessionReplicas = harness.routeEvidence.get('POST ' + authBase + 'session');
    assert(
      sessionReplicas?.every((count) => count > 0),
      'Successful bootstrap must use both API replicas'
    );
    for (const ceremony of ['login', 'reauthentication', 'action-proof']) {
      const options = harness.routeEvidence.get('POST ' + authBase + ceremony + '/options');
      const verification = harness.routeEvidence.get('POST ' + authBase + ceremony + '/verify');
      assert(
        options?.[0] > 0 && verification?.[1] > 0,
        'Hardware assertion must cross API replicas'
      );
    }
    locales.push({ ...result, sessionReplicas, noJavaScript: true });
    harness.assertHealthy();
    harness.assertPrivateLogs();
    await close();
    harness = undefined;
    browser = undefined;
  }
  assert.equal(ceremonyUI?.length, 2);
  assertIdentity(await acceptanceIdentity(), identity);
  const evidence = { identity, locales, ceremonyUI, status: 'passed', teardown: 'completed' };
  if (report)
    await writeFile(report, JSON.stringify(evidence, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
  console.log(JSON.stringify(evidence));
} catch (error) {
  harness?.diagnostics();
  console.error(browserFailure(error, stage));
  if (error instanceof assert.AssertionError && typeof error.actual === 'number')
    console.error(JSON.stringify({ actualStatus: error.actual, expectedStatus: error.expected }));
  process.exitCode = 1;
} finally {
  try {
    await close();
  } finally {
    release();
  }
}
