import assert from 'node:assert/strict';
import { randomBytes, generateKeyPairSync } from 'node:crypto';
import { chromium } from 'playwright';
// Exercises the real Next renderer and Chromium authenticators against an
// isolated HTTP contract fixture. The PostgreSQL authority is tested separately.
const origin = process.env.T17A_BROWSER_UI_ORIGIN ?? '';
assert.match(
  origin,
  /^http:\/\/localhost:[1-9]\d{0,4}$/,
  'An owned loopback Next instance is required'
);
const authBase = '/api/v1/auth/privileged/';
const reference = 'e905dc25-d5ff-4072-944a-3509788ffaf6';
const other = 'e905dc25-d5ff-4072-944a-3509788ffaf7';
const third = 'e905dc25-d5ff-4072-944a-3509788ffaf8';
const labels = {
  en: {
    login: 'Sign in with enrolled hardware',
    account: 'Account reference',
    device: 'Enrolled device reference',
    next: 'Continue',
    fresh: 'Verify this session again with its security device',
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
    login: 'ورود با سخت‌افزار ثبت‌شده',
    account: 'شناسه حساب',
    device: 'شناسه دستگاه ثبت‌شده',
    next: 'ادامه',
    fresh: 'تأیید دوباره این نشست با دستگاه امنیتی آن',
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
const browser = await chromium.launch({ args: ['--host-resolver-rules=MAP localhost 127.0.0.1'] });
try {
  const noJS = await browser.newContext({ javaScriptEnabled: false });
  const publicPage = await noJS.newPage();
  const res = await publicPage.goto(origin + '/privileged', { timeout: 140_000 });
  assert.equal(res.status(), 200);
  assert.equal(await publicPage.locator('form, input').count(), 0);
  assert.match(await publicPage.locator('noscript').textContent(), /requires JavaScript/);
  await noJS.close();
  for (const locale of Object.keys(labels)) {
    const words = labels[locale];
    const small = locale !== 'en';
    const context = await browser.newContext({
      viewport: small ? { width: 375, height: 812 } : { width: 1280, height: 830 },
    });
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
      .getByText(
        locale === 'en'
          ? 'Fresh hardware verification accepted for this session.'
          : 'تأیید تازه سخت‌افزاری برای این نشست پذیرفته شد.'
      )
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
    console.log(
      JSON.stringify({
        locale,
        viewport: small ? 'mobile' : 'desktop',
        assertions,
        mutations,
        noOverflow: true,
        nativeVirtualAuthenticator: true,
        api: 'isolated-browser-contract-fixture',
      })
    );
    await context.close();
  }
} finally {
  await browser.close();
}
