import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import { fixtureSecretValues } from './portal-harness.mjs';
import { addAuthenticator, api, clean, freshTOTP, newContext, signIn, visit } from './web-portal.browser.mjs';
import { assertOnlyPreferenceCookies, browserLocale, configureBrowserPreferences, exercisePreferenceSwitch, localizedText, screenshotName, setBrowserTheme, waitForFonts } from './browser-localization.mjs';

const loginRoot = '/api/v1/auth/login';
const retiredRequest = loginRoot + '/code/request';
const retiredVerify = loginRoot + '/code/verify';
export const loginJourneys = Object.freeze([
  { credentials: 'password-only', method: 'password', mfa: false, role: 'ordinary' },
  { credentials: 'passkey-only', method: 'passkey', mfa: true, role: 'support' },
  { credentials: 'dual', method: 'password', mfa: true, role: 'support' },
]);

export function assertLoginChallenge(value) {
  assert(value && Object.keys(value).sort().join(',') === 'expires_at,preauthentication,status',
    'Login challenge has unexpected public fields');
  assert(value.status === 'mfa_required' && /^[A-Za-z0-9_-]{43}$/.test(value.preauthentication) &&
    Buffer.from(value.preauthentication, 'base64url').toString('base64url') === value.preauthentication &&
    Number.isFinite(Date.parse(value.expires_at)), 'Invalid bounded login challenge');
  return value;
}

function response(page, path, status) {
  return page.waitForResponse((result) => new URL(result.url()).pathname === path && result.request().method() === 'POST' &&
    !result.headers()['dpop-nonce'] && (status === undefined || result.status() === status));
}

async function noSession(page, harness, result) {
  if (result) assert(!(await result.allHeaders())['set-cookie'], 'Failed or preauthentication response set a normal cookie');
  assertOnlyPreferenceCookies(await page.context().cookies(harness.origin));
  assert.equal((await api(page, '/api/v1/users/me')).status, 401, 'First factor granted protected access');
  assert.equal((await api(page, '/api/v1/admin/capabilities')).status, 401, 'First factor granted administrative authority');
  assert.equal((await api(page, '/api/v1/auth/webauthn/keys')).status, 401, 'First factor granted account management');
}

async function capture(page, harness, path, status, submit) {
  const body = harness.captureJSON(path, 'POST', status);
  const completed = response(page, path, status);
  await submit();
  const result = await completed;
  const value = await body;
  harness.secrets.push(...fixtureSecretValues(value));
  return { result, value };
}

async function layout(page, state, viewport, dark, directory) {
  await waitForFonts(page);
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'Login overflowed viewport');
  if (directory) await page.screenshot({ path: resolve(directory, screenshotName(`integrated-login-${state}`, viewport, dark)),
    fullPage: true, animations: 'disabled', mask: [page.locator('input, textarea, [data-private], [data-testid="portal-ready"]')] });
}

async function assertPrivate(page, observed, harness, keyless = false) {
  await clean(page, observed, keyless);
  assert(await page.evaluate((secrets) => {
    const state = JSON.stringify(history.state) || '';
    return secrets.every((secret) => !secret || !state.includes(secret) && !state.includes(encodeURIComponent(secret)));
  }, harness.secrets), 'Login private material entered history state');
}

async function credentials(page, fixture) {
  await page.getByLabel(localizedText('Username'), { exact: true }).fill(fixture.username);
  await page.getByLabel(localizedText('Password'), { exact: true }).fill(fixture.password);
}

async function assertPrimaryControls(page) {
  const main = page.getByRole('main');
  const form = main.getByRole('form', { name: localizedText('Password sign in'), exact: true });
  await form.waitFor();
  assert.equal(await main.locator('form').count(), 1);
  assert.deepEqual(await main.locator('input').evaluateAll((fields) => fields.map((field) => field.name)), ['username', 'password']);
  assert.equal(await main.getByRole('combobox').count(), 0);
  assert.equal(await main.getByRole('button').count(), 2, 'Unexpected sign-in action');
  assert.equal(await main.locator('a').count(), 3, 'Unexpected alternate sign-in or recovery link');
  await main.getByText(localizedText('Use your username and password or a passkey.'), { exact: true }).waitFor();
  const passkey = main.getByRole('link', { name: localizedText('Continue with a passkey'), exact: true });
  const forgot = form.getByRole('link', { name: localizedText('Forgot password?'), exact: true });
  assert.equal(await passkey.getAttribute('href'), '/login/webauthn');
  assert.equal(await forgot.getAttribute('href'), '/forgot-password');
  assert.equal(await main.getByRole('link', { name: localizedText('Create an account'), exact: true }).getAttribute('href'), '/register');
  assert.equal(await page.getByTestId('portal-ready').count(), 0);
  assert.equal(await page.getByTestId('admin-ready').count(), 0);
  return { passkey, forgot, form };
}

async function retiredLogin(browser, harness, fixture, viewport, dark, artifactDirectory) {
  const { context, observed } = await newContext(browser, harness);
  try {
    const page = await context.newPage();
    await page.setViewportSize(viewport);
    const calls = [];
    page.on('request', (request) => {
      const { pathname } = new URL(request.url());
      if (pathname.startsWith('/api/')) calls.push(`${request.method()} ${pathname}`);
    });
    const challenge = randomBytes(32).toString('base64url');
    harness.secrets.push(challenge);
    const privateValues = [...fixtureSecretValues(fixture), challenge];
    const assertPublic = (text) => assert(privateValues.every((value) => !text.includes(value) && !text.includes(encodeURIComponent(value))),
      'Retired sign-in exposed private fixture material');
    const htmlResponse = await visit(page, harness.origin, '/login');
    assertPublic(await htmlResponse.text());
    await setBrowserTheme(page, dark ? 'dark' : 'light');
    assert.equal(await page.locator('html').getAttribute('dir'), browserLocale() === 'fa-IR' ? 'rtl' : 'ltr');
    await assertPrimaryControls(page);
    assertPublic(await page.content());
    await layout(page, 'retired-code-absent', viewport, dark, artifactDirectory);
    assert.deepEqual(calls, [], 'Loading or applying preferences started authentication');

    const before = harness.mail.messages.length;
    const denial = [[retiredRequest, { username: fixture.username, channel: 'email' }],
      [retiredRequest, { username: fixture.username, channel: 'sms' }],
      [retiredVerify, { challenge, code: '000000' }]];
    for (const [path, body] of denial) {
      const [result, text] = await Promise.all([
        page.waitForResponse((result) => new URL(result.url()).pathname === path && result.request().method() === 'POST'),
        page.evaluate(async ({ path, body }) => {
          const response = await fetch(path, { method: 'POST', credentials: 'same-origin', redirect: 'error',
            referrerPolicy: 'no-referrer', cache: 'no-store', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body) });
          return response.text();
        }, { path, body }),
      ]);
      assert.equal(result.status(), 404, 'Retired login endpoint must be unmounted');
      const headers = await result.allHeaders();
      assert(!headers['set-cookie'] && !headers['dpop-nonce'], 'Retired login endpoint granted a cookie or nonce');
      assertPublic(text);
      assert(!/\b(?:code_requested|mfa_required|expires_at|preauthentication|session_id|access_token)\b/.test(text),
        'Retired login endpoint returned a capability or challenge');
    }
    assert.equal(harness.mail.messages.length, before, 'Retired sign-in sent mail');
    assert.equal(page.url(), harness.origin + '/login', 'Retired sign-in caused a fallback navigation');
    const { passkey, forgot, form } = await assertPrimaryControls(page);
    assertPublic(await page.content());
    await passkey.focus();
    for (const control of [form.getByLabel(localizedText('Username'), { exact: true }),
      form.getByLabel(localizedText('Password'), { exact: true }),
      form.getByRole('button', { name: localizedText('Show password'), exact: true }), forgot,
      form.getByRole('button', { name: localizedText('Sign in with password'), exact: true })]) {
      await page.keyboard.press('Tab');
      assert(await control.evaluate((node) => node === document.activeElement && node.matches(':focus-visible')),
        'Keyboard skipped an explicit sign-in control');
    }
    await page.keyboard.press('Shift+Tab');
    assert(await forgot.evaluate((node) => node === document.activeElement), 'Keyboard cannot return to password-loss guidance');
    await Promise.all([page.waitForURL(harness.origin + '/forgot-password'), page.keyboard.press('Enter')]);
    const main = page.getByRole('main');
    await main.getByRole('heading', { name: localizedText('Password reset unavailable'), exact: true }).waitFor();
    await main.getByText(localizedText('Password reset is not available. No reset email can be requested here.'), { exact: true }).waitFor();
    assert.equal(await main.getByRole('link', { name: localizedText('Continue with a passkey'), exact: true }).getAttribute('href'), '/login');
    assert.equal(await main.locator('form, input, button, a[href="/recover-account"], a[href="/reset-password"]').count(), 0);
    assertPublic(await page.content());
    await layout(page, 'password-loss-guidance', viewport, dark);
    assert.deepEqual(calls, denial.map(([path]) => `POST ${path}`), 'Retired requests or guidance triggered bootstrap or a fallback');
    // Separate deliberate protected read after checking for unsolicited API work.
    assert.equal(await page.evaluate(async () => (await fetch('/api/v1/users/me', { cache: 'no-store', redirect: 'error' })).status), 401);
    await page.goBack();
    await page.waitForURL(harness.origin + '/login');
    await assertPrimaryControls(page);
    assertPublic(await page.content());
    assert.deepEqual(calls, [...denial.map(([path]) => `POST ${path}`), 'GET /api/v1/users/me'],
      'Back navigation replayed a retired or alternate sign-in');
    assertOnlyPreferenceCookies(await context.cookies(harness.origin));
    await assertPrivate(page, observed, harness, true);
    return { locale: browserLocale(), viewport, theme: dark ? 'dark' : 'light', request: 404, verify: 404,
      noBootstrapOrFallback: true, noPrivateContent: true, keyboardAndAccessibleNames: true, staleNavigationDenied: true };
  } finally { await context.close(); }
}

async function retiredLoginWithoutJavaScript(browser, harness) {
  const context = await browser.newContext({ javaScriptEnabled: false, serviceWorkers: 'block', viewport: { width: 768, height: 1024 } });
  try {
    await configureBrowserPreferences(context, harness.origin);
    const page = await context.newPage();
    const calls = [];
    page.on('request', (request) => {
      const { pathname } = new URL(request.url());
      if (pathname.startsWith('/api/')) calls.push(pathname);
    });
    await visit(page, harness.origin, '/login');
    const main = page.getByRole('main');
    await main.getByRole('link', { name: localizedText('Continue with a passkey'), exact: true }).waitFor();
    assert.equal(await main.locator('form, input, [data-private], [data-testid="portal-ready"]').count(), 0);
    assert.deepEqual(calls, [], 'The inert login document started an API request');
    assertOnlyPreferenceCookies(await context.cookies(harness.origin));
    return true;
  } finally { await context.close(); }
}

async function totp(page, harness, fixture) {
  const factor = await freshTOTP(harness, fixture);
  const field = page.getByLabel(localizedText('Authenticator code'), { exact: true });
  const requests = [];
  const observe = (request) => {
    if (new URL(request.url()).pathname === loginRoot + '/mfa') requests.push(request.method());
  };
  page.on('request', observe);
  try {
    const text = browserLocale() === 'fa-IR'
      ? factor.code.replace(/[0-9]/g, (digit) => String.fromCharCode(0x06f0 + Number(digit)))
      : factor.code;
    await page.context().grantPermissions(['clipboard-read', 'clipboard-write'], { origin: harness.origin });
    await page.evaluate((code) => navigator.clipboard.writeText(code), text);
    await field.press('ControlOrMeta+V');
    assert(await field.inputValue() === factor.code, 'Authenticator paste changed the submitted digits');
    assert.equal(requests.length, 0, 'Pasting an authenticator code submitted sign-in');
  } finally {
    page.off('request', observe);
    await page.evaluate(() => navigator.clipboard.writeText(''));
  }
  const completed = response(page, loginRoot + '/mfa', 204);
  await page.getByRole('button', { name: localizedText('Verify code'), exact: true }).click();
  await completed;
}

export async function validateIntegratedLogin(browser, harness, { artifactDirectory } = {}) {
  const results = [];
  const retirement = [];
  const retiredFixture = harness.fixture('login-seed', { scenario: 'passkey-only' });
  for (const viewport of [{ width: 390, height: 844 }, { width: 768, height: 1024 }, { width: 1280, height: 800 }]) {
    for (const dark of [false, true]) {
      retirement.push(await retiredLogin(browser, harness, retiredFixture, viewport, dark, artifactDirectory));
    }
  }
  const noJavaScript = await retiredLoginWithoutJavaScript(browser, harness);
  for (const viewport of [{ width: 390, height: 844 }, { width: 1280, height: 800 }]) {
    const dark = viewport.width === 390;
    for (const journey of loginJourneys) {
      const fixture = harness.fixture('login-seed', { scenario: journey.credentials, totp: journey.mfa, role: journey.role });
      const { context, observed } = await newContext(browser, harness);
      try {
        const page = await context.newPage();
        await page.setViewportSize(viewport);
        await visit(page, harness.origin, '/login');
        await setBrowserTheme(page, dark ? 'dark' : 'light');
        let challenge;
        if (journey.method === 'passkey') {
          await addAuthenticator(page, fixture.credentials[0]);
          await signIn(page, harness.origin, '/login/webauthn', { harness, fixture, mfa: true });
        } else {
          await credentials(page, fixture);
          await exercisePreferenceSwitch(page, { privateSelector: 'input', settings: true });
          await layout(page, journey.credentials + '-password', viewport, dark, artifactDirectory);
          if (journey.mfa) {
            const captured = await capture(page, harness, loginRoot, 200, () =>
              page.getByRole('button', { name: localizedText('Sign in with password'), exact: true }).click());
            challenge = assertLoginChallenge(captured.value);
            await noSession(page, harness, captured.result);
          } else {
            const completed = response(page, loginRoot, 204);
            await page.getByRole('button', { name: localizedText('Sign in with password'), exact: true }).click();
            await completed;
          }
        }
        if (challenge) {
          await page.getByLabel(localizedText('Authenticator code'), { exact: true }).waitFor();
          await exercisePreferenceSwitch(page, { privateSelector: 'input', settings: true });
          await layout(page, journey.credentials + '-' + journey.method + '-mfa', viewport, dark, artifactDirectory);
          await totp(page, harness, fixture);
        }
        await page.waitForURL(harness.origin + '/dashboard');
        await page.getByTestId('portal-ready').waitFor();
        const profile = await api(page, '/api/v1/users/me');
        assert.equal(profile.status, 200);
        const state = harness.fixture('login-session-state', { user_id: fixture.user_id, session_id: profile.body.session.id });
        assert.equal(state.auth_version, fixture.auth_version, 'Session did not capture authority after role provisioning');
        assert.equal(state.primary_method, journey.method);
        assert.equal(state.uv, journey.method === 'passkey' ? 'verified' : 'not_applicable');
        assert.equal(state.totp, journey.mfa);
        assert.equal(state.totp_set, true);
        assert(Number.isFinite(Date.parse(state.authenticated_at)), 'Session has no earned authentication time');
        assert.equal(state.profile, 'normal');
        assert.equal(state.policy_version, 1);
        assert.equal(state.backup_consumed, false);
        assert(Date.parse(state.completed_at) >= Date.parse(state.authenticated_at));
        if (journey.mfa) {
          assert(Date.parse(state.totp_verified_at) >= Date.parse(state.authenticated_at));
          assert(Date.parse(state.completed_at) >= Date.parse(state.totp_verified_at));
        } else {
          assert.equal(state.totp_verified_at, '0001-01-01T00:00:00Z');
        }
        const refreshed = await api(page, '/api/v1/users/me');
        const again = harness.fixture('login-session-state', { user_id: fixture.user_id, session_id: refreshed.body.session.id });
        assert.equal(again.authenticated_at, state.authenticated_at, 'Session use advanced authentication time');
        assert.equal(again.totp_verified_at, state.totp_verified_at, 'Session use advanced TOTP verification time');
        assert.equal(again.completed_at, state.completed_at, 'Session use advanced policy completion time');
        const allowed = journey.role === 'support';
        assert.equal((await api(page, '/api/v1/admin/capabilities')).status, allowed ? 200 : 403,
          'Explicit primary login must not widen role eligibility');
        await visit(page, harness.origin, '/admin');
        if (allowed) await page.getByTestId('admin-ready').waitFor();
        else {
          await page.getByRole('main').getByRole('alert').waitFor();
          assert.equal(await page.getByTestId('admin-ready').count(), 0);
          assert.equal((await api(page, '/api/v1/users/me')).status, 200, 'Admin denial erased normal login authority');
        }
        await assertPrivate(page, observed, harness);
        results.push({ locale: browserLocale(), viewport, credentials: journey.credentials, method: journey.method, mfa: journey.mfa,
          admin: allowed ? 'allowed' : 'denied', earnedEvidence: true, postGrantVersion: true, stableAuthenticationTime: true });
      } finally { await context.close(); }
    }
  }
  await loginBoundaries(browser, harness);
  return { journeys: results, retirement, noJavaScript,
    preferenceDeadline: true, failedCompletionNoCookie: true, roleChangeBetweenFactors: true,
    enrolledUVDoesNotReplaceActualUV: true };
}

async function loginBoundaries(browser, harness) {
  const presenceOnly = harness.fixture('login-seed', { scenario: 'passkey-only' });
  const uvProbe = await newContext(browser, harness);
  try {
    const page = await uvProbe.context.newPage();
    const authenticator = await addAuthenticator(page, presenceOnly.credentials[0]);
    await authenticator.cdp.send('WebAuthn.setResponseOverrideBits', { authenticatorId: authenticator.authenticatorId, isBadUV: true });
    await visit(page, harness.origin, '/login/webauthn');
    const rejected = response(page, '/api/v1/auth/webauthn/login/verify', 401);
    await page.getByTestId('passkey-login').click();
    await noSession(page, harness, await rejected);
    await assertPrivate(page, uvProbe.observed, harness);
  } finally { await uvProbe.context.close(); }

  const fixture = harness.fixture('login-seed', { scenario: 'dual', totp: true, role: 'support' });
  const { context, observed } = await newContext(browser, harness);
  try {
    const page = await context.newPage();
    await visit(page, harness.origin, '/login');
    await credentials(page, fixture);
    const captured = await capture(page, harness, loginRoot, 200, () =>
      page.getByRole('button', { name: localizedText('Sign in with password'), exact: true }).click());
    const preauth = assertLoginChallenge(captured.value);
    await noSession(page, harness, captured.result);
    // Wrong completion must be definitive, private, and retain only the original
    // challenge. Choose a code distinct from the actual current TOTP.
    const current = harness.fixture('totp-code', { user_id: fixture.user_id });
    const wrong = current.code === '000000' ? '111111' : '000000';
    await page.getByLabel(localizedText('Authenticator code'), { exact: true }).fill(wrong);
    const rejected = response(page, loginRoot + '/mfa', 401);
    await page.getByRole('button', { name: localizedText('Verify code'), exact: true }).click();
    await noSession(page, harness, await rejected);
    await exercisePreferenceSwitch(page, { privateSelector: 'input', settings: true });
    harness.fixture('admin-grant', { user_id: fixture.user_id, role: 'dpo' });
    const factor = await freshTOTP(harness, fixture);
    const stale = await api(page, loginRoot + '/mfa', { method: 'POST', body: { preauthentication: preauth.preauthentication, code: factor.code } });
    assert.equal(stale.status, 401, 'Role change between factors did not reject captured authority');
    await noSession(page, harness);
    await assertPrivate(page, observed, harness);
  } finally { await context.close(); }

  const expiring = harness.fixture('login-seed', { scenario: 'password-only', totp: true });
  const pending = await newContext(browser, harness);
  try {
    const page = await pending.context.newPage();
    await visit(page, harness.origin, '/login');
    await page.clock.install();
    await credentials(page, expiring);
    const captured = await capture(page, harness, loginRoot, 200, () =>
      page.getByRole('button', { name: localizedText('Sign in with password'), exact: true }).click());
    const original = assertLoginChallenge(captured.value);
    await page.getByLabel(localizedText('Authenticator code'), { exact: true }).waitFor();
    await exercisePreferenceSwitch(page, { privateSelector: 'input', settings: true });
    await page.clock.fastForward(Math.max(1, Date.parse(original.expires_at) - Date.now() + 2000));
    await page.getByText(localizedText('This verification is no longer usable. Start a new sign-in when you are ready.'), { exact: true }).waitFor();
    assert.equal(await page.getByLabel(localizedText('Authenticator code'), { exact: true }).count(), 0);
    assertOnlyPreferenceCookies(await pending.context.cookies(harness.origin));
    await assertPrivate(page, pending.observed, harness);
  } finally { await pending.context.close(); }
}
