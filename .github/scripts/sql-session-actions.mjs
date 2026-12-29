import assert from 'node:assert/strict';
import { createHmac, randomBytes, randomInt, randomUUID } from 'node:crypto';
import { assertBrowserTheme, browserViewports, configureBrowserPreferences, localizedText, setBrowserLocale } from './browser-localization.mjs';
import {
  addAuthenticator,
  api,
  clean,
  freshTOTP,
  firstPasskeyPasswordSession,
  nativeFirstPasskey,
  newContext,
  operationResponse,
  signIn,
  visit,
} from './web-portal.browser.mjs';

const challenge = '/api/v1/auth/stepup/challenge';
const verify = '/api/v1/auth/stepup/verify';
const password = '/api/v1/users/me/password';
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;

function denied(result, status, reason) {
  assert.equal(result.status, status, 'SQL action denial status');
  assert(result.body?.error === reason && !result.body.token, 'Unexpected SQL action denial');
}

async function signInForAction(browser, harness, scenario, contexts) {
  const account = harness.fixture('login-seed', { scenario, totp: true, role: 'ordinary' });
  const { context, observed } = await newContext(browser, harness);
  contexts.push(context);
  const page = await context.newPage();
  await addAuthenticator(page, account.credentials[0]);
  let sessionID;
  page.on('response', (response) => {
    if (new URL(response.url()).pathname === '/api/v1/auth/login/mfa' && response.status() === 204)
      sessionID = response.headers()['x-portal-session'];
  });
  await signIn(page, harness.origin, '/login/webauthn', { harness, fixture: account, mfa: true });
  assert(uuid.test(sessionID) && uuid.test(account.user_id) && /^\d+$/.test(account.auth_version));
  const cookie = (await context.cookies(harness.origin)).find((c) => c.name === '__Host-session');
  harness.secrets.push(sessionID, cookie.value);
  const thumbprint = harness.sqlControl.query(`
    SELECT encode(p.key, 'hex') FROM session_auth.browser_session s
    JOIN session_auth.primary_evidence p USING (attempt_id, account)
    JOIN session_auth.completion c USING (attempt_id, account)
    WHERE s.sid='${sessionID}' AND s.account='${account.user_id}' AND p.version=${account.auth_version}
      AND p.method='passkey' AND p.uv AND p.credential_ref IS NOT NULL
      AND p.requires_mfa AND c.mechanism='totp' AND c.step IS NOT NULL AND p.verified<=c.factor_at`);
  assert(observed.keys.size === 1 && observed.keys.has(thumbprint), 'Missing SQL UV/TOTP or JKT');
  return { account, context, page, observed, sessionID, cookie };
}

async function earn(harness, { account, page, sessionID }, replayLogin = false, purpose) {
  const request = { method: 'POST', sessionID };
  const offered = await api(page, challenge, { ...request, body: {} });
  assert.equal(offered.status, 200);
  assert.deepEqual(offered.body.methods, ['webauthn', 'totp']);
  assert.equal(offered.body.webauthn.publicKey.userVerification, 'required');
  const code = replayLogin ? account.__lastEarnedTOTP : (await freshTOTP(harness, account)).code;
  assert(/^\d{6}$/.test(code));
  if (replayLogin) {
    denied(
      await api(page, verify, { ...request, body: { method: 'webauthn', code } }),
      400,
      'unsupported_method'
    );
  }
  const result = await api(page, verify, { ...request, body: { method: 'totp', code, ...(purpose ? { purpose } : {}) } });
  if (replayLogin) return denied(result, 401, 'invalid_credentials');
  assert.equal(result.status, 200, 'Fresh SQL TOTP step did not earn authority');
  const { token, token_type: type, expires_in: lifetime } = result.body;
  assert(type === 'StepUp' && Number.isInteger(lifetime) && lifetime > 0 && lifetime <= 300);
  assert(typeof token === 'string' && token.length > 0);
  harness.secrets.push(token);
  return token;
}

async function earnUV(harness, { page, sessionID }, purpose) {
  const request = { method: 'POST', sessionID };
  const offered = await api(page, challenge, { ...request, body: purpose ? { purpose } : {} });
  assert.equal(offered.status, 200);
  assert.equal(offered.body.webauthn.publicKey.userVerification, 'required');
  const assertion = await page.evaluate(async (options) => {
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
    return (await navigator.credentials.get({ publicKey })).toJSON();
  }, offered.body.webauthn.publicKey);
  const body = { method: 'webauthn', assertion, ...(purpose ? { purpose } : {}) };
  const result = await api(page, verify, { ...request, body });
  assert.equal(result.status, 200, 'Fresh native UV assertion did not earn SQL authority');
  assert(typeof result.body.token === 'string' && result.body.token.length > 0);
  harness.secrets.push(result.body.token);
  denied(await api(page, verify, { ...request, body }), 401, 'invalid_credentials');
  return result.body.token;
}

function checkAccount(
  harness,
  { account },
  { bumped = false, hasPassword = !!account.password, deleted = false, renamed = false } = {}
) {
  // Return only a predicate, never the password verifier or credential material.
  assert.equal(
    harness.sqlControl.query(`
      SELECT auth_version=${account.auth_version}+${bumped ? 1 : 0}
        AND (password_hash IS NOT NULL)=${hasPassword}
        AND (SELECT count(*) FROM public.webauthn_credentials WHERE user_id=u.id)=${deleted ? 0 : 1}
        AND EXISTS (SELECT FROM public.webauthn_credentials
          WHERE user_id=u.id AND name='SQL acceptance key')=${renamed}
      FROM public.users u WHERE id='${account.user_id}'`),
    't',
    'Unexpected SQL credential state or authority version'
  );
}

async function mutate(
  harness,
  actor,
  operation,
  { path = password, method, body, state, useUV = false }
) {
  const { page, sessionID, context, cookie, observed } = actor;
  console.log(JSON.stringify({ sqlSessionStage: 'sql-action', operation }));
  const request = { method, body, sessionID };
  denied(await api(page, path, request), 403, 'insufficient_user_authentication');
  checkAccount(harness, actor);
  const purpose = path === password ? `password_${method === 'DELETE' ? 'remove' : body.operation}` : undefined;
  const stepUpToken = useUV ? await earnUV(harness, actor, purpose) : await earn(harness, actor, false, purpose);
  const authorized = { ...request, stepUpToken };
  denied(await api(page, path, { ...authorized, sessionID: randomUUID() }), 409, 'session_changed');
  checkAccount(harness, actor);
  const [response, result] = await Promise.all([
    operationResponse(page, path, method),
    api(page, path, authorized),
  ]);
  assert.equal(result.status, method === 'PATCH' ? 200 : 204, `SQL ${operation} failed`);
  const invalidated = (await response.allHeaders())['x-identity-auth-invalidated'];
  assert.equal(invalidated, state.bumped ? 'true' : undefined);
  if (method === 'PATCH')
    assert(
      result.body.name === body.name && path === `/api/v1/auth/webauthn/keys/${result.body.id}`
    );
  checkAccount(harness, actor, state);
  if (state.bumped) {
    assert(!(await context.cookies(harness.origin)).some((c) => c.name === cookie.name));
    // Clearing the cookie alone is insufficient: the old authority must be dead.
    await context.addCookies([cookie]);
    denied(await api(page, '/api/v1/users/me', { sessionID }), 401, 'session_required');
  } else {
    // Cosmetic writes and authorized no-ops spend the grant, not the session.
    denied(await api(page, path, authorized), 403, 'insufficient_user_authentication');
    assert.equal((await api(page, '/api/v1/users/me', { sessionID })).status, 200);
    checkAccount(harness, actor, state);
  }
  assert.equal(observed.keys.size, 1, 'Action switched the browser proof key');
}

async function passwordMutation(harness, actor, operation) {
  const removing = operation === 'remove';
  const secret = removing ? actor.account.password : randomBytes(32).toString('base64url');
  harness.secrets.push(secret);
  await mutate(harness, actor, operation, {
    method: removing ? 'DELETE' : 'PUT',
    body: removing ? undefined : { operation, new_password: secret },
    state: { bumped: true, hasPassword: !removing },
  });
  // A real change must affect the verifier, not merely increment the version.
  const primary = await api(actor.page, '/api/v1/auth/login', {
    method: 'POST',
    body: { identifier_type: 'username', identifier: actor.account.username, password: secret },
  });
  if (removing) return denied(primary, 401, 'invalid_credentials');
  assert.equal(primary.status, 200);
  assert(
    primary.body.status === 'mfa_required' && typeof primary.body.preauthentication === 'string'
  );
  harness.secrets.push(primary.body.preauthentication);
}

async function maintenanceActor(browser, harness, contexts, scenario) {
  const account = harness.fixture('login-seed', { scenario, totp: false, role: 'ordinary' });
  const { context, observed } = await newContext(browser, harness);
  contexts.push(context);
  const page = await context.newPage();
  const authenticator = await addAuthenticator(page, account.credentials[0]);
  let sessionID;
  if (scenario === 'password-only') {
    const profile = await firstPasskeyPasswordSession(page, harness, account);
    sessionID = profile.session.id;
  } else {
    page.on('response', (r) => {
      if (new URL(r.url()).pathname === '/api/v1/auth/webauthn/login/verify' && r.status() === 204)
        sessionID = r.headers()['x-portal-session'];
    });
    await signIn(page, harness.origin, '/login/webauthn', { harness, fixture: account });
  }
  assert(uuid.test(sessionID));
  harness.secrets.push(sessionID);
  return { account, context, page, observed, sessionID, authenticator };
}

const button = (scope, text) => scope.getByRole('button', { name: localizedText(text), exact: true });
const label = (scope, text) => scope.getByLabel(localizedText(text), { exact: true });

async function focused(control) {
  await control.waitFor();
  assert(await control.evaluate((node) => node === document.activeElement), 'Password keyboard focus');
}

async function passwordReview(page, action, totp) {
  const dialog = page.getByRole('dialog', { name: localizedText(action), exact: true });
  await button(page, action).press('Enter');
  await dialog.locator('h2:focus').waitFor();
  await page.keyboard.press('Tab');
  await focused(button(dialog, 'Continue to verification'));
  await page.keyboard.press('Enter');
  if (totp) {
    const field = label(dialog, 'Authenticator code');
    await focused(field);
    await field.fill(await totp());
  } else await focused(button(dialog, 'Verify with a passkey'));
  const verification = operationResponse(page, verify, 'POST');
  await page.keyboard.press('Enter');
  assert.equal((await verification).status(), 200, 'Password-specific verification failed');
  const submit = button(dialog, action);
  await submit.waitFor();
  const field = label(dialog, 'New password');
  const confirmation = label(dialog, 'Confirm new password');
  const cancel = button(dialog, 'Cancel');
  await focused(action === 'Remove password' ? cancel : field);
  return { dialog, field, confirmation, submit, cancel };
}

async function passwordRemovalDenial(browser, harness, contexts) {
  const account = harness.fixture('login-seed', { scenario: 'password-only', totp: true, role: 'ordinary' });
  assert(uuid.test(account.user_id) && /^\d+$/.test(account.auth_version));
  const { context, observed } = await newContext(browser, harness);
  contexts.push(context);
  const page = await context.newPage();
  await visit(page, harness.origin, '/login');
  await label(page, 'Username').fill(account.username);
  await label(page, 'Password').fill(account.password);
  await button(page, 'Sign in with password').click();
  const code = label(page, 'Authenticator code');
  await code.waitFor();
  const totp = async () => (await freshTOTP(harness, account)).code;
  await code.fill(await totp());
  await button(page, 'Verify code').click();
  await page.getByTestId('portal-ready').waitFor();
  await visit(page, harness.origin, '/dashboard/security');
  const { dialog, submit } = await passwordReview(page, 'Remove password', totp);
  await page.keyboard.press('Shift+Tab');
  await focused(submit);
  // Inspect only the denial code while the response is live. Chromium may
  // discard the no-store body before Playwright asks for it via DevTools.
  await page.evaluate((path) => {
    const original = window.fetch;
    window.fetch = async (...args) => {
      const response = await original.apply(window, args);
      if (response.status === 409 && new URL(response.url).pathname === path) {
        window.fetch = original;
        window.__lastPrimaryDenied = response.clone().json().then(
          (body) => body?.error === 'last_credential', () => false
        );
      }
      return response;
    };
  }, password);
  const receipt = operationResponse(page, password, 'DELETE');
  await page.keyboard.press('Enter');
  const response = await receipt;
  assert.equal(response.status(), 409);
  await dialog.getByText(localizedText('Your password was not removed. You need another eligible primary sign-in method before you can remove it.'), { exact: true }).waitFor();
  assert(await page.evaluate(() => window.__lastPrimaryDenied), 'Expected last-primary denial');
  await focused(button(dialog, 'Start new verification'));
  await page.keyboard.press('Escape');
  await dialog.waitFor({ state: 'detached' });
  await focused(button(page, 'Remove password'));
  assert.equal(harness.sqlControl.query(`SELECT auth_version=${account.auth_version} AND is_mfa_enabled
    AND password_hash IS NOT NULL AND NOT EXISTS (SELECT FROM webauthn_credentials WHERE user_id=u.id)
    AND NOT EXISTS (SELECT FROM security_notices WHERE account_id=u.id AND kind='password_removed')
    FROM users u WHERE id='${account.user_id}'`), 't');
  const login = await api(page, '/api/v1/auth/login', { method: 'POST', body: {
    identifier_type: 'username', identifier: account.username, password: account.password,
  } });
  assert(login.status === 200 && login.body.status === 'mfa_required' && login.body.preauthentication);
  harness.secrets.push(login.body.preauthentication);
  await clean(page, observed);
}

async function passwordConfirmation(harness, { authenticator, page, account }) {
  await page.goto(harness.origin + '/dashboard/security');
  const operation = localizedText('Change password');
  const edit = page.getByRole('button', { name: operation, exact: true });
  const dialog = page.getByRole('dialog', { name: operation, exact: true });
  const prepare = async () => (await passwordReview(page, 'Change password')).field;
  const draft = await prepare();
  assert.equal(await draft.getAttribute('autocomplete'), 'new-password');
  const confirmation = dialog.getByLabel(localizedText('Confirm new password'), { exact: true });
  assert.equal(await confirmation.getAttribute('autocomplete'), 'new-password');
  // Model keyboard paste through Chromium's native clipboard path. Browser
  // context clipboard data is synthetic and never appears in screenshots.
  const replacement = '  ' + randomBytes(24).toString('base64url') + ' e\u0301  ';
  harness.secrets.push(replacement, replacement.trim());
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write'], { origin: harness.origin });
  await page.evaluate((value) => navigator.clipboard.writeText(value), replacement);
  await page.keyboard.press('Control+v');
  await page.keyboard.press('Tab');
  await focused(confirmation);
  await page.keyboard.insertText('x');
  await page.keyboard.press('Enter');
  await dialog.getByText(localizedText('Enter the same password in both fields.'), { exact: true }).waitFor();
  await focused(confirmation);
  assert(await confirmation.evaluate((node) => node.ariaInvalid === 'true' &&
    document.getElementById(node.getAttribute('aria-describedby'))?.contains(node.form.querySelector('[role=alert]'))));
  await page.keyboard.press('Control+a');
  await page.keyboard.press('Control+v');
  await page.waitForFunction((value) => {
    const dialog = document.querySelector('dialog[open]');
    return [...(dialog?.querySelectorAll('input[type="password"]') ?? [])]
      .filter((field) => field.value === value).length === 2;
  }, replacement);
  await page.evaluate(() => navigator.clipboard.writeText(''));
  assert.equal(await dialog.getByRole('alert').count(), 0);
  const fields = await dialog.locator('input[type=password]').elementHandles();
  await page.keyboard.press('Escape');
  await dialog.waitFor({ state: 'detached' });
  await focused(edit);
  for (const field of fields) assert(await field.evaluate((node) => node.value === ''));

  const fresh = await prepare();
  assert(await fresh.evaluate((node) => !node.value), 'Cancelled dialog retained password input');
  await fresh.fill(account.password);
  await confirmation.fill(account.password);
  let sends = 0;
  let interceptionFailed = false;
  const { cdp: interception } = authenticator;
  const paused = [];
  const loseReply = (event) => {
    paused.push((async () => {
      try {
        if (event.responseStatusCode === 204) {
          sends++;
          await interception.send('Fetch.failRequest', { requestId: event.requestId, errorReason: 'Failed' });
        } else {
          if (event.responseStatusCode !== 401) interceptionFailed = true;
          await interception.send('Fetch.continueRequest', { requestId: event.requestId });
        }
      } catch {
        interceptionFailed = true;
      }
    })());
  };
  interception.on('Fetch.requestPaused', loseReply);
  await interception.send('Fetch.enable', {
    patterns: [{ urlPattern: '*/api/v1/users/me/password', requestStage: 'Response' }],
  });
  try {
    await dialog.getByRole('button', { name: operation, exact: true }).click();
    await dialog.waitFor({ state: 'detached' });
    const check = page.getByRole('button', { name: localizedText('Check password configuration'), exact: true });
    await check.waitFor();
    assert(!interceptionFailed && sends === 1, 'Production API did not commit one authorized equal-password decision');
    assert.equal(await edit.count(), 0, 'An uncertain decision offered repeat submission');
    await check.click();
    await edit.waitFor();
    assert(!interceptionFailed && sends === 1, 'Read-only reconciliation repeated a password operation');
    checkAccount(harness, { account });
  } finally {
    await Promise.all(paused);
    await interception.send('Fetch.disable');
    interception.off('Fetch.requestPaused', loseReply);
  }

  const confirmed = await prepare();
  await confirmed.fill(replacement);
  await confirmation.fill(replacement);
  const receipt = operationResponse(page, password, 'PUT');
  await dialog.getByRole('button', { name: operation, exact: true }).press('Enter');
  assert.equal((await receipt).status(), 204);
  await page.getByText(localizedText(
    'Your password settings were updated. Sign in again with an available sign-in method.'
  ), { exact: true }).waitFor();
  await page.getByTestId('security-outcome').locator('h1:focus').waitFor();
  checkAccount(harness, { account }, { bumped: true });
}

async function passwordExpiry(harness, { page, account }) {
  await configureBrowserPreferences(page.context(), harness.origin, undefined, 'dark');
  await visit(page, harness.origin, '/dashboard/security');
  await page.clock.install();
  const { field, dialog, submit } = await passwordReview(page, 'Add password');
  const draft = randomUUID();
  harness.secrets.push(draft);
  await field.fill(draft);
  const node = await field.elementHandle();
  for (const viewport of browserViewports) {
    await page.setViewportSize(viewport);
    await assertBrowserTheme(page, 'dark');
    await focused(field);
    assert(await dialog.evaluate((element) => element.scrollWidth <= element.clientWidth));
    assert(await submit.evaluate((element) => {
      const box = element.getBoundingClientRect();
      return box.left >= 0 && box.top >= 0 && box.right <= innerWidth && box.bottom <= innerHeight;
    }), 'Password confirmation outside viewport');
  }
  await page.clock.fastForward(310_000);
  await dialog.waitFor({ state: 'detached' });
  assert(await node.evaluate((input) => input.value === ''));
  await focused(button(page, 'Add password'));
  checkAccount(harness, { account }, { hasPassword: false });
}

// Pause only the response of a real committed decision. The client must not
// infer success from a cleared cookie, an abandoned dialog or a rejected read.
async function committedPasswordLoss(harness, { page, account, authenticator }, mode) {
  assert(uuid.test(account.user_id) && /^\d+$/.test(account.auth_version));
  const committed = () => {
    checkAccount(harness, { account }, { bumped: true });
    assert.equal(harness.sqlControl.query(`WITH origins AS (
      SELECT id FROM event_outbox WHERE security_change AND payload::jsonb->>'event_type'='security.change.password'
        AND payload::jsonb->>'subject_id'='${account.user_id}')
      SELECT (SELECT count(*) FROM origins)=1 AND count(*)=1 AND bool_and(n.source_event_id IN (SELECT id FROM origins)
        AND n.state='suppressed' AND n.reason='no_admitted_route')
      FROM security_notices n WHERE account_id='${account.user_id}' AND kind='password_changed'`), 't');
  };
  await configureBrowserPreferences(page.context(), harness.origin, undefined, 'light');
  await visit(page, harness.origin, '/dashboard/security');
  await assertBrowserTheme(page, 'light');
  await page.setViewportSize({ width: 390, height: 844 });
  const { dialog, field, confirmation, submit, cancel } = await passwordReview(page, 'Change password');
  const replacement = randomUUID();
  assert(replacement !== account.password);
  harness.secrets.push(replacement);
  // Password managers can populate the fields without a React change event.
  for (const input of [field, confirmation]) await input.evaluate((node, value) => { node.value = value; }, replacement);
  await page.keyboard.press('Tab');
  await focused(confirmation);
  await page.keyboard.press('Tab');
  await focused(submit);
  if (mode !== 'late') await harness.restartAPIs();
  if (mode === 'offline') harness.sqlControl.setCache('down');
  const { cdp } = authenticator;
  const statuses = [];
  const requests = [];
  const observe = (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith('/api/')) requests.push([request.method(), path]);
  };
  page.on('request', observe);
  const paused = Promise.withResolvers();
  const onResponse = (event) => {
    statuses.push(event.responseStatusCode);
    if (event.responseStatusCode !== 401) paused.resolve(event);
    else cdp.send('Fetch.continueRequest', { requestId: event.requestId }).catch(paused.reject);
  };
  cdp.on('Fetch.requestPaused', onResponse);
  await cdp.send('Fetch.enable', { patterns: [{ urlPattern: `*${password}`, requestStage: 'Response' }] });
  try {
    await page.evaluate(() => {
      window.__passwordSuccess = false;
      new MutationObserver((records) => {
        for (const record of records) for (const node of record.addedNodes) {
          const selector = '[data-testid="security-outcome"]';
          if (node.matches?.(selector) || node.querySelector?.(selector)) window.__passwordSuccess = true;
        }
      }).observe(document.body, { childList: true, subtree: true });
    });
    await page.keyboard.press('Enter');
    const event = await Promise.race([paused.promise, new Promise((_, reject) => {
      setTimeout(() => reject(new Error('Password response not observed')), 10_000).unref();
    })]);
    assert.equal(event.responseStatusCode, 204);
    assert(event.responseHeaders.some(({ name, value }) => name.toLowerCase() === 'x-identity-auth-invalidated' && value === 'true'));
    await focused(cancel);
    assert(await submit.isDisabled());
    for (const input of [field, confirmation]) assert(await input.evaluate((node) => !node.value && node.disabled));
    committed();
    if (mode === 'late') {
      await page.keyboard.press('Escape');
      await dialog.waitFor({ state: 'detached' });
      // Chromium may already have cancelled the fetch along with the dialog.
      await cdp.send('Fetch.continueRequest', { requestId: event.requestId }).catch((error) => {
        if (!error.message.includes('Invalid InterceptionId')) throw error;
      });
    } else await cdp.send('Fetch.failRequest', { requestId: event.requestId, errorReason: 'Failed' });
    const check = button(page, 'Check password configuration');
    await check.waitFor();
    assert.equal(await dialog.count(), 0);
    assert.equal(await page.locator('input[type=password]').count(), 0);
    assert.equal(await button(page, 'Change password').count(), 0);
    assert(statuses.join() === '204' || statuses.join() === '401,204');
    assert.equal(requests.filter(([, path]) => path === password).length, statuses.length);
    const before = requests.length;
    const read = operationResponse(page, '/api/v1/users/me', 'GET');
    await check.press('Enter');
    assert.equal((await read).status(), 401);
    await page.getByText(localizedText('Your session is no longer available. Sign in again to continue.'), { exact: true }).waitFor();
    await page.locator('main a[href^="/login"]').first().waitFor();
    assert.equal(await page.getByTestId('portal-ready').count(), 0);
    assert.equal(await page.evaluate(() => window.__passwordSuccess), false);
    assert(requests.length > before && requests.slice(before).every(([method, path]) => method === 'GET' && path === '/api/v1/users/me'));
    committed();
  } finally {
    page.off('request', observe);
    cdp.off('Fetch.requestPaused', onResponse);
    await cdp.send('Fetch.disable');
  }
  // A separate, explicit ordinary login verifies the replacement, not a
  // reconciliation retry. No previous authority is supplied.
  const login = await api(page, '/api/v1/auth/login', { method: 'POST', body: {
    identifier_type: 'username', identifier: account.username, password: replacement,
  } });
  assert.equal(login.status, 204);
}

export async function passwordJourneys(browser, harness, contexts, locale) {
  setBrowserLocale(locale);
  const actor = async (scenario, check) => {
    const value = await maintenanceActor(browser, harness, contexts, scenario);
    await check(harness, value);
    await clean(value.page, value.observed);
  };
  console.log(JSON.stringify({ sqlSessionStage: 'password-denial', locale }));
  await passwordRemovalDenial(browser, harness, contexts);
  console.log(JSON.stringify({ sqlSessionStage: 'password-expiry', locale }));
  await actor('passkey-only', passwordExpiry);
  console.log(JSON.stringify({ sqlSessionStage: 'password-noop-and-change', locale }));
  await actor('dual', passwordConfirmation);
  for (const mode of ['late', locale === 'fa-IR' ? 'offline' : 'lost']) {
    console.log(JSON.stringify({ sqlSessionStage: 'password-committed', locale, mode }));
    await actor('dual', (h, a) => committedPasswordLoss(h, a, mode));
  }
  return {
    passwordConfirmationAndReconciliation: true,
    passwordRemovalDenial: true,
    passwordKeyboardAndExpiry: true,
    passwordNoopUncertainty: true,
    passwordCommittedUncertainty: true,
    passwordLateResponse: true,
    passwordAPIRestart: true,
    passwordRedisUnavailable: locale === 'fa-IR',
  };
}

async function passwordProof(harness, actor, purpose, target) {
  const { page, account, sessionID } = actor;
  const path = '/api/v1/auth/action-proofs/' + purpose;
  const request = { method: 'POST', sessionID };
  const start = await api(page, path + '/challenge', {
    ...request,
    body: { password: account.password, channel: 'email', ...(target ? { target } : {}) },
  });
  assert.equal(start.status, 202, purpose + ' proof challenge');
  harness.secrets.push(start.body.challenge);
  const mail = await harness.mail.waitFor(account.email, 1, purpose);
  assert.equal(mail.expires_at, start.body.expires_at);
  const verified = await api(page, path + '/verify', {
    ...request,
    body: { challenge: start.body.challenge, code: mail.code },
  });
  assert.equal(verified.status, 200, purpose + ' proof verification');
  assert.equal(verified.body.expires_at, start.body.expires_at);
  assert.match(verified.body.action_proof, /^[A-Za-z0-9_-]{43}$/);
  harness.secrets.push(verified.body.action_proof);
  return verified.body.action_proof;
}

function enrollmentTOTP(secret) {
  assert.match(secret, /^[A-Z2-7]+$/);
  let bits = 0,
    value = 0;
  const decoded = [];
  for (const character of secret) {
    value = (value << 5) | 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(character);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      decoded.push((value >> bits) & 255);
    }
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const digest = createHmac('sha1', Buffer.from(decoded)).update(counter).digest();
  const offset = digest[digest.length - 1] & 15;
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1000000).padStart(6, '0');
}

export async function maintenanceJourneys(browser, harness, contexts, locale) {
  setBrowserLocale(locale);
  console.log(JSON.stringify({ sqlSessionStage: 'sql-maintenance', locale }));
  const login = (scenario = 'password-only') =>
    maintenanceActor(browser, harness, contexts, scenario);
  const actors = [];
  // Existing and first-key registrations use actual native attestation on the
  // production binary, with exactly one spent start authority.
  for (const first of [true, false]) {
    const actor = await login(first ? 'password-only' : 'dual');
    actors.push(actor);
    const { page, sessionID, account } = actor;
    const authority = first
      ? { actionProof: await passwordProof(harness, actor, 'first-passkey'), sqlAction: true }
      : { stepUpToken: await earnUV(harness, actor) };
    const options = await api(page, '/api/v1/auth/webauthn/register/generate-options', {
      method: 'POST',
      sessionID,
      ...authority,
      body: { name: 'SQL acceptance registration' },
    });
    assert.equal(options.status, 200, 'SQL passkey start');
    harness.secrets.push(options.body.publicKey.challenge);
    if (!first) {
      const existing = Buffer.from(account.credentials[0].credentialId, 'base64').toString('base64url');
      assert(options.body.publicKey.excludeCredentials.some(({ id }) => id === existing), 'Existing credential was not excluded');
      await actor.authenticator.cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: actor.authenticator.authenticatorId });
      await addAuthenticator(page);
    }
    const attestation = await nativeFirstPasskey(page, options.body);
    harness.secrets.push(
      attestation.rawId,
      attestation.response.attestationObject,
      attestation.response.clientDataJSON
    );
    const done = await api(page, '/api/v1/auth/webauthn/register/verify', {
      method: 'POST',
      sessionID,
      body: attestation,
    });
    assert.equal(done.status, 201, 'SQL native passkey completion');
    assert.equal(
      harness.sqlControl.query(`SELECT auth_version=${account.auth_version}+1 AND
      (SELECT count(*) FROM webauthn_credentials WHERE user_id=u.id)=${first ? 1 : 2} FROM users u WHERE id='${account.user_id}'`),
      't'
    );
  }
  for (const scoped of [true, false]) {
    const actor = await login(scoped ? 'password-only' : 'dual');
    actors.push(actor);
    const { page, sessionID, account } = actor;
    const authority = scoped
      ? { actionProof: await passwordProof(harness, actor, 'mfa-enrollment'), sqlAction: true }
      : { stepUpToken: await earnUV(harness, actor) };
    const setup = await api(page, '/api/v1/auth/mfa/generate', {
      method: 'POST',
      sessionID,
      ...authority,
    });
    assert.equal(setup.status, 200, 'SQL MFA setup');
    harness.secrets.push(setup.body.enrollment_id, setup.body.secret, setup.body.otpauth_url);
    const code = enrollmentTOTP(setup.body.secret);
    harness.secrets.push(code);
    const enabled = await api(page, '/api/v1/auth/mfa/verify', {
      method: 'POST',
      sessionID,
      body: { enrollment_id: setup.body.enrollment_id, code },
    });
    assert.equal(enabled.status, 200, 'SQL MFA completion');
    assert.equal(
      harness.sqlControl.query(`SELECT auth_version=${account.auth_version}+1 AND is_mfa_enabled AND
      EXISTS(SELECT FROM session_auth.accepted_step WHERE account=u.id AND purpose='enroll') FROM users u WHERE id='${account.user_id}'`),
      't'
    );
  }
  const disable = await signInForAction(browser, harness, 'dual', contexts);
  actors.push(disable);
  assert.equal(
    (
      await api(disable.page, '/api/v1/auth/mfa', {
        method: 'DELETE',
        sessionID: disable.sessionID,
        stepUpToken: await earnUV(harness, disable),
      })
    ).status,
    204,
    'SQL MFA disable'
  );
  assert.equal(
    harness.sqlControl.query(
      `SELECT NOT is_mfa_enabled AND mfa_totp_secret_encrypted IS NULL AND auth_version=${disable.account.auth_version}+1 FROM users WHERE id='${disable.account.user_id}'`
    ),
    't'
  );

  const change = await login();
  actors.push(change);
  const destination = `changed-${randomUUID()}@${harness.runID}.example.test`;
  harness.secrets.push(destination);
  const proof = await passwordProof(harness, change, 'contact-change', 'email');
  const start = await api(change.page, '/api/v1/users/me/email/send-code', {
    method: 'POST',
    sessionID: change.sessionID,
    actionProof: proof,
    sqlAction: true,
    body: { email: destination },
  });
  assert([200, 202].includes(start.status), 'SQL contact start');
  harness.secrets.push(start.body.verification_id);
  const mail = await harness.mail.waitFor(destination, 1, 'contact-ownership');
  assert.equal(mail.expires_at, start.body.expires_at);
  const changed = await api(change.page, '/api/v1/users/me/email/verify', {
    method: 'POST',
    sessionID: change.sessionID,
    body: { verification_id: start.body.verification_id, code: mail.code },
  });
  assert.equal(changed.status, 200, 'SQL contact completion');
  assert.equal(
    harness.sqlControl.query(
      `SELECT email='${destination}' AND auth_version=${change.account.auth_version}+1 FROM users WHERE id='${change.account.user_id}'`
    ),
    't'
  );

  const phoneChange = await login();
  actors.push(phoneChange);
  const phone = `+98912${String(randomInt(10_000_000)).padStart(7, '0')}`;
  harness.secrets.push(phone);
  const phoneProof = await passwordProof(harness, phoneChange, 'contact-change', 'phone');
  const phoneStart = await api(phoneChange.page, '/api/v1/users/me/phone/send-code', {
    method: 'POST', sessionID: phoneChange.sessionID, actionProof: phoneProof, sqlAction: true,
    body: { phone },
  });
  assert([200, 202].includes(phoneStart.status), 'SQL phone change start');
  harness.secrets.push(phoneStart.body.verification_id);
  const phoneCode = harness.sms.take(phone);
  const phoneDone = await api(phoneChange.page, '/api/v1/users/me/phone/verify', {
    method: 'POST', sessionID: phoneChange.sessionID,
    body: { verification_id: phoneStart.body.verification_id, code: phoneCode },
  });
  assert.equal(phoneDone.status, 200, 'SQL phone ownership completion');
  assert.equal(harness.sqlControl.query(
    `SELECT phone_encrypted IS NOT NULL AND phone_blind_index IS NOT NULL AND auth_version=${phoneChange.account.auth_version}+1 FROM users WHERE id='${phoneChange.account.user_id}'`
  ), 't');

  const remove = await login();
  actors.push(remove);
  const removal = await passwordProof(harness, remove, 'contact-removal', 'phone');
  const request = {
    method: 'DELETE',
    sessionID: remove.sessionID,
    actionProof: removal,
    sqlAction: true,
  };
  assert.equal(
    (await api(remove.page, '/api/v1/users/me/email', request)).status,
    409,
    'T27 email-removal gate'
  );
  assert.equal(
    (await api(remove.page, '/api/v1/users/me/phone', request)).status,
    204,
    'SQL contact removal'
  );
  assert.equal(
    harness.sqlControl.query(
      `SELECT email IS NOT NULL AND phone_encrypted IS NULL AND phone_blind_index IS NULL AND auth_version=${remove.account.auth_version}+1 FROM users WHERE id='${remove.account.user_id}'`
    ),
    't'
  );

  const passwordActor = await login();
  actors.push(passwordActor);
  const pw = await passwordProof(harness, passwordActor, 'password-change');
  const newPassword = randomBytes(32).toString('base64url');
  harness.secrets.push(newPassword);
  assert.equal(
    (
      await api(passwordActor.page, password, {
        method: 'PUT',
        sessionID: passwordActor.sessionID,
        actionProof: pw,
        sqlAction: true,
        body: { operation: 'change', new_password: newPassword },
      })
    ).status,
    204,
    'SQL password proof mutation'
  );
  assert.equal(
    harness.sqlControl.query(
      `SELECT auth_version=${passwordActor.account.auth_version}+1 FROM users WHERE id='${passwordActor.account.user_id}'`
    ),
    't'
  );

  const uvPassword = await login('passkey-only');
  actors.push(uvPassword);
  const addedPassword = randomBytes(32).toString('base64url');
  harness.secrets.push(addedPassword);
  assert.equal(harness.sqlControl.query(
    `SELECT password_hash IS NULL AND NOT is_mfa_enabled FROM users WHERE id='${uvPassword.account.user_id}'`
  ), 't');
  const uv = await earnUV(harness, uvPassword, 'password_add');
  assert.equal((await api(uvPassword.page, password, {
    method: 'PUT', sessionID: uvPassword.sessionID, stepUpToken: uv,
    body: { operation: 'add', new_password: addedPassword },
  })).status, 204, 'Native UV password add without MFA');
  assert.equal(harness.sqlControl.query(
    `SELECT password_hash IS NOT NULL AND NOT is_mfa_enabled AND auth_version=${uvPassword.account.auth_version}+1 FROM users WHERE id='${uvPassword.account.user_id}'`
  ), 't');
  assert.equal((await api(uvPassword.page, '/api/v1/auth/login', {
    method: 'POST', body: { identifier_type: 'username', identifier: uvPassword.account.username, password: addedPassword },
  })).status, 204, 'Password added with UV supports ordinary password login');
  for (const { page, observed } of actors) await clean(page, observed);
  return {
    locale,
    firstPasskeyProof: true,
    additionalPasskeyUV: true,
    mfaProofAndUV: true,
    mfaDisable: true,
    contactChangeProofAndOwnership: true,
    phoneChangeSMSIR: true,
    phoneRemovalAndEmailGate: true,
    passwordChangeProof: true,
    nativeUVPasswordWithoutMFA: true,
  };
}

export async function sqlSessionActions(browser, harness, locale) {
  setBrowserLocale(locale);
  console.log(JSON.stringify({ sqlSessionStage: 'sql-actions', locale }));
  const contexts = [];
  const successes = (path) => [...(harness.routeEvidence.get(`POST ${path}`) ?? [0, 0])];
  const [challenges] = successes(challenge);
  const [, verifications] = successes(verify);
  try {
    // Serialize the shared ingress capture. Independent accounts can then wait
    // out the same 30-second login step without resetting any replay budget.
    const login = (scenario = 'dual') => signInForAction(browser, harness, scenario, contexts);
    const add = await login('passkey-only');
    const change = await login();
    const rename = await login();
    const drop = await login();
    const remove = await login();
    const selected = { method: 'POST', sessionID: remove.sessionID, body: {} };
    denied(await api(add.page, challenge, selected), 409, 'session_changed');
    // The selected cookie and SID match, but this context has a different JKT.
    await add.context.addCookies([remove.cookie]);
    try {
      denied(await api(add.page, challenge, selected), 401, 'invalid_dpop_proof');
    } finally {
      await add.context.addCookies([add.cookie]);
    }
    await earn(harness, remove, true);
    await mutate(harness, add, 'absent removal', { method: 'DELETE', state: {} });
    await mutate(harness, change, 'equal password', {
      method: 'PUT',
      body: { operation: 'change', new_password: change.account.password },
      state: {},
    });
    for (const actor of [rename, drop]) {
      const id = Buffer.from(actor.account.credentials[0].credentialId, 'base64').toString(
        'base64url'
      );
      harness.routeReferences.add(id);
      harness.secrets.push(id);
      const path = `/api/v1/auth/webauthn/keys/${id}`;
      if (actor === rename) {
        await mutate(harness, actor, 'rename', {
          path,
          method: 'PATCH',
          body: { name: 'SQL acceptance key' },
          state: { renamed: true },
          useUV: true,
        });
      } else {
        await mutate(harness, actor, 'delete', {
          path,
          method: 'DELETE',
          state: { bumped: true, deleted: true },
        });
      }
    }
    await passwordMutation(harness, remove, 'remove');
    await passwordMutation(harness, add, 'add');
    await passwordMutation(harness, change, 'change');
    for (const { page, observed } of [add, change, rename, drop, remove])
      await clean(page, observed);
    assert.deepEqual(successes(challenge), [challenges + 8, 0], 'Challenges must reach replica A');
    assert.deepEqual(successes(verify), [0, verifications + 7], 'Grants must come from replica B');
    return {
      locale,
      passkeyUVAndTOTP: true,
      wrongSessionAndKeyDenied: true,
      totpStepUp: true,
      webAuthnStepUp: true,
      loginStepReplayDenied: true,
      challengeAndVerifyAcrossReplicas: true,
      missingGrantDenied: true,
      keyRenameAndDelete: true,
      passwordAddChangeRemove: true,
      noOpAndRenameGrantsSpent: true,
      securityChangesInvalidatedSession: true,
    };
  } finally {
    await Promise.all(contexts.map((context) => context.close()));
  }
}
