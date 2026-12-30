import { assertOnlyPreferenceCookies, browserLocale, browserLocales, browserViewports, configureBrowserPreferences, exercisePortalNavigation, exercisePreferenceSwitch, exerciseThemeChoices, localizedText, screenshotName, setBrowserLocale, setBrowserTheme, waitForFonts, withTextResize } from './browser-localization.mjs';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { mkdir, rm, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { chromium } from 'playwright';
import { anonymousReclaim, browserFailure, firstPasskeyActionProof, maintenanceActionProof, fixtureSecretValues, guardBrowserFailures, legalCoordinateRequest, legalIdempotencyKey, legalReferenceRequest, portalCleanup, portalRoute, startPortalHarness } from './portal-harness.mjs';

let checkpoint = 'startup';
import { webDocumentNonce } from './smoke-image.mjs';

function progress(stage) {
  assert(/^[a-z-]{1,64}$/.test(stage), 'Invalid public portal checkpoint');
  checkpoint = stage;
  console.log(JSON.stringify({ portalStage: stage, locale: browserLocale() }));
}

// Browser protocol operations such as response.finished/clock.fastForward do
// not inherit locator timeouts. Keep their diagnostic stage bounded on the
// Node clock, independently of any page clock used to test secret expiry.
async function boundedStage(stage, operation, milliseconds = 30_000) {
  progress(stage);
  let timer;
  try {
    return await Promise.race([
      operation(),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('Bounded portal stage did not complete')), milliseconds);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

const routes = ['/dashboard', '/dashboard/profile', '/dashboard/security', '/dashboard/sessions', '/dashboard/privacy', '/recover-account'];
const hash = (value) => createHash('sha256').update(value).digest('hex');

function observe(context, harness) {
  const state = {
    failures: [],
    pending: [],
    proofs: new Set(),
    keys: new Set(),
    nonceChallenges: 0,
    downloads: 0,
    anonymous: 0,
  };
  context.on('page', (page) => {
    page.on('pageerror', () => state.failures.push('Uncaught portal runtime error'));
    page.on('download', () => state.downloads++);
    page.on('console', (message) => {
      if (/hydration|Content Security Policy/i.test(message.text())) {
        state.failures.push('Hydration or CSP console error');
      }
      if (harness.secrets.some((secret) => secret && message.text().includes(secret))) {
        state.failures.push('Fixture identity or credential appeared in console output');
      }
    });
    page.on('request', (request) => {
      if (request.url().startsWith('blob:')) return;
      const url = new URL(request.url());
      if (url.origin !== harness.origin) state.failures.push('Unexpected third-party request');
      if (
        harness.secrets.some((secret) => {
          if (!secret || !url.href.includes(encodeURIComponent(secret))) return false;
          if (legalReferenceRequest(request, secret, harness) || legalCoordinateRequest(request, secret, harness)) return false;
          // Public references belong in typed paths, never query strings. They
          // still require redaction in diagnostics and persisted evidence.
          return !harness.routeReferences?.has(secret) ||
            !portalRoute(url.pathname).includes('{id}') ||
            url.search.includes(encodeURIComponent(secret)) || url.hash.includes(encodeURIComponent(secret));
        })
      ) {
        state.failures.push('Fixture secret appeared in a request URL');
      }
      if (!url.pathname.startsWith('/api/')) return;
      const actionProof = request.headers()['x-action-proof'];
      if (actionProof !== undefined) {
        try {
          (harness.sqlSessions ? maintenanceActionProof : firstPasskeyActionProof)(url.pathname + url.search + url.hash, request.method(), actionProof);
          assert(!request.headers()['x-step-up-auth']);
        } catch { state.failures.push('First-passkey proof escaped its exact options boundary'); }
      }
      const proof = request.headers().dpop;
      if (!proof) return; // Deliberate cookie-only denial probes are included below.
      try {
        const [header, claims] = proof
          .split('.')
          .slice(0, 2)
          .map((part) => JSON.parse(Buffer.from(part, 'base64url').toString()));
        assert.equal(header.typ, 'dpop+jwt');
        assert.equal(header.alg, 'ES256');
        assert.equal(header.jwk.kty, 'EC');
        assert.equal(header.jwk.crv, 'P-256');
        assert(!('d' in header.jwk));
        assert.equal(claims.htm, request.method());
        assert.equal(claims.htu, harness.origin + url.pathname);
        assert.equal(typeof claims.iat, 'number');
        assert.equal(typeof claims.jti, 'string');
        assert(!('ath' in claims), 'Cookie DPoP must not invent an access-token hash');
        const jti = hash(claims.jti);
        assert(!state.proofs.has(jti), 'Every transmitted proof needs a fresh JTI');
        state.proofs.add(jti);
        state.keys.add(
          hash(
            JSON.stringify({
              crv: header.jwk.crv,
              kty: header.jwk.kty,
              x: header.jwk.x,
              y: header.jwk.y,
            })
          )
        );
      } catch {
        state.failures.push(
          `Invalid or reused outgoing browser proof for ${portalRoute(url.pathname)}`
        );
      }
    });
    page.on('response', (response) => {
      const url = new URL(response.url());
      if (!url.pathname.startsWith('/api/')) return;
      state.pending.push(
        (async () => {
          const headers = await response.allHeaders();
          assert.match(headers['cache-control'] || '', /\bprivate\b/);
          assert.match(headers['cache-control'] || '', /\bno-store\b/);
          assert.equal(headers['referrer-policy'], 'no-referrer');
          if (headers['dpop-nonce']) {
            assert.equal(response.status(), 401);
            assert.match(headers['www-authenticate'] || '', /use_dpop_nonce/);
            state.nonceChallenges++;
          }
          if ((url.pathname === '/api/v1/auth/webauthn/login/verify' ||
            url.pathname === '/api/v1/auth/login' || url.pathname.startsWith('/api/v1/auth/login/')) && response.status() !== 204)
            assert(!headers['set-cookie'], 'Failed or preauthentication login response set a normal session cookie');
          if (anonymousReclaim(url.pathname, response.request().method())) {
            const requestHeaders = await response.request().allHeaders();
            for (const header of ['cookie', 'authorization', 'dpop', 'x-portal-session', 'x-step-up-auth', 'x-action-proof', 'referer'])
              assert(!requestHeaders[header], 'Anonymous recovery transmitted browser authority');
            assert.equal(requestHeaders.origin, harness.origin);
            assert(!headers['set-cookie'], 'Recovery issued a session cookie');
            state.anonymous++;
          } else if (response.ok() && url.pathname !== '/api/v1/auth/logout') {
            assert(response.request().headers().dpop, 'Successful portal API request without DPoP');
          }
        })().catch(() =>
          state.failures.push(
            `API privacy/auth response policy failed for ${portalRoute(url.pathname)}`
          )
        )
      );
    });
  });
  return state;
}

async function newContext(browser, harness) {
  const context = await browser.newContext({ bypassCSP: false, serviceWorkers: 'block', colorScheme: 'light' });
  await configureBrowserPreferences(context, harness.origin);
  context.setDefaultTimeout(15_000);
  context.setDefaultNavigationTimeout(30_000);
  await context.addInitScript(() => {
    globalThis.__portalCsp = [];
    globalThis.__portalScriptErrors = 0;
    globalThis.__portalRuntimeErrors = 0;
    globalThis.__portalRejections = 0;
    addEventListener('error', (event) => {
      if (event.target instanceof HTMLScriptElement) globalThis.__portalScriptErrors++;
      else if (event instanceof ErrorEvent) globalThis.__portalRuntimeErrors++;
    }, true);
    addEventListener('unhandledrejection', () => globalThis.__portalRejections++);
    globalThis.__portalObjectURLs = new Set();
    globalThis.__portalPageShows = [];
    globalThis.__portalBroadcasts = [];
    const post = BroadcastChannel.prototype.postMessage;
    BroadcastChannel.prototype.postMessage = function (value) {
      if (this.name === 'hatef-portal-session')
        globalThis.__portalBroadcasts.push(value === 'invalidate' ? 'invalidate' : 'unexpected');
      return Reflect.apply(post, this, [value]);
    };
    document.addEventListener('securitypolicyviolation', (event) => {
      globalThis.__portalCsp.push(event.effectiveDirective);
    });
    addEventListener('pageshow', (event) => globalThis.__portalPageShows.push(event.persisted));
    const create = URL.createObjectURL;
    const revoke = URL.revokeObjectURL;
    URL.createObjectURL = function (...args) {
      const value = Reflect.apply(create, this, args);
      globalThis.__portalObjectURLs.add(value);
      return value;
    };
    URL.revokeObjectURL = function (value) {
      globalThis.__portalObjectURLs.delete(value);
      return Reflect.apply(revoke, this, [value]);
    };
  });
  return { context, observed: observe(context, harness) };
}

async function addAuthenticator(page, credential) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      ctap2Version: 'ctap2_1',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  if (credential) await cdp.send('WebAuthn.addCredential', { authenticatorId, credential });
  return { cdp, authenticatorId };
}

async function visit(page, origin, path) {
  await page.bringToFront();
  const response = await page.goto(origin + path, { waitUntil: 'load' });
  assert(response && response.status() === 200, 'Expected production portal document');
  webDocumentNonce(new Headers(await response.allHeaders()), await response.text());
  return response;
}

function portalDocumentState() {
  // Never return DOM text, URLs, exceptions or entries from the Flight queue.
  const button = document.querySelector('button[data-testid="passkey-login"]');
  const count = (value) => Number.isSafeInteger(value) && value >= 0 ? Math.min(value, 1000) : null;
  const directives = ['script-src', 'script-src-elem', 'script-src-attr', 'connect-src', 'default-src', 'style-src', 'style-src-elem', 'font-src'];
  return {
    present: Boolean(button),
    disabled: button?.disabled ?? null,
    pending: Boolean(button && button.parentElement?.querySelectorAll('button').length > 1),
    ready: ['loading', 'interactive', 'complete'].includes(document.readyState) ? document.readyState : 'unknown',
    visibility: ['hidden', 'visible'].includes(document.visibilityState) ? document.visibilityState : 'unknown',
    focused: document.hasFocus(),
    scripts: count(document.scripts.length),
    nextBootstrap: globalThis.next !== null && typeof globalThis.next === 'object',
    flightQueued: Array.isArray(globalThis.__next_f) ? count(globalThis.__next_f.length) : null,
    flightConsumer: Array.isArray(globalThis.__next_f) ? globalThis.__next_f.push !== Array.prototype.push : null,
    loginLink: Boolean(document.querySelector('main a[href^="/login"]')),
    privateView: Boolean(document.querySelector('[data-testid="portal-ready"]')),
    privateMounted: typeof globalThis.__sqlPrivateMount === 'boolean' ? globalThis.__sqlPrivateMount : null,
    scriptErrors: count(globalThis.__portalScriptErrors),
    runtimeErrors: count(globalThis.__portalRuntimeErrors),
    rejections: count(globalThis.__portalRejections),
    csp: directives.filter((directive) => globalThis.__portalCsp?.includes(directive)),
  };
}

async function freshTOTP(harness, fixture) {
  let current = harness.fixture('totp-code', { user_id: fixture.user_id });
  const previous = fixture.__lastEarnedTOTP;
  // Login and step-up share the real replay guard. Wait for the next server
  // step instead of rotating factors, clearing Redis or weakening that guard.
  if (current.code === previous || Date.parse(current.expires_at) - Date.now() < 2000) {
    await new Promise((resolve) => setTimeout(resolve, Math.max(1, Date.parse(current.expires_at) - Date.now() + 100)));
    current = harness.fixture('totp-code', { user_id: fixture.user_id });
  }
  assert.match(current.code, /^[0-9]{6}$/);
  fixture.__lastEarnedTOTP = current.code;
  return current;
}

async function signIn(page, origin, path = '/login/webauthn', { harness, fixture, mfa = false } = {}) {
  await page.bringToFront();
  await visit(page, origin, path);
  const completed = operationResponse(page, '/api/v1/auth/webauthn/login/verify', 'POST');
  const pending = mfa ? harness.captureJSON('/api/v1/auth/webauthn/login/verify', 'POST', 200) : null;
  // Report a failed click before a response waiter can fail in the background.
  completed.catch(() => {});
  pending?.catch(() => {});
  try {
    await page.getByTestId('passkey-login').click();
  } catch (error) {
    const state = await page.evaluate(portalDocumentState).catch(() => null);
    console.error(JSON.stringify({ check: 'passkey-login-button', state }));
    throw error;
  }
  const verified = await completed;
  if (mfa) {
    assert.equal(verified.status(), 200, 'MFA account must not receive a first-factor session');
    const preauth = await pending;
    assert(preauth.status === 'mfa_required' && typeof preauth.preauthentication === 'string');
    harness.secrets.push(...fixtureSecretValues(preauth));
    assert(!(await verified.allHeaders())['set-cookie'], 'Preauthentication set a normal session cookie');
    assertOnlyPreferenceCookies(await page.context().cookies(origin));
    assert.equal((await api(page, '/api/v1/users/me')).status, 401, 'Preauthentication granted protected access');
    const factor = await freshTOTP(harness, fixture);
    await page.getByLabel(localizedText('Authenticator code'), { exact: true }).fill(factor.code);
    const completedMFA = operationResponse(page, '/api/v1/auth/login/mfa', 'POST');
    await page.getByRole('button', { name: localizedText('Verify code'), exact: true }).click();
    assert.equal((await completedMFA).status(), 204, 'Real passkey login TOTP did not complete');
  } else assert.equal(verified.status(), 204, 'Passkey sign-in did not earn a normal session');
  await page.waitForURL(origin + '/dashboard');
  await page.getByTestId('portal-ready').waitFor({ state: 'visible' });
  const cookie = (await page.context().cookies(origin)).find(
    (cookie) => cookie.name === '__Host-session'
  );
  assert(cookie && cookie.secure && cookie.httpOnly && cookie.sameSite === 'Strict');
  assert.equal(cookie.path, '/');
  assert.equal(cookie.domain, 'localhost');
  assert(!(await page.evaluate(() => document.cookie)).includes('__Host-session='));
}

// This independent boundary probe signs with the actual persisted CryptoKey.
// User flows above/below still use the production adapter and real authenticators.
async function api(page, path, { method = 'GET', body, sessionID, stepUpToken, actionProof, idempotencyKey, sqlAction = false } = {}) {
  legalIdempotencyKey(path, method, idempotencyKey);
  (sqlAction ? maintenanceActionProof : firstPasskeyActionProof)(path, method, actionProof);
  assert(actionProof === undefined || stepUpToken === undefined, 'Mixed probe enrollment authority');
  assert(stepUpToken === undefined || (typeof stepUpToken === 'string' && stepUpToken.length > 0 &&
    stepUpToken.length <= 8192 && !/[\r\n]/.test(stepUpToken)), 'Invalid bounded step-up probe');
  return page.evaluate(
    async ({ path, method, body, sessionID, stepUpToken, actionProof, idempotencyKey }) => {
      const database = await new Promise((resolve, reject) => {
        const open = indexedDB.open('hatef-portal-dpop');
        open.onsuccess = () => resolve(open.result);
        open.onerror = () =>
          reject(new Error('Test probe could not open the existing browser key'));
      });
      const key = await new Promise((resolve, reject) => {
        const read = database.transaction('keys', 'readonly').objectStore('keys').get('active');
        read.onsuccess = () => resolve(read.result);
        read.onerror = () =>
          reject(new Error('Test probe could not read the existing browser key'));
      });
      database.close();
      const encode = (bytes) =>
        btoa(String.fromCharCode(...new Uint8Array(bytes)))
          .replaceAll('+', '-')
          .replaceAll('/', '_')
          .replace(/=+$/, '');
      const text = (value) => encode(new TextEncoder().encode(JSON.stringify(value)));
      let nonce;
      for (let attempt = 0; attempt < 2; attempt++) {
        const claims = {
          htm: method,
          htu: new URL(path, location.origin).origin + new URL(path, location.origin).pathname,
          iat: Math.floor(Date.now() / 1000),
          jti: crypto.randomUUID(),
          ...(nonce ? { nonce } : {}),
        };
        const unsigned = `${text({ typ: 'dpop+jwt', alg: 'ES256', jwk: key.publicJwk })}.${text(claims)}`;
        const signature = await crypto.subtle.sign(
          { name: 'ECDSA', hash: 'SHA-256' },
          key.privateKey,
          new TextEncoder().encode(unsigned)
        );
        const response = await fetch(path, {
          method,
          credentials: 'same-origin',
          mode: 'cors',
          referrerPolicy: 'no-referrer',
          cache: 'no-store',
          redirect: 'error',
          headers: {
            DPoP: `${unsigned}.${encode(signature)}`,
            ...(sessionID ? { 'X-Portal-Session': sessionID } : {}),
            ...(stepUpToken ? { 'X-Step-Up-Auth': stepUpToken } : {}),
            ...(actionProof ? { 'X-Action-Proof': actionProof } : {}),
            ...(idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {}),
            ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
          },
          ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        });
        const result = response.status === 204 ? null : await response.json().catch(() => null);
        if (
          attempt === 0 &&
          response.status === 401 &&
          result?.error === 'use_dpop_nonce' &&
          response.headers.get('DPoP-Nonce')
        ) {
          nonce = response.headers.get('DPoP-Nonce');
          continue;
        }
        return { status: response.status, body: result };
      }
      throw new Error('Test boundary probe exhausted its single nonce retry');
    },
    { path, method, body, sessionID, stepUpToken, actionProof, idempotencyKey }
  );
}

export async function nativeFirstPasskey(page, value) {
  return page.evaluate(async (value) => {
    if (!isSecureContext || value.publicKey.rp.id !== location.hostname ||
      value.publicKey.authenticatorSelection.userVerification !== 'required')
      throw new Error('Invalid first-passkey native policy');
    const encode = (value) => btoa(String.fromCharCode(...new Uint8Array(value)))
      .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
    const decode = (value) => {
      const bytes = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), (character) => character.charCodeAt(0));
      if (encode(bytes) !== value) throw new Error('Noncanonical native bytes');
      return bytes;
    };
    const options = value.publicKey;
    const remaining = Date.parse(value.expires_at) - Date.now();
    const userID = decode(options.user.id);
    if (userID.byteLength !== 8 || remaining <= 0) throw new Error('Expired or invalid first native identity');
    const credential = await navigator.credentials.create({ publicKey: {
      ...options, challenge: decode(options.challenge), user: { ...options.user, id: userID },
      excludeCredentials: (options.excludeCredentials || []).map((item) => ({ ...item, id: decode(item.id) })),
      timeout: Math.min(options.timeout, Math.floor(remaining)), extensions: { credProps: true },
    } });
    if (!credential || credential.type !== 'public-key' || !('attestationObject' in credential.response))
      throw new Error('Native first-passkey creation did not complete');
    const response = credential.response;
    const extensions = credential.getClientExtensionResults();
    return { id: encode(credential.rawId), rawId: encode(credential.rawId), type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment,
      clientExtensionResults: extensions.credProps ? { credProps: extensions.credProps } : {},
      response: { clientDataJSON: encode(response.clientDataJSON), attestationObject: encode(response.attestationObject),
        transports: response.getTransports?.() ?? [] } };
  }, value);
}

export async function firstPasskeyPasswordSession(page, harness, fixture) {
  assert.equal(fixture.credentials.length, 0, 'First-passkey fixture already has a key');
  assertOnlyPreferenceCookies(await page.context().cookies(harness.origin));
  await visit(page, harness.origin, '/login/webauthn');
  const endpoint = harness.origin + '/api/v1/auth/webauthn/login/generate-options';
  let requests = 0;
  // Initialize the production nonexportable key, but stop this unrelated login
  // before options/native work. No response or authentication is fabricated.
  const stop = async (route) => {
    assert.equal(route.request().url(), endpoint, 'Unexpected first-passkey key bootstrap route');
    assert.equal(route.request().method(), 'POST', 'Unexpected first-passkey key bootstrap method');
    requests++;
    await route.abort('aborted');
  };
  await page.route(endpoint, stop);
  try {
    const stopped = page.waitForEvent('requestfailed', {
      predicate: (request) => request.url() === endpoint && request.method() === 'POST',
    });
    await page.getByTestId('passkey-login').click();
    await stopped;
    await page.waitForFunction(() => document.querySelector('[data-testid="passkey-login"]')?.disabled === false);
    assert.equal(requests, 1, 'First-passkey key bootstrap replayed login options');
  } finally {
    await page.unroute(endpoint, stop);
  }
  await keyStorage(page);
  assertOnlyPreferenceCookies(await page.context().cookies(harness.origin));
  const response = harness.sqlSessions ? operationResponse(page, '/api/v1/auth/login', 'POST') : null;
  const login = await api(page, '/api/v1/auth/login', { method: 'POST',
    body: { identifier_type: 'username', identifier: fixture.username, password: fixture.password } });
  const intent = response ? (await (await response).allHeaders())['x-portal-session'] : undefined;
  if (harness.sqlSessions) { assert(intent); harness.secrets.push(intent); }
  assert.equal(login.status, 204, 'Owned first-passkey password API login failed');
  const cookie = (await page.context().cookies(harness.origin)).find((cookie) => cookie.name === '__Host-session');
  assert(cookie && cookie.secure && cookie.httpOnly && cookie.sameSite === 'Strict' && cookie.path === '/' && cookie.domain === 'localhost',
    'Owned first-passkey login did not issue a strict authentication cookie');
  await visit(page, harness.origin, '/dashboard');
  await page.getByTestId('portal-ready').waitFor();
  const profile = await api(page, '/api/v1/users/me', { sessionID: intent });
  assert.equal(profile.status, 200, 'Owned first-passkey password session could not bootstrap');
  assert.equal(profile.body.id, fixture.user_id, 'First-passkey login authenticated another fixture');
  if (harness.sqlSessions) { assert.equal(profile.body.session.id, intent); return profile.body; }
  const state = harness.fixture('login-session-state', { user_id: fixture.user_id, session_id: profile.body.session.id });
  assert.equal(state.auth_version, fixture.auth_version, 'First-passkey login captured a different authority version');
  assert.equal(state.primary_method, 'password', 'First-passkey probe did not earn a password-only session');
  assert.equal(state.uv, 'not_applicable', 'First-passkey password login invented UV evidence');
  assert.equal(state.totp, false, 'First-passkey password fixture unexpectedly earned MFA');
  assert.equal(state.totp_set, true, 'First-passkey password session omitted factor evidence');
  return profile.body;
}

export async function firstPasskeyEnrollment(browser, harness, evidence, contexts, actualUV) {
  const fixture = harness.fixture('login-seed', { scenario: 'password-only', totp: false, role: 'ordinary' });
  assert.equal(fixture.credentials.length, 0, 'First-passkey fixture already has a key');
  const { context, observed } = await newContext(browser, harness);
  contexts.push(context);
  const page = await context.newPage();
  const authenticator = await addAuthenticator(page);
  if (!actualUV) await authenticator.cdp.send('WebAuthn.setResponseOverrideBits', {
    authenticatorId: authenticator.authenticatorId, isBadUV: true,
  });
  const profile = await firstPasskeyPasswordSession(page, harness, fixture);
  const sessionID = profile.session.id;
  const key = (await keyStorage(page)).publicKey;
  const root = '/api/v1/auth/action-proofs/first-passkey';
  const challenge = await api(page, root + '/challenge', { method: 'POST', sessionID,
    body: { password: fixture.password, channel: 'email' } });
  assert.equal(challenge.status, 202, 'Password/contact first proof did not start with SMS disabled');
  harness.secrets.push(...fixtureSecretValues(challenge.body));
  const notice = await harness.mail.waitFor(fixture.email, 1, 'first-passkey');
  assert.equal(notice.expires_at, challenge.body.expires_at, 'First proof mail changed the original deadline');
  const verified = await api(page, root + '/verify', { method: 'POST', sessionID,
    body: { challenge: challenge.body.challenge, code: notice.code } });
  assert.equal(verified.status, 200);
  harness.secrets.push(...fixtureSecretValues(verified.body));
  assert.equal(verified.body.expires_at, challenge.body.expires_at, 'Verification renewed first-passkey authority');
  const options = await api(page, '/api/v1/auth/webauthn/register/generate-options', { method: 'POST', sessionID,
    actionProof: verified.body.action_proof, body: { name: 'Owned first key' } });
  assert.equal(options.status, 200);
  // The public RP hostname is already the owned origin, not a private user ID.
  harness.secrets.push('Owned first key', ...fixtureSecretValues({ ...options.body,
    publicKey: { ...options.body.publicKey, rp: undefined } }));
  assert(Date.parse(options.body.expires_at) <= Date.parse(verified.body.expires_at), 'Options extended first-passkey authority');
  assert.equal(options.body.publicKey.user.name, fixture.username);
  assert.equal(options.body.publicKey.user.displayName, fixture.username);
  assert.equal(options.body.publicKey.authenticatorSelection.userVerification, 'required');
  assert.equal((await api(page, '/api/v1/auth/webauthn/keys')).body.length, 0, 'Options saved a credential');
  assert.equal((await api(page, '/api/v1/auth/webauthn/register/generate-options', { method: 'POST', sessionID,
    actionProof: verified.body.action_proof, body: {} })).status, 403, 'Spent proof authorized another start');
  let attestation = await nativeFirstPasskey(page, options.body);
  harness.secrets.push(...fixtureSecretValues(attestation));
  const finish = await api(page, '/api/v1/auth/webauthn/register/verify', { method: 'POST', sessionID, body: attestation });
  attestation = undefined;
  assert.equal(finish.status, actualUV ? 201 : 400);
  if (actualUV) assert.equal(finish.body.user_verified, true, 'First success did not evidence actual UV');
  else {
    assert.equal((await api(page, '/api/v1/auth/webauthn/keys')).body.length, 0, 'Non-UV first creation saved a credential');
    assert.equal((await api(page, '/api/v1/auth/webauthn/register/generate-options', { method: 'POST', sessionID,
      actionProof: verified.body.action_proof, body: {} })).status, 403, 'Failed UV refunded first-start authority');
  }
  harness.secrets.push(...fixtureSecretValues(finish.body));
  assert.equal((await api(page, '/api/v1/users/me')).status, actualUV ? 401 : 200,
    'First enrollment invalidated or preserved the wrong session authority');
  assert.equal((await keyStorage(page)).publicKey, key, 'First enrollment replaced the browser signing key');
  await clean(page, observed);
  harness.assertHealthy();
  harness.assertPrivateLogs();
  for (const [path, replica] of [[root + '/verify', 1], ['/api/v1/auth/webauthn/register/generate-options', 0],
    ['/api/v1/auth/webauthn/register/verify', 1]])
    assert(harness.routeEvidence.get(`POST ${path}`)?.[replica] > 0, 'First proof/enrollment missed its owned replica');
  assert.equal(harness.originEvidence.mismatched, 0);
  assert.equal(harness.originEvidence.referrers, 0);
  if (actualUV) evidence.checks.push('owned password-only login fixture, distinct TLS first-passkey email with SMS disabled, original proof/options deadline, protected username native identity, one explicit virtual native UV creation across replicas, spent proof rejection and old-session invalidation without browser-key replacement');
  else evidence.checks.push('owned virtual first native creation with non-UV response rejected by the real provider; no saved credential, proof refund or loss of the unchanged password session');
}

async function keyStorage(page) {
  return page.evaluate(async () => {
    const databases = await indexedDB.databases();
    if (databases.length !== 1 || databases[0].name !== 'hatef-portal-dpop') {
      throw new Error('Unexpected persistent portal database');
    }
    const database = await new Promise((resolve, reject) => {
      const open = indexedDB.open('hatef-portal-dpop');
      open.onsuccess = () => resolve(open.result);
      open.onerror = () => reject(new Error('Cannot inspect browser key storage'));
    });
    let values;
    try {
      if (Array.from(database.objectStoreNames).join(',') !== 'keys') {
        throw new Error('Unexpected persistent portal object store');
      }
      values = await new Promise((resolve, reject) => {
        const read = database.transaction('keys', 'readonly').objectStore('keys').getAll();
        read.onsuccess = () => resolve(read.result);
        read.onerror = () => reject(new Error('Cannot inspect browser key record'));
      });
    } finally {
      database.close();
    }
    const value = values[0];
    if (values.length !== 1 || Object.keys(value).sort().join(',') !== 'privateKey,publicJwk') {
      throw new Error('Portal persists more than its single key and public metadata');
    }
    if (
      !(value.privateKey instanceof CryptoKey) ||
      value.privateKey.extractable ||
      value.privateKey.type !== 'private' ||
      value.privateKey.algorithm.name !== 'ECDSA' ||
      value.privateKey.algorithm.namedCurve !== 'P-256' ||
      value.privateKey.usages.join(',') !== 'sign'
    ) {
      throw new Error('Persisted private key is not nonexportable signing-only P-256');
    }
    for (const format of ['jwk', 'pkcs8']) {
      let denied = false;
      try {
        await crypto.subtle.exportKey(format, value.privateKey);
      } catch {
        denied = true;
      }
      if (!denied) throw new Error('Persisted private key was exportable');
    }
    if (Object.keys(value.publicJwk).sort().join(',') !== 'crv,kty,x,y') {
      throw new Error('Unexpected public key metadata');
    }
    const sample = new TextEncoder().encode('nonexportable-key-roundtrip');
    const algorithm = { name: 'ECDSA', hash: 'SHA-256' };
    const signature = await crypto.subtle.sign(algorithm, value.privateKey, sample);
    const publicKey = await crypto.subtle.importKey(
      'jwk',
      value.publicJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    if (!(await crypto.subtle.verify(algorithm, publicKey, signature, sample))) {
      throw new Error('Stored public metadata does not match its private CryptoKey');
    }
    return {
      publicKey: JSON.stringify(value.publicJwk),
      localEmpty: localStorage.length === 0,
      sessionEmpty: sessionStorage.length === 0,
    };
  });
}

async function clean(page, observed, keyless = false) {
  await Promise.all(observed.pending);
  if (observed.failures.length) {
    const labels = new Map([
      ['Uncaught portal runtime error', 'runtime'],
      ['Hydration or CSP console error', 'hydration-csp'],
      ['Fixture identity or credential appeared in console output', 'console-data'],
      ['Unexpected third-party request', 'third-party'],
      ['Fixture secret appeared in a request URL', 'url-data'],
      ['Private legal data escaped its exact API request boundary', 'legal-boundary'],
      ['Controlled admin private marker escaped its permitted request body', 'admin-marker'],
    ]);
    const counts = {};
    for (const failure of observed.failures) {
      const code = labels.get(failure) ?? (typeof failure === 'string' && failure.startsWith('Invalid or reused outgoing browser proof for ')
        ? 'proof' : typeof failure === 'string' && failure.startsWith('API privacy/auth response policy failed for ')
          ? 'response-policy' : 'other');
      counts[code] = (counts[code] ?? 0) + 1;
    }
    console.error(JSON.stringify({ check: 'portal-observers', counts }));
  }
  assert.deepEqual(observed.failures, [], 'Portal runtime, privacy or proof regression');
  assert.deepEqual(
    await page.evaluate(() => globalThis.__portalCsp),
    [],
    'Strict portal CSP violation'
  );
  const inlineApplicationStyles = await page.locator('[style]').evaluateAll((elements) =>
    elements.filter((element) => {
      let current = element;
      while (current) {
        if (current.localName === 'next-route-announcer') return false;
        const root = current.getRootNode();
        current = current.parentElement || (root instanceof ShadowRoot ? root.host : null);
      }
      return true;
    }).length
  );
  assert.equal(
    inlineApplicationStyles,
    0,
    'Inline application style'
  );
  assert(!(await page.evaluate(() => globalThis.__portalBroadcasts)).includes('unexpected'),
    'Portal broadcast non-neutral data');
  const storage = keyless ? await page.evaluate(async () => {
    if ((await indexedDB.databases()).length !== 0) throw new Error('Recovery created a browser key');
    return { localEmpty: localStorage.length === 0, sessionEmpty: sessionStorage.length === 0 };
  }) : await keyStorage(page);
  assert(
    storage.localEmpty && storage.sessionEmpty,
    'Portal stored string credentials or account data'
  );
}

async function navigate(page, origin, label, path) {
  await page.bringToFront();
  await page.getByTestId('portal-ready').waitFor({ state: 'visible' });
  const marker = randomUUID();
  await page.evaluate((marker) => {
    document.__portalNavigationMarker = marker;
  }, marker);
  const link = page.getByRole('link', { name: localizedText(label), exact: true });
  assert.equal(await link.getAttribute('href'), path);
  await Promise.all([page.waitForURL(origin + path), link.click()]);
  await page.getByTestId('portal-ready').waitFor({ state: 'visible' });
  assert.equal(
    await page.evaluate(() => document.__portalNavigationMarker),
    marker,
    'Portal navigation replaced the document'
  );
}

async function stepUp(page, trigger) {
  await trigger();
  const dialog = page.getByTestId('stepup-dialog');
  await dialog.waitFor({ state: 'visible' });
  assert(await dialog.evaluate((element) => element instanceof HTMLDialogElement && element.open));
  await dialog.getByRole('button', { name: localizedText('Continue to verification'), exact: true }).click();
  await dialog.getByRole('button', { name: localizedText('Verify with a passkey'), exact: true }).click();
}

async function hidePortal(page, context, evidence, readyID = 'portal-ready') {
  const cover = await context.newPage();
  await cover.bringToFront();
  const nativeHidden = await page.evaluate(() => document.visibilityState === 'hidden');
  evidence.nativeHiddenTabObserved ||= nativeHidden;
  if (!nativeHidden) {
    // Headless targets can stay visible. Model a complete transition, not a
    // visible-only event that cannot test the application's resume boundary.
    await page.evaluate(() => {
      globalThis.__portalVisibilityDescriptors = {
        visibility: Object.getOwnPropertyDescriptor(document, 'visibilityState'),
        hidden: Object.getOwnPropertyDescriptor(document, 'hidden'),
      };
      Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'hidden' });
      Object.defineProperty(document, 'hidden', { configurable: true, value: true });
      document.dispatchEvent(new Event('visibilitychange'));
    });
  }
  await page.getByTestId(readyID).waitFor({ state: 'hidden' });
  return async () => {
    await page.bringToFront();
    if (!nativeHidden) {
      await page.evaluate(() => {
        const prior = globalThis.__portalVisibilityDescriptors;
        for (const [name, descriptor] of [
          ['visibilityState', prior.visibility],
          ['hidden', prior.hidden],
        ]) {
          if (descriptor) Object.defineProperty(document, name, descriptor);
          else delete document[name];
        }
        delete globalThis.__portalVisibilityDescriptors;
        document.dispatchEvent(new Event('visibilitychange'));
      });
    }
    await cover.close();
  };
}

async function totpStepUp(page, context, harness, fixture, evidence, trigger, beforeVerify) {
  await trigger();
  const dialog = page.getByTestId('stepup-dialog');
  await dialog.getByRole('button', { name: localizedText('Continue to verification'), exact: true }).click();
  await dialog.getByRole('button', { name: localizedText('Use authenticator code'), exact: true }).click();
  // Send a deliberately invalid factor to the real verifier, without mocking
  // its response or relying on a random six-digit value being incorrect.
  const pattern = '**/api/v1/auth/stepup/verify';
  const rejectFactor = async (route) => {
    const body = route.request().postDataJSON();
    await route.continue({ postData: JSON.stringify({ ...body, code: 'invalid-factor' }) });
  };
  await page.route(pattern, rejectFactor);
  const rejected = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === '/api/v1/auth/stepup/verify' &&
      response.status() === 401 &&
      !response.headers()['dpop-nonce']
  );
  await dialog.getByLabel(localizedText('Authenticator code'), { exact: true }).fill('000000');
  await dialog.getByRole('button', { name: localizedText('Verify code'), exact: true }).click();
  await rejected;
  await page.unroute(pattern, rejectFactor);
  await dialog.getByRole('alert').waitFor({ state: 'visible' });
  assert(await page.getByTestId('portal-ready').isVisible(), 'Rejected TOTP erased valid session state');
  await dialog.getByLabel(localizedText('Authenticator code'), { exact: true }).fill('123');

  const resume = await hidePortal(page, context, evidence);
  const rechecked = operationResponse(page, '/api/v1/users/me', 'GET');
  await resume();
  assert.equal((await rechecked).status(), 200);
  await page.getByTestId('portal-ready').waitFor({ state: 'visible' });
  await dialog.getByText(localizedText(/Your pending action was restored after checking the same session/)).waitFor();
  assert.equal(await dialog.getByLabel(localizedText('Authenticator code'), { exact: true }).count(), 0);
  await dialog.getByRole('button', { name: localizedText('Continue to verification'), exact: true }).click();
  const input = dialog.getByLabel(localizedText('Authenticator code'), { exact: true });
  await input.waitFor({ state: 'visible' });
  assert.equal(await input.inputValue(), '', 'A factor code survived background suspension');
  let current = await freshTOTP(harness, fixture);
  assert.match(current.code, /^\d{6}$/);
  await input.fill(current.code);
  // TOTP rollover can outlast a response timeout. Arm the pending action only
  // once its factor is ready, before verification can dispatch that action.
  const completed = beforeVerify();
  completed.catch(() => {});
  const verified = operationResponse(page, '/api/v1/auth/stepup/verify', 'POST');
  await dialog.getByRole('button', { name: localizedText('Verify code'), exact: true }).click();
  current = undefined;
  assert.equal((await verified).status(), 200, 'Production TOTP verification failed');
  evidence.checks.push(
    'real encrypted TOTP: rejected factor retains session, background clears entered code, same-session resume requires fresh challenge and explicit successful verification'
  );
  return completed;
}

function operationResponse(page, path, method) {
  const pending = page
    .waitForResponse(
      (response) =>
        new URL(response.url()).pathname === path &&
        response.request().method() === method &&
        !(response.status() === 401 && response.headers()['dpop-nonce'])
    )
    .catch(() => {
      throw new Error(`Timed out waiting for ${method} ${portalRoute(path)}`);
    });
  // Callers arm this before UI interactions. Observe early rejection without
  // changing the original promise's failure when the caller awaits it.
  pending.catch(() => {});
  return pending;
}

async function concurrentTabs(browser, harness, evidence, contexts) {
  const fixture = harness.fixture('seed', { credentials: 2 });
  const { context, observed } = await newContext(browser, harness);
  contexts.push(context);
  const pages = [await context.newPage(), await context.newPage()];
  const authenticators = [];
  for (const [index, page] of pages.entries()) {
    authenticators.push(await addAuthenticator(page, fixture.credentials[index]));
    await visit(page, harness.origin, index === 0 ? '/login' : '/login/webauthn');
  }
  const signedIn = Promise.any(pages.map((page) => page.waitForURL(harness.origin + '/dashboard')));
  signedIn.catch(() => {}); // The click or request gate can fail first.
  // Both tabs must reach the real options request before either can finish
  // login and notify its sibling. Keep Chromium's original request and TLS.
  const optionsPath = '/api/v1/auth/webauthn/login/generate-options';
  const optionsRoute = '**' + optionsPath;
  let release;
  const bothStarted = new Promise((resolve) => { release = resolve; });
  const holdOptions = async (route) => { await bothStarted; await route.continue(); };
  await Promise.all(pages.map((page) => page.route(optionsRoute, holdOptions, { times: 1 })));
  try {
    await Promise.all([
      ...pages.map((page) => page.waitForRequest((req) => req.method() === 'POST' && new URL(req.url()).pathname === optionsPath)),
      ...pages.map((page) => page.getByTestId('passkey-login').click()),
    ]);
  } finally {
    release();
  }
  await signedIn;
  // A sibling login notification can cancel one UI continuation. Re-bootstrap
  // both tabs against the final shared cookie rather than silently re-login.
  for (const page of pages) {
    await visit(page, harness.origin, '/dashboard');
    await page.getByTestId('portal-ready').waitFor({ state: 'visible' });
  }
  const [first, second] = await Promise.all(pages.map(keyStorage));
  assert.equal(
    first.publicKey,
    second.publicKey,
    'Concurrent initialization created split browser keys'
  );
  assert.equal(observed.keys.size, 1, 'A tab signed a login proof with a losing IndexedDB key');
  for (const page of pages) await clean(page, observed);
  evidence.checks.push(
    'concurrent first-login tabs converge on one persisted, nonexportable signing key'
  );
  return { fixture, context, observed, pages, authenticators };
}

async function preferenceSwitchDuringProfileResponse(page, cdp, origin, method, trigger) {
  assert(method === 'GET' || method === 'PATCH');
  const endpoint = origin + '/api/v1/users/me';
  let arrive, release;
  const arrived = new Promise((resolve) => { arrive = resolve; });
  const held = new Promise((resolve) => { release = resolve; });
  const pending = [];
  let successes = 0;
  let nonceRetries = 0;
  let attempts = 0;
  let interceptionFailed = false;
  const observeRequest = (request) => {
    if (request.url() === endpoint && request.method() === method) attempts++;
  };
  const pause = (event) => {
    const operation = (async () => {
      try {
        if (event.request.url !== endpoint || event.request.method !== method) {
          await cdp.send('Fetch.continueRequest', { requestId: event.requestId });
          return;
        }
        if (event.responseStatusCode === 401) {
          const headers = new Headers((event.responseHeaders || []).map(({ name, value }) => [name, value]));
          assert(headers.has('DPoP-Nonce') && /^DPoP[ \t]+error="use_dpop_nonce"$/i.test(headers.get('WWW-Authenticate') || ''));
          assert.equal(++nonceRetries, 1, 'More than one profile nonce retry');
        } else {
          assert.equal(event.responseStatusCode, 200, 'Pending profile operation did not reach its real success');
          assert.equal(++successes, 1, 'Locale switching replayed a successful profile operation');
          arrive();
          await held;
        }
        // No response body/header/proof capture or replacement: release the
        // original Chromium connection and preserve its real committed result.
        await cdp.send('Fetch.continueRequest', { requestId: event.requestId });
      } catch {
        interceptionFailed = true;
        arrive();
        await cdp.send('Fetch.continueRequest', { requestId: event.requestId }).catch(() => {});
      }
    })();
    pending.push(operation);
  };
  cdp.on('Fetch.requestPaused', pause);
  page.on('request', observeRequest);
  await cdp.send('Fetch.enable', { patterns: [{ urlPattern: endpoint, requestStage: 'Response' }] });
  const result = operationResponse(page, '/api/v1/users/me', method);
  // Keep a rejection observed even if a preceding assertion fails before release.
  result.catch(() => {});
  try {
    await trigger();
    await Promise.race([arrived, page.waitForTimeout(5000).then(() => { throw new Error('Real profile response did not reach its exact pause'); })]);
    assert(!interceptionFailed && successes === 1, 'Exact profile response interception failed');
    const requestsBeforeSwitch = attempts;
    await exercisePreferenceSwitch(page, { privateSelector: 'main form input', onOtherLocale: async (locale) => {
      const form = page.getByRole('form', { name: locale === 'en' ? 'Edit profile' : 'ویرایش نمایه', exact: true });
      assert(await form.locator('input, button').evaluateAll((controls) => controls.every((control) => control.disabled)),
        'Language switching discarded pending profile operation ownership');
      const status = locale === 'en'
        ? method === 'PATCH' ? 'Saving your profile...' : 'Refreshing the saved profile...'
        : method === 'PATCH' ? 'در حال ذخیرهٔ نمایهٔ شما...' : 'در حال تازه‌سازی نمایهٔ ذخیره‌شده...';
      assert.equal((await form.getByRole('status').textContent()).trim(), status,
        'Pending profile feedback did not switch language');
    } });
    assert.equal(attempts, requestsBeforeSwitch, 'Preference save reissued a pending profile operation');
    release();
    assert.equal((await result).status(), 200);
    await page.waitForFunction(() => !document.querySelector('main form input[name="display_name"]')?.disabled);
    await Promise.all(pending);
    assert(!interceptionFailed && successes === 1 && attempts === nonceRetries + 1,
      'Pending profile operation was replayed or lost after language switching');
  } finally {
    release();
    await Promise.all(pending);
    await cdp.send('Fetch.disable').catch(() => {});
    cdp.off('Fetch.requestPaused', pause);
    page.off('request', observeRequest);
  }
}

async function privateProfile(page, harness, evidence, publicProfile) {
  const path = '/api/v1/users/me/private-data';
  const selection = harness.fixture('private-geography');
  const initial = await api(page, path);
  assert.equal(initial.status, 200);
  assert.equal(initial.body.private_data, null);
  assert.equal(initial.body.username, null);
  assert.equal(initial.body.lifecycle_revision, publicProfile.lifecycle_revision);
  assert(!('private_data' in publicProfile), 'Private attributes entered routine bootstrap');
  // Keep the private marker distinct from public catalog text checked in the no-JS shell.
  const givenName = 'آذرمهرنوش';
  const familyName = '\u0631\u0636\u0627\u06cc\u06cc';
  const birthday = { calendar: 'gregorian', date: '1990-03-21' };
  const candidate = {
    given_name: givenName,
    family_name: familyName,
    birthday,
    gender: 'male',
    location: { country: selection.country, province_id: selection.province_id, locality_id: selection.locality_id },
  };
  harness.secrets.push(...fixtureSecretValues(candidate), '1369-01-01');
  const patch = (body) => api(page, path, { method: 'PATCH', sessionID: publicProfile.session.id, body });
  const incomplete = await patch({ given_name: givenName, expected_revision: initial.body.lifecycle_revision });
  assert.equal(incomplete.status, 400, 'Incomplete initial private save was accepted');
  const first = await patch({ ...candidate, expected_revision: initial.body.lifecycle_revision });
  assert.equal(first.status, 200);
  assert.equal(first.body.lifecycle_revision, (BigInt(initial.body.lifecycle_revision) + 1n).toString());
  assert.deepEqual(first.body.private_data.birthday, { gregorian: birthday.date, jalali: '1369-01-01' });
  assert.equal(first.body.private_data.location.catalog_revision, selection.catalog_revision);
  const equivalent = await patch({
    given_name: `  ${givenName}  `,
    birthday: { calendar: 'jalali', date: '1369-01-01' },
    expected_revision: first.body.lifecycle_revision,
  });
  assert.equal(equivalent.status, 200);
  assert.equal(equivalent.body.lifecycle_revision, first.body.lifecycle_revision, 'Equivalent normalized private save advanced revision');
  const stale = await patch({ gender: 'female', expected_revision: initial.body.lifecycle_revision });
  assert.equal(stale.status, 409);
  assert.equal(stale.body.error, 'profile_conflict');
  const later = await patch({ gender: 'female', expected_revision: first.body.lifecycle_revision });
  assert.equal(later.status, 200);
  assert.equal(later.body.lifecycle_revision, (BigInt(first.body.lifecycle_revision) + 1n).toString());
  assert.equal(later.body.private_data.given_name, givenName);
  assert.deepEqual(later.body.private_data.birthday, first.body.private_data.birthday);
  const forbidden = await patch({ username: givenName, expected_revision: later.body.lifecycle_revision });
  assert.equal(forbidden.status, 400, 'Private endpoint allowed username editing');
  const bootstrap = (await api(page, '/api/v1/users/me')).body;
  assert.equal(bootstrap.display_name, publicProfile.display_name, 'Private edits changed the public display name');
  assert(!('private_data' in bootstrap), 'Private attributes leaked into routine bootstrap');
  const saved = await api(page, path);
  assert.equal(saved.status, 200);
  assert.deepEqual(saved.body, later.body, 'Private read did not return the committed snapshot');
  evidence.checks.push('real DPoP private profile absence, complete first save, normalized calendar no-op, exact large revisions, partial edit, stale conflict, forbidden username edit and independent public display name');
}

async function absentEmail(page, harness, evidence, fixture) {
  assert.equal(harness.fixture('email-absent', { user_id: fixture.user_id }).absent, true);
  const profile = await api(page, '/api/v1/users/me');
  assert.equal(profile.status, 200);
  assert.equal(profile.body.email, null);
  assert.equal(profile.body.email_verified, false);
  assert.equal(profile.body.email_verified_at, null);
  assert.equal(profile.body.display_name, '');
  const en = browserLocale() === 'en';
  const absent = en ? 'No email address is set for this account.' : 'نشانی ایمیلی برای این حساب ثبت نشده است.';
  await page.reload();
  await page.getByTestId('portal-ready').waitFor({ state: 'visible' });
  const overview = page.getByRole('region', { name: en ? 'Your profile' : 'نمایهٔ شما', exact: true });
  await overview.getByText(absent, { exact: true }).waitFor({ state: 'visible' });
  await navigate(page, harness.origin, 'Profile', '/dashboard/profile');
  const editor = page.getByRole('region', { name: en ? 'Shared profile' : 'نمایهٔ مشترک', exact: true });
  await editor.getByText(absent, { exact: true }).waitFor({ state: 'visible' });
  const name = editor.getByRole('textbox', { name: en ? 'Display name' : 'نام نمایشی', exact: true });
  assert.equal(await name.inputValue(), '');
  assert.equal(await editor.getByTestId('saved-display-name').textContent(), en ? 'Not set' : 'تنظیم نشده');
  assert(!(await page.locator('body').innerText()).includes(fixture.email), 'Absent email rendered a stale mailbox');
  await appearance(page, evidence, 'portal-absent-contact');
  await noJavaScript(page.context().browser(), page.context(), harness, evidence);
  evidence.checks.push('real mobile-only fixture reads email:null/email_verified:false/email_verified_at:null and renders accessible absent email and absent name in dashboard and profile');
}

async function profileAndSessions(browser, harness, evidence, contexts, initial) {
  // Reuse the concurrent-login fixture to stay below the real shared anonymous
  // admission limit; never raise a production limit or fake a client subnet.
  const {
    fixture,
    context,
    observed,
    pages: [page, tab],
    authenticators,
  } = initial;
  const original = await api(page, '/api/v1/users/me');
  assert.equal(original.status, 200);
  assert.equal(original.body.lifecycle_revision, '9007199254740993');
  assert(original.body.id === fixture.user_id && original.body.email === fixture.email);
  const key = await keyStorage(page);
  assert.equal(
    (await keyStorage(tab)).publicKey,
    key.publicKey,
    'Tabs do not share the persisted key'
  );

  await navigate(page, harness.origin, 'Profile', '/dashboard/profile');
  const input = page.getByLabel(localizedText('Display name'), { exact: true });
  for (const displayName of ['First portal name', 'Second portal name']) {
    harness.secrets.push(displayName);
    await input.fill(displayName);
    const save = () => page.getByRole('button', { name: localizedText('Save profile'), exact: true }).click();
    if (displayName === 'First portal name') {
      await preferenceSwitchDuringProfileResponse(page, authenticators[0].cdp, harness.origin, 'PATCH', save);
    } else {
      const response = operationResponse(page, '/api/v1/users/me', 'PATCH');
      await save();
      assert.equal((await response).status(), 200, 'Repeated profile save failed');
    }
    await page.getByRole('form', { name: localizedText('Edit profile'), exact: true })
      .getByRole('status').filter({ hasText: localizedText('Profile saved.') }).waitFor({ state: 'visible' });
  }
  const saved = (await api(page, '/api/v1/users/me')).body;
  assert.equal(saved.lifecycle_revision, '9007199254740995');
  const draft = 'Unsaved portal draft';
  harness.secrets.push(draft);
  await input.fill(draft);
  evidence.themeChoices = await exerciseThemeChoices(page, async () => {
    assert.equal(await input.inputValue(), draft, 'Appearance changed an unsent profile draft');
  });
  await exercisePreferenceSwitch(page, { privateSelector: 'input', settings: true });
  assert.equal(await keyStorage(page).then((value) => value.publicKey), key.publicKey);
  assert.equal(await tab.locator('html').getAttribute('lang'), browserLocale(), 'Another tab presentation changed automatically');
  const competing = await api(tab, '/api/v1/users/me', {
    method: 'PATCH',
    sessionID: original.body.session.id,
    body: { display_name: 'Saved in another tab', expected_revision: saved.lifecycle_revision },
  });
  assert.equal(competing.status, 200);
  const conflict = operationResponse(page, '/api/v1/users/me', 'PATCH');
  await page.getByRole('button', { name: localizedText('Save profile'), exact: true }).click();
  assert.equal((await conflict).status(), 409);
  assert((await input.inputValue()) === draft, 'Profile conflict erased the unsaved draft');
  await preferenceSwitchDuringProfileResponse(page, authenticators[0].cdp, harness.origin, 'GET', () =>
    page.getByRole('button', { name: localizedText('Refresh saved profile'), exact: true }).click());
  assert((await input.inputValue()) === draft, 'Conflict refresh erased the unsaved draft');
  assert.equal(await keyStorage(page).then((value) => value.publicKey), key.publicKey);
  evidence.checks.push('language switching during pending real profile PATCH and GET preserves draft, pending feedback, operation ownership and browser key; original responses released without replay or additional API work');

  const cookieOnly = await page.evaluate(async () => {
    const response = await fetch('/api/v1/users/me', { cache: 'no-store' });
    return response.status;
  });
  assert.equal(cookieOnly, 401, 'Cookie-only bootstrap bypassed browser proof binding');
  await noJavaScript(browser, context, harness, evidence);
  await page.bringToFront();
  await page.getByTestId('portal-ready').waitFor({ state: 'visible' });
  await appearance(page, evidence);

  const remote = await newContext(browser, harness);
  contexts.push(remote.context);
  const remotePage = await remote.context.newPage();
  const { credentials } = await authenticators[1].cdp.send('WebAuthn.getCredentials', {
    authenticatorId: authenticators[1].authenticatorId,
  });
  const remoteCredential = credentials.find(
    (credential) => credential.credentialId === fixture.credentials[1].credentialId
  );
  assert(remoteCredential, 'Missing virtual credential for independent remote session');
  await addAuthenticator(remotePage, remoteCredential);
  await signIn(remotePage, harness.origin);
  const remoteProfile = (await api(remotePage, '/api/v1/users/me')).body;
  await navigate(page, harness.origin, 'Sessions', '/dashboard/sessions');
  const remoteRow = page.locator(`[data-session-id="${remoteProfile.session.id}"]`);
  await remoteRow.waitFor({ state: 'visible' });
  await remoteRow.getByRole('button', { name: localizedText(/revoke/i) }).click();
  const revoke = operationResponse(
    page,
    `/api/v1/users/me/sessions/${remoteProfile.session.id}`,
    'DELETE'
  );
  await page
    .getByTestId('session-dialog')
    .getByRole('button', { name: localizedText('Confirm revocation'), exact: true })
    .click();
  assert.equal((await revoke).status(), 204);
  assert.equal(
    (await api(remotePage, '/api/v1/users/me')).status,
    401,
    'Revoked session retained API authority'
  );
  await remotePage.bringToFront();
  await remotePage.reload();
  await remotePage
    .getByRole('link', { name: localizedText('Sign in with a passkey'), exact: true })
    .waitFor({ state: 'visible' });
  await remotePage.getByTestId('portal-ready').waitFor({ state: 'hidden' });
  assert(
    !(await remotePage.locator('body').innerText()).includes(fixture.email),
    'Revoked session redisplayed profile data'
  );

  // Change the shared cookie by a real second account's login. Even if a tab
  // misses its BroadcastChannel invalidation, its captured intent cannot write.
  const other = harness.fixture('seed');
  const loginTab = await context.newPage();
  await addAuthenticator(loginTab, other.credentials[0]);
  await signIn(loginTab, harness.origin);
  const changed = (await api(loginTab, '/api/v1/users/me')).body;
  const stale = await api(page, '/api/v1/users/me', {
    method: 'PATCH',
    sessionID: original.body.session.id,
    body: {
      display_name: 'Must not cross accounts',
      expected_revision: changed.lifecycle_revision,
    },
  });
  assert.equal(stale.status, 409);
  assert.equal(stale.body.error, 'session_changed');
  const staleRead = await api(page, '/api/v1/auth/webauthn/keys', {
    sessionID: original.body.session.id,
  });
  assert.equal(staleRead.status, 409, 'A stale post-bootstrap read merged accounts');
  assert(
    (await api(loginTab, '/api/v1/users/me')).body.display_name === '',
    'Stale intent changed the replacement account'
  );
  await page.waitForFunction((email) => !document.body.textContent.includes(email), fixture.email);

  await privateProfile(loginTab, harness, evidence, changed);
  await navigate(loginTab, harness.origin, 'Overview', '/dashboard');
  const mailbox = loginTab.locator('main bdi[dir="ltr"]').filter({ hasText: other.email });
  await mailbox.waitFor({ state: 'visible' });
  assert.equal(await mailbox.count(), 1, 'Present mailbox must be isolated LTR');
  assert(await mailbox.evaluate((node, expected) => node.textContent === expected && getComputedStyle(node).direction === 'ltr', other.email), 'Mailbox display changed technical bytes');
  await absentEmail(loginTab, harness, evidence, other);

  await navigate(loginTab, harness.origin, 'Sessions', '/dashboard/sessions');
  await loginTab
    .locator(`[data-session-id="${changed.session.id}"]`)
    .getByRole('button', { name: localizedText('Sign out this session'), exact: true })
    .click();
  const logout = operationResponse(
    loginTab,
    `/api/v1/users/me/sessions/${changed.session.id}`,
    'DELETE'
  );
  await loginTab
    .getByTestId('session-dialog')
    .getByRole('button', { name: localizedText('Confirm sign out'), exact: true })
    .click();
  assert.equal((await logout).status(), 204);
  await page.getByTestId('portal-ready').waitFor({ state: 'hidden' });
  assert(
    !(await context.cookies(harness.origin)).some((cookie) => cookie.name === '__Host-session')
  );
  await Promise.all(observed.pending);
  assert.deepEqual(observed.failures, []);
  assert(
    observed.nonceChallenges > 0 && observed.proofs.size > 10,
    'Real browser nonce/proof path was not exercised'
  );
  evidence.checks.push(
    'real passkey login, exact revisions, repeated/conflicting profile edits, multi-tab key reuse, no-JS private shell, remote revoke, stale reads/writes, cross-tab logout'
  );
}

async function noJavaScript(browser, authenticated, harness, evidence) {
  const context = await browser.newContext({
    javaScriptEnabled: false,
    bypassCSP: false,
    serviceWorkers: 'block',
  });
  try {
    await context.addCookies(await authenticated.cookies(harness.origin));
    const page = await context.newPage();
    const apiCalls = [];
    page.on('request', (request) => {
      if (new URL(request.url()).pathname.startsWith('/api/')) apiCalls.push(request.method());
    });
    for (const route of routes) {
      const response = await visit(page, harness.origin, route);
      const html = await response.text();
      const exposed = harness.secrets.findIndex((secret) => secret && html.includes(secret));
      assert.equal(
        exposed,
        -1,
        `Private profile was server-rendered (${route}; secret index ${exposed}; length ${harness.secrets[exposed]?.length || 0})`
      );
      assert.equal(
        await page.getByTestId('portal-ready').count(),
        0,
        'Cookie presence rendered an authorized portal'
      );
    }
    assert.deepEqual(apiCalls, [], 'No-JavaScript shell attempted authenticated API work');
    evidence.noJavaScript = routes.length;
  } finally {
    await context.close();
  }
}

async function appearance(page, evidence, scope = 'portal') {
  const originalTheme = await page.locator('html').getAttribute('data-theme');
  for (const dark of [false, true]) {
    await setBrowserTheme(page, dark ? 'dark' : 'light');
    for (const viewport of browserViewports) {
      await page.setViewportSize(viewport);
      await waitForFonts(page);
      const violations = await page.evaluate(() => {
        const failures = [];
        if (document.documentElement.scrollWidth > innerWidth + 1)
          failures.push('horizontal overflow');
        for (const control of document.querySelectorAll('header button, header select, header summary, main button, main input, main select, main textarea, nav a')) {
          if (!control.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) continue;
          // A checkbox's associated, clickable label is its larger touch target.
          const target = control.matches('input[type="checkbox"]') && control.labels?.length
            ? control.labels[0] : control;
          const rect = target.getBoundingClientRect();
          if (rect.width < 44 || rect.height < 44) failures.push('control below 44px');
          if (rect.left < -1 || rect.right > innerWidth + 1)
            failures.push('control outside viewport');
        }
        return failures;
      });
      assert.deepEqual(
        violations,
        [],
        `Portal ${dark ? 'dark' : 'light'} ${viewport.width}px reflow`
      );
      evidence.viewports.push(`${scope}-${browserLocale()}-${dark ? 'dark' : 'light'}-${viewport.width}x${viewport.height}`);
      if (process.env.PORTAL_BROWSER_ARTIFACT_DIR) {
        const directory = resolve(process.env.PORTAL_BROWSER_ARTIFACT_DIR);
        await mkdir(directory, { recursive: true });
        await page.screenshot({
          path: resolve(directory, screenshotName(scope, viewport, dark)),
          fullPage: true,
          caret: 'initial',
          animations: 'disabled',
          // Artifacts demonstrate layout, not a persistent account-data export.
          mask: [
            page.locator('input, textarea, main dd, main .font-mono, [data-testid="saved-display-name"], [data-testid="recovery-viewer"], [data-testid="passkey-row"], [data-testid="session-row"], [data-legal-private]'),
          ],
        });
      }
    }
    await exercisePortalNavigation(page, async () => {
      assert.deepEqual(await page.locator(':focus').evaluate(destructiveAppearance, { focusVisible: true }), [], 'Account navigation focus/contrast regressed');
    }, async (state, viewport) => {
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'Account navigation overflows the document');
      if (process.env.PORTAL_BROWSER_ARTIFACT_DIR) await page.screenshot({
        path: resolve(process.env.PORTAL_BROWSER_ARTIFACT_DIR, screenshotName(`${scope}-${state}`, viewport, dark)),
        fullPage: true, caret: 'initial', animations: 'disabled',
        mask: [page.locator('input, textarea, main dd, main .font-mono, [data-testid="saved-display-name"], [data-testid="recovery-viewer"], [data-testid="passkey-row"], [data-testid="session-row"], [data-legal-private]')],
      });
    });
    await withTextResize(page, async () => {
      await page.setViewportSize({ width: 320, height: 568 });
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'Account 200% root-font text resize overflows');
    });
  }
  await setBrowserTheme(page, originalTheme);
  await page.setViewportSize({ width: 1280, height: 800 });
}

// Runs in Chromium. Alpha colors and ancestor opacity are composited before
// measuring; diagnostics contain only public categories, never control text.
export function destructiveAppearance(element, { focusVisible = false, forcedColors = false } = {}) {
  const failures = [];
  const color = (value) => {
    const match = value.match(/^rgba?\(([^)]+)\)$/);
    if (!match) throw new Error('Unsupported computed destructive-state color');
    const channels = match[1].split(/[,\s/]+/).map(Number);
    if (![3, 4].includes(channels.length) || channels.some((value) => !Number.isFinite(value)) ||
      channels.slice(0, 3).some((value) => value < 0 || value > 255) ||
      (channels[3] !== undefined && (channels[3] < 0 || channels[3] > 1)))
      throw new Error('Invalid computed destructive-state color');
    return [...channels.slice(0, 3), channels[3] ?? 1];
  };
  const over = (front, back) => {
    const alpha = front[3] + back[3] * (1 - front[3]);
    return [...front.slice(0, 3).map((value, index) => alpha
      ? (value * front[3] + back[index] * back[3] * (1 - front[3])) / alpha : 0), alpha];
  };
  const pixel = (node, foreground = [0, 0, 0, 0]) => {
    let painted = foreground;
    for (let current = node; current; current = current.parentElement) {
      const style = getComputedStyle(current);
      if (style.backgroundImage !== 'none')
        throw new Error('Unmeasured destructive-state background image');
      painted = over(painted, color(style.backgroundColor));
      painted[3] *= Number(style.opacity);
    }
    return over(painted, [255, 255, 255, 1]);
  };
  const luminance = (rgb) => rgb.slice(0, 3).reduce((sum, value, index) => {
    const channel = value / 255;
    return sum + (channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4) *
      [0.2126, 0.7152, 0.0722][index];
  }, 0);
  const contrast = (front, back) => {
    const a = luminance(front), b = luminance(back);
    return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
  };
  const style = getComputedStyle(element);
  if (element.disabled || !element.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }))
    failures.push('Destructive-state control is not visible and enabled');
  if (matchMedia('(forced-colors: active)').matches !== forcedColors)
    failures.push('Destructive-state palette does not match the requested color mode');
  if (forcedColors && style.forcedColorAdjust === 'none')
    failures.push('Destructive-state control suppresses forced colors');
  if (contrast(pixel(element, color(style.color)), pixel(element)) < 4.5)
    failures.push('Destructive-state text contrast is below 4.5:1');
  if (focusVisible) {
    if (element !== document.activeElement || !element.matches(':focus-visible'))
      failures.push('Destructive-state keyboard focus is not visible');
    const rect = element.getBoundingClientRect();
    if (rect.left < 0 || rect.right > innerWidth || rect.top < 0 || rect.bottom > innerHeight)
      failures.push('Destructive-state keyboard focus is clipped by the viewport');
    const backdrop = pixel(element.parentElement);
    const indicatorPixel = (value) => pixel(element.parentElement,
      [...value.slice(0, 3), value[3] * Number(style.opacity)]);
    const outline = style.outlineStyle === 'solid' &&
      Number.parseFloat(style.outlineWidth) >= 2 && Number.parseFloat(style.outlineOffset) >= 0 &&
      contrast(indicatorPixel(color(style.outlineColor)), backdrop) >= 3;
    // Forced colors discard box shadows. Normal mode also checks the actual
    // ring width outside any offset, not a contrasting but fully covered shadow.
    const shadows = [...style.boxShadow.matchAll(/(rgba?\([^)]+\)) 0px 0px 0px ([\d.]+)px/g)]
      .map((match) => ({ color: color(match[1]), spread: Number(match[2]) }));
    const ring = !forcedColors && shadows.some((shadow, index) => {
      const covered = Math.max(0, ...shadows.slice(0, index).map((prior) => prior.spread));
      return shadow.spread - covered >= 2 &&
        contrast(indicatorPixel(shadow.color), backdrop) >= 3;
    });
    if (!outline && !ring)
      failures.push('Destructive-state focus indicator is below 3:1 or 2px');
  }
  return failures;
}

async function checkedDeletionAppearance(page, acknowledgement, remove, evidence) {
  const originalTheme = await page.locator('html').getAttribute('data-theme');
  const apiCalls = [];
  const observeRequest = (request) => {
    if (new URL(request.url()).pathname.startsWith('/api/')) apiCalls.push(request.method());
  };
  page.on('request', observeRequest);
  const assertState = async (state, dark, forcedColors = false, focusVisible = false) => {
    await waitForFonts(page);
    await page.waitForFunction(() => document.getAnimations()
      .filter((animation) => animation.effect?.getTiming().iterations !== Infinity)
      .every((animation) => animation.playState === 'finished' || animation.playState === 'idle'));
    assert(await acknowledgement.isChecked(), 'Deletion state lost acknowledgement');
    assert(await remove.isEnabled(), 'Checked deletion action is not enabled');
    assert.equal(await page.getByTestId('stepup-dialog').count(), 0,
      'A pre-dialog appearance probe opened verification');
    assert.deepEqual(await remove.evaluate(destructiveAppearance, { forcedColors, focusVisible }), [],
      `Enabled deletion ${state} ${forcedColors ? 'forced-colors' : dark ? 'dark' : 'light'}`);
    if (process.env.PORTAL_BROWSER_ARTIFACT_DIR) {
      const directory = resolve(process.env.PORTAL_BROWSER_ARTIFACT_DIR);
      await mkdir(directory, { recursive: true });
      await page.screenshot({
        path: resolve(directory, screenshotName(`privacy-deletion-enabled-${forcedColors ? 'forced-colors-' : ''}${state}`, { width: 1280, height: 800 }, dark)),
        fullPage: true,
        caret: 'initial',
        animations: 'disabled',
        mask: [page.locator('input, textarea, main dd, main .font-mono, [data-testid="saved-display-name"], [data-testid="recovery-viewer"], [data-testid="passkey-row"], [data-testid="session-row"], [data-legal-private]')],
      });
    }
    assert.deepEqual(apiCalls, [], 'Appearance interactions requested or replayed API work');
  };
  try {
    for (const forcedColors of [false, true]) {
      await page.emulateMedia({ forcedColors: forcedColors ? 'active' : 'none' });
      for (const dark of [false, true]) {
        await setBrowserTheme(page, dark ? 'dark' : 'light');
        await page.setViewportSize({ width: 1280, height: 800 });
        await page.mouse.move(0, 0);
        await remove.evaluate((button) => button.blur());
        await remove.scrollIntoViewIfNeeded();
        await assertState('default', dark, forcedColors);
        await remove.hover();
        assert(await remove.evaluate((button) => button.matches(':hover')));
        await assertState('hover', dark, forcedColors);
        await page.mouse.down();
        try {
          assert(await remove.evaluate((button) => button.matches(':active')));
          await assertState('pressed', dark, forcedColors);
        } finally {
          // Release outside the button so a held press never activates deletion.
          await page.mouse.move(0, 0);
          await page.mouse.up();
        }
        await acknowledgement.focus();
        await page.keyboard.press('Tab');
        assert(await remove.evaluate((button) => button === document.activeElement),
          'Enabled deletion is not the next keyboard action after acknowledgement');
        await assertState('focus', dark, forcedColors, true);
      }
    }
    evidence.checks.push('checked/enabled deletion before dialog: default, hover, held pointer press and keyboard focus in both palettes; composited text >=4.5:1 and essential focus >=3:1/2px; forced colors checked separately; zero API work');
  } finally {
    page.off('request', observeRequest);
    await page.mouse.up();
    await page.emulateMedia({ forcedColors: 'none' });
    await setBrowserTheme(page, originalTheme);
    await page.setViewportSize({ width: 1280, height: 800 });
  }
}

async function passkeyManagement(browser, harness, evidence, contexts) {
  const fixture = harness.fixture('seed', { totp: true });
  harness.fixture('protect-management', { user_id: fixture.user_id });
  const { context, observed } = await newContext(browser, harness);
  contexts.push(context);
  const page = await context.newPage();
  const authenticator = await addAuthenticator(page, fixture.credentials[0]);
  await signIn(page, harness.origin, '/login/webauthn', { harness, fixture, mfa: true });
  await navigate(page, harness.origin, 'Security', '/dashboard/security');
  const originalID = Buffer.from(fixture.credentials[0].credentialId, 'base64').toString(
    'base64url'
  );
  const passkeyName = 'Portable browser test key';
  harness.secrets.push(passkeyName);
  await page.getByLabel(localizedText('New passkey name'), { exact: true }).fill(passkeyName);
  const add = page.getByRole('button', { name: localizedText('Add passkey'), exact: true });
  await add.click();
  const dialog = page.getByTestId('stepup-dialog');
  await dialog.waitFor({ state: 'visible' });
  for (let i = 0; i < 8; i++) {
    assert(
      await dialog.evaluate((element) => element.contains(document.activeElement)),
      'Modal focus escaped'
    );
    await page.keyboard.press('Tab');
  }
  await page.keyboard.press('Escape');
  await dialog.waitFor({ state: 'hidden' });
  assert(
    await add.evaluate((element) => element === document.activeElement),
    'Modal did not restore initiating focus'
  );

  // The fixture injects the existing credential directly into the virtual
  // authenticator. Remove it only after step-up reaches registration so the
  // device can create a distinct credential while the server keeps the original.
  let originalCredential;
  await page.route(
    '**/api/v1/auth/webauthn/register/generate-options',
    async (route) => {
      const { credentials } = await authenticator.cdp.send('WebAuthn.getCredentials', {
        authenticatorId: authenticator.authenticatorId,
      });
      originalCredential = credentials.find((credential) => credential.credentialId === fixture.credentials[0].credentialId);
      assert(originalCredential, 'Original authenticator credential was unavailable for later reauthentication');
      await authenticator.cdp.send('WebAuthn.removeCredential', {
        authenticatorId: authenticator.authenticatorId,
        credentialId: fixture.credentials[0].credentialId,
      });
      await route.continue();
    },
    { times: 1 }
  );
  const created = operationResponse(page, '/api/v1/auth/webauthn/register/verify', 'POST');
  const createdBody = harness.captureJSON('/api/v1/auth/webauthn/register/verify', 'POST', 201);
  await stepUp(page, () => add.click());
  await dialog.getByRole('button', { name: localizedText('Create on authenticator'), exact: true }).click();
  await dialog.getByRole('button', { name: localizedText('Save passkey to account'), exact: true }).click();
  const createResponse = await created;
  assert.equal(createResponse.status(), 201);
  assert.equal((await createResponse.allHeaders())['x-identity-auth-invalidated'], 'true');
  const key = await createdBody;
  assert(key.name === passkeyName, 'Registration did not preserve the pending name');
  await page.getByTestId('security-outcome').waitFor({ state: 'visible' });
  assert.equal(await page.getByTestId('security-outcome').getAttribute('data-outcome'), 'passkeyAdded');
  assert.equal((await api(page, '/api/v1/users/me')).status, 401, 'Passkey enrollment kept the initiating session valid');
  await signIn(page, harness.origin, '/login/webauthn', { harness, fixture, mfa: true });
  await navigate(page, harness.origin, 'Security', '/dashboard/security');
  const row = page.locator(`[data-key-id="${key.id}"]`);
  await row.waitFor({ state: 'visible' });
  await row.getByRole('button', { name: localizedText(/^Rename /) }).click();
  await row.getByLabel(localizedText('Passkey name'), { exact: true }).fill('Renamed browser key');
  const renamed = await totpStepUp(page, context, harness, fixture, evidence, () =>
    row.getByRole('button', { name: localizedText('Save passkey name'), exact: true }).click(),
    () => operationResponse(page, `/api/v1/auth/webauthn/keys/${key.id}`, 'PATCH')
  );
  assert.equal(renamed.status(), 200);
  const removed = operationResponse(page, `/api/v1/auth/webauthn/keys/${key.id}`, 'DELETE');
  await stepUp(page, () => row.getByRole('button', { name: localizedText(/remove/i) }).click());
  const removeResponse = await removed;
  assert.equal(removeResponse.status(), 204);
  assert.equal((await removeResponse.allHeaders())['x-identity-auth-invalidated'], 'true');
  await row.waitFor({ state: 'detached' });
  await page.getByTestId('security-outcome').waitFor({ state: 'visible' });
  assert.equal(await page.getByTestId('security-outcome').getAttribute('data-outcome'), 'passkeyRemoved');
  assert.equal((await api(page, '/api/v1/users/me')).status, 401, 'Passkey removal kept the initiating session valid');
  await authenticator.cdp.send('WebAuthn.removeCredential', {
    authenticatorId: authenticator.authenticatorId,
    credentialId: Buffer.from(key.id, 'base64url').toString('base64'),
  });
  await authenticator.cdp.send('WebAuthn.addCredential', {
    authenticatorId: authenticator.authenticatorId, credential: originalCredential,
  });
  await signIn(page, harness.origin, '/login/webauthn', { harness, fixture, mfa: true });
  await navigate(page, harness.origin, 'Security', '/dashboard/security');

  const original = page.locator(`[data-key-id="${originalID}"]`);
  assert(
    await original.getByRole('button', { name: localizedText(/^Remove /) }).isDisabled(),
    'UI offered to remove a server-protected final passkey'
  );
  await page
    .getByText(localizedText('Your last passkey is protected because eligible username-and-password sign-in would not remain available or a privileged-account factor requirement would be unmet. Add another passkey or establish the required sign-in and factor alternatives before removing it.'), { exact: true })
    .waitFor({ state: 'visible' });
  await clean(page, observed);
  evidence.checks.push(
    'native modal focus/escape/return, UV step-up, named registration across replicas, committed enrollment/deletion outcomes with real reauthentication, rename/delete, server-protected final-passkey removal, strict CSP'
  );
}

export async function recoveryAction(page) {
  const count = page.getByTestId('recovery-status').locator('strong');
  const name = await count.count() === 0 ? 'Generate or replace recovery codes'
    : (await count.textContent()).trim() === new Intl.NumberFormat(browserLocale()).format(0)
      ? 'Generate new recovery codes' : 'Replace recovery codes';
  const action = page.getByRole('button', { name: localizedText(name), exact: true });
  assert.equal(await action.count(), 1, 'Recovery requires exactly one current-state explicit action');
  return action;
}

async function generateCodes(page, harness, { switchLocale = false } = {}) {
  // Finish the existing initial status load before observing the intentional
  // post-generation read. Locale switching must start from a settled baseline.
  progress('recovery-generation-initial-status');
  await page.getByTestId('recovery-status').waitFor({ state: 'visible' });
  const refreshedStatus = operationResponse(page, '/api/v1/auth/recovery-codes/status', 'GET');
  refreshedStatus.catch(() => {});
  const generated = harness.captureJSON('/api/v1/auth/recovery-codes/generate', 'POST', 200);
  progress('recovery-generation-verification');
  await stepUp(page, async () => (await recoveryAction(page)).click());
  const batch = await generated;
  assert(Array.isArray(batch.codes) && batch.codes.length === batch.count && batch.count === 10);
  harness.secrets.push(...batch.codes);
  const viewer = page.getByTestId('recovery-viewer');
  await viewer.waitFor({ state: 'visible' });
  progress('recovery-generation-refreshed-status');
  const refreshed = await refreshedStatus;
  assert.equal(refreshed.status(), 200, 'Post-generation recovery status did not finish');
  // This status is published only after the client's bounded decoder accepts
  // the post-generation body. It also works with the virtual expiry clock;
  // Response.finished() can remain unresolved in that browser instrumentation.
  const displayedCount = new Intl.NumberFormat(browserLocale()).format(batch.count);
  await boundedStage('recovery-generation-refresh-body', () => page.waitForFunction((count) =>
    document.querySelector('[data-testid="recovery-status"] strong')?.textContent === count,
  displayedCount));
  if (switchLocale) await boundedStage('recovery-generation-preferences', () => exercisePreferenceSwitch(page, { privateSelector: '[data-testid="recovery-code"]' }));
  const visible = await viewer.getByTestId('recovery-code').allTextContents();
  assert(
    visible.length === batch.codes.length &&
      visible.every((code, i) => code.trim() === batch.codes[i]),
    'One-time viewer does not match the received batch'
  );
  return batch.codes;
}

async function recoveryLifecycle(browser, harness, evidence, contexts) {
  const fixture = harness.fixture('seed');
  const { context, observed } = await newContext(browser, harness);
  contexts.push(context);
  const page = await context.newPage();
  await page.clock.install({ time: new Date() });
  await addAuthenticator(page, fixture.credentials[0]);
  await signIn(page, harness.origin);
  await navigate(page, harness.origin, 'Security', '/dashboard/security');
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: harness.origin });
  await page.evaluate(() => navigator.clipboard.writeText('portal-clipboard-sentinel'));
  const first = await generateCodes(page, harness, { switchLocale: true });
  assert(
    (await page.evaluate(() => navigator.clipboard.readText())) === 'portal-clipboard-sentinel',
    'Codes were automatically copied'
  );
  assert.equal(observed.downloads, 0, 'Codes were automatically downloaded');
  const viewer = page.getByTestId('recovery-viewer');
  progress('recovery-lifecycle-copy');
  await viewer.getByRole('button', { name: localizedText(/copy/i) }).click();
  await page.waitForFunction(async (codes) => {
    const value = await navigator.clipboard.readText();
    return codes.every((code) => value.includes(code));
  }, first);
  const downloadPromise = page.waitForEvent('download');
  await viewer.getByRole('button', { name: localizedText(/download/i) }).click();
  const download = await downloadPromise;
  assert.match(
    download.suggestedFilename(),
    /^[a-z][a-z-]{0,63}\.txt$/i,
    'Download filename must be neutral'
  );
  assert(
    !(
      download.suggestedFilename().includes(fixture.user_id) ||
      download.suggestedFilename().includes(fixture.email)
    )
  );
  progress('recovery-lifecycle-download');
  const stream = await download.createReadStream();
  assert(stream);
  let text = '';
  for await (const chunk of stream) {
    text += chunk.toString();
    assert(text.length <= 8192, 'Unbounded recovery download');
  }
  assert(
    first.every((code) => text.includes(code)),
    'Downloaded batch differs from the one-time viewer'
  );
  await page.waitForFunction(() => globalThis.__portalObjectURLs.size === 0);
  text = '';
  await viewer.getByRole('button', { name: localizedText('Done'), exact: true }).click();
  await viewer.waitFor({ state: 'hidden' });
  assert(
    (await page.evaluate(() => navigator.clipboard.readText())).includes(first[0]),
    'Done must not claim to erase the user clipboard'
  );
  await page.evaluate(() => navigator.clipboard.writeText(''));

  const second = await generateCodes(page, harness);
  assert.equal(
    harness.fixture('consume-code', { user_id: fixture.user_id, code: first[0] }).consumed,
    false,
    'Replacement kept an old code valid'
  );
  assert.equal(
    harness.fixture('consume-code', { user_id: fixture.user_id, code: second[0] }).consumed,
    true
  );
  assert.equal(
    harness.fixture('consume-code', { user_id: fixture.user_id, code: second[0] }).consumed,
    false,
    'Code replay succeeded'
  );
  assert.equal((await api(page, '/api/v1/auth/recovery-codes/status')).body.remaining, 9);
  await navigate(page, harness.origin, 'Profile', '/dashboard/profile');
  await navigate(page, harness.origin, 'Security', '/dashboard/security');
  assert.equal(
    await page.getByTestId('recovery-viewer').count(),
    0,
    'Client navigation restored plaintext codes'
  );

  await generateCodes(page, harness);
  await visit(page, harness.origin, '/login');
  await page.goBack({ waitUntil: 'load' });
  await page.getByTestId('portal-ready').waitFor({ state: 'visible' });
  assert.equal(
    await page.getByTestId('recovery-viewer').count(),
    0,
    'History navigation restored plaintext codes'
  );
  evidence.nativeBfcacheRestoreObserved = await page.evaluate(() =>
    globalThis.__portalPageShows.includes(true)
  );

  await generateCodes(page, harness);
  await boundedStage('recovery-lifecycle-expiry-clock', () => page.clock.fastForward(300_001));
  await page.getByTestId('recovery-viewer').waitFor({ state: 'hidden' });
  await page.clock.setSystemTime(new Date());

  await generateCodes(page, harness);
  const current = (await api(page, '/api/v1/users/me')).body;
  const resume = await hidePortal(page, context, evidence);
  harness.fixture('expire-session', { user_id: fixture.user_id, session_id: current.session.id });
  await resume();
  await page.getByTestId('recovery-viewer').waitFor({ state: 'hidden' });
  assert.equal(
    (await api(page, '/api/v1/users/me')).status,
    401,
    'Expired session retained API authority'
  );
  await Promise.all(observed.pending);
  assert.deepEqual(observed.failures, []);
  const storage = await keyStorage(page);
  assert(storage.localEmpty && storage.sessionEmpty);
  evidence.checks.push(
    'one-time recovery Copy/Download/no-auto-export, neutral filename, revoked object URL, replacement and physical one-use consumption, Done/navigation/history/five-minute/session-expiry cleanup'
  );
}

async function uncertainRecovery(browser, harness, evidence, contexts) {
  const fixture = harness.fixture('seed');
  const { context, observed } = await newContext(browser, harness);
  contexts.push(context);
  const page = await context.newPage();
  const authenticator = await addAuthenticator(page, fixture.credentials[0]);
  await signIn(page, harness.origin);
  await navigate(page, harness.origin, 'Security', '/dashboard/security');
  await page.getByTestId('recovery-status').waitFor({ state: 'visible' });
  let committed = 0;
  let lostCodes;
  let interceptionFailed = false;
  const interceptions = [];
  const cdp = authenticator.cdp;
  const loseResponse = (event) => {
    const task = (async () => {
      try {
        // Stay on Chromium's pinned-certificate connection. Node route.fetch
        // would create a separate TLS client and could log credential headers.
        if (event.responseStatusCode === 200) {
          const result = await cdp.send('Fetch.getResponseBody', { requestId: event.requestId });
          const text = result.base64Encoded
            ? Buffer.from(result.body, 'base64').toString('utf8')
            : result.body;
          lostCodes = JSON.parse(text).codes;
          harness.secrets.push(...lostCodes);
          committed++;
          await cdp.send('Fetch.failRequest', { requestId: event.requestId, errorReason: 'Failed' });
        } else {
          await cdp.send('Fetch.continueRequest', { requestId: event.requestId });
        }
      } catch {
        interceptionFailed = true;
        await cdp.send('Fetch.failRequest', { requestId: event.requestId, errorReason: 'Failed' }).catch(() => {});
      }
    })();
    interceptions.push(task);
  };
  cdp.on('Fetch.requestPaused', loseResponse);
  await cdp.send('Fetch.enable', {
    patterns: [{ urlPattern: `${harness.origin}/api/v1/auth/recovery-codes/generate`, requestStage: 'Response' }],
  });
  try {
    await stepUp(page, async () => (await recoveryAction(page)).click());
    await page
      .getByTestId('stepup-dialog')
      .getByRole('alert')
      .filter({ hasText: localizedText(/may.*invalid|may.*replaced|cannot confirm|uncertain/i) })
      .waitFor({ state: 'visible' });
    await Promise.all(interceptions);
    assert.equal(interceptionFailed, false, 'Recovery response interception failed');
    await page.waitForTimeout(300);
  } finally {
    await cdp.send('Fetch.disable').catch(() => {});
    cdp.off('Fetch.requestPaused', loseResponse);
    await Promise.all(interceptions);
  }
  assert.equal(committed, 1, 'Uncertain generation was silently retried');
  assert.equal(await page.getByTestId('recovery-viewer').count(), 0);
  assert.equal((await api(page, '/api/v1/auth/recovery-codes/status')).body.remaining, 10);
  await page
    .getByTestId('stepup-dialog')
    .getByRole('button', { name: localizedText('Cancel'), exact: true })
    .click();
  await page.getByTestId('stepup-dialog').waitFor({ state: 'hidden' });
  await generateCodes(page, harness);
  assert.equal(
    harness.fixture('consume-code', { user_id: fixture.user_id, code: lostCodes[0] }).consumed,
    false
  );
  lostCodes = undefined;
  await clean(page, observed);
  const logout = operationResponse(page, '/api/v1/auth/logout', 'POST');
  await page.getByRole('button', { name: localizedText('Sign out'), exact: true }).click();
  assert.equal((await logout).status(), 204);
  await page.getByTestId('recovery-viewer').waitFor({ state: 'hidden' });
  assert(
    !(await context.cookies(harness.origin)).some((cookie) => cookie.name === '__Host-session')
  );
  evidence.checks.push(
    'lost real generation response is uncertain, no automatic retry/cache restore, explicit replacement with fresh step-up, local sign-out clears the viewer and cookie'
  );
}

async function currentCredential(authenticator, credentialID) {
  const { credentials } = await authenticator.cdp.send('WebAuthn.getCredentials', {
    authenticatorId: authenticator.authenticatorId,
  });
  const credential = credentials.find((value) => value.credentialId === credentialID);
  assert(credential, 'Missing current fixture credential');
  return credential;
}

async function deletionPolicy(page, harness, fixture, authenticator, evidence) {
  const profile = (await api(page, '/api/v1/users/me')).body;
  assert.equal(profile.deletion_enabled, true, 'Production fixture did not enable deletion');
  for (const path of ['/api/v1/users/me', '/api/v1/users/me/']) {
    const denied = await api(page, path, { method: 'DELETE', sessionID: profile.session.id });
    assert.equal(denied.status, 403);
    assert.equal(denied.body.error, 'insufficient_user_authentication');
  }
  const challenge = await api(page, '/api/v1/auth/stepup/challenge', {
    method: 'POST', sessionID: profile.session.id, body: {},
  });
  assert(challenge.body.methods.includes('totp'), 'Fixture did not advertise real TOTP');
  let factor = await freshTOTP(harness, fixture);
  const grant = await api(page, '/api/v1/auth/stepup/verify', {
    method: 'POST', sessionID: profile.session.id, body: { method: 'totp', code: factor.code },
  });
  factor = undefined;
  assert.equal(grant.status, 200, 'Valid TOTP verification did not mint a real grant');
  harness.secrets.push(grant.body.token);
  const claims = JSON.parse(Buffer.from(grant.body.token.split('.')[1], 'base64url').toString());
  assert.deepEqual(claims.amr, ['otp']);
  const denied = await api(page, '/api/v1/users/me', {
    method: 'DELETE', sessionID: profile.session.id, stepUpToken: grant.body.token,
  });
  assert.equal(denied.status, 403, 'A real TOTP grant authorized account deletion');
  assert.equal(denied.body.error, 'insufficient_user_authentication');
  const consumed = await api(page, '/api/v1/auth/recovery-codes/generate', {
    method: 'POST', sessionID: profile.session.id, stepUpToken: grant.body.token, body: {},
  });
  assert.equal(consumed.status, 403, 'Wrong-method deletion grant remained reusable');
  grant.body.token = '';
  assert.equal((await api(page, '/api/v1/users/me')).status, 200);

  await navigate(page, harness.origin, 'Privacy', '/dashboard/privacy');
  await appearance(page, evidence, 'privacy');
  const acknowledgement = page.getByRole('checkbox', { name: localizedText(/I understand the account-deletion consequences/) });
  const remove = page.getByRole('button', { name: localizedText('Delete my account'), exact: true });
  assert(await remove.isDisabled(), 'Deletion did not require acknowledgement');
  const disabledAppearance = await remove.evaluate((button) => {
    const style = getComputedStyle(button);
    return { opacity: style.opacity, color: style.color, background: style.backgroundColor };
  });
  await acknowledgement.focus();
  await page.keyboard.press('Space');
  assert.notDeepEqual(await remove.evaluate((button) => {
    const style = getComputedStyle(button);
    return { opacity: style.opacity, color: style.color, background: style.backgroundColor };
  }), disabledAppearance, 'Enabled and disabled deletion actions are visually indistinguishable');
  await checkedDeletionAppearance(page, acknowledgement, remove, evidence);
  await remove.click();
  const dialog = page.getByRole('dialog', { name: localizedText('Confirm account deletion'), exact: true });
  await dialog.waitFor({ state: 'visible' });
  for (let index = 0; index < 8; index++) {
    assert(await dialog.evaluate((element) => element.contains(document.activeElement)),
      'Deletion modal focus escaped');
    await page.keyboard.press('Tab');
  }
  await page.keyboard.press('Escape');
  await dialog.waitFor({ state: 'hidden' });
  assert(await remove.isDisabled(), 'Cancelling deletion retained acknowledgement');

  await acknowledgement.check();
  await authenticator.cdp.send('WebAuthn.setResponseOverrideBits', {
    authenticatorId: authenticator.authenticatorId, isBadUV: true,
  });
  try {
    const refused = operationResponse(page, '/api/v1/auth/stepup/verify', 'POST');
    const refusedBody = harness.captureJSON('/api/v1/auth/stepup/verify', 'POST', 403);
    await stepUp(page, () => remove.click());
    const response = await refused;
    assert.equal(response.status(), 403, 'Presence-only authenticator was not rejected');
    assert.equal((await refusedBody).error, 'user_verification_required');
    await dialog.getByRole('alert').waitFor({ state: 'visible' });
    assert.equal(await dialog.getByRole('button', { name: localizedText('Use authenticator code'), exact: true }).count(), 0);
    await dialog.getByRole('button', { name: localizedText('Cancel'), exact: true }).click();
  } finally {
    await authenticator.cdp.send('WebAuthn.setResponseOverrideBits', {
      authenticatorId: authenticator.authenticatorId,
    });
  }
  const unchanged = harness.fixture('deletion-state', { user_id: fixture.user_id });
  assert.equal(unchanged.status, 'active');
  assert.equal(unchanged.requests, 0, 'Cancelled or non-UV authorization changed the account');
  evidence.checks.push(
    'deletion aliases reject missing grants; real valid TOTP grant is denied and consumed without session loss; acknowledgement, keyboard cancellation/focus containment, real UP-only assertion refusal, no TOTP deletion fallback'
  );
}

async function deleteWithOutcome(page, harness, authenticator, mode) {
  const key = (await keyStorage(page)).publicKey;
  const broadcasts = await page.evaluate(() => globalThis.__portalBroadcasts.length);
  let requests = 0;
  let nonces = 0;
  let logouts = 0;
  let commits = 0;
  let interceptionFailed = false;
  const interceptions = [];
  const request = (request) => {
    const path = new URL(request.url()).pathname;
    if (path === '/api/v1/users/me' && request.method() === 'DELETE') requests++;
    if (path === '/api/v1/auth/logout') logouts++;
  };
  const response = (response) => {
    if (new URL(response.url()).pathname === '/api/v1/users/me' &&
      response.request().method() === 'DELETE' && response.headers()['dpop-nonce']) nonces++;
  };
  page.on('request', request);
  page.on('response', response);
  const cdp = authenticator.cdp;
  const intercept = (event) => {
    interceptions.push((async () => {
      try {
        if (event.request.method !== 'DELETE' || event.responseStatusCode !== 204) {
          await cdp.send('Fetch.continueRequest', { requestId: event.requestId });
          return;
        }
        commits++;
        if (mode === 'post-send-abort') {
          // The real API has committed. Backgrounding must abort the caller,
          // clear private views, and retain only an unconfirmed terminal result.
          await page.evaluate(() => {
            globalThis.__privacyVisibility = {
              visibilityState: Object.getOwnPropertyDescriptor(document, 'visibilityState'),
              hidden: Object.getOwnPropertyDescriptor(document, 'hidden'),
            };
            Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'hidden' });
            Object.defineProperty(document, 'hidden', { configurable: true, value: true });
            document.dispatchEvent(new Event('visibilitychange'));
          });
          // Cancellation can retire the interception before this release.
          await cdp.send('Fetch.failRequest', { requestId: event.requestId, errorReason: 'Aborted' }).catch(() => {});
        } else {
          await cdp.send('Fetch.failRequest', { requestId: event.requestId, errorReason: 'Failed' });
        }
      } catch {
        interceptionFailed = true;
        await cdp.send('Fetch.failRequest', { requestId: event.requestId, errorReason: 'Failed' }).catch(() => {});
      }
    })());
  };
  if (mode !== 'confirmed') {
    cdp.on('Fetch.requestPaused', intercept);
    await cdp.send('Fetch.enable', {
      patterns: [{ urlPattern: `${harness.origin}/api/v1/users/me`, requestStage: 'Response' }],
    });
  }
  try {
    const confirmed = mode === 'confirmed' ? operationResponse(page, '/api/v1/users/me', 'DELETE') : null;
    await page.getByRole('checkbox', { name: localizedText(/I understand the account-deletion consequences/) }).check();
    await stepUp(page, () => page.getByRole('button', { name: localizedText('Delete my account'), exact: true })
      .evaluate((button) => { button.click(); button.click(); }));
    if (confirmed) {
      assert.equal((await confirmed).status(), 204);
      commits++;
    }
    const outcome = page.getByTestId('deletion-outcome');
    await outcome.waitFor({ state: 'visible' });
    assert.equal(await outcome.getAttribute('data-outcome'), mode === 'confirmed' ? 'confirmed' : 'unconfirmed');
    await Promise.all(interceptions);
    assert.equal(interceptionFailed, false, 'Deletion response interception failed');
    if (mode === 'post-send-abort') {
      await page.evaluate(() => {
        for (const [name, descriptor] of Object.entries(globalThis.__privacyVisibility)) {
          if (descriptor) Object.defineProperty(document, name, descriptor);
          else delete document[name];
        }
        delete globalThis.__privacyVisibility;
        document.dispatchEvent(new Event('visibilitychange'));
      });
    }
    await page.waitForFunction(() => document.activeElement ===
      document.querySelector('[data-testid="deletion-outcome"] h1'));
    assert(await outcome.getByRole('status').isVisible(), 'Deletion outcome was not announced');
    assert.equal(await page.getByTestId('portal-ready').count(), 0);
    assert.equal(await page.getByTestId('stepup-dialog').count(), 0);
    assert.equal(await page.evaluate(() => globalThis.__portalBroadcasts.length) - broadcasts, 1,
      'Deletion broadcast was not exactly once');
    assert.equal(logouts, 0, 'Deletion issued a redundant logout');
    assert.equal(commits, 1, 'Duplicate clicks or uncertainty repeated deletion');
    assert.equal(requests - nonces, 1, 'Deletion was replayed without an explicit nonce challenge');
    assert((await keyStorage(page)).publicKey === key, 'Deletion removed the shared browser key');
    if (mode === 'confirmed') {
      assert(!(await page.context().cookies(harness.origin)).some((cookie) => cookie.name === '__Host-session'),
        'Confirmed deletion retained its session cookie');
    }
  } finally {
    if (mode !== 'confirmed') {
      await cdp.send('Fetch.disable').catch(() => {});
      cdp.off('Fetch.requestPaused', intercept);
      await Promise.all(interceptions);
    }
    page.off('request', request);
    page.off('response', response);
  }
}

async function openReclaimLink(page, harness, path) {
  // An email opens a fresh document. Hash-only navigation on an already open
  // recovery page deliberately clears authority and is not a new page load.
  await page.goto('about:blank');
  return visit(page, harness.origin, path);
}

async function reclaimFromMail(browser, harness, fixture, notice, credential, evidence, contexts, totpOnly = false, loseSuccess = false) {
  const { context, observed } = await newContext(browser, harness);
  contexts.push(context);
  const page = await context.newPage();
  const authenticator = credential ? await addAuthenticator(page, credential) : null;
  let optionsCalls = 0;
  let completions = 0;
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname;
    if (path === '/api/v1/auth/deletion/reclaim/options') optionsCalls++;
    if (path === '/api/v1/auth/deletion/reclaim/') completions++;
  });
  for (const fragment of ['', '#token=invalid', `#token=${notice.token}&token=${notice.token}`]) {
    await openReclaimLink(page, harness, `/recover-account${fragment}`);
    await page.waitForURL(harness.origin + '/recover-account');
    const start = page.getByRole('button', { name: localizedText('Start account recovery'), exact: true });
    await page.getByRole('alert').filter({ hasText: localizedText(/no longer holds a usable recovery link/) }).waitFor();
    assert(await start.isDisabled(), 'Missing or duplicate token enabled recovery');
  }
  await openReclaimLink(page, harness, notice.link.slice(harness.origin.length));
  await page.waitForURL(harness.origin + '/recover-account');
  await page.getByRole('button', { name: localizedText('Start account recovery'), exact: true }).waitFor();
  await page.reload({ waitUntil: 'load' });
  await page.getByRole('alert').filter({ hasText: localizedText(/no longer holds a usable recovery link/) }).waitFor();
  assert(await page.getByRole('button', { name: localizedText('Start account recovery'), exact: true }).isDisabled(),
    'Reload restored an emailed bearer token');
  await openReclaimLink(page, harness, notice.link.slice(harness.origin.length));
  await page.waitForURL(harness.origin + '/recover-account');
  assert.equal(optionsCalls, 0, 'Opening an email link automatically requested options');
  assert.equal(completions, 0, 'Opening an email link automatically redeemed it');
  await exercisePreferenceSwitch(page);
  await clean(page, observed, true);
  assertOnlyPreferenceCookies(await context.cookies(harness.origin));
  const start = async () => {
    const startButton = page.getByRole('button', { name: localizedText('Start account recovery'), exact: true });
    await startButton.waitFor({ state: 'visible' });
    await page.waitForFunction((button) => !button.disabled, await startButton.elementHandle());
    const prepared = operationResponse(page, '/api/v1/auth/deletion/reclaim/options', 'POST');
    const preparedBody = harness.captureJSON('/api/v1/auth/deletion/reclaim/options', 'POST', 200);
    await page.getByRole('button', { name: localizedText('Start account recovery'), exact: true })
      .evaluate((button) => { button.click(); button.click(); });
    const result = await prepared;
    assert.equal(result.status(), 200);
    const selected = await preparedBody;
    assert.equal(selected.factor, totpOnly ? 'totp' : 'webauthn');
    if (!totpOnly) assert.equal(selected.webauthn.publicKey.userVerification, 'required');
  };
  await start();
  assert.equal(optionsCalls, 1, 'Duplicate start clicks allocated two ceremonies');
  if (totpOnly) {
    assert.equal(await page.getByRole('button', { name: localizedText('Recover with a passkey'), exact: true }).count(), 0);
    const input = page.getByLabel(localizedText('Authenticator code'), { exact: true });
    await input.waitFor();
    assert.equal(await input.getAttribute('type'), 'text');
    assert.equal(await input.getAttribute('inputmode'), 'numeric');
    await input.fill('004219');
    assert.equal(await input.inputValue(), '004219', 'Whole-code entry lost a leading zero');
    const resume = await hidePortal(page, context, evidence);
    await resume();
    await page.getByRole('button', { name: localizedText('Start account recovery'), exact: true }).waitFor();
    assert.equal(optionsCalls, 1, 'Background resume automatically retried recovery');
    assert.equal(await input.count(), 0, 'Backgrounding kept the TOTP form');
    await start();
    assert.equal(await input.inputValue(), '', 'Entered TOTP survived backgrounding');
    await input.fill('123');
    await page.getByRole('button', { name: localizedText('Recover account'), exact: true }).click();
    assert.equal(await input.getAttribute('aria-invalid'), 'true');
    assert.equal(completions, 0, 'Invalid TOTP length was submitted');
    const pattern = '**/api/v1/auth/deletion/reclaim/';
    const invalid = async (route) => route.continue({
      postData: JSON.stringify({ ...route.request().postDataJSON(), code: 'invalid-factor' }),
    });
    await page.route(pattern, invalid);
    const rejected = page.waitForResponse((response) =>
      new URL(response.url()).pathname === '/api/v1/auth/deletion/reclaim/' && response.status() === 401);
    const rejectedBody = harness.captureJSON('/api/v1/auth/deletion/reclaim/', 'POST', 401);
    await input.fill('000000');
    await page.getByRole('button', { name: localizedText('Recover account'), exact: true }).click();
    assert.equal((await rejected).status(), 401);
    assert.equal((await rejectedBody).error, 'invalid_token');
    await page.unroute(pattern, invalid);
    await page.getByRole('alert').filter({
      hasText: localizedText(/The recovery link or verification could not be accepted/),
    }).waitFor({ state: 'visible' });
    await start();
    await appearance(page, evidence, 'reclaim');
    let factor = harness.fixture('reclaim-totp-code', { user_id: fixture.user_id });
    await input.fill(factor.code);
    factor = undefined;
  } else {
    assert.equal(await page.getByLabel(localizedText('Authenticator code'), { exact: true }).count(), 0,
      'Recovery ignored the server-selected factor');
  }
  let lost = 0;
  let interceptionFailed = false;
  const interceptions = [];
  const cdp = authenticator?.cdp;
  const loseResponse = (event) => {
    interceptions.push((async () => {
      try {
        if (event.responseStatusCode === 204) {
          lost++;
          await cdp.send('Fetch.failRequest', { requestId: event.requestId, errorReason: 'Failed' });
        } else await cdp.send('Fetch.continueRequest', { requestId: event.requestId });
      } catch {
        interceptionFailed = true;
        await cdp.send('Fetch.failRequest', { requestId: event.requestId, errorReason: 'Failed' }).catch(() => {});
      }
    })());
  };
  if (loseSuccess) {
    cdp.on('Fetch.requestPaused', loseResponse);
    await cdp.send('Fetch.enable', {
      patterns: [{ urlPattern: `${harness.origin}/api/v1/auth/deletion/reclaim/`, requestStage: 'Response' }],
    });
  }
  const outcome = page.getByTestId('reclaim-outcome');
  try {
    const completed = loseSuccess ? null : operationResponse(page, '/api/v1/auth/deletion/reclaim/', 'POST');
    await page.getByRole('button', { name: localizedText(totpOnly ? 'Recover account' : 'Recover with a passkey'), exact: true }).click();
    if (completed) assert.equal((await completed).status(), 204);
    await outcome.waitFor({ state: 'visible' });
    await Promise.all(interceptions);
    assert.equal(interceptionFailed, false, 'Recovery response interception failed');
    assert.equal(lost, loseSuccess ? 1 : 0);
  } finally {
    if (loseSuccess) {
      await cdp.send('Fetch.disable').catch(() => {});
      cdp.off('Fetch.requestPaused', loseResponse);
      await Promise.all(interceptions);
    }
  }
  assert.equal(await outcome.getAttribute('data-outcome'), loseSuccess ? 'unconfirmed' : 'confirmed');
  await page.waitForFunction(() => document.activeElement === document.querySelector('[data-testid="reclaim-outcome"] h2'));
  assert(await outcome.getByRole('status').isVisible(), 'Recovery result was not announced');
  const login = outcome.getByRole('link', { name: localizedText('Sign in to your account'), exact: true });
  if (loseSuccess) assert.equal(await login.count(), 0, 'Unconfirmed recovery promised a successful sign-in');
  else assert.equal(await login.getAttribute('href'), '/login');
  assert.equal(page.url(), harness.origin + '/recover-account', 'Recovery signed in automatically');
  assertOnlyPreferenceCookies(await context.cookies(harness.origin));
  assert.equal(await page.getByLabel(localizedText('Authenticator code'), { exact: true }).count(), 0);
  await clean(page, observed, true);
  assert.equal(completions, totpOnly ? 2 : 1, 'Recovery silently replayed a factor');
  assert(observed.anonymous >= (loseSuccess ? 1 : 2), 'Anonymous transport was not observed');
  assert(await page.evaluate((secrets) => !secrets.some((secret) =>
    document.documentElement.outerHTML.includes(secret) || JSON.stringify(history.state).includes(secret)),
  [notice.token, notice.link]), 'Recovery token entered DOM or history state');
  return { context, page, observed, authenticator };
}

async function deletionLifecycle(browser, harness, evidence, contexts) {
  const fixture = harness.fixture('seed', { credentials: 2, totp: true });
  let current = await newContext(browser, harness);
  contexts.push(current.context);
  current.page = await current.context.newPage();
  current.authenticator = await addAuthenticator(current.page, fixture.credentials[0]);
  progress('deletion-primary-login');
  await signIn(current.page, harness.origin, '/login/webauthn', { harness, fixture, mfa: true });
  const tab = await current.context.newPage();
  await visit(tab, harness.origin, '/dashboard/privacy');
  await tab.getByTestId('portal-ready').waitFor({ state: 'visible' });
  const remote = await newContext(browser, harness);
  contexts.push(remote.context);
  const remotePage = await remote.context.newPage();
  await addAuthenticator(remotePage, fixture.credentials[1]);
  progress('deletion-remote-login');
  await signIn(remotePage, harness.origin, '/login/webauthn', { harness, fixture, mfa: true });
  const remoteCookies = await remote.context.cookies(harness.origin);
  harness.secrets.push(...remoteCookies.map((cookie) => cookie.value));
  await current.page.bringToFront();
  await current.page.getByTestId('portal-ready').waitFor({ state: 'visible' });
  progress('deletion-policy');
  await deletionPolicy(current.page, harness, fixture, current.authenticator, evidence);
  const original = harness.fixture('deletion-state', { user_id: fixture.user_id });
  const oldAuthority = [{ page: remotePage, context: remote.context, cookies: remoteCookies }];
  await harness.stopNotifier();
  harness.mail.rejectNext(fixture.email);
  for (const [index, mode] of ['confirmed', 'lost-response', 'post-send-abort'].entries()) {
    const { page, context, authenticator, observed } = current;
    if (index > 0) {
      await signIn(page, harness.origin, '/login/webauthn', { harness, fixture, mfa: true });
      await navigate(page, harness.origin, 'Privacy', '/dashboard/privacy');
    }
    const oldCookies = await context.cookies(harness.origin);
    harness.secrets.push(...oldCookies.map((cookie) => cookie.value));
    const siblingBroadcasts = index === 0 ? await tab.evaluate(() => globalThis.__portalBroadcasts.length) : 0;
    await deleteWithOutcome(page, harness, authenticator, mode);
    assert(!(await page.locator('body').innerText()).includes(fixture.email), 'Deletion left private account data visible');
    const pending = harness.fixture('deletion-state', { user_id: fixture.user_id });
    assert.equal(pending.status, 'pending_deletion');
    assert.equal(pending.requests, index + 1);
    assert.equal(pending.notifications, index + 1, 'Duplicate deletion enqueued duplicate notices');
    assert.equal(Date.parse(pending.expires_at) - Date.parse(pending.deleted_at), 720 * 3600 * 1000);
    assert(BigInt(pending.auth_version) > BigInt(original.auth_version));
    if (index === 0) {
      assert.equal(pending.accepted, 0, 'Stopped worker somehow accepted mail');
      assert.equal(pending.payloads, 1, 'Committed deletion lost its durable encrypted mail');
      harness.startNotifier();
      await tab.getByTestId('portal-ready').waitFor({ state: 'hidden' });
      assert.equal(await tab.evaluate(() => globalThis.__portalBroadcasts.length), siblingBroadcasts,
        'Sibling tab echoed a deletion invalidation');
    }
    const notice = await harness.mail.waitFor(fixture.email, index + 1);
    assert.equal(notice.locale, browserLocale(), 'Notification did not freeze its initiating tab language');
    assert.equal(Date.parse(notice.expires_at), Date.parse(pending.expires_at), 'Mail changed the persisted recovery deadline');
    const stable = await harness.waitForNoticeCleanup(fixture.user_id, index + 1);
    assert.equal(stable.attempts, index + 2, 'Worker did not persist each actual relay attempt');
    assert.equal(stable.deleted_at, pending.deleted_at, 'Delivery retry reset deletion time');
    assert.equal(stable.expires_at, pending.expires_at, 'Delivery retry reset recovery expiry');
    const attempts = harness.mail.messages.filter((message) => message.recipient === fixture.email && message.message_id === notice.message_id);
    assert.equal(attempts.length, index === 0 ? 2 : 1);
    assert(attempts.every((attempt) => attempt.token === notice.token && attempt.expires_at === notice.expires_at && attempt.locale === notice.locale));

    await context.addCookies(oldCookies);
    assert.equal((await api(page, '/api/v1/users/me')).status, 401, 'Old bound session survived deletion');
    await context.clearCookies();
    await remote.context.addCookies(remoteCookies);
    assert.equal((await api(remotePage, '/api/v1/users/me')).status, 401, 'Independent session survived deletion');
    assert.equal(await page.getByTestId('deletion-outcome').getAttribute('data-outcome'),
      mode === 'confirmed' ? 'confirmed' : 'unconfirmed', 'A later 401 invented a confirmed deletion');
    await clean(page, observed);
    const credential = await currentCredential(authenticator, fixture.credentials[0].credentialId);
    const totpOnly = index === 2;
    if (totpOnly) assert.equal(harness.fixture('reclaim-totp-only', { user_id: fixture.user_id }).totp_only, true);
    const recovered = await reclaimFromMail(browser, harness, fixture, notice, totpOnly ? null : credential,
      evidence, contexts, totpOnly, index === 1);
    const restored = harness.fixture('deletion-state', { user_id: fixture.user_id });
    assert.equal(restored.status, 'active');
    assert.equal(restored.deleted_at, null);
    assert(BigInt(restored.auth_version) > BigInt(pending.auth_version), 'Recovery revived old authority');
    oldAuthority.push({ page, context, cookies: oldCookies });
    for (const old of oldAuthority) {
      await old.context.addCookies(old.cookies);
      assert.equal((await api(old.page, '/api/v1/users/me')).status, 401,
        'Pre-deletion browser authority revived after recovery');
      await old.context.clearCookies();
    }
    current = recovered;
  }
  assert(harness.mail.evidence.authenticated >= 4 && harness.mail.evidence.temporary === 1 && harness.mail.evidence.accepted === 3,
    'Real authenticated SMTP retry/drain path was not exercised');
  // A used link follows the same opaque API failure, never a success inferred
  // from the account's active status. Loading it still performs no redemption.
  const last = harness.mail.messages.filter((message) => message.accepted).at(-1);
  await openReclaimLink(current.page, harness, last.link.slice(harness.origin.length));
  await current.page.waitForURL(harness.origin + '/recover-account');
  const invalid = current.page.waitForResponse((response) =>
    new URL(response.url()).pathname === '/api/v1/auth/deletion/reclaim/options' && response.status() === 401);
  const invalidBody = harness.captureJSON('/api/v1/auth/deletion/reclaim/options', 'POST', 401);
  await current.page.getByRole('button', { name: localizedText('Start account recovery'), exact: true }).click();
  assert.equal((await invalid).status(), 401);
  assert.equal((await invalidBody).error, 'invalid_token');
  await current.page.getByRole('alert').filter({
    hasText: localizedText(/The recovery link or verification could not be accepted/),
  }).waitFor({ state: 'visible' });
  assert.equal(await current.page.getByTestId('reclaim-outcome').count(), 0);
  await current.page.clock.install({ time: new Date() });
  await openReclaimLink(current.page, harness, last.link.slice(harness.origin.length));
  await current.page.waitForURL(harness.origin + '/recover-account');
  await current.page.clock.fastForward(300_001);
  await current.page.getByRole('alert').filter({ hasText: localizedText(/no longer holds a usable recovery link/) }).waitFor();
  assert(await current.page.getByRole('button', { name: localizedText('Start account recovery'), exact: true }).isDisabled(),
    'Recovery token survived its five-minute memory bound');
  await clean(current.page, current.observed, true);
  evidence.checks.push(
    'real UV deletion 204, worker-stopped durable enqueue and restart, verified/authenticated SMTP temporary retry with identical token/message identity/deadline; cookie clear, exactly-once neutral peer invalidation, old and independent sessions revoked before and after recovery',
    'real committed deletion with lost success and post-send background abort stays unconfirmed, clears private state, preserves browser key, never logs out or automatically replays; later 401 is not proof of success',
    'captured-mail keyless anonymous UV and TOTP recovery across replicas, fragment scrub and reload/five-minute cleanup, malformed/duplicate/used links, no auto-redemption, no cookies/DPoP/session issuance, lost real recovery success stays unconfirmed without factor replay, TOTP leading-zero entry and app-switch clearing with explicit fresh options, real invalid-factor rejection, focused outcome announcements and mobile light/dark nonce-CSP checks'
  );
}

export async function validatePortal(harness) {
  const browser = await chromium.launch({
    channel: 'chromium',
    // Trust only this ephemeral localhost certificate, not all TLS failures.
    args: [`--ignore-certificate-errors-spki-list=${harness.tlsSPKI}`],
  });
  const contexts = [];
  const closeBrowser = portalCleanup([() => browser.close()]);
  const evidence = {
    locale: browserLocale(),
    checks: [],
    viewports: [],
    noJavaScript: 0,
    nativeBfcacheRestoreObserved: false,
    nativeHiddenTabObserved: false,
  };
  try {
    progress('concurrent-tabs');
    const initial = await concurrentTabs(browser, harness, evidence, contexts);
    progress('profile-sessions');
    await profileAndSessions(browser, harness, evidence, contexts, initial);
    progress('passkeys-totp');
    await passkeyManagement(browser, harness, evidence, contexts);
    progress('recovery-lifecycle');
    await boundedStage('recovery-lifecycle', () => recoveryLifecycle(browser, harness, evidence, contexts), 120_000);
    progress('uncertain-recovery');
    await uncertainRecovery(browser, harness, evidence, contexts);
    // The remaining scenarios have their own Chromium and harness. Retire the
    // original renderer processes before starting another browser.
    await closeBrowser();
    progress('first-passkey-enrollment');
    const firstHarness = await startPortalHarness({ login: true, firstPasskey: true });
    const firstContexts = [];
    let firstBrowser;
    try {
      firstBrowser = await chromium.launch({ channel: 'chromium',
        args: [`--ignore-certificate-errors-spki-list=${firstHarness.tlsSPKI}`] });
      await boundedStage('first-passkey-enrollment', async () => {
        for (const actualUV of [true, false])
          await firstPasskeyEnrollment(firstBrowser, firstHarness, evidence, firstContexts, actualUV);
      }, 120_000);
      harness.secrets.push(...firstHarness.secrets);
    } catch (error) {
      firstHarness.diagnostics();
      throw error;
    } finally {
      await portalCleanup([firstHarness.close, () => firstBrowser?.close(),
        ...firstContexts.map((context) => () => context.close())])();
    }
    progress('deletion-reclaim');
    // The legacy scenarios legitimately consume the production per-subnet login
    // budget. Isolate this account lifecycle instead of disabling rate limits.
    const privacyHarness = await startPortalHarness();
    const privacyContexts = [];
    let privacyBrowser;
    try {
      privacyBrowser = await chromium.launch({
        channel: 'chromium',
        args: [`--ignore-certificate-errors-spki-list=${privacyHarness.tlsSPKI}`],
      });
      await deletionLifecycle(privacyBrowser, privacyHarness, evidence, privacyContexts);
      for (const [key, counts] of privacyHarness.routeEvidence) {
        const prior = harness.routeEvidence.get(key) || [0, 0];
        harness.routeEvidence.set(key, [prior[0] + counts[0], prior[1] + counts[1]]);
      }
      for (const key of Object.keys(harness.originEvidence)) {
        harness.originEvidence[key] += privacyHarness.originEvidence[key];
      }
    } catch (error) {
      privacyHarness.diagnostics();
      throw error;
    } finally {
      await portalCleanup([
        privacyHarness.close,
        () => privacyBrowser?.close(),
        ...privacyContexts.map((context) => () => context.close()),
      ])();
    }
    progress('final-evidence');
    for (const [start, finish] of [
      ['/api/v1/auth/webauthn/login/generate-options', '/api/v1/auth/webauthn/login/verify'],
      ['/api/v1/auth/webauthn/register/generate-options', '/api/v1/auth/webauthn/register/verify'],
      ['/api/v1/auth/stepup/challenge', '/api/v1/auth/stepup/verify'],
      ['/api/v1/auth/deletion/reclaim/options', '/api/v1/auth/deletion/reclaim/'],
    ]) {
      assert(
        (harness.routeEvidence.get(`POST ${start}`)?.[0] || 0) > 0,
        'Ceremony did not start on replica A'
      );
      assert(
        (harness.routeEvidence.get(`POST ${finish}`)?.[1] || 0) > 0,
        'Ceremony did not finish on replica B'
      );
    }
    evidence.checks.push(
      'login, registration, UV step-up, and anonymous reclaim started on API A and finished on API B using real Redis'
    );
    assert(harness.originEvidence.unsafe > 0, 'No unsafe browser requests reached the HTTPS ingress');
    assert.equal(harness.originEvidence.mismatched, 0, 'A browser mutation suppressed or changed its Origin');
    assert.equal(harness.originEvidence.referrers, 0, 'A browser mutation disclosed a Referer');
    assert(harness.originEvidence.anonymous > 0, 'No anonymous recovery reached the ingress');
    evidence.checks.push('HTTPS ingress observed exact Origin and no Referer on unsafe DPoP and anonymous reclaim requests');
    evidence.manualGates = [
      'Assistive-technology review and platform authenticator UX',
      'Real deployed HTTPS ingress, log redaction, and downstream v1/v2 consumer rollout',
      'Independent mailbox access, SMTP sender/provider policy, bounce handling, governance-approved retention copy, and physical authenticator/assistive-technology review before deletion enablement',
      ...(!evidence.nativeBfcacheRestoreObserved
        ? ['Native bfcache restore not observed; history/pagehide cleanup was tested']
        : []),
      ...(!evidence.nativeHiddenTabObserved
        ? [
            'Native hidden-tab transition not observed; resume events were injected against the real API',
          ]
        : []),
    ];
    return evidence;
  } finally {
    await portalCleanup([
      closeBrowser,
      ...contexts.map((context) => () => context.close()),
    ])();
  }
}

export { addAuthenticator, api, clean, freshTOTP, hidePortal, keyStorage, newContext, noJavaScript, operationResponse, portalDocumentState, signIn, visit };

export async function runPortalBrowser({
  directory = process.env.PORTAL_BROWSER_ARTIFACT_DIR,
  start = startPortalHarness, validate = validatePortal, guard = guardBrowserFailures,
} = {}) {
  checkpoint = 'startup';
  const evidenceFile = directory ? resolve(directory, 'portal-evidence.json') : null;
  if (evidenceFile) {
    await mkdir(resolve(directory), { recursive: true });
    await rm(evidenceFile, { force: true });
  }
  let harness, releaseFailureGuard;
  let interrupted = false;
  const close = portalCleanup([async () => {
    if (harness) assert.equal((await harness.close())?.completed, true,
      'Disposable portal harness teardown was not affirmatively completed');
  }]);
  try {
    harness = await start();
    releaseFailureGuard = guard(async () => { interrupted = true; await close(); });
    const evidence = await validate(harness);
    await close();
    assert(!interrupted && !process.exitCode, 'Portal browser run was interrupted');
    const report = { ...evidence, status: 'passed', exitStatus: 0, teardown: 'completed' };
    const text = JSON.stringify(report, null, 2) + '\n';
    assert(!harness.secrets.some((value) => value &&
      (text.includes(value) || text.includes(JSON.stringify(value).slice(1, -1)))),
    'Private fixture data entered saved portal evidence');
    if (evidenceFile) await writeFile(evidenceFile, text, { flag: 'wx', mode: 0o600 });
    assert(!interrupted && !process.exitCode, 'Portal browser run was interrupted');
    return report;
  } catch (error) {
    if (evidenceFile) await rm(evidenceFile, { force: true });
    harness?.diagnostics();
    throw error;
  } finally {
    try { await close(); } finally { releaseFailureGuard?.(); }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    for (const locale of browserLocales) {
      setBrowserLocale(locale);
      const root = process.env.PORTAL_BROWSER_ARTIFACT_DIR;
      const evidence = await runPortalBrowser({ directory: root ? resolve(root, locale) : undefined });
      console.log(JSON.stringify(evidence, null, 2));
    }
    console.log('Focused real-API production portal browser checks and teardown passed');
  } catch (error) {
    console.error(browserFailure(error, checkpoint));
    process.exitCode = 1;
  }
}
