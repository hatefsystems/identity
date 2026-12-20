import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { setBrowserLocale } from './browser-localization.mjs';
import {
  addAuthenticator,
  api,
  clean,
  freshTOTP,
  newContext,
  operationResponse,
  signIn,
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

async function earn(harness, { account, page, sessionID }, replayLogin = false) {
  const request = { method: 'POST', sessionID };
  const offered = await api(page, challenge, { ...request, body: {} });
  assert.equal(offered.status, 200);
  assert.deepEqual(offered.body.methods, ['totp']);
  assert(!Object.hasOwn(offered.body, 'webauthn'));
  const code = replayLogin ? account.__lastEarnedTOTP : (await freshTOTP(harness, account)).code;
  assert(/^\d{6}$/.test(code));
  if (replayLogin) {
    denied(
      await api(page, verify, { ...request, body: { method: 'webauthn', code } }),
      400,
      'unsupported_method'
    );
  }
  const result = await api(page, verify, { ...request, body: { method: 'totp', code } });
  if (replayLogin) return denied(result, 401, 'invalid_credentials');
  assert.equal(result.status, 200, 'Fresh SQL TOTP step did not earn authority');
  const { token, token_type: type, expires_in: lifetime } = result.body;
  assert(type === 'StepUp' && Number.isInteger(lifetime) && lifetime > 0 && lifetime <= 300);
  assert(typeof token === 'string' && token.length > 0);
  harness.secrets.push(token);
  return token;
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

async function mutate(harness, actor, operation, { path = password, method, body, state }) {
  const { page, sessionID, context, cookie, observed } = actor;
  console.log(JSON.stringify({ sqlSessionStage: 'sql-action', operation }));
  const request = { method, body, sessionID };
  denied(await api(page, path, request), 403, 'insufficient_user_authentication');
  checkAccount(harness, actor);
  const stepUpToken = await earn(harness, actor);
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
      totpOnlyStepUp: true,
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
