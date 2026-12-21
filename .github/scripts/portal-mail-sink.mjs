import assert from 'node:assert/strict';
import { timingSafeEqual } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:tls';
import { setTimeout as delay } from 'node:timers/promises';

const limit = 32 * 1024;
const canonicalToken = (token) => /^[A-Za-z0-9_-]{43}$/.test(token) &&
  Buffer.from(token, 'base64url').toString('base64url') === token;

export function decodeQuotedPrintableUTF8(value) {
  assert(Buffer.byteLength(value) <= limit, 'Unbounded quoted-printable body');
  const unfolded = value.replace(/=\r\n/g, '');
  const bytes = [];
  for (let index = 0; index < unfolded.length; index++) {
    const code = unfolded.charCodeAt(index);
    if (code === 61) {
      const hex = unfolded.slice(index + 1, index + 3);
      assert(/^[0-9A-F]{2}$/i.test(hex), 'Invalid quoted-printable escape');
      bytes.push(parseInt(hex, 16));
      index += 2;
    } else {
      assert(code <= 127, 'Unencoded non-ASCII quoted-printable byte');
      bytes.push(code);
    }
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(bytes));
}

export function deletionMail(message, { origin, recipient, from }) {
  assert(Buffer.byteLength(message) <= limit, 'Unbounded fixture mail');
  const split = message.indexOf('\r\n\r\n');
  assert(split > 0, 'Missing fixture mail headers');
  const headers = message.slice(0, split);
  assert(headers.includes(`From: <${from}>\r\n`), 'Unexpected fixture sender');
  assert(headers.includes(`To: <${recipient}>\r\n`), 'Unexpected fixture recipient');
  assert(!/^(?:Cc|Bcc):/im.test(headers), 'Fixture mail disclosed another recipient');
  const messageID = headers.match(/^Message-ID: (<deletion\.[a-f0-9-]{36}@[^<>\s]+>)$/m)?.[1];
  assert(messageID, 'Missing stable deletion message identity');
  const boundary = headers.match(/boundary="([a-zA-Z0-9-]+)"/)?.[1];
  assert(boundary, 'Expected multipart alternative mail');
  const parts = message.slice(split + 4).split(`--${boundary}`)
    .filter((part) => part.startsWith('\r\nContent-'));
  assert.equal(parts.length, 2, 'Expected text and HTML alternatives');
  const bodies = parts.map((part) => {
    assert(part.includes('Content-Transfer-Encoding: quoted-printable\r\n'), 'Unexpected mail encoding');
    return decodeQuotedPrintableUTF8(part.slice(part.indexOf('\r\n\r\n') + 4));
  });
  assert(parts.some((part) => /Content-Type: text\/plain;/.test(part)) &&
    parts.some((part) => /Content-Type: text\/html;/.test(part)), 'Missing alternative media types');
  const locale = bodies[1].match(/<html lang="(en|fa-IR)" dir="(ltr|rtl)">/)?.[1];
  assert(locale, 'Mail omitted its explicit supported language');
  assert(bodies[1].includes(`dir="${locale === 'fa-IR' ? 'rtl' : 'ltr'}"`), 'Mail direction disagrees with its language');
  const subject = headers.replace(/\r\n[ \t]+/g, ' ').match(/^Subject: ([^\r\n]+)$/m)?.[1];
  assert(subject, 'Mail omitted its subject');
  const decodedSubject = subject.replace(/\?=[ \t]+(?==\?UTF-8\?q\?)/gi, '?=').replace(/=\?UTF-8\?q\?([^?]+)\?=/gi, (_, encoded) => decodeQuotedPrintableUTF8(encoded.replaceAll('_', ' ')));
  assert.equal(decodedSubject, locale === 'fa-IR' ? 'درخواست حذف حساب' : 'Account deletion requested', 'Mail subject disagrees with its language');
  const links = bodies.flatMap((body) => body.match(/https:\/\/[^\s<>"']+/g) || []);
  assert.equal(links.length, 2, 'Mail must contain only its recovery link in each alternative');
  assert(links[0] === links[1], 'Mail alternatives disagree about recovery');
  const link = new URL(links[0]);
  const token = link.hash.slice(7);
  assert(link.origin === origin && link.pathname === '/recover-account' && !link.search &&
    link.hash.startsWith('#token=') && canonicalToken(token), 'Invalid canonical recovery link');
  assert(!/<(?:img|script|iframe)\b/i.test(bodies.join('')), 'Mail included a remote asset');
  // Match the unchanged technical value, independently of surrounding prose.
  // Exactly one authoritative UTC deadline is required in the plain alternative.
  const deadlines = [...bodies[0].matchAll(/\b(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z) \(UTC\)/g)];
  const expires = deadlines[0]?.[1];
  assert(deadlines.length === 1 && Number.isFinite(Date.parse(expires)), 'Mail omitted or duplicated its original deadline');
  return { recipient, locale, message_id: messageID, token, link: link.href, expires_at: expires };
}

export function loginMail(message, { recipient, from }) {
  assert(Buffer.byteLength(message) <= limit, 'Unbounded fixture login mail');
  const split = message.indexOf('\r\n\r\n');
  assert(split > 0, 'Invalid fixture login message');
  const headers = message.slice(0, split), body = message.slice(split + 4);
  assert(headers === `From: <${from}>\r\nTo: <${recipient}>\r\nSubject: Your account sign-in code\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit`,
    'Unexpected fixture login headers');
  const matched = body.match(/^Enter this code only in the browser where you started signing in:\r\n([0-9]{6})\r\n\r\nThis sign-in code expires at (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z)\. It cannot verify a signup or change your contacts\. If you did not request it, ignore this message\.\r\n$/);
  assert(matched && Number.isFinite(Date.parse(matched[2])), 'Invalid bounded login code or deadline');
  return { kind: 'login', recipient, code: matched[1], expires_at: matched[2] };
}

export function firstPasskeyMail(message, { recipient, from }) {
  assert(Buffer.byteLength(message) <= limit, 'Unbounded fixture first-passkey mail');
  const split = message.indexOf('\r\n\r\n');
  assert(split > 0, 'Invalid fixture first-passkey message');
  const headers = message.slice(0, split), body = message.slice(split + 4);
  assert(headers === `From: <${from}>\r\nTo: <${recipient}>\r\nSubject: Your first-passkey enrollment code\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit`,
    'Unexpected fixture first-passkey headers');
  const matched = body.match(/^Enter this code only in the browser where you requested your first passkey:\r\n([0-9]{6})\r\n\r\nThis code authorizes one first-passkey enrollment start and expires at (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z)\. It cannot sign you in, change your password, delete your account, verify a signup or change your contacts\. If you did not request a first passkey, do not share or enter this code\.\r\n$/);
  assert(matched && Number.isFinite(Date.parse(matched[2])), 'Invalid bounded first-passkey code or deadline');
  return { kind: 'first-passkey', recipient, code: matched[1], expires_at: matched[2] };
}

// SQL action acceptance admits only these purpose-specific templates, with the
// same owned-address, strict header, deadline and no-transcript rules.
const actionMailTemplates = new Map([
  [
    'Your password-change code',
    [
      'password-change',
      'a password change',
      'This code authorizes one password change and expires at ',
      '. It cannot sign you in, add or remove a password, delete your account, verify a signup or change your contacts. If you did not request a password change, do not share or enter this code.',
    ],
  ],
  [
    'Your authenticator enrollment code',
    [
      'mfa-enrollment',
      'an authenticator',
      'This code authorizes one authenticator enrollment start and expires at ',
      '. It cannot disable an authenticator, sign you in, change your password, add a passkey, delete your account, verify a signup or change your contacts. If you did not request an authenticator, do not share or enter this code.',
    ],
  ],
  [
    'Your contact-change authorization code',
    [
      'contact-change',
      'a contact change',
      'This code authorizes one contact-change start and expires at ',
      '. It cannot remove a contact, prove ownership of a new address, sign you in or verify a signup. If you did not request this change, do not share or enter this code.',
    ],
  ],
  [
    'Your contact-removal authorization code',
    [
      'contact-removal',
      'contact removal',
      'This code authorizes one contact removal and expires at ',
      '. It cannot replace a contact, prove ownership of a new address, sign you in or verify a signup. If you did not request this removal, do not share or enter this code.',
    ],
  ],
  [
    'Verify your new contact email',
    [
      'contact-ownership',
      'this new contact email',
      'This code proves ownership of this exact new email address and expires at ',
      '. It is not authorization to modify an account, remove a contact, sign in or verify a signup. If you did not request this address, do not share or enter this code.',
    ],
  ],
]);

export function maintenanceMail(message, { recipient, from }) {
  assert(Buffer.byteLength(message) <= limit, 'Unbounded fixture maintenance mail');
  const [headers] = message.split('\r\n\r\n', 2);
  const subject = /^Subject: ([^\r\n]+)\r?$/m.exec(headers)?.[1];
  const template = actionMailTemplates.get(subject);
  assert(template, 'Unexpected fixture maintenance purpose');
  assert.equal(
    headers,
    `From: <${from}>\r\nTo: <${recipient}>\r\nSubject: ${subject}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit`
  );
  const [kind, requested, prefix, suffix] = template;
  const match =
    /^Enter this code only in the browser where you requested [^\r\n]+:\r\n([0-9]{6})\r\n\r\n/.exec(
      message.slice(headers.length + 4)
    );
  assert(match, 'Missing exact fixture maintenance code');
  const deadline = /expires at (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z)/.exec(
    message.slice(headers.length + 4)
  )?.[1];
  assert(deadline && Number.isFinite(Date.parse(deadline)), 'Missing fixture maintenance deadline');
  assert.equal(
    message.slice(headers.length + 4),
    `Enter this code only in the browser where you requested ${requested}:\r\n${match[1]}\r\n\r\n${prefix}${deadline}${suffix}\r\n`
  );
  return { kind, recipient, code: match[1], expires_at: deadline };
}

// Implicit TLS only: no plaintext listener, external relay, transcript, or spool.
// Fault injection is recipient-scoped, and cannot deliver outside this run.
export async function startMailSink({ key, cert, username, password, from, runID, origin, acceptLogin = false, acceptFirstPasskey = false, acceptMaintenance = false, onSecrets = () => {} }) {
  assert(/^[a-f0-9]{32}$/.test(runID), 'Mail sink requires a fixture run');
  const publicOrigin = new URL(origin);
  assert(publicOrigin.hostname === 'localhost' && publicOrigin.protocol === 'https:' &&
    publicOrigin.port && publicOrigin.origin === origin,
    'Mail sink requires a local HTTPS portal');
  assert(username && password && from.endsWith(`@${runID}.example.test`), 'Mail sink requires owned credentials');
  assert(typeof acceptLogin === 'boolean' && typeof acceptFirstPasskey === 'boolean' && typeof acceptMaintenance === 'boolean', 'Mail purposes must be explicit');
  const acceptCode = acceptLogin || acceptFirstPasskey || acceptMaintenance;
  const connections = new Set();
  const messages = [];
  const faults = new Map();
  const evidence = { tls: 0, authenticated: 0, authRejected: 0, recipientRejected: 0, temporary: 0, accepted: 0 };
  const owned = (recipient) => /^[a-zA-Z0-9.+_-]+@[a-f0-9]{32}\.example\.test$/.test(recipient) &&
    recipient.endsWith(`@${runID}.example.test`);
  const expected = Buffer.from(`\0${username}\0${password}`);
  const server = createServer({ key, cert, minVersion: 'TLSv1.2', handshakeTimeout: 5000 }, (socket) => {
    evidence.tls++;
    let buffer = '';
    let authenticated = false;
    let sender = false;
    let recipient = '';
    let data = null;
    let bytes = 0;
    const reply = (line) => socket.write(`${line}\r\n`);
    socket.setEncoding('utf8');
    socket.setTimeout(5000, () => socket.destroy());
    reply('220 localhost fixture relay');
    socket.on('data', (chunk) => {
      buffer += chunk;
      if (Buffer.byteLength(buffer) > limit || (data !== null && bytes + Buffer.byteLength(buffer) > limit)) {
        socket.destroy();
        return;
      }
      while (buffer.includes('\r\n')) {
        const index = buffer.indexOf('\r\n');
        const line = buffer.slice(0, index);
        buffer = buffer.slice(index + 2);
        if (data !== null) {
          if (line !== '.') {
            const unstuffed = line.startsWith('..') ? line.slice(1) : line;
            bytes += Buffer.byteLength(unstuffed) + 2;
            data.push(unstuffed);
            if (bytes > limit) socket.destroy();
            continue;
          }
          try {
            assert(messages.length < 64, 'Fixture mail capture limit');
            const message = data.join('\r\n') + '\r\n';
            const notice = acceptFirstPasskey && /^Subject: Your first-passkey enrollment code\r?$/m.test(message)
              ? firstPasskeyMail(message, { recipient, from })
              : acceptLogin && /^Subject: Your account sign-in code\r?$/m.test(message)
                ? loginMail(message, { recipient, from })
                : acceptMaintenance && actionMailTemplates.has(/^Subject: ([^\r\n]+)\r?$/m.exec(message)?.[1])
                  ? maintenanceMail(message, { recipient, from }) : deletionMail(message, { origin, recipient, from });
            onSecrets([notice.recipient, notice.code, notice.token, notice.link].filter(Boolean));
            const remaining = faults.get(recipient) || 0;
            const accepted = remaining === 0;
            messages.push({ ...notice, accepted });
            if (accepted) {
              evidence.accepted++;
              reply('250 accepted');
            } else {
              faults.set(recipient, remaining - 1);
              evidence.temporary++;
              reply('451 fixture temporary failure');
            }
          } catch {
            // Mail parsing errors are deliberately not retained or printed.
            reply('554 invalid fixture message');
          }
          data = null;
          bytes = 0;
          sender = false;
          recipient = '';
        } else if (/^EHLO [^\r\n]+$/.test(line)) {
          reply(`250-localhost\r\n${acceptCode ? '250-SMTPUTF8\r\n' : ''}250 AUTH PLAIN`);
        } else if (line.startsWith('AUTH PLAIN ')) {
          const presented = Buffer.from(line.slice(11), 'base64');
          authenticated = presented.length === expected.length && timingSafeEqual(presented, expected);
          presented.fill(0);
          if (authenticated) evidence.authenticated++;
          else evidence.authRejected++;
          reply(authenticated ? '235 authenticated' : '535 authentication failed');
        } else if (line === 'QUIT') {
          socket.end('221 closing\r\n');
        } else if (!authenticated) {
          reply('530 authentication required');
        } else if (line === `MAIL FROM:<${from}>` || acceptCode && line === `MAIL FROM:<${from}> SMTPUTF8`) {
          sender = true;
          recipient = '';
          reply('250 sender accepted');
        } else if (line.startsWith('RCPT TO:')) {
          const address = line.match(/^RCPT TO:<([^<>]+)>$/)?.[1];
          if (!sender || recipient || !address || !owned(address)) {
            evidence.recipientRejected++;
            reply('550 run-owned single recipient required');
          } else {
            recipient = address;
            reply('250 recipient accepted');
          }
        } else if (line === 'DATA' && sender && recipient) {
          data = [];
          bytes = 0;
          reply('354 send data');
        } else {
          reply('503 unsupported fixture command');
        }
      }
    });
    socket.on('error', () => {});
  });
  server.on('connection', (socket) => {
    connections.add(socket);
    socket.on('close', () => connections.delete(socket));
    socket.on('error', () => {});
  });
  server.on('tlsClientError', () => {});
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {
    port: server.address().port,
    messages,
    evidence,
    rejectNext(recipient) {
      assert(owned(recipient), 'Cannot inject a fault for a foreign recipient');
      faults.set(recipient, (faults.get(recipient) || 0) + 1);
    },
    async waitFor(recipient, count = 1, kind = 'deletion') {
      assert(owned(recipient) && count >= 1 && count <= 16 && ['deletion', 'login', 'first-passkey', ...Array.from(actionMailTemplates.values(), (value) => value[0])].includes(kind), 'Invalid fixture mail wait');
      const end = Date.now() + 15_000;
      while (Date.now() < end) {
        const accepted = messages.filter((message) => message.recipient === recipient && message.accepted &&
          (kind === 'deletion' ? message.kind === undefined : message.kind === kind));
        if (accepted.length >= count) return accepted[count - 1];
        await delay(50);
      }
      throw new Error('Timed out waiting for authenticated fixture mail');
    },
    async close() {
      expected.fill(0);
      messages.length = 0;
      faults.clear();
      await new Promise((resolve) => {
        server.close(resolve);
        for (const socket of connections) socket.destroy();
      });
    },
  };
}
