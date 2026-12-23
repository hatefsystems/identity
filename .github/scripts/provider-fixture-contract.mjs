import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign, X509Certificate } from 'node:crypto';

const fixed = (condition, message) => assert(condition, message);

// Minimal RFC 5280 DER for run-owned TLS fixtures, not application key custody.
// Node crypto signs the certificates; X509Certificate verifies every binding.
function der(tag, ...parts) {
  const body = Buffer.concat(parts);
  const bytes =
    body.length < 128
      ? [body.length]
      : (() => {
          const value = [];
          let n = body.length;
          while (n) {
            value.unshift(n & 255);
            n >>>= 8;
          }
          return [128 | value.length, ...value];
        })();
  return Buffer.concat([Buffer.from([tag, ...bytes]), body]);
}
const seq = (...parts) => der(0x30, ...parts);
const oid = (value) => der(0x06, Buffer.from(value, 'hex'));
const algorithm = seq(oid('2a864886f70d01010b'), der(0x05));
const name = (value) => seq(der(0x31, seq(oid('550403'), der(0x0c, Buffer.from(value)))));
const pem = (type, bytes) =>
  `-----BEGIN ${type}-----\n${bytes
    .toString('base64')
    .match(/.{1,64}/g)
    .join('\n')}\n-----END ${type}-----\n`;
const extension = (id, value, critical = false) =>
  seq(oid(id), ...(critical ? [der(0x01, Buffer.from([255]))] : []), der(0x04, value));
export function createFixtureTLS(runID) {
  fixed(/^[a-f0-9]{32}$/.test(runID), 'Invalid TLS fixture ownership');
  const ca = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const leaf = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const issuer = name(`registration-${runID}`);
  const time = (date) =>
    der(
      0x17,
      Buffer.from(
        date
          .toISOString()
          .replace(/[-:TZ]/g, '')
          .slice(2, 14) + 'Z'
      )
    );
  const validity = seq(time(new Date(Date.now() - 300000)), time(new Date(Date.now() + 86400000)));
  const certificate = (publicKey, subject, extensions) => {
    let serial = randomBytes(16);
    while (serial.length > 1 && serial[0] === 0) serial = serial.subarray(1);
    if (serial[0] & 128) serial = Buffer.concat([Buffer.from([0]), serial]);
    const tbs = seq(
      der(0xa0, der(0x02, Buffer.from([2]))),
      der(0x02, serial),
      algorithm,
      issuer,
      validity,
      subject,
      publicKey.export({ format: 'der', type: 'spki' }),
      der(0xa3, seq(...extensions))
    );
    return pem(
      'CERTIFICATE',
      seq(tbs, algorithm, der(0x03, Buffer.from([0]), sign('sha256', tbs, ca.privateKey)))
    );
  };
  const caPEM = certificate(ca.publicKey, issuer, [
    extension('551d13', seq(der(0x01, Buffer.from([255]))), true),
    extension('551d0f', der(0x03, Buffer.from([1, 6])), true),
  ]);
  const cert = certificate(leaf.publicKey, name('localhost'), [
    extension('551d13', seq(), true),
    extension('551d0f', der(0x03, Buffer.from([7, 128])), true),
    extension('551d25', seq(oid('2b06010505070301'))),
    extension(
      '551d11',
      seq(
        ...['localhost', 'api.sms.ir', 'smtp.registration.test'].map((host) =>
          der(0x82, Buffer.from(host))
        ),
        der(0x87, Buffer.from([127, 0, 0, 1]))
      )
    ),
  ]);
  const authority = new X509Certificate(caPEM),
    certificateInfo = new X509Certificate(cert);
  fixed(
    authority.ca &&
      certificateInfo.verify(authority.publicKey) &&
      certificateInfo.checkHost('api.sms.ir') &&
      certificateInfo.checkHost('smtp.registration.test'),
    'Run-owned TLS certificate verification failed'
  );
  return {
    ca: caPEM,
    cert,
    key: leaf.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
    spki: createHash('sha256')
      .update(certificateInfo.publicKey.export({ format: 'der', type: 'spki' }))
      .digest('base64'),
  };
}

export function validateSMSIRRequest(method, path, headers, body, expected) {
  fixed(method === 'POST' && path === '/v1/send/verify', 'Unexpected SMS.ir operation');
  fixed(
    headers.host === 'api.sms.ir' &&
      headers['x-api-key'] === expected.apiKey &&
      headers['content-type'] === 'application/json' &&
      headers.accept === 'application/json',
    'SMS.ir request headers do not match the production contract'
  );
  fixed(
    body && Object.keys(body).sort().join(',') === 'mobile,parameters,templateId',
    'Unexpected SMS.ir JSON fields'
  );
  fixed(
    typeof body.mobile === 'string' &&
      /^9\d{9}$/.test(body.mobile) &&
      Number.isSafeInteger(body.templateId) &&
      body.templateId === expected.templateId,
    'Invalid SMS.ir destination or template'
  );
  fixed(
    Array.isArray(body.parameters) &&
      body.parameters.length === 1 &&
      Object.keys(body.parameters[0]).sort().join(',') === 'name,value' &&
      body.parameters[0].name === expected.parameter &&
      /^\d{6}$/.test(body.parameters[0].value),
    'SMS.ir code was not an exact six-digit string'
  );
  return { mobile: body.mobile, code: body.parameters[0].value };
}
