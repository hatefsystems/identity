import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { request } from 'node:http';
import { connect } from 'node:tls';
import test from 'node:test';
import { createFixtureTLS } from './provider-fixture-contract.mjs';
import { startSMSIRSink } from './portal-sms-sink.mjs';

async function tunnel(proxyURL, authority) {
  const req = request(proxyURL, { method: 'CONNECT', path: authority, headers: { host: authority } });
  const result = once(req, 'connect');
  req.end();
  return result;
}

test('SMS.ir receipt requires the exact TLS hostname and request, and is consumed once', async () => {
  const tls = createFixtureTLS(randomBytes(16).toString('hex'));
  const apiKey = randomBytes(32).toString('hex');
  const sink = await startSMSIRSink({ tls, apiKey, templateId: 23, parameter: 'OTP', onSecrets: () => {} });
  try {
    const [response, socket] = await tunnel(sink.proxyURL, 'api.sms.ir:443');
    assert.equal(response.statusCode, 200);
    const client = connect({ socket, servername: 'api.sms.ir', ca: tls.ca });
    await once(client, 'secureConnect');
    assert(client.authorized);
    const body = JSON.stringify({ mobile: '9120000000', templateId: 23, parameters: [{ name: 'OTP', value: '001234' }] });
    const data = [];
    client.on('data', (chunk) => data.push(chunk));
    const finished = once(client, 'end');
    client.write(['POST /v1/send/verify HTTP/1.1', 'Host: api.sms.ir', `x-api-key: ${apiKey}`,
      'Content-Type: application/json', 'Accept: application/json', `Content-Length: ${Buffer.byteLength(body)}`,
      'Connection: close', '', body].join('\r\n'));
    await finished;
    assert.match(Buffer.concat(data).toString(), /^HTTP\/1.1 200 OK/);
    assert.equal(sink.take('+989120000000'), '001234');
    assert.throws(() => sink.take('+989120000000'));
    sink.assertComplete(1);
  } finally { await sink.close(); }
});

test('SMS.ir proxy cannot forward a foreign authority', async () => {
  const tls = createFixtureTLS(randomBytes(16).toString('hex'));
  const sink = await startSMSIRSink({ tls, apiKey: 'fixture', templateId: 23, parameter: 'OTP', onSecrets: () => {} });
  try {
    const [response, socket] = await tunnel(sink.proxyURL, 'foreign.example.test:443');
    assert.equal(response.statusCode, 403);
    socket.destroy();
    assert.throws(() => sink.assertComplete(0));
  } finally { await sink.close(); }
});
