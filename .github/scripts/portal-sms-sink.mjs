import assert from 'node:assert/strict';
import { createServer as httpServer } from 'node:http';
import { createServer as httpsServer } from 'node:https';
import { connect } from 'node:net';
import { once } from 'node:events';
import { validateSMSIRRequest } from './provider-fixture-contract.mjs';

// The actual fixed SMS.ir URL, TLS hostname and request contract remain in use.
// This process-local CONNECT proxy can reach only its own loopback TLS sink.
export async function startSMSIRSink({ tls, apiKey, templateId, parameter, onSecrets }) {
  const sockets = new Set();
  const messages = new Map();
  let accepted = 0, violations = 0;
  const track = (socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    socket.on('error', () => socket.destroy());
  };
  const reject = (response) => { violations++; response.writeHead(400).end(); };
  const provider = httpsServer({ key: tls.key, cert: tls.cert, minVersion: 'TLSv1.2' }, async (request, response) => {
    try {
      let length = 0;
      const body = [];
      for await (const chunk of request) {
        length += chunk.length;
        assert(length <= 4096);
        body.push(chunk);
      }
      const record = validateSMSIRRequest(request.method, request.url, request.headers,
        JSON.parse(Buffer.concat(body).toString('utf8')), { apiKey, templateId, parameter });
      assert(accepted < 10 && !messages.has(record.mobile));
      onSecrets([record.code, '+98' + record.mobile]);
      messages.set(record.mobile, record.code);
      accepted++;
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ status: 1, data: { messageId: accepted, cost: 0 } }));
    } catch { reject(response); }
  });
  provider.on('connection', track);
  provider.on('tlsClientError', () => { violations++; });
  const proxy = httpServer((_request, response) => reject(response));
  proxy.on('connection', track);
  proxy.on('connect', (request, client, head) => {
    if (request.url !== 'api.sms.ir:443' || request.headers.host !== 'api.sms.ir:443' || head.length !== 0) {
      violations++;
      client.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      return;
    }
    const upstream = connect({ host: '127.0.0.1', port: provider.address().port });
    track(upstream);
    client.once('close', () => upstream.destroy());
    upstream.once('close', () => client.destroy());
    upstream.once('connect', () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      client.pipe(upstream).pipe(client);
    });
  });
  const listen = async (server) => {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
  };
  const closeServer = async (server) => {
    if (server.listening) await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  };
  let closing;
  const close = () => closing ||= (async () => {
    for (const socket of sockets) socket.destroy();
    await Promise.all([closeServer(proxy), closeServer(provider)]);
    messages.clear();
  })();
  try {
    await listen(provider);
    await listen(proxy);
  } catch (error) { await close(); throw error; }
  return {
    proxyURL: `http://127.0.0.1:${proxy.address().port}`,
    take(phone) {
      assert(/^\+989\d{9}$/.test(phone), 'Invalid fixture phone');
      const code = messages.get(phone.slice(3));
      assert(code && violations === 0, 'Exact SMS.ir receipt was not observed');
      messages.delete(phone.slice(3));
      return code;
    },
    assertComplete(expected) {
      assert(accepted === expected && messages.size === 0 && violations === 0, 'Unexpected SMS.ir fixture delivery inventory');
    },
    close,
  };
}
