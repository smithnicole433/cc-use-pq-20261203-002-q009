import { createServer } from 'node:https';
import { MAX_WIRE_BYTES } from '../wire/envelope.js';
import { demand, parseJson, Refusal, sha } from '../wire/value.js';

export function fingerprint(certificate) {
  return sha(certificate.raw);
}

function requireCertificate(request) {
  demand(request.socket.authorized === true, 'peer_unauthenticated', '连接未通过双向 TLS', 401);
  const peer = request.socket.getPeerCertificate();
  demand(peer && Buffer.isBuffer(peer.raw) && peer.raw.length > 0,
    'peer_unauthenticated', '未取得对端证书', 401);
  return fingerprint(peer);
}

async function readBody(request) {
  const media = request.headers['content-type']?.split(';')[0].trim().toLowerCase();
  demand(media === 'application/json', 'invalid_content_type', '交换报文需要 JSON', 415);
  demand(!(Number(request.headers['content-length']) > MAX_WIRE_BYTES),
    'frame_too_large', '交换报文超过接收上限', 413);
  const chunks = [];
  let size = 0;
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    demand(size <= MAX_WIRE_BYTES, 'frame_too_large', '交换报文超过接收上限', 413);
    chunks.push(chunk);
  }
  return parseJson(Buffer.concat(chunks, size));
}

function send(response, status, raw) {
  const body = JSON.stringify(raw);
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff'
  });
  response.end(body);
}

function receiptStatus(result) {
  if (result.frozen) {
    return 409;
  }
  return ['held', 'buffered'].includes(result.receipt?.statement.kind) ? 202 : 200;
}

export function createTransport(api, credentials, log = () => {}) {
  const server = createServer({
    key: credentials.key,
    cert: credentials.cert,
    ca: credentials.ca,
    requestCert: true,
    rejectUnauthorized: true,
    minVersion: 'TLSv1.3',
    maxHeaderSize: 8192,
    handshakeTimeout: 10000
  }, async (request, response) => {
    try {
      const pin = requireCertificate(request);
      api.checkPeer(pin);
      if (request.method === 'POST' && request.url === '/v1/frames') {
        const outcome = api.receive(pin, await readBody(request));
        send(response, receiptStatus(outcome), { data: outcome });
        return;
      }
      const lookup = request.method === 'GET' &&
        /^\/v1\/receipts\/([a-z][a-z0-9-]{0,47})\/([a-z][a-z0-9-]{0,47})$/.exec(request.url);
      if (lookup) {
        send(response, 200, { data: api.receipt(pin, lookup[1], lookup[2]) });
        return;
      }
      if (request.method === 'POST' && request.url === '/v1/recovery/requests') {
        const outcome = api.recoverOpen(pin, await readBody(request));
        send(response, outcome.state === 'blocked' ? 409 : 201, { data: outcome });
        return;
      }
      if (request.method === 'POST' && request.url === '/v1/recovery/confirmations') {
        send(response, 200, { data: api.recoverConfirm(pin, await readBody(request)) });
        return;
      }
      const recoveryLookup = request.method === 'GET' &&
        /^\/v1\/recovery\/cases\/([a-f0-9]{64})$/.exec(request.url);
      if (recoveryLookup) {
        send(response, 200, { data: api.recoverRead(pin, recoveryLookup[1]) });
        return;
      }
      throw new Refusal('route_not_found', 404, '通信端点不存在');
    } catch (error) {
      request.resume();
      if (error instanceof Refusal) {
        send(response, error.status, { error: { code: error.code, message: error.message } });
      } else {
        log(error);
        send(response, 500, { error: { code: 'gateway_problem', message: '网关无法完成验证' } });
      }
    }
  });
  server.headersTimeout = 8000;
  server.requestTimeout = 15000;
  server.keepAliveTimeout = 4000;
  server.maxRequestsPerSocket = 75;
  return server;
}
