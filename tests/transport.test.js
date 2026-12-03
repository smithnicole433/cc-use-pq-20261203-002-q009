import assert from 'node:assert/strict';
import test from 'node:test';
import { openGateway } from '../gateway/application.js';
import { code, enc, fixture } from './setup.js';

test('同时验证信任根、客户端证书登记、报文签名和收件范围', async t => {
  const f = fixture(t, true);
  const tls = await f.transport();
  const client = tls.client('factory');
  const signed = enc(f.factory);
  const unregistered = tls.client('unstaged');
  const absent = tls.client('factory', { key: undefined, cert: undefined });

  await assert.rejects(absent.transmit(signed), error => /CERTIFICATE|ECONNRESET|EPIPE/.test(error.code ?? ''));
  const refused = await unregistered.transmit(signed);
  assert.equal(refused.status, 403);
  assert.equal(refused.error.code, 'station_not_allowed');

  const pinMismatch = tls.client('factory', { serverPin: 'b'.repeat(64) });
  await assert.rejects(pinMismatch.transmit(signed), code('server_pin_mismatch', 403));
  const nameMismatch = tls.client('factory', { servername: 'additional.local' });
  await assert.rejects(nameMismatch.transmit(signed), error => error.code === 'ERR_TLS_CERT_ALTNAME_INVALID');

  const otherStation = await tls.client('mediation').transmit(signed);
  assert.equal(otherStation.status, 403);
  assert.equal(otherStation.error.code, 'station_binding');
  const otherDestination = await client.transmit(enc(f.factory, { to: 'secondary' }));
  assert.equal(otherDestination.status, 403);
  assert.equal(otherDestination.error.code, 'station_binding');
  const unauthorizedRoute = await client.transmit(enc(f.factory, { stream: 'unknown' }));
  assert.equal(unauthorizedRoute.status, 403);
  assert.equal(unauthorizedRoute.error.code, 'route_unknown');

  const signerMismatch = await client.transmit(enc(f.mediation));
  assert.equal(signerMismatch.status, 403);
  assert.equal(signerMismatch.error.code, 'signature_unverified');
  assert.equal(f.gateway.audit().tail, 0);
  assert.equal(f.gateway.holdings('factory', 'design').stream, null);

  const accepted = await client.transmit(signed);
  assert.equal(accepted.status, 200);
  assert.equal(accepted.data.watermark, 1);
  assert.equal(accepted.data.receipt.statement.kind, 'released');
  assert.equal(f.gateway.verifySignature(accepted.data.receipt), true);
  assert.equal(f.gateway.export('factory', 'design').items[0].content, signed.content);
  const queried = await client.receipt('design', 'evidence-a');
  assert.deepEqual(queried.data.receipt, accepted.data.receipt);
  const blocked = await tls.client('mediation').receipt('design', 'evidence-a');
  assert.equal(blocked.status, 404);
  assert.equal(blocked.error.code, 'receipt_absent');
});

test('正文摘要失败不分配序号，合法重发可正常签收', async t => {
  const f = fixture(t, true);
  const tls = await f.transport();
  const link = tls.client('factory');
  const raw = enc(f.factory);
  const invalidContent = { ...raw, content: Buffer.from('传输途中内容不同').toString('base64') };
  const refused = await link.transmit(invalidContent);
  assert.equal(refused.status, 422);
  assert.equal(refused.error.code, 'payload_integrity');
  assert.deepEqual(f.gateway.audit(), { after: 0, through: 0, tail: 0, issues: [], next: null });
  const valid = await link.transmit(raw);
  assert.equal(valid.status, 200);
  assert.equal(valid.data.receipt.statement.sequence, 1);
  assert.equal(valid.data.receipt.index, 1);
  const invalidShape = await link.transmit({ ...raw, ignored: true });
  assert.equal(invalidShape.status, 400);
  assert.equal(invalidShape.error.code, 'unknown_property');
  const tooLarge = await link.transmit({ ...raw, content: 'A'.repeat(270_000) });
  assert.equal(tooLarge.status, 413);
  assert.equal(tooLarge.error.code, 'frame_too_large');
  assert.equal(f.gateway.audit().tail, 1);
});

test('不同站点并发传输时各自维持流、水位和回执权限', async t => {
  const f = fixture(t, true);
  const tls = await f.transport();
  const sender = f.sendStation('factory');
  const first = sender.stage('design', { id: 'same-name', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('甲站设计件'));
  const external = enc(f.mediation, { id: 'same-name', from: 'mediation' }, '协作站独立签发材料');
  const originClient = tls.client('factory');
  const externalClient = tls.client('mediation');
  const submissions = await Promise.all([
    originClient.transmit(sender.pending('design', first.id)),
    externalClient.transmit(external),
    originClient.transmit(sender.pending('design', first.id))
  ]);
  assert.ok(submissions.every(reply => reply.status === 200 && reply.data.watermark === 1));
  const notes = submissions.map(reply => reply.data.receipt);
  assert.equal(notes[0].digest, notes[2].digest);
  assert.notEqual(notes[0].digest, notes[1].digest);
  assert.equal(notes[0].statement.from, 'factory');
  assert.equal(notes[1].statement.from, 'mediation');
  assert.equal(submissions.filter(reply => reply.data.replayed).length, 1);
  const both = await Promise.all([
    originClient.receipt('design', first.id),
    externalClient.receipt('design', first.id)
  ]);
  assert.deepEqual(both.map(reply => reply.data.receipt.digest), [notes[0].digest, notes[1].digest]);
  assert.equal(f.gateway.audit().tail, 2);
  assert.deepEqual(f.gateway.audit().issues, []);
});

test('错误回执印鉴不能通过启动和复核，失败不污染现有库', t => {
  const f = fixture(t);
  const reader = openGateway({ ...f.settings, signingMaterial: () => f.mediation.privatePem });
  try {
    assert.throws(() => reader.assertReady(), code('seal_mismatch', 500));
    assert.throws(() => reader.receive(f.pins.factory.pin, enc(f.factory)), code('seal_mismatch', 500));
    assert.equal(reader.audit().tail, 0);
  } finally {
    reader.close();
  }
  assert.equal(f.gateway.receive(f.pins.factory.pin, enc(f.factory)).watermark, 1);
});
