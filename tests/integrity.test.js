import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { openGateway } from '../gateway/application.js';
import { buildTrust } from '../trust/registry.js';
import { verifyReceipt } from '../ledger/receipt.js';
import { canonical, sha } from '../wire/value.js';
import { code, enc, fixture } from './setup.js';

test('撤换配置不能使同一留存库悄悄采用新信任视图', t => {
  const f = fixture(t);
  const first = enc(f.factory);
  f.gateway.receive(f.pins.factory.pin, first);
  const named = structuredClone(f.settings.trust);
  named.stations.reverse();
  named.routes.reverse();
  const equivalent = openGateway({ ...f.settings, trust: named });
  try {
    assert.deepEqual(equivalent.audit().issues, []);
    assert.equal(equivalent.export('factory', 'design').items[0].id, first.claims.id);
  } finally {
    equivalent.close();
  }

  named.routes.find(item => item.from === 'factory' && item.stream === 'design').maxAhead += 1;
  assert.throws(() => openGateway({ ...f.settings, trust: named }), code('trust_binding_changed', 409));
  assert.equal(f.gateway.auditStream('factory', 'design').stream.sequence, 1);

  const sharedCert = structuredClone(f.settings.trust);
  sharedCert.stations[1].certificatePins.push(sharedCert.stations[0].certificatePins[0]);
  assert.throws(() => buildTrust(sharedCert), code('shared_certificate', 400));
  const sharedKey = structuredClone(f.settings.trust);
  sharedKey.stations[1].messageKeys[0].publicKey = sharedKey.stations[0].messageKeys[0].publicKey;
  assert.throws(() => buildTrust(sharedKey), code('shared_message_key', 400));
  const invalidDates = structuredClone(f.settings.trust);
  invalidDates.stations[0].messageKeys[0].notAfter = '2026-02-29T00:00:00.000Z';
  assert.throws(() => buildTrust(invalidDates), code('invalid_time', 400));
});

test('签发时窗与到达时窗分别执行，接收边界不依赖系统时区', t => {
  const f = fixture(t);
  const normalized = structuredClone(f.settings.trust);
  normalized.stations[0].messageKeys[0].notBefore = '2026-12-03T01:00:00.000Z';
  normalized.stations[0].messageKeys[0].notAfter = '2026-12-03T01:00:21.000Z';
  const target = openGateway({ ...f.settings, trust: normalized, database: ':memory:' },
    () => '2026-12-03T01:00:00.000Z');
  try {
    const pin = f.pins.factory.pin;
    const before = enc(f.factory, { sentAt: '2026-12-03T00:59:59.999Z' });
    const closed = enc(f.factory, { sentAt: '2026-12-03T01:00:21.000Z' });
    assert.throws(() => target.receive(pin, before), code('key_inactive', 403));
    assert.throws(() => target.receive(pin, closed), code('key_inactive', 403));
    const early = enc(f.factory, { sentAt: '2026-12-03T01:00:20.001Z' });
    assert.throws(() => target.receive(pin, early), code('packet_outside_window', 422));
    const limit = enc(f.factory, { sentAt: '2026-12-03T01:00:20.000Z' });
    assert.equal(target.receive(pin, limit).watermark, 1);
  } finally {
    target.close();
  }
});

test('审计分页定位字节和回执变动，导出拒绝不完整材料', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const first = enc(f.factory);
  const a = f.gateway.receive(pin, first).receipt;
  const second = enc(f.factory, { seq: 2, id: 'piece-next', prior: sha(canonical(first.claims)) });
  const b = f.gateway.receive(pin, second).receipt;
  const verifyWith = { id: 'receipt-seal', key: f.seal.publicKey };
  assert.equal(verifyReceipt(a, verifyWith), true);
  assert.equal(verifyReceipt({ ...a, statement: { ...a.statement, sequence: 9 } }, verifyWith), false);
  assert.equal(verifyReceipt({ ...b, previous: 'c'.repeat(64) }, verifyWith), false);
  assert.equal(f.gateway.audit({ limit: 1 }).next, a.index);
  assert.deepEqual(f.gateway.audit({ after: a.index }).issues, []);
  assert.throws(() => f.gateway.audit({ after: 99 }), code('invalid_cursor', 400));

  const db = new DatabaseSync(f.settings.database);
  try {
    db.prepare('UPDATE packets SET body=? WHERE route=? AND id=?')
      .run(Buffer.from('留存文件已变'), 'factory/design', second.claims.id);
    assert.throws(() => f.gateway.export('factory', 'design'), code('retained_provenance', 409));
    const secondPage = f.gateway.audit({ after: a.index });
    assert.deepEqual(secondPage.issues, [{ index: b.index, code: 'material_provenance' }]);

    db.prepare('UPDATE signed_receipts SET prior=? WHERE idx=?').run('c'.repeat(64), b.index);
    const audit = f.gateway.audit({ after: a.index });
    assert.deepEqual(audit.issues.map(item => item.code), ['broken_chain', 'receipt_integrity']);

    db.prepare('UPDATE streams SET durable_digest=? WHERE route=?').run('a'.repeat(64), 'factory/design');
    const sequence = f.gateway.auditStream('factory', 'design', { after: 1 });
    assert.deepEqual(sequence.issues, [{ seq: 2, code: 'watermark_digest' }]);
  } finally {
    db.close();
  }
});

test('入库回执失败回退报文正文和水位，可以原样重交', t => {
  const f = fixture(t);
  const db = new DatabaseSync(f.settings.database);
  try {
    db.exec(`CREATE TRIGGER temporarily_closed BEFORE INSERT ON signed_receipts
      BEGIN SELECT RAISE(ABORT,'receipt store paused'); END`);
    const raw = enc(f.factory);
    assert.throws(() => f.gateway.receive(f.pins.factory.pin, raw), /receipt store paused/);
    assert.equal(f.gateway.holdings('factory', 'design').stream, null);
    assert.deepEqual(f.gateway.export('factory', 'design').items, []);
    assert.equal(f.gateway.audit().through, 0);

    db.exec('DROP TRIGGER temporarily_closed');
    const accepted = f.gateway.receive(f.pins.factory.pin, raw);
    assert.equal(accepted.receipt.index, 1);
    assert.equal(accepted.receipt.statement.kind, 'released');
    assert.equal(accepted.watermark, 1);
    assert.equal(accepted.replayed, false);
  } finally {
    db.close();
  }
});
