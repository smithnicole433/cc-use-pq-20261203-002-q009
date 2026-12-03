import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { join } from 'node:path';
import test from 'node:test';
import { openSender } from '../delivery/sender.js';
import { code, fixture, now } from './setup.js';

const detail = id => ({ id, handling: 'routine', mediaType: 'text/plain' });

test('发送簿防止同编号重发不同正文并隔离两条序号链', t => {
  const f = fixture(t);
  const sender = f.sendStation('factory');
  const first = sender.stage('design', detail('design-head'), Buffer.from('车架设计'));
  const repeated = sender.stage('design', detail('design-head'), Buffer.from('车架设计'));
  assert.deepEqual(first, repeated);
  assert.equal(first.sequence, 1);
  assert.equal(first.state, 'staged');
  assert.equal(first.receipt, null);
  assert.throws(() => sender.stage('design', detail('design-head'), Buffer.from('变更设计')),
    code('packet_id_used', 409));
  const tail = sender.stage('design', detail('design-tail'), Buffer.from('侧视补充'));
  const another = sender.stage('identity', detail('design-head'), Buffer.from('企业证明'));
  assert.equal(tail.sequence, 2);
  assert.equal(sender.pending('design', tail.id).claims.prior, first.digest);
  assert.equal(another.sequence, 1);
  assert.equal(sender.pending('identity', another.id).claims.prior, '0'.repeat(64));
  assert.throws(() => sender.pending('undefined', another.id), code('unknown_stream', 403));
  assert.throws(() => sender.pending('identity', tail.id), code('not_staged', 404));

  const reopened = openSender(join(f.dir, 'factory.sqlite'),
    { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['identity', 'design'] },
    f.factory.privatePem, { id: 'receipt-seal', key: f.seal.publicKey }, () => now);
  try {
    assert.deepEqual(reopened.pending('design', tail.id), sender.pending('design', tail.id));
    const three = reopened.stage('design', detail('design-next'), Buffer.from('复核说明'));
    assert.equal(three.sequence, 3);
    assert.equal(reopened.pending('design', three.id).claims.prior, tail.digest);
  } finally {
    reopened.close();
  }

  assert.throws(() => openSender(join(f.dir, 'factory.sqlite'),
    { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['identity', 'design'] },
    f.mediation.privatePem, { id: 'receipt-seal', key: f.seal.publicKey }), code('sender_binding', 409));
});

test('只确认本地已签发材料的指定回执，晚到暂存凭据不能盖过放行', t => {
  const f = fixture(t);
  const sender = f.sendStation('factory');
  const a = sender.stage('design', detail('design-head'), Buffer.from('起始来源'));
  const b = sender.stage('design', detail('design-tail'), Buffer.from('下一个跟踪件'));
  const pin = f.pins.factory.pin;
  const early = f.gateway.receive(pin, sender.pending('design', b.id)).receipt;
  assert.equal(sender.observe('design', b.id, early).state, 'buffered');
  const first = f.gateway.receive(pin, sender.pending('design', a.id)).receipt;
  const final = f.gateway.receipt(pin, 'design', b.id).receipt;
  assert.throws(() => sender.observe('design', b.id, first), code('receipt_binding', 409));
  assert.throws(() => sender.observe('design', b.id, { ...final, signature: '' }), code('unverified_receipt', 409));
  assert.deepEqual(sender.observe('design', b.id, final).receipt, final);
  assert.equal(sender.observe('design', b.id, early).state, 'released');
  assert.deepEqual(sender.observe('design', b.id, final).receipt, final);

  const local = new DatabaseSync(join(f.dir, 'factory.sqlite'));
  try {
    local.prepare('UPDATE outgoing SET payload=? WHERE stream=? AND id=?')
      .run(Buffer.from('另存的不同来源'), 'design', b.id);
    assert.throws(() => sender.pending('design', b.id), code('sender_integrity', 409));
  } finally {
    local.close();
  }
});

test('前一条只有暂存回执时，发送簿仍可准备下一个本地序号', t => {
  const f = fixture(t);
  const sender = f.sendStation('factory');
  const a = sender.stage('design', detail('in-flight-head'), Buffer.from('先发件'));
  const b = sender.stage('design', detail('in-flight-middle'), Buffer.from('先到件'));
  const state = f.gateway.receive(f.pins.factory.pin, sender.pending('design', b.id));
  assert.equal(sender.observe('design', b.id, state.receipt).state, 'buffered');
  const c = sender.stage('design', detail('in-flight-tail'), Buffer.from('第三件申请'));
  assert.equal(c.sequence, 3);
  assert.equal(sender.pending('design', c.id).claims.prior, b.digest);
  f.gateway.receive(f.pins.factory.pin, sender.pending('design', a.id));
  const unlocked = f.gateway.receipt(f.pins.factory.pin, 'design', b.id);
  assert.equal(sender.observe('design', b.id, unlocked.receipt).state, 'released');
  assert.equal(sender.stage('design', detail('in-flight-tail'), Buffer.from('第三件申请')).sequence, 3);
});
