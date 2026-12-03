import assert from 'node:assert/strict';
import test from 'node:test';
import { canonical, sha } from '../wire/value.js';
import { ZERO } from '../wire/envelope.js';
import { code, enc, fixture } from './setup.js';

test('乱序来件跨重启等待完整链，待人工审核的材料阻塞后续释放', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const sender = f.sendStation('factory');
  const a = sender.stage('design', { id: 'piece-a', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('合成目录'));
  const b = sender.stage('design', { id: 'piece-b', mediaType: 'text/plain', handling: 'review-required' },
    Buffer.from('需接收站复核的目录'));
  const c = sender.stage('design', { id: 'piece-c', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('后续说明'));

  const far = f.gateway.receive(pin, sender.pending('design', c.id));
  assert.equal(far.watermark, 0);
  assert.equal(far.receipt.statement.kind, 'buffered');
  assert.deepEqual(f.gateway.export('factory', 'design').items, []);
  const middle = f.gateway.receive(pin, sender.pending('design', b.id));
  assert.equal(middle.receipt.statement.kind, 'buffered');
  f.reopen();

  const reportBefore = f.gateway.holdings('factory', 'design', { limit: 1 });
  assert.equal(reportBefore.stream.sequence, 0);
  assert.equal(reportBefore.next, 2);
  assert.deepEqual(reportBefore.items.map(row => row.id), ['piece-b']);
  assert.equal(reportBefore.items[0].content, undefined);
  const head = f.gateway.receive(pin, sender.pending('design', a.id));
  assert.equal(head.watermark, 1);
  assert.equal(head.receipt.statement.kind, 'released');
  const waiting = f.gateway.receipt(pin, 'design', b.id);
  assert.equal(waiting.receipt.statement.kind, 'held');
  assert.deepEqual(waiting.receipt.statement.detail.reasons, ['local_review']);
  const authorization = { id: b.id, digest: b.digest, decision: 'release', operator: 'auditor', reason: '核验用途完成' };
  assert.throws(() => f.gateway.review('factory', 'design', { ...authorization, digest: a.digest }),
    code('review_stale', 409));
  const done = f.gateway.review('factory', 'design', authorization);
  assert.equal(done.watermark, 3);
  assert.equal(done.reviewed.statement.detail.operator, 'auditor');
  assert.equal(f.gateway.review('factory', 'design', authorization).replayed, true);
  assert.equal(f.gateway.receipt(pin, 'design', c.id).receipt.statement.kind, 'released');
  assert.throws(() => f.gateway.review('factory', 'design', { ...authorization, decision: 'deny' }),
    code('review_stale', 409));

  const page = f.gateway.export('factory', 'design', { limit: 2 });
  assert.deepEqual(page.items.map(item => item.id), [a.id, b.id]);
  assert.equal(page.next, page.items[1].receipt.index);
  const following = f.gateway.export('factory', 'design', { after: page.next });
  assert.deepEqual(following.items.map(item => item.id), [c.id]);
  assert.equal(following.next, null);
  assert.deepEqual(f.gateway.auditStream('factory', 'design').issues, []);
  assert.deepEqual(f.gateway.audit().issues, []);
});

test('硬拦截无法经人工放行，拒绝凭据推进水位而正文不进入导出', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const sender = f.sendStation('factory');
  const rejected = sender.stage('identity', { id: 'wrong-type', mediaType: 'application/pdf', handling: 'routine' },
    Buffer.from('接收通道只接受纯文本'));
  const good = sender.stage('identity', { id: 'cover', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('封面信息'));
  const first = f.gateway.receive(pin, sender.pending('identity', rejected.id));
  assert.equal(first.receipt.statement.kind, 'held');
  assert.deepEqual(first.receipt.statement.detail.reasons, ['unapproved_media', 'media_mismatch']);
  f.gateway.receive(pin, sender.pending('identity', good.id));
  const approval = { id: rejected.id, digest: rejected.digest, decision: 'release', operator: 'auditor', reason: '登记不符' };
  assert.throws(() => f.gateway.review('factory', 'identity', approval), code('hard_hold', 409));
  assert.equal(f.gateway.holdings('factory', 'identity').stream.sequence, 0);
  const disallow = f.gateway.review('factory', 'identity', { ...approval, decision: 'deny' });
  assert.equal(disallow.reviewed.statement.kind, 'denied');
  assert.equal(disallow.watermark, 2);
  const data = f.gateway.export('factory', 'identity');
  assert.deepEqual(data.items.map(item => item.id), ['cover']);
  assert.deepEqual(f.gateway.auditStream('factory', 'identity').issues, []);
});

test('同一签发重复交付保留一份凭据，超期迟到不扩大暂存窗口', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const original = enc(f.factory);
  assert.throws(() => f.gateway.receive(pin, enc(f.factory, { seq: 6, id: 'too-distant' })),
    code('window_exceeded', 409));
  assert.equal(f.gateway.holdings('factory', 'design').stream, null);
  const first = f.gateway.receive(pin, original);
  f.at('2026-12-03T01:30:00.001Z');
  assert.throws(() => f.gateway.receive(pin, enc(f.factory, {
    seq: 2, id: 'too-old', prior: sha(canonical(original.claims))
  })), code('packet_outside_window', 422));
  const old = f.gateway.receive(pin, original);
  assert.equal(old.replayed, true);
  assert.deepEqual(old.receipt, first.receipt);
  assert.equal(f.gateway.audit().tail, 1);
  assert.equal(f.gateway.holdings('factory', 'design').stream.sequence, 1);
});

test('合法签发收到冲突编号或不同链前缀时保全，不把外站材料牵连冻结', t => {
  const f = fixture(t);
  const first = enc(f.factory);
  const pin = f.pins.factory.pin;
  f.gateway.receive(pin, first);
  const disagree = enc(f.factory, { id: 'fork-note' }, '另一次合法但相互冲突的签发');
  const frozen = f.gateway.receive(pin, disagree);
  assert.equal(frozen.frozen, true);
  assert.equal(frozen.alert.statement.kind, 'frozen');
  assert.equal(frozen.alert.statement.detail.kind, 'signed_conflict');
  assert.equal(frozen.alert.statement.detail.facts.originals[0].claim.id, first.claims.id);
  assert.equal(f.gateway.verifySignature(frozen.alert), true);
  assert.equal(f.gateway.receipt(pin, 'design', first.claims.id).frozen, true);
  assert.throws(() => f.gateway.export('factory', 'design'), code('stream_frozen', 409));

  const second = enc(f.mediation, { from: 'mediation', id: 'outside' });
  const independent = f.gateway.receive(f.pins.mediation.pin, second);
  assert.equal(independent.frozen, false);
  assert.equal(independent.watermark, 1);
  assert.deepEqual(f.gateway.audit().issues, []);

  const opposite = enc(f.factory, { id: 'late-piece', stream: 'identity', seq: 2, prior: ZERO });
  const buffered = f.gateway.receive(pin, opposite);
  assert.equal(buffered.receipt.statement.kind, 'buffered');
  const missing = enc(f.factory, { id: 'before', stream: 'identity' });
  const result = f.gateway.receive(pin, missing);
  assert.equal(result.frozen, true);
  assert.equal(result.watermark, 1);
  const record = f.gateway.receipt(pin, 'identity', 'late-piece');
  assert.equal(record.alert.statement.detail.kind, 'chain_disagreement');
  assert.equal(record.alert.statement.detail.facts.expectedPredecessor, sha(canonical(missing.claims)));
  assert.equal(record.receipt.statement.kind, 'buffered');
  assert.deepEqual(f.gateway.audit().issues, []);
});
