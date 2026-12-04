import assert from 'node:assert/strict';
import { sign } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { join } from 'node:path';
import test from 'node:test';
import { openSender } from '../delivery/sender.js';
import { code, fixture, now } from './setup.js';
import { canonical } from '../wire/value.js';

const freshAt = '2026-12-03T01:05:00.000Z';

// 以物理行复制构造"落后的发送簿副本"：保留原签名、原摘要与原序号，仅删掉部分行
function laggingCopy(f, fromFile, name, dropIds = []) {
  const source = new DatabaseSync(join(f.dir, fromFile));
  const target = new DatabaseSync(join(f.dir, name));
  try {
    target.exec(`CREATE TABLE identity(id INTEGER PRIMARY KEY CHECK(id=1), binding TEXT NOT NULL) STRICT;
      CREATE TABLE outgoing(stream TEXT NOT NULL, seq INTEGER NOT NULL, id TEXT NOT NULL,
        digest TEXT NOT NULL, request_digest TEXT NOT NULL, payload BLOB NOT NULL,
        document TEXT NOT NULL, observed TEXT, observed_idx INTEGER, state TEXT,
        PRIMARY KEY(stream,seq), UNIQUE(stream,id),
        CHECK((state IS NULL)=(observed_idx IS NULL)), CHECK((state IS NULL)=(observed IS NULL))) STRICT;`);
    const binding = source.prepare('SELECT binding FROM identity WHERE id=1').get();
    target.prepare('INSERT INTO identity(id,binding) VALUES(1,?)').run(binding.binding);
    const rows = source.prepare('SELECT * FROM outgoing').all();
    const drop = new Set(dropIds);
    for (const row of rows) {
      if (drop.has(row.id)) {
        continue;
      }
      target.prepare(`INSERT INTO outgoing
        (stream,seq,id,digest,request_digest,payload,document,observed,observed_idx,state)
        VALUES (?,?,?,?,?,?,?,?,?,?)`).run(
        row.stream, row.seq, row.id, row.digest, row.request_digest,
        row.payload, row.document, row.observed, row.observed_idx, row.state);
    }
  } finally {
    source.close();
    target.close();
  }
  return name;
}


function openRecoveryBook(f, name, source = 'factory', streams = ['design']) {
  const key = source === 'factory' ? f.factory : f.mediation;
  let clock = now;
  const sender = openSender(join(f.dir, name),
    { source, destination: 'receiving', keyId: 'signing', streams },
    key.privatePem, { id: 'receipt-seal', key: f.seal.publicKey }, () => clock);
  sender.advanceClock = value => { clock = value; };
  return sender;
}

test('落后副本完成三方对账，双方锚定水位后重签本地件并签收新材料', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const oldBook = f.sendStation('factory');

  const s1 = oldBook.stage('design', { id: 'doc-1', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('正本一'));
  const s2 = oldBook.stage('design', { id: 'doc-2', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('正本二'));
  const s3 = oldBook.stage('design', { id: 'doc-3', mediaType: 'text/plain', handling: 'review-required' },
    Buffer.from('待复核三'));
  const s4 = oldBook.stage('design', { id: 'doc-4', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('副本缺签发四'));
  const s5 = oldBook.stage('design', { id: 'doc-5', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('正本五'));
  const s6 = oldBook.stage('design', { id: 'doc-6', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('对端后到六'));

  for (const item of [s1, s2, s3, s5]) {
    const outcome = f.gateway.receive(pin, oldBook.pending('design', item.id));
    oldBook.observe('design', item.id, outcome.receipt ?? outcome.alert);
  }
  const review = { id: s3.id, digest: s3.digest, decision: 'release', operator: 'auditor', reason: '恢复前复核' };
  f.gateway.review('factory', 'design', review);
  assert.equal(f.gateway.receipt(pin, 'design', s5.id).receipt.statement.kind, 'buffered');
  // 旧簿仍持完整签发凭据：seq 6 在恢复对账之后才送到，模拟接收端独有的后到正式件
  const lateSix = f.gateway.receive(pin, oldBook.pending('design', s6.id));
  oldBook.observe('design', s6.id, lateSix.receipt);
  assert.equal(lateSix.receipt.statement.kind, 'buffered');
  assert.equal(f.gateway.holdings('factory', 'design').stream.sequence, 3);

  // 物理复制旧簿得到落后副本：保留原签名与摘要，但缺少 seq 6（对端后到、副本没有）
  laggingCopy(f, 'factory.sqlite', 'recovered-factory.sqlite', ['doc-6']);
  let laggingClock = now;
  const recovered = openSender(join(f.dir, 'recovered-factory.sqlite'),
    { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['design', 'identity'] },
    f.factory.privatePem, { id: 'receipt-seal', key: f.seal.publicKey }, () => laggingClock);
  recovered.advanceClock = value => { laggingClock = value; };
  const recovery = recovered.recovery;
  assert.deepEqual(recovery.localInventory('design').ordered.map(e => e.sequence), [1, 2, 3, 4, 5]);
  recovered.advanceClock(freshAt);
  f.at(freshAt);
  const prepared = recovery.buildRequest('design', freshAt);
  const opened = f.gateway.recoverOpen(pin, { request: prepared.request, signature: prepared.signature });
  assert.equal(opened.state, 'open');
  assert.equal(f.gateway.verifyRecoverySealed(opened.report), true);

  const reconciliation = recovery.reconcile('design', opened.report);
  assert.equal(reconciliation.watermark, 3);
  assert.deepEqual(reconciliation.shared.map(item => item.sequence), [1, 2, 3, 5]);
  assert.deepEqual(reconciliation.receiverOnly.map(item => item.sequence), [6]);
  assert.deepEqual(reconciliation.localOnly.map(item => item.sequence), [4]);
  assert.deepEqual(reconciliation.mismatches, []);
  assert.equal(reconciliation.blocked, false);
  assert.deepEqual(reconciliation.chainCheck.issues, []);

  assert.throws(() => recovery.adoptAnchor('design', { ...opened.report, statement: { ...opened.report.statement, kind: 'recovery-anchor' } }),
    code('unverified_recovery_seal', 409));

  const confirmation = recovery.buildConfirmation('design', opened.caseId, freshAt);
  const confirmed = f.gateway.recoverConfirm(pin, confirmation);
  assert.equal(confirmed.state, 'anchored');
  assert.equal(confirmed.anchor.statement.watermark, 3);
  assert.equal(confirmed.anchor.statement.headDigest, s3.digest);
  const anchor = recovery.adoptAnchor('design', confirmed.anchor);
  assert.equal(anchor.watermark, 3);
  assert.equal(anchor.headDigest, s3.digest);

  assert.throws(() => recovery.rework('design', s3.sequence, now),
    code('rework_unneeded', 409));
  // 本地 seq 4 对端未见过：按原序号、原 id、原签名重发，补齐哈希链缺口，原凭据可查
  const reworked = recovery.rework('design', s4.sequence, now);
  assert.equal(reworked.mode, 'original-sequence');
  assert.equal(reworked.record.sequence, 4);
  assert.equal(reworked.record.id, s4.id);
  assert.equal(reworked.envelope.claims.digest ?? reworked.record.digest, s4.digest);
  const filled = f.gateway.receive(pin, reworked.envelope);
  assert.equal(filled.receipt.statement.kind, 'released');
  recovered.observe('design', s4.id, filled.receipt);
  assert.equal(f.gateway.holdings('factory', 'design').stream.sequence, 6);

  // 双方确认可继续以后，才发下一份新材料：序号 7，prior 接在对端链尾 seq 6
  const fresh = recovered.stage('design', { id: 'doc-7', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('恢复后的新材料'));
  assert.equal(fresh.sequence, 7);
  assert.equal(recovered.pending('design', 'doc-7').claims.prior, s6.digest);
  const delivered = f.gateway.receive(pin, recovered.pending('design', 'doc-7'));
  assert.equal(delivered.receipt.statement.kind, 'released');
  recovered.observe('design', 'doc-7', delivered.receipt);
  assert.deepEqual(f.gateway.auditStream('factory', 'design').issues, []);
  assert.deepEqual(f.gateway.audit().issues, []);
  // 下一件正常取序号 8；而重用对端已知序号（如 6）会被接续守卫直接拒绝
  assert.equal(recovery.nextSequence('design').sequence, 8);
  assert.throws(() => recovery.guardStaging('design', 6, s5.digest), code('sequence_reuse', 409));
  assert.throws(() => recovery.guardStaging('design', 8, '0'.repeat(64)),
    code('anchor_head_mismatch', 409));
  recovered.close();
});

test('摘要对不上的帧保留可追溯停办理由，停办期间不能生成接续承诺', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const canonicalBook = f.sendStation('factory');
  const a = canonicalBook.stage('design', { id: 'real-1', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('真实正文'));
  f.gateway.receive(pin, canonicalBook.pending('design', a.id));

  const divergent = openRecoveryBook(f, 'divergent.sqlite');
  divergent.stage('design', { id: 'fork-1', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('分叉正文'));
  divergent.advanceClock(freshAt);
  f.at(freshAt);
  const prepared = divergent.recovery.buildRequest('design', freshAt);
  const opened = f.gateway.recoverOpen(pin, { request: prepared.request, signature: prepared.signature });
  assert.equal(opened.state, 'blocked');
  assert.equal(opened.blockReason.code, 'digest_mismatch');
  assert.equal(opened.blockReason.sequence, 1);
  assert.equal(opened.blockReason.receiver.digest, a.digest);
  assert.equal(opened.blockReason.local.id, 'fork-1');
  assert.equal(opened.report.statement.frozen, false);

  const reconciliation = divergent.recovery.reconcile('design', opened.report);
  assert.equal(reconciliation.blocked, true);
  assert.equal(reconciliation.mismatches[0].sequence, 1);
  const confirmation = divergent.recovery.buildConfirmation('design', opened.caseId, freshAt);
  assert.throws(() => f.gateway.recoverConfirm(pin, confirmation), code('recovery_blocked', 409));
  assert.throws(() => divergent.recovery.adoptAnchor('design',
    { sealId: 'x', digest: '0'.repeat(64), signature: '', statement: { kind: 'recovery-anchor' } }),
    code('unverified_recovery_seal', 409));
  divergent.close();
});

test('恢复请求与迟到旧帧相遇时维持同一主体和水位，批准不替代待完成审核', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const book = f.sendStation('factory');
  const a = book.stage('design', { id: 'late-a', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('第一件'));
  const b = book.stage('design', { id: 'late-b', mediaType: 'text/plain', handling: 'review-required' },
    Buffer.from('第二件待审'));
  const c = book.stage('design', { id: 'late-c', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('第三件'));
  f.gateway.receive(pin, book.pending('design', c.id));
  f.gateway.receive(pin, book.pending('design', a.id));
  f.gateway.receive(pin, book.pending('design', b.id));
  const held = f.gateway.receipt(pin, 'design', b.id);
  assert.equal(held.receipt.statement.kind, 'held');

  const recovered = openRecoveryBook(f, 'late-recovered.sqlite');
  recovered.advanceClock(freshAt);
  f.at(freshAt);
  const prepared = recovered.recovery.buildRequest('design', freshAt);
  const opened = f.gateway.recoverOpen(pin, { request: prepared.request, signature: prepared.signature });
  assert.equal(opened.report.statement.watermark, 1);
  assert.deepEqual(opened.report.statement.items.map(item => item.state),
    ['released', 'held', 'buffered']);

  const lateAgain = f.gateway.receive(pin, book.pending('design', b.id));
  assert.equal(lateAgain.receipt.statement.kind, 'held');
  const refreshed = f.gateway.recoverRead(pin, opened.caseId);
  assert.equal(refreshed.report.statement.watermark, 1);
  assert.equal(refreshed.state, 'open');

  const confirmation = recovered.recovery.buildConfirmation('design', opened.caseId, freshAt);
  const confirmed = f.gateway.recoverConfirm(pin, confirmation);
  assert.equal(confirmed.anchor.statement.watermark, 1);
  recovered.recovery.adoptAnchor('design', confirmed.anchor);
  assert.equal(f.gateway.receipt(pin, 'design', b.id).receipt.statement.kind, 'held');

  assert.throws(() => f.gateway.review('factory', 'design', {
    id: b.id, digest: b.digest, decision: 'release', operator: 'auditor', reason: ''
  }), code('invalid_text', 400));
  f.gateway.review('factory', 'design', {
    id: b.id, digest: b.digest, decision: 'release', operator: 'auditor', reason: '恢复后仍需人工放行'
  });
  assert.equal(f.gateway.receipt(pin, 'design', c.id).receipt.statement.kind, 'released');
  assert.equal(f.gateway.holdings('factory', 'design').stream.sequence, 3);
  recovered.close();
});

test('伪造或越权的恢复请求被拒绝，普通传输流继续办理', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const book = f.sendStation('factory');
  const a = book.stage('identity', { id: 'id-1', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('身份流材料'));
  f.gateway.receive(pin, book.pending('identity', a.id));

  const recovered = openRecoveryBook(f, 'identity-recovered.sqlite', 'factory', ['identity', 'design']);
  recovered.advanceClock(freshAt);
  f.at(freshAt);
  const prepared = recovered.recovery.buildRequest('identity', freshAt);
  assert.throws(() => f.gateway.recoverOpen(pin, {
    request: { ...prepared.request, from: 'mediation' }, signature: prepared.signature
  }), code('signature_unverified', 403));
  assert.throws(() => f.gateway.recoverOpen(pin, {
    request: prepared.request, signature: 'a'.repeat(86) + '='
  }), code('invalid_signature', 400));
  // 格式合法（64 字节）但用错误密钥签名：签名验证失败
  const wrongKeySignature = sign(null, Buffer.from(canonical(prepared.request)), f.mediation.privatePem)
    .toString('base64');
  assert.throws(() => f.gateway.recoverOpen(pin, {
    request: prepared.request, signature: wrongKeySignature
  }), code('signature_unverified', 403));
  // 用对方身份重签后从本站连接送入：签名合法，但 mTLS 主体与请求主体不符
  const foreignRequest = {
    ...prepared.request, from: 'mediation', stream: 'design', nonce: prepared.request.nonce
  };
  const foreignSignature = sign(null, Buffer.from(canonical(foreignRequest)), f.mediation.privatePem)
    .toString('base64');
  assert.throws(() => f.gateway.recoverOpen(pin, {
    request: foreignRequest, signature: foreignSignature
  }), code('station_binding', 403));

  const opened = f.gateway.recoverOpen(pin, { request: prepared.request, signature: prepared.signature });
  assert.throws(() => f.gateway.recoverRead(f.pins.mediation.pin, opened.caseId),
    code('recovery_not_owner', 403));

  const other = book.stage('design', { id: 'design-keeps-going', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('未恢复流照常'));
  const normal = f.gateway.receive(pin, book.pending('design', other.id));
  assert.equal(normal.receipt.statement.kind, 'released');
  assert.deepEqual(f.gateway.audit().issues, []);
  recovered.close();
});

test('同一恢复请求幂等重试返回同一事件，事件可由双方持久复查', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const book = f.sendStation('factory');
  const a = book.stage('design', { id: 'idem-1', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('幂等'));
  f.gateway.receive(pin, book.pending('design', a.id));

  const recovered = openRecoveryBook(f, 'idem.sqlite');
  recovered.advanceClock(freshAt);
  f.at(freshAt);
  const prepared = recovered.recovery.buildRequest('design', freshAt);
  const body = { request: prepared.request, signature: prepared.signature };
  const first = f.gateway.recoverOpen(pin, body);
  const second = f.gateway.recoverOpen(pin, body);
  assert.equal(second.caseId, first.caseId);
  assert.equal(second.replayed, true);
  assert.equal(second.report.digest, first.report.digest);

  const listed = f.gateway.recoverList('factory', 'design');
  assert.equal(listed.items[0].caseId, first.caseId);
  const confirmation = recovered.recovery.buildConfirmation('design', first.caseId, freshAt);
  const anchored = f.gateway.recoverConfirm(pin, confirmation);
  const again = f.gateway.recoverConfirm(pin, confirmation);
  assert.equal(again.replayed, true);
  assert.equal(again.anchor.digest, anchored.anchor.digest);
  recovered.recovery.adoptAnchor('design', anchored.anchor);
  assert.equal(recovered.recovery.currentAnchor('design').caseId, first.caseId);
  recovered.close();
});

test('对端独有帧只作链引用不进本地发件，对端未见帧不被当已签收且不能重复重发', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const oldBook = f.sendStation('factory');
  const s1 = oldBook.stage('design', { id: 'p-1', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('一'));
  const s2 = oldBook.stage('design', { id: 'p-2', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('二'));
  const s3 = oldBook.stage('design', { id: 'p-3', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('副本缺失的三'));
  f.gateway.receive(pin, oldBook.pending('design', s1.id));
  f.gateway.receive(pin, oldBook.pending('design', s2.id));
  f.gateway.receive(pin, oldBook.pending('design', s3.id));

  // 落后副本只保留 seq 1、2（物理复制后删除 seq 3）
  laggingCopy(f, 'factory.sqlite', 'short.sqlite', ['p-3']);
  let clock = now;
  const lagging = openSender(join(f.dir, 'short.sqlite'),
    { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['design', 'identity'] },
    f.factory.privatePem, { id: 'receipt-seal', key: f.seal.publicKey }, () => clock);
  clock = freshAt;
  f.at(freshAt);
  const recovery = lagging.recovery;
  const prepared = recovery.buildRequest('design', freshAt);
  const opened = f.gateway.recoverOpen(pin, { request: prepared.request, signature: prepared.signature });
  const reconciliation = recovery.reconcile('design', opened.report);
  // seq 3 是接收端独有：本地没有，绝不视为本地已签收
  assert.deepEqual(reconciliation.receiverOnly.map(i => i.sequence), [3]);
  assert.deepEqual(reconciliation.localOnly, []);
  const confirmation = recovery.buildConfirmation('design', opened.caseId, freshAt);
  const confirmed = f.gateway.recoverConfirm(pin, confirmation);
  recovery.adoptAnchor('design', confirmed.anchor);

  // 对端已知的 seq 3 不能被当作新发件重发
  assert.throws(() => recovery.rework('design', 3, freshAt), code('rework_unneeded', 409));
  // 对端独有帧进入 receiver_frames 链引用，下一件新材料序号为 4，prior 指向 seq 3 摘要
  const next = recovery.nextSequence('design');
  assert.equal(next.sequence, 4);
  assert.equal(recovery.predecessor('design', 4), s3.digest);
  // 本地 outgoing 仍只有 1、2，对端材料没有被凭空复制成本地发件
  assert.deepEqual(recovery.localInventory('design').ordered.map(i => i.sequence), [1, 2]);
  const fresh = lagging.stage('design', { id: 'p-4', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('接续新材料'));
  assert.equal(fresh.sequence, 4);
  assert.equal(lagging.pending('design', 'p-4').claims.prior, s3.digest);
  const delivered = f.gateway.receive(pin, lagging.pending('design', 'p-4'));
  assert.equal(delivered.receipt.statement.kind, 'released');
  lagging.close();
});

test('无锚点不能重签，水位之后的本地未见件可以新编号重签且序号不重用', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const book = f.sendStation('factory');
  const a = book.stage('design', { id: 'r-1', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('第一件'));
  const b = book.stage('design', { id: 'r-2', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('待重签件'));
  f.gateway.receive(pin, book.pending('design', a.id));

  // 物理复制得到含 seq 1、2 的落后副本
  laggingCopy(f, 'factory.sqlite', 'reissue.sqlite', []);
  let reissueClock = now;
  const recovered = openSender(join(f.dir, 'reissue.sqlite'),
    { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['design', 'identity'] },
    f.factory.privatePem, { id: 'receipt-seal', key: f.seal.publicKey }, () => reissueClock);
  recovered.advanceClock = value => { reissueClock = value; };
  recovered.advanceClock(freshAt);
  f.at(freshAt);
  // 尚未落定接续承诺：重签被拒绝
  assert.throws(() => recovered.recovery.reissue('design', b.sequence,
    { id: 'r-2-new', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('重签正文'), freshAt), code('recovery_required', 409));

  const prepared = recovered.recovery.buildRequest('design', freshAt);
  const opened = f.gateway.recoverOpen(pin, { request: prepared.request, signature: prepared.signature });
  const confirmation = recovered.recovery.buildConfirmation('design', opened.caseId, freshAt);
  const confirmed = f.gateway.recoverConfirm(pin, confirmation);
  recovered.recovery.adoptAnchor('design', confirmed.anchor);

  // seq 2 在水位（1）之后、对端未见且本地仍持原凭据：先按原序号重发补齐缺口
  const rework = recovered.recovery.rework('design', b.sequence, freshAt);
  assert.equal(rework.mode, 'original-sequence');
  const gap = f.gateway.receive(pin, rework.envelope);
  assert.equal(gap.receipt.statement.kind, 'released');
  assert.equal(f.gateway.holdings('factory', 'design').stream.sequence, 2);

  // 原凭证无法恢复时，在当前链尾之后以新编号重签（下一件序号 3，prior 接 seq 2）
  const reissued = recovered.recovery.reissue('design', b.sequence,
    { id: 'r-2-new', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('重签正文'), freshAt);
  assert.equal(reissued.mode, 'new-sequence');
  assert.equal(reissued.sequence, 3);
  assert.equal(reissued.reissuedFrom.sequence, 2);
  assert.equal(recovered.pending('design', 'r-2-new').claims.prior, b.digest);
  const sent = f.gateway.receive(pin, recovered.pending('design', 'r-2-new'));
  assert.equal(sent.receipt.statement.kind, 'released');
  // 同编号不能再次占用
  assert.throws(() => recovered.recovery.reissue('design', b.sequence,
    { id: 'r-2-new', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('重签正文'), freshAt), code('packet_id_used', 409));
  assert.deepEqual(f.gateway.auditStream('factory', 'design').issues, []);
  recovered.close();
});
