import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { DatabaseSync } from 'node:sqlite';
import { copyFile, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { localAuthority, registry, sampleKeys } from './local-authority.js';

const exec = promisify(execFile);

async function command(tool, ...args) {
  const result = await exec(process.execPath, [`bin/${tool}.js`, ...args], { timeout: 7000 });
  return JSON.parse(result.stdout);
}

async function write(dir, name, value) {
  const path = join(dir, name);
  await writeFile(path, typeof value === 'string' ? value : JSON.stringify(value), { mode: 0o600 });
  return path;
}

const dir = await mkdtemp(join(tmpdir(), 'station-recovery-'));
let receiver;
let stopped;
try {
  const pki = localAuthority(dir);
  const senderKeys = sampleKeys();
  const other = sampleKeys();
  const receiptKeys = sampleKeys();
  const receiptKey = await write(dir, 'receipt-key.pem', receiptKeys.privatePem);
  const receiptPublic = await write(dir, 'receipt-public.pem', receiptKeys.publicPem);
  const senderKey = await write(dir, 'signing-key.pem', senderKeys.privatePem);
  const receiveConfig = await write(dir, 'receive.json', {
    trust: registry(pki, senderKeys, other, receiptKeys),
    database: 'receiver.sqlite',
    sealKey: receiptKey,
    tls: pki.server.paths,
    port: 0
  });
  receiver = spawn(process.execPath, ['bin/gateway.js', 'serve', receiveConfig], { stdio: ['ignore', 'pipe', 'pipe'] });
  stopped = once(receiver, 'exit');
  let ready = '';
  let diagnostic = '';
  receiver.stdout.on('data', chunk => { ready += chunk; });
  receiver.stderr.on('data', chunk => { diagnostic += chunk; });
  const deadline = Date.now() + 6000;
  while (!ready.trim().endsWith('}') && receiver.exitCode === null && Date.now() < deadline) {
    await delay(20);
  }
  assert.ok(ready.includes('HTTPS/mTLS'), diagnostic);
  const endpoint = JSON.parse(ready);

  const sendConfig = await write(dir, 'send.json', {
    identity: { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['design', 'identity'] },
    database: 'factory.sqlite',
    signKey: senderKey,
    receiverSeal: { id: 'receipt-seal', publicKey: receiptPublic },
    tls: pki.factory.paths,
    serverPin: pki.server.pin,
    port: endpoint.port
  });

  // ① 原发送簿签发 1..4，发送 1、2、3；其中 3 需人工复核
  const b1 = await write(dir, 'b1.txt', '恢复前正文一');
  const b2 = await write(dir, 'b2.txt', '恢复前正文二');
  const b3 = await write(dir, 'b3.txt', '恢复前待复核三');
  const b4 = await write(dir, 'b4.txt', '从未送达的本地四');
  await command('sender', 'stage', sendConfig, 'design', 'piece-1', 'text/plain', 'routine', b1);
  await command('sender', 'stage', sendConfig, 'design', 'piece-2', 'text/plain', 'routine', b2);
  await command('sender', 'stage', sendConfig, 'design', 'piece-3', 'text/plain', 'review-required', b3);
  const staged4 = await command('sender', 'stage', sendConfig, 'design', 'piece-4', 'text/plain', 'routine', b4);
  await command('sender', 'send', sendConfig, 'design', 'piece-1');
  await command('sender', 'send', sendConfig, 'design', 'piece-2');
  await command('sender', 'send', sendConfig, 'design', 'piece-3');
  const review = await write(dir, 'review.json', {
    id: 'piece-3', digest: (await command('sender', 'stage', sendConfig, 'design', 'piece-3', 'text/plain', 'review-required', b3)).digest,
    operator: 'auditor', decision: 'release', reason: '恢复前完成复核'
  });
  await command('gateway', 'review', receiveConfig, 'factory', 'design', review);
  const watermarkBefore = (await command('gateway', 'holdings', receiveConfig, 'factory', 'design')).stream.sequence;
  assert.equal(watermarkBefore, 3);

  // ② 灾难恢复：只保留落后的发送簿副本（物理复制，删除从未送达的 piece-4 之外保持原样）
  const replica = join(dir, 'factory-replica.sqlite');
  await copyFile(join(dir, 'factory.sqlite'), replica);
  const replicaConfig = await write(dir, 'send-replica.json', {
    identity: { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['design', 'identity'] },
    database: 'factory-replica.sqlite',
    signKey: senderKey,
    receiverSeal: { id: 'receipt-seal', publicKey: receiptPublic },
    tls: pki.factory.paths,
    serverPin: pki.server.pin,
    port: endpoint.port
  });

  // ③ 恢复请求：发送方用原报文密钥签名，接收端返回印鉴报告
  const opened = await command('recovery', 'request', replicaConfig, 'design');
  assert.equal(opened.state, 'open');
  assert.equal(opened.reconciliation.watermark, 3);
  assert.deepEqual(opened.reconciliation.shared.map(i => i.id), ['piece-1', 'piece-2', 'piece-3']);
  assert.deepEqual(opened.reconciliation.localOnly.map(i => i.id), ['piece-4']);
  assert.equal(opened.reconciliation.blocked, false);
  const caseId = opened.caseId;

  // 接收端可本地持久复查恢复事件
  const cases = await command('gateway', 'recovery-cases', receiveConfig, 'factory', 'design');
  assert.equal(cases.items[0].caseId, caseId);

  // ④ 双方确认，落定接续承诺
  const confirmed = await command('recovery', 'confirm', replicaConfig, 'design', caseId);
  assert.equal(confirmed.confirmed, true);
  assert.equal(confirmed.anchor.watermark, 3);
  const anchorView = await command('recovery', 'anchor', replicaConfig, 'design');
  assert.equal(anchorView.anchor.watermark, 3);
  // 本地最末序号为 4（待重发），故下一件新材料序号从 5 接续，不会重用 1..4
  assert.equal(anchorView.next.sequence, 5);
  assert.equal(anchorView.next.floor, 3);

  // ⑤ 对端未见的本地件 piece-4：以原序号、原 id、原签名凭据重发（合法重发可查原凭据）
  const rework = await command('recovery', 'rework', replicaConfig, 'design', String(staged4.sequence));
  assert.equal(rework.mode, 'original-sequence');
  assert.equal(rework.record.id, 'piece-4');
  assert.equal(rework.record.sequence, 4);
  // 通过普通发送通道提交重发帧并取得正式签收
  const redelivered = await command('sender', 'send', replicaConfig, 'design', 'piece-4');
  assert.equal(redelivered.state, 'released');
  assert.equal((await command('gateway', 'holdings', receiveConfig, 'factory', 'design')).stream.sequence, 4);

  // ⑥ 双方确认可继续以后，才发下一份新材料并正式签收
  const b5 = await write(dir, 'b5.txt', '恢复之后的新材料五');
  const fresh = await command('sender', 'stage', replicaConfig, 'design', 'piece-5', 'text/plain', 'routine', b5);
  assert.equal(fresh.sequence, 5);
  const signed5 = await command('sender', 'send', replicaConfig, 'design', 'piece-5');
  assert.equal(signed5.state, 'released');
  const exported = await command('gateway', 'export', receiveConfig, 'factory', 'design');
  assert.deepEqual(exported.items.map(i => i.id), ['piece-1', 'piece-2', 'piece-3', 'piece-4', 'piece-5']);
  assert.deepEqual((await command('gateway', 'audit', receiveConfig)).issues, []);
  assert.deepEqual((await command('gateway', 'audit-stream', receiveConfig, 'factory', 'design')).issues, []);

  // ⑦ 普通未恢复的传输流（identity）继续正常办理
  const idBody = await write(dir, 'id.txt', '身份流不受恢复影响');
  await command('sender', 'stage', sendConfig, 'identity', 'id-a', 'text/plain', 'routine', idBody);
  const idDelivery = await command('sender', 'send', sendConfig, 'identity', 'id-a');
  assert.equal(idDelivery.state, 'released');

  console.log(JSON.stringify({
    mTLS: endpoint.protocol,
    recoveryCase: caseId,
    watermarkAtRequest: opened.reconciliation.watermark,
    localOnly: opened.reconciliation.localOnly.map(i => i.id),
    anchorWatermark: confirmed.anchor.watermark,
    reworkedSequence: rework.record.sequence,
    newMaterialSequence: fresh.sequence,
    exported: exported.items.map(i => i.id),
    unaffectedStream: idDelivery.state
  }, null, 2));
} finally {
  if (receiver && receiver.exitCode === null) {
    receiver.kill('SIGTERM');
    await stopped;
  }
  await rm(dir, { force: true, recursive: true });
}
