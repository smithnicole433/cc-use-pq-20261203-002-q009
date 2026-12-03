import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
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

const dir = await mkdtemp(join(tmpdir(), 'station-exchange-'));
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
    identity: { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['design'] },
    database: 'factory.sqlite',
    signKey: senderKey,
    receiverSeal: { id: 'receipt-seal', publicKey: receiptPublic },
    tls: pki.factory.paths,
    serverPin: pki.server.pin,
    port: endpoint.port
  });
  const a = await write(dir, 'body-a.txt', '合成设计说明 A');
  const b = await write(dir, 'body-b.txt', '合成外观标记说明 B');
  const one = await command('sender', 'stage', sendConfig, 'design', 'first', 'text/plain', 'review-required', a);
  const two = await command('sender', 'stage', sendConfig, 'design', 'second', 'text/plain', 'routine', b);
  assert.equal(one.sequence, 1);
  assert.equal(two.sequence, 2);

  const early = await command('sender', 'send', sendConfig, 'design', 'second');
  assert.equal(early.state, 'buffered');
  const first = await command('sender', 'send', sendConfig, 'design', 'first');
  assert.equal(first.state, 'held');
  assert.deepEqual((await command('gateway', 'export', receiveConfig, 'factory', 'design')).items, []);
  const review = await write(dir, 'review.json', { id: 'first', digest: first.digest,
    operator: 'local-auditor', decision: 'release', reason: '核对本地合成说明的提交用途' });
  const allowed = await command('gateway', 'review', receiveConfig, 'factory', 'design', review);
  assert.equal(allowed.watermark, 2);
  const receipt = await command('sender', 'receipt', sendConfig, 'design', 'second');
  assert.equal(receipt.state, 'released');
  const exported = await command('gateway', 'export', receiveConfig, 'factory', 'design');
  assert.deepEqual(exported.items.map(item => item.id), ['first', 'second']);
  assert.equal(Buffer.from(exported.items[1].content, 'base64').toString(), await readFile(b, 'utf8'));
  const audit = await command('gateway', 'audit', receiveConfig);
  assert.deepEqual(audit.issues, []);
  console.log(JSON.stringify({
    transport: endpoint.protocol,
    outOfOrder: early.state,
    firstDisposition: first.state,
    watermark: allowed.watermark,
    signedDelivery: receipt.state,
    exported: exported.items.map(item => item.id),
    receiptsVerified: audit.through
  }, null, 2));
} finally {
  if (receiver && receiver.exitCode === null) {
    receiver.kill('SIGTERM');
    await stopped;
  }
  await rm(dir, { force: true, recursive: true });
}
