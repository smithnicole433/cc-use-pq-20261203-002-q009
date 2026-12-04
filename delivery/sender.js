import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { LABELS, MAX_PAYLOAD_BYTES, MEDIA_TYPES, packet, ZERO } from '../wire/envelope.js';
import { canonical, demand, instant, label, member, sha, shape } from '../wire/value.js';
import { verifyReceipt } from '../ledger/receipt.js';
import { attachRecovery } from './recovery.js';

const schema = `
CREATE TABLE IF NOT EXISTS identity (
  id INTEGER PRIMARY KEY CHECK (id=1),
  binding TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS outgoing (
  stream TEXT NOT NULL,
  seq INTEGER NOT NULL,
  id TEXT NOT NULL,
  digest TEXT NOT NULL,
  request_digest TEXT NOT NULL,
  payload BLOB NOT NULL,
  document TEXT NOT NULL,
  observed TEXT,
  observed_idx INTEGER,
  state TEXT CHECK (state IN ('buffered','held','released','denied','frozen')),
  PRIMARY KEY (stream,seq),
  UNIQUE (stream,id),
  CHECK ((state IS NULL) = (observed_idx IS NULL)),
  CHECK ((state IS NULL) = (observed IS NULL))
) STRICT;
CREATE TABLE IF NOT EXISTS recovery_anchors (
  case_id TEXT PRIMARY KEY,
  stream TEXT NOT NULL,
  watermark INTEGER NOT NULL,
  head_digest TEXT NOT NULL,
  anchor_digest TEXT NOT NULL UNIQUE,
  anchor_json TEXT NOT NULL,
  anchor_signature TEXT NOT NULL,
  inventory_digest TEXT NOT NULL,
  confirmed_at TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS anchors_by_stream ON recovery_anchors(stream, watermark);
`;

function normalizeIdentity(settings, privateKey) {
  shape(settings, ['source', 'destination', 'keyId', 'streams']);
  const options = {
    source: label(settings.source, '发送站'),
    destination: label(settings.destination, '接收站'),
    keyId: label(settings.keyId, '报文密钥'),
    streams: settings.streams
  };
  demand(options.source !== options.destination, 'not_remote_station', '收发站应不同');
  demand(Array.isArray(options.streams) && options.streams.length > 0 && options.streams.length <= 100,
    'invalid_streams', '需要已登记的发送流');
  const allowed = new Set(options.streams.map(item => label(item, '传输流')));
  demand(allowed.size === options.streams.length, 'invalid_streams', '发送流重复');
  const key = createPrivateKey(privateKey);
  demand(key.asymmetricKeyType === 'ed25519', 'bad_sender_key', '发件签名需要 Ed25519 私钥');
  const publicKey = createPublicKey(key);
  const binding = sha(canonical({ ...options, streams: [...allowed].sort(),
    keyDigest: sha(publicKey.export({ type: 'spki', format: 'der' })) }));
  return { ...options, allowed, key, publicKey, binding };
}

function openFile(file, identity) {
  const db = new DatabaseSync(file);
  try {
    db.exec('PRAGMA busy_timeout=4000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; BEGIN IMMEDIATE');
    db.exec(schema);
    db.prepare('INSERT OR IGNORE INTO identity(id,binding) VALUES(1,?)').run(identity.binding);
    const stored = db.prepare('SELECT binding FROM identity WHERE id=1').get();
    demand(stored.binding === identity.binding, 'sender_binding', '发送簿绑定身份已变更', 409);
    db.exec('COMMIT');
  } catch (error) {
    db.close();
    throw error;
  }
  return db;
}

function summary(row) {
  return {
    id: row.id,
    sequence: row.seq,
    stream: row.stream,
    digest: row.digest,
    receipt: row.observed && JSON.parse(row.observed),
    state: row.state ?? 'staged'
  };
}

function proofFor(record, view, identity, seal) {
  demand(seal && verifyReceipt(view, seal), 'unverified_receipt', '接收端签收凭据无法验证', 409);
  const note = view.statement;
  const claims = JSON.parse(record.document).claims;
  demand(note.receiver === identity.destination && note.from === identity.source && note.stream === record.stream
    && note.id === record.id && note.sequence === record.seq && note.messageDigest === record.digest
    && note.payloadDigest === claims.payloadDigest,
  'receipt_binding', '回执不属于本地发件', 409);
  demand(['buffered', 'held', 'released', 'denied', 'frozen'].includes(note.kind),
    'receipt_disposition', '回执处置类型无效', 409);
}

export function openSender(file, settings, privateKey, receiptSeal, now = () => new Date().toISOString()) {
  const identity = normalizeIdentity(settings, privateKey);
  const db = openFile(file, identity);
  const one = db.prepare('SELECT * FROM outgoing WHERE stream=? AND id=?');
  function within(work) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = work();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  function scope(stream) {
    const name = label(stream, '传输流');
    demand(identity.allowed.has(name), 'unknown_stream', '发送簿没有该发送流', 403);
    return name;
  }

  function lookup(stream, id) {
    const row = one.get(scope(stream), label(id, '材料编号'));
    demand(row, 'not_staged', '来件未在本地签发', 404);
    return row;
  }

  const recovery = attachRecovery(db, identity, receiptSeal);

  return {
    identity: () => ({ ...identity, key: undefined, publicKey: undefined, allowed: [...identity.allowed] }),
    recovery,
    stage(stream, info, content) {
      const route = scope(stream);
      shape(info, ['id', 'mediaType', 'handling']);
      demand(Buffer.isBuffer(content) && content.length > 0 && content.length <= MAX_PAYLOAD_BYTES,
        'packet_size', '发送内容超出协议范围');
      const id = label(info.id, '材料编号');
      const mediaType = member(info.mediaType, '媒体类型', MEDIA_TYPES);
      const handling = member(info.handling, '处置标记', LABELS);
      const payloadDigest = sha(content);
      const requested = sha(canonical({ mediaType, handling, payloadDigest }));
      return within(() => {
        const current = one.get(route, id);
        if (current) {
          demand(current.request_digest === requested, 'packet_id_used', '材料编号已绑定另一份正文或声明', 409);
          return summary(current);
        }
        const last = db.prepare('SELECT seq,digest FROM outgoing WHERE stream=? ORDER BY seq DESC LIMIT 1').get(route);
        const sentAt = now();
        instant(sentAt, '签发时间');
        let sequence;
        let prior;
        if (recovery.hasAnchor(route)) {
          // 恢复接续：序号高于对端已知最大序号，prior 经本地/对端已知帧解析
          sequence = recovery.nextSequence(route).sequence;
          prior = recovery.predecessor(route, sequence);
        } else {
          sequence = (last?.seq ?? 0) + 1;
          prior = last?.digest ?? ZERO;
        }
        recovery.guardStaging(route, sequence, prior);
        const claims = {
          version: 1, from: identity.source, to: identity.destination, stream: route,
          id, seq: sequence, prior, sentAt,
          keyId: identity.keyId, mediaType, handling, payloadDigest
        };
        const signed = Buffer.from(canonical(claims));
        const signature = sign(null, signed, identity.key).toString('base64');
        const digest = sha(signed);
        const document = JSON.stringify({ claims, signature });
        db.prepare(`INSERT INTO outgoing(stream,seq,id,digest,request_digest,payload,document)
          VALUES(?,?,?,?,?,?,?)`).run(route, claims.seq, id, digest, requested, content, document);
        return summary(lookup(route, id));
      });
    },
    pending(stream, id) {
      const row = lookup(stream, id);
      const raw = { ...JSON.parse(row.document), content: Buffer.from(row.payload).toString('base64') };
      const envelope = packet(raw);
      demand(sha(envelope.bytes) === envelope.claims.payloadDigest && envelope.digest === row.digest
        && verify(null, Buffer.from(envelope.signed), identity.publicKey, envelope.signatureBytes),
        'sender_integrity', '本地发送簿材料校验失败', 409);
      return raw;
    },
    observe(stream, id, proof) {
      return within(() => {
        const row = lookup(stream, id);
        proofFor(row, proof, identity, receiptSeal);
        if (row.observed_idx === proof.index) {
          demand(JSON.parse(row.observed).digest === proof.digest,
            'receipt_conflict', '同一回执号有不同签名凭据', 409);
          return summary(row);
        }
        if (row.observed_idx !== null && row.observed_idx > proof.index) {
          return summary(row);
        }
        const next = proof.statement.kind;
        demand(row.state !== 'held' || next !== 'buffered',
          'receipt_regression', '待复核回执不能重新变成暂存', 409);
        if (row.state === 'released' || row.state === 'denied' || row.state === 'frozen') {
          demand(next === row.state || next === 'frozen',
            'receipt_regression', '终态签收凭据不能降级', 409);
        }
        db.prepare(`UPDATE outgoing SET observed=?,observed_idx=?,state=? WHERE stream=? AND id=?`)
          .run(JSON.stringify(proof), proof.index, next, row.stream, row.id);
        return summary(lookup(stream, id));
      });
    },
    close() {
      db.close();
    }
  };
}
