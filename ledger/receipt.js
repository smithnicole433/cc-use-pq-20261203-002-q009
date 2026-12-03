import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { ZERO } from '../wire/envelope.js';
import { canonical, demand, sha } from '../wire/value.js';

export function createSeal(privateBuffer, trustSeal, receiver) {
  let key;
  try {
    key = createPrivateKey(privateBuffer);
  } catch {
    demand(false, 'seal_unreadable', '无法读取接收站回执印鉴', 500);
  }
  demand(key.asymmetricKeyType === 'ed25519' && createPublicKey(key).equals(trustSeal.key),
    'seal_mismatch', '回执印鉴与登记公钥不匹配', 500);
  return {
    id: trustSeal.id,
    receiver,
    sign(bytes) {
      return sign(null, bytes, key).toString('base64');
    }
  };
}

function recover(row) {
  return row && {
    index: row.idx,
    sealId: row.seal,
    digest: row.digest,
    previous: row.prior,
    signature: row.signature,
    statement: JSON.parse(row.body_json)
  };
}

function binding(receipt) {
  return Buffer.from(canonical({ index: receipt.index, sealId: receipt.sealId,
    previous: receipt.previous, statement: receipt.statement }));
}

export function verifyReceipt(receipt, trustSeal) {
  if (!receipt || receipt.sealId !== trustSeal.id || typeof receipt.signature !== 'string'
      || !Number.isSafeInteger(receipt.index) || receipt.index < 1
      || typeof receipt.previous !== 'string' || !/^[a-f0-9]{64}$/.test(receipt.previous)
      || typeof receipt.digest !== 'string' || !receipt.statement || typeof receipt.statement !== 'object') {
    return false;
  }
  const bound = binding(receipt);
  const signed = Buffer.from(receipt.signature, 'base64');
  return sha(bound) === receipt.digest && signed.length === 64
    && signed.toString('base64') === receipt.signature && verify(null, bound, trustSeal.key, signed);
}

export function signReceipt(db, seal, item, kind, at, detail) {
  const last = db.one('SELECT idx,digest FROM signed_receipts ORDER BY idx DESC LIMIT 1');
  const index = (last?.idx ?? 0) + 1;
  const previous = last?.digest ?? ZERO;
  const statement = {
    receiver: seal.receiver,
    from: item.claims.from,
    stream: item.claims.stream,
    id: item.id,
    sequence: item.sequence,
    messageDigest: item.digest,
    payloadDigest: item.claims.payloadDigest,
    kind,
    occurredAt: at,
    detail
  };
  const base = { index, previous, sealId: seal.id, statement };
  const bytes = binding(base);
  const digest = sha(bytes);
  const signature = seal.sign(bytes);
  db.run(`INSERT INTO signed_receipts
    (idx,route,seq,id,kind,at,prior,digest,body_json,signature,seal) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
  index, item.route, item.sequence, item.id, kind, at, previous, digest,
  JSON.stringify(statement), signature, seal.id);
  return { ...base, digest, signature };
}

export function lastFor(db, route, id) {
  return recover(db.one(`SELECT * FROM signed_receipts WHERE route=? AND id=? ORDER BY idx DESC LIMIT 1`, route, id));
}

export function dispositionFor(db, route, id) {
  return recover(db.one(`SELECT * FROM signed_receipts WHERE route=? AND id=? AND kind<>'frozen'
    ORDER BY idx DESC LIMIT 1`, route, id));
}

export function receiptPage(db, after, limit) {
  return db.all('SELECT * FROM signed_receipts WHERE idx>? ORDER BY idx LIMIT ?', after, limit).map(recover);
}

export function receiptAt(db, index) {
  return recover(db.one('SELECT * FROM signed_receipts WHERE idx=?', index));
}

export function auditReceiptProjection(db, receipt) {
  const row = db.one('SELECT route,seq,id,kind,at FROM signed_receipts WHERE idx=?', receipt.index);
  const note = receipt.statement;
  return row && row.route === `${note.from}/${note.stream}` && row.id === note.id
    && row.seq === note.sequence && row.kind === note.kind && row.at === note.occurredAt;
}
