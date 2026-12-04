import { verify } from 'node:crypto';
import { canonical, demand, hashText, instant, label, sha, shape } from './value.js';

export const RECOVERY_VERSION = 1;
const REQUEST_KEYS = ['version', 'from', 'to', 'stream', 'nonce', 'requestedAt', 'keyId',
  'inventoryDigest', 'inventory'];
const CONFIRM_KEYS = ['version', 'from', 'to', 'stream', 'caseId', 'acknowledgedAt', 'keyId'];

function hexNonce(value) {
  demand(typeof value === 'string' && /^[a-f0-9]{16,128}$/.test(value), 'invalid_nonce', '恢复请求随机值格式无效');
  return value;
}

function caseIdText(value) {
  demand(typeof value === 'string' && /^[a-f0-9]{64}$/.test(value), 'invalid_case', '恢复事件编号应为 SHA-256');
  return value;
}

export function recoveryRequest(raw) {
  shape(raw, REQUEST_KEYS);
  const request = {
    version: raw.version,
    from: label(raw.from, '来源站'),
    to: label(raw.to, '目的站'),
    stream: label(raw.stream, '传输流'),
    nonce: hexNonce(raw.nonce),
    requestedAt: raw.requestedAt,
    keyId: label(raw.keyId, '签名密钥编号'),
    inventoryDigest: hashText(raw.inventoryDigest, '本地清单摘要')
  };
  demand(request.version === RECOVERY_VERSION, 'invalid_recovery_version', '恢复协议版本不符');
  instant(request.requestedAt, '恢复请求时间');
  const inventory = digestInventory(raw.inventory);
  demand(inventory.digest === request.inventoryDigest,
    'inventory_digest', '请求内清单与其摘要不一致');
  request.inventory = inventory.ordered;
  const signed = canonical(request);
  return { request, signed, digest: sha(signed) };
}

export function verifyRecoveryRequest(trust, peer, envelope) {
  shape(envelope, ['request', 'signature'], []);
  const parsed = recoveryRequest(envelope.request);
  const { request } = parsed;
  // 先按请求声明的主体取签发密钥并验证 Ed25519 签名，确保原签发身份真实
  const signer = trust.messageKey(request.from, request.keyId);
  demand(signer, 'key_inactive', '恢复签名密钥在请求时点不适用', 403);
  const at = instant(request.requestedAt, '恢复请求时间');
  demand(at >= signer.notBefore && at < signer.notAfter, 'key_inactive', '恢复签名密钥在请求时点不适用', 403);
  const signatureBytes = Buffer.from(envelope.signature, 'base64');
  demand(signatureBytes.length === 64 && signatureBytes.toString('base64') === envelope.signature,
    'invalid_signature', '恢复签名字节长度不符');
  demand(verify(null, Buffer.from(parsed.signed), signer.key, signatureBytes),
    'signature_unverified', '恢复请求签名未通过验证', 403);
  // 签名通过后，再核对 mTLS 连接主体与请求主体一致
  demand(peer === request.from, 'station_binding', '连接站点与恢复请求主体不符', 403);
  const route = trust.route(peer, request.stream);
  return { ...parsed, route };
}

export function confirmationRequest(raw) {
  shape(raw, CONFIRM_KEYS);
  const confirmation = {
    version: raw.version,
    from: label(raw.from, '来源站'),
    to: label(raw.to, '目的站'),
    stream: label(raw.stream, '传输流'),
    caseId: caseIdText(raw.caseId),
    acknowledgedAt: raw.acknowledgedAt,
    keyId: label(raw.keyId, '签名密钥编号')
  };
  demand(confirmation.version === RECOVERY_VERSION, 'invalid_recovery_version', '恢复协议版本不符');
  instant(confirmation.acknowledgedAt, '确认时间');
  const signed = canonical(confirmation);
  return { confirmation, signed, digest: sha(signed) };
}

export function verifyConfirmation(trust, peer, envelope) {
  shape(envelope, ['confirmation', 'signature'], []);
  const parsed = confirmationRequest(envelope.confirmation);
  const { confirmation } = parsed;
  const signer = trust.messageKey(confirmation.from, confirmation.keyId);
  const at = instant(confirmation.acknowledgedAt, '确认时间');
  demand(signer && at >= signer.notBefore && at < signer.notAfter,
    'key_inactive', '恢复签名密钥在确认时点不适用', 403);
  const signatureBytes = Buffer.from(envelope.signature, 'base64');
  demand(signatureBytes.length === 64 && signatureBytes.toString('base64') === envelope.signature,
    'invalid_signature', '确认签名字节长度不符');
  demand(verify(null, Buffer.from(parsed.signed), signer.key, signatureBytes),
    'signature_unverified', '恢复确认签名未通过验证', 403);
  demand(peer === confirmation.from, 'station_binding', '连接站点与确认主体不符', 403);
  const route = trust.route(peer, confirmation.stream);
  return { ...parsed, route };
}

export function digestInventory(entries) {
  demand(Array.isArray(entries) && entries.length <= 10000, 'invalid_inventory', '本地清单为空或过大');
  const ordered = entries.map(entry => {
    shape(entry, ['sequence', 'id', 'digest']);
    return {
      sequence: entry.sequence,
      id: label(entry.id, '材料编号'),
      digest: hashText(entry.digest, '来件摘要')
    };
  }).sort((a, b) => a.sequence - b.sequence || a.id.localeCompare(b.id));
  for (let index = 0; index < ordered.length; index += 1) {
    if (index > 0) {
      demand(ordered[index].sequence !== ordered[index - 1].sequence, 'duplicate_value', '清单序号有重复');
    }
  }
  return { ordered, digest: sha(canonical(ordered)) };
}
