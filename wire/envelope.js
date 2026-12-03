import { base64, canonical, demand, hashText, instant, label, member, safeNum, sha, shape } from './value.js';

export const ZERO = '0'.repeat(64);
export const MAX_PAYLOAD_BYTES = 196_608;
export const MAX_WIRE_BYTES = 267_000;
export const MEDIA_TYPES = ['text/plain', 'application/pdf', 'image/png'];
export const LABELS = ['routine', 'review-required'];
const CLAIM_KEYS = ['version', 'from', 'to', 'stream', 'id', 'seq', 'prior', 'sentAt', 'keyId',
  'mediaType', 'handling', 'payloadDigest'];

export function packet(decoded) {
  const { claims: raw, signature, content } = shape(decoded, ['claims', 'signature', 'content']);
  shape(raw, CLAIM_KEYS);
  const claims = {
    version: safeNum(raw.version, '协议版本', 1, 1),
    from: label(raw.from, '来源站'),
    to: label(raw.to, '目的站'),
    stream: label(raw.stream, '传输流'),
    id: label(raw.id, '材料编号'),
    seq: safeNum(raw.seq, '序号', 1, 2_147_483_647),
    prior: hashText(raw.prior, '前帧摘要'),
    sentAt: raw.sentAt,
    keyId: label(raw.keyId, '签名密钥编号'),
    mediaType: member(raw.mediaType, '媒体类型', MEDIA_TYPES),
    handling: member(raw.handling, '处置标记', LABELS),
    payloadDigest: hashText(raw.payloadDigest, '正文摘要')
  };
  const sentAt = instant(claims.sentAt, '签发时间');
  const signatureBytes = base64(signature, '签名', 64);
  demand(signatureBytes.length === 64, 'invalid_signature', '签名字节长度不符');
  const bytes = base64(content, '材料正文', MAX_PAYLOAD_BYTES);
  const signed = canonical(claims);
  return { claims, bytes, sentAt, signature, signatureBytes, signed, digest: sha(signed) };
}

export function holds(envelope, localRoute) {
  const reasons = [];
  if (sha(envelope.bytes) !== envelope.claims.payloadDigest) {
    reasons.push('payload_digest');
    return reasons;
  }
  const type = envelope.claims.mediaType;
  if (!localRoute.mediaTypes.includes(type)) {
    reasons.push('unapproved_media');
  }
  if (!matchesMedia(type, envelope.bytes)) {
    reasons.push('media_mismatch');
  }
  if (envelope.claims.handling === 'review-required') {
    reasons.push('local_review');
  }
  return reasons;
}

function matchesMedia(type, bytes) {
  if (type === 'image/png') {
    return bytes.length >= 8 && bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  }
  if (type === 'application/pdf') {
    return bytes.subarray(0, 5).toString('ascii') === '%PDF-';
  }
  try {
    const document = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(document);
  } catch {
    return false;
  }
}
