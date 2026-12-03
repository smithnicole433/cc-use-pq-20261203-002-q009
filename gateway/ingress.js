import { holds, packet } from '../wire/envelope.js';
import { demand, hashText, instant, label, member, shape, text } from '../wire/value.js';
import { advance, appendPacket, freeze, getAt, getId, setDisposition, stream } from '../ledger/state.js';
import { dispositionFor, lastFor, signReceipt } from '../ledger/receipt.js';

function authenticatedFact(item) {
  return { digest: item.digest, claim: item.claims, signature: item.signature, pin: item.pin };
}

function freezeAt(db, seal, item, kind, at, facts) {
  const evidence = { kind, at, facts };
  freeze(db, item.route, evidence);
  return signReceipt(db, seal, item, 'frozen', at, evidence);
}

function bufferedDisposition(db, seal, item, at) {
  return signReceipt(db, seal, item, 'buffered', at, { firstSeen: item.firstSeen });
}

function release(db, seal, current, item, at, detail) {
  const proof = signReceipt(db, seal, item, 'released', at, detail);
  setDisposition(db, item, 'released', proof.index);
  advance(db, current, item);
  return proof;
}

export function drain(db, seal, route, at) {
  let current = stream(db, route);
  while (current && !current.frozen) {
    const next = getAt(db, route, current.sequence + 1);
    if (!next || next.state !== 'buffered') {
      return;
    }
    if (next.prior !== current.digest) {
      freezeAt(db, seal, next, 'chain_disagreement', at, {
        expectedPredecessor: current.digest,
        proposed: authenticatedFact(next)
      });
      return;
    }
    if (next.holds.length > 0) {
      setDisposition(db, next, 'held');
      signReceipt(db, seal, next, 'held', at, { reasons: next.holds });
      return;
    }
    release(db, seal, current, next, at, { source: 'policy', verifiedAt: next.firstSeen });
    current = stream(db, route);
  }
}

function findConflict(db, envelope, route) {
  const priorId = getId(db, route, envelope.claims.id);
  const priorSequence = getAt(db, route, envelope.claims.seq);
  return [priorId, priorSequence].filter(record => record && record.digest !== envelope.digest);
}

function response(db, route, id, replayed = false) {
  const current = stream(db, route);
  const outcome = dispositionFor(db, route, id);
  const last = lastFor(db, route, id);
  return {
    receipt: outcome,
    alert: last?.statement.kind === 'frozen' ? last : null,
    watermark: current.sequence,
    frozen: current.frozen,
    replayed
  };
}

export function receive(db, trust, seal, pin, body, at) {
  instant(at, '接收时间');
  const peer = trust.fromCertificate(hashText(pin, 'TLS 指纹'));
  const envelope = packet(body);
  const route = trust.authenticate(peer, envelope);
  const reasons = holds(envelope, route);
  demand(!reasons.includes('payload_digest'), 'payload_integrity', '材料正文与其签发摘要不一致', 422);
  const { claims } = envelope;
  return db.write(() => {
    const exact = getId(db, route.key, claims.id);
    if (exact?.digest === envelope.digest) {
      return response(db, route.key, claims.id, true);
    }
    trust.requireFresh(envelope, at);
    const current = stream(db, route.key, true);
    demand(!current.frozen, 'stream_frozen', '该传输流已保全，待安全复核', 409);
    const conflicting = findConflict(db, envelope, route.key);
    if (conflicting.length) {
      const item = { ...envelope, route: route.key, id: claims.id, sequence: claims.seq, pin };
      const originals = [...new Map(conflicting.map(record => [record.digest, record])).values()];
      const alert = freezeAt(db, seal, item, 'signed_conflict', at, {
        proposed: authenticatedFact(item),
        originals: originals.map(authenticatedFact)
      });
      return { receipt: null, alert, watermark: current.sequence, frozen: true, replayed: false };
    }
    demand(claims.seq > current.sequence && claims.seq <= current.sequence + route.maxAhead,
      'window_exceeded', '来件序号超出安全暂存窗口', 409);
    const item = appendPacket(db, route.key, envelope, at, pin, reasons);
    if (item.sequence > current.sequence + 1) {
      bufferedDisposition(db, seal, item, at);
    }
    drain(db, seal, route.key, at);
    return response(db, route.key, item.id);
  });
}

export function readReceipt(db, trust, pin, streamId, itemId) {
  const peer = trust.fromCertificate(hashText(pin, 'TLS 指纹'));
  const route = trust.route(peer, label(streamId, '传输流')).key;
  return db.read(() => {
    const id = label(itemId, '材料编号');
    const latest = lastFor(db, route, id);
    demand(latest, 'receipt_absent', '未找到本发送站的来件回执', 404);
    return response(db, route, id);
  });
}

export function reviewHeld(db, trust, seal, source, streamId, raw, at) {
  const route = trust.route(label(source, '来源站'), label(streamId, '传输流')).key;
  instant(at, '复核时间');
  shape(raw, ['id', 'digest', 'decision', 'operator', 'reason']);
  const id = label(raw.id, '材料编号');
  const digest = hashText(raw.digest, '来件摘要');
  const decision = member(raw.decision, '处置决定', ['release', 'deny']);
  const operator = label(raw.operator, '本地经办人');
  const reason = text(raw.reason, '经办说明', 400);
  return db.write(() => {
    const current = stream(db, route);
    const item = getId(db, route, id);
    demand(item && item.digest === digest, 'review_stale', '待复核材料或摘要已变化', 409);
    const previous = dispositionFor(db, route, id);
    if ((item.state === 'released' || item.state === 'denied') && previous?.statement.detail.operator === operator
        && previous.statement.detail.reason === reason && previous.statement.detail.decision === decision) {
      return { ...response(db, route, id, true), reviewed: previous };
    }
    demand(current && !current.frozen && item.state === 'held' && item.sequence === current.sequence + 1,
      'review_stale', '当前状态无法按本次复核提交', 409);
    const detail = { decision, operator, reason, priorHold: item.holds };
    let reviewed;
    if (decision === 'release') {
      demand(item.holds.length === 1 && item.holds[0] === 'local_review',
        'hard_hold', '协议或媒介校验拦截的来件不能放行', 409);
      reviewed = release(db, seal, current, item, at, detail);
    } else {
      reviewed = signReceipt(db, seal, item, 'denied', at, detail);
      setDisposition(db, item, 'denied');
      advance(db, current, item);
    }
    drain(db, seal, route, at);
    return { ...response(db, route, id), reviewed };
  });
}
