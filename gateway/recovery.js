import { verify } from 'node:crypto';
import { ZERO } from '../wire/envelope.js';
import { canonical, demand, instant, sha } from '../wire/value.js';
import { verifyConfirmation, verifyRecoveryRequest } from '../wire/recovery.js';
import { getAt, stream } from '../ledger/state.js';

export const RECOVERY_STATES = ['open', 'blocked', 'anchored'];

export function sealStatement(seal, statement) {
  const bound = Buffer.from(canonical({ sealId: seal.id, statement }));
  const digest = sha(bound);
  return { sealId: seal.id, digest, signature: seal.sign(bound) };
}

export function verifySealed(sealed, trustSeal) {
  if (!sealed || sealed.sealId !== trustSeal.id || typeof sealed.digest !== 'string'
      || typeof sealed.signature !== 'string' || !sealed.statement) {
    return false;
  }
  const bound = Buffer.from(canonical({ sealId: trustSeal.id, statement: sealed.statement }));
  const bytes = Buffer.from(sealed.signature, 'base64');
  return bytes.length === 64 && bytes.toString('base64') === sealed.signature
    && sha(bound) === sealed.digest
    && verify(null, bound, trustSeal.key, bytes);
}

function routeInventory(db, route) {
  const rows = db.all(`SELECT seq,id,digest,state FROM packets WHERE route=? ORDER BY seq`, route);
  const entries = rows.map(row => ({ sequence: row.seq, id: row.id, digest: row.digest }));
  const items = rows.map(row => ({ sequence: row.seq, id: row.id, digest: row.digest, state: row.state }));
  return { entries, items, digest: sha(canonical(entries)) };
}

function persistCase(db, data) {
  db.run(`INSERT INTO recovery_cases
    (case_id,route,source_station,state,request_digest,request_json,request_signature,
     report_statement_json,report_seal,report_digest,report_signature,
     anchor_statement_json,anchor_seal,anchor_digest,anchor_signature,
     block_reason,created_at,updated_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
  data.caseId, data.route, data.source, data.state, data.requestDigest,
  JSON.stringify(data.request), data.requestSignature,
  data.report ? JSON.stringify(data.report.statement) : null,
  data.report ? data.report.sealId : null,
  data.report ? data.report.digest : null,
  data.report ? data.report.signature : null,
  data.anchor ? JSON.stringify(data.anchor.statement) : null,
  data.anchor ? data.anchor.sealId : null,
  data.anchor ? data.anchor.digest : null,
  data.anchor ? data.anchor.signature : null,
  data.blockReason ? JSON.stringify(data.blockReason) : null,
  data.createdAt, data.updatedAt);
}

function sealedFrom(row, prefix) {
  const statement = row[`${prefix}_statement_json`];
  if (!statement) {
    return null;
  }
  return {
    sealId: row[`${prefix}_seal`],
    digest: row[`${prefix}_digest`],
    signature: row[`${prefix}_signature`],
    statement: JSON.parse(statement)
  };
}

function unpackCase(row) {
  if (!row) {
    return null;
  }
  return {
    caseId: row.case_id,
    route: row.route,
    source: row.source_station,
    state: row.state,
    requestDigest: row.request_digest,
    request: JSON.parse(row.request_json),
    requestSignature: row.request_signature,
    report: sealedFrom(row, 'report'),
    anchor: sealedFrom(row, 'anchor'),
    blockReason: row.block_reason ? JSON.parse(row.block_reason) : null,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
}

function presentCase(record) {
  return {
    caseId: record.caseId,
    route: record.route,
    state: record.state,
    request: record.request,
    report: record.report,
    anchor: record.anchor,
    blockReason: record.blockReason,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt
  };
}

function buildReport(seal, db, route, source, caseId, request, at, current, inventory) {
  const statement = {
    kind: 'recovery-report',
    receiver: seal.receiver,
    from: source,
    stream: request.stream,
    caseId,
    generatedAt: at,
    requestDigest: sha(canonical(request)),
    claimedInventoryDigest: request.inventoryDigest,
    watermark: current.sequence,
    headDigest: current.digest,
    frozen: current.frozen,
    inventoryDigest: inventory.digest,
    items: inventory.items
  };
  return { ...sealStatement(seal, statement), statement };
}

function detectBlock(current, inventory, db, route, claimedInventory) {
  if (current?.frozen) {
    return {
      code: 'stream_frozen',
      message: '该传输流处于保全状态，恢复前须先完成安全复核',
      at: current.freezeEvidence?.at ?? null,
      evidence: current.freezeEvidence ?? null
    };
  }
  // claimedInventory 为恢复请求内、经发送站 Ed25519 签名的本地清单。
  // 仅当同一序号在双方都有正式签发、但 id 或摘要互斥时才停办；
  // 发送方独有（接收端未见）的帧属于正当待办，不在此拦截，由发送方按原凭据重发。
  const claimed = new Map(claimedInventory.map(entry => [entry.sequence, entry]));
  for (const item of inventory.items) {
    const local = claimed.get(item.sequence);
    if (local && (local.id !== item.id || local.digest !== item.digest)) {
      const retained = getAt(db, route, item.sequence);
      return {
        code: 'digest_mismatch',
        message: '序号对应的正式签发与本地副本摘要不一致，停办待双方审阅',
        sequence: item.sequence,
        receiver: { id: item.id, digest: item.digest, state: item.state },
        local,
        receiverClaim: retained.claims,
        receiverSignature: retained.signature,
        receiverPin: retained.pin
      };
    }
  }
  return null;
}

export function openRecoveryCase(db, trust, seal, pin, body, at) {
  instant(at, '接收时间');
  const peer = trust.fromCertificate(pin);
  const signedInput = verifyRecoveryRequest(trust, peer, body);
  const { request, route } = signedInput;
  trust.requireFresh({ sentAt: instant(request.requestedAt, '恢复请求时间') }, at);
  return db.write(() => {
    const existing = db.one('SELECT * FROM recovery_cases WHERE request_digest=?', signedInput.digest);
    if (existing) {
      return { ...presentCase(unpackCase(existing)), replayed: true };
    }
    const caseId = sha(canonical({ route: route.key, requestDigest: signedInput.digest }));
    const current = stream(db, route.key, true)
      ?? { route: route.key, sequence: 0, digest: ZERO, frozen: false, freezeEvidence: null };
    const inventory = routeInventory(db, route.key);
    const blockReason = detectBlock(current, inventory, db, route.key, request.inventory);
    const state = blockReason ? 'blocked' : 'open';
    const report = buildReport(seal, db, route.key, peer, caseId, request, at, current, inventory);
    persistCase(db, {
      caseId, route: route.key, source: peer, state, request,
      requestDigest: signedInput.digest, requestSignature: body.signature,
      report, anchor: null, blockReason, createdAt: at, updatedAt: at
    });
    return presentCase(unpackCase(db.one('SELECT * FROM recovery_cases WHERE case_id=?', caseId)));
  });
}

export function readRecoveryCase(db, trust, pin, caseId) {
  const peer = trust.fromCertificate(pin);
  return db.read(() => {
    demand(typeof caseId === 'string' && /^[a-f0-9]{64}$/.test(caseId), 'invalid_case', '恢复事件编号无效');
    const row = db.one('SELECT * FROM recovery_cases WHERE case_id=?', caseId);
    demand(row, 'recovery_case_absent', '未找到恢复事件', 404);
    demand(row.source_station === peer, 'recovery_not_owner', '只能查询本发送站发起的恢复事件', 403);
    return presentCase(unpackCase(row));
  });
}

export function confirmRecoveryCase(db, trust, seal, pin, body, at) {
  instant(at, '接收时间');
  const peer = trust.fromCertificate(pin);
  const signedInput = verifyConfirmation(trust, peer, body);
  const { confirmation, route } = signedInput;
  trust.requireFresh({ sentAt: instant(confirmation.acknowledgedAt, '确认时间') }, at);
  return db.write(() => {
    const row = db.one('SELECT * FROM recovery_cases WHERE case_id=?', confirmation.caseId);
    demand(row, 'recovery_case_absent', '恢复事件不存在，无法确认接续', 404);
    demand(row.source_station === peer && row.route === route.key,
      'recovery_not_owner', '确认主体与恢复事件不符', 403);
    const record = unpackCase(row);
    if (record.state === 'anchored') {
      return { ...presentCase(record), replayed: true };
    }
    demand(record.state !== 'blocked', 'recovery_blocked', '恢复事件处于停办状态，不能生成接续承诺', 409);
    const current = stream(db, route.key, true)
      ?? { route: route.key, sequence: 0, digest: ZERO, frozen: false, freezeEvidence: null };
    demand(!current.frozen, 'stream_frozen', '该传输流已保全，不能接续', 409);
    const inventory = routeInventory(db, route.key);
    const blockReason = detectBlock(current, inventory, db, route.key, record.request.inventory);
    demand(!blockReason, 'recovery_blocked', '报告之后出现新的对不上摘要，恢复停办', 409);
    if (current.sequence > 0) {
      const head = getAt(db, route.key, current.sequence);
      demand(head && head.digest === current.digest,
        'watermark_integrity', '水位链尾与留存帧摘要不一致，不能生成接续承诺', 409);
      demand(inventory.items.some(item => item.sequence === current.sequence
        && item.digest === current.digest),
        'watermark_integrity', '接续清单未覆盖当前水位链尾', 409);
    }
    const statement = {
      kind: 'recovery-anchor',
      receiver: seal.receiver,
      from: peer,
      stream: confirmation.stream,
      caseId: confirmation.caseId,
      acknowledgedAt: at,
      confirmationDigest: signedInput.digest,
      watermark: current.sequence,
      headDigest: current.digest,
      inventoryDigest: inventory.digest,
      items: inventory.items
    };
    const anchor = { ...sealStatement(seal, statement), statement };
    const updated = db.run(`UPDATE recovery_cases SET state='anchored',
      anchor_statement_json=?, anchor_seal=?, anchor_digest=?, anchor_signature=?,
      block_reason=NULL, updated_at=? WHERE case_id=? AND state='open'`,
    JSON.stringify(statement), anchor.sealId, anchor.digest, anchor.signature,
    at, confirmation.caseId);
    demand(updated.changes === 1, 'recovery_stale', '恢复事件状态已变化', 409);
    return presentCase(unpackCase(db.one('SELECT * FROM recovery_cases WHERE case_id=?', confirmation.caseId)));
  });
}

export function listRecoveryCases(db, trust, source, streamId, filters = {}) {
  const route = trust.route(source, streamId);
  const limit = filters.limit ?? 25;
  const after = filters.after ?? 0;
  return db.read(() => {
    const rows = db.all(
      `SELECT * FROM recovery_cases WHERE route=? ORDER BY rowid LIMIT ? OFFSET ?`,
      route.key, limit + 1, after);
    const items = rows.slice(0, limit).map(unpackCase).map(presentCase);
    return { route: route.key, items, next: rows.length > limit ? after + limit : null };
  });
}
