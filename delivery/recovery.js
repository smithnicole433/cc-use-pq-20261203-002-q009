import { randomBytes, sign } from 'node:crypto';
import { LABELS, MAX_PAYLOAD_BYTES, MEDIA_TYPES } from '../wire/envelope.js';
import { canonical, demand, instant, label, member, sha, shape } from '../wire/value.js';
import {
  confirmationRequest,
  digestInventory,
  recoveryRequest,
  RECOVERY_VERSION
} from '../wire/recovery.js';
import { verifySealed } from '../gateway/recovery.js';
import { verifyReceipt } from '../ledger/receipt.js';

const anchorSchema = `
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
CREATE TABLE IF NOT EXISTS receiver_frames (
  stream TEXT NOT NULL,
  seq INTEGER NOT NULL,
  id TEXT NOT NULL,
  digest TEXT NOT NULL,
  state TEXT NOT NULL,
  PRIMARY KEY (stream, seq)
) STRICT;
`;

export function attachRecovery(db, identity, seal) {
  db.exec(anchorSchema);

  function scope(stream) {
    const name = label(stream, '传输流');
    demand(identity.allowed.has(name), 'unknown_stream', '发送簿没有该发送流', 403);
    return name;
  }

  function localInventory(stream) {
    const rows = db.prepare('SELECT seq,id,digest FROM outgoing WHERE stream=? ORDER BY seq').all(stream);
    return digestInventory(rows.map(row => ({ sequence: row.seq, id: row.id, digest: row.digest })));
  }

  function currentAnchor(stream) {
    const row = db.prepare('SELECT * FROM recovery_anchors WHERE stream=? ORDER BY watermark DESC, rowid DESC LIMIT 1')
      .get(stream);
    if (!row) {
      return null;
    }
    return {
      caseId: row.case_id,
      stream: row.stream,
      watermark: row.watermark,
      headDigest: row.head_digest,
      inventoryDigest: row.inventory_digest,
      anchor: {
        sealId: JSON.parse(row.anchor_json).sealId,
        digest: row.anchor_digest,
        signature: row.anchor_signature,
        statement: JSON.parse(row.anchor_json)
      },
      confirmedAt: row.confirmed_at
    };
  }

  function buildRequest(stream, requestedAt) {
    const route = scope(stream);
    instant(requestedAt, '恢复请求时间');
    const inventory = localInventory(route);
    const request = {
      version: RECOVERY_VERSION,
      from: identity.source,
      to: identity.destination,
      stream: route,
      nonce: randomBytes(16).toString('hex'),
      requestedAt,
      keyId: identity.keyId,
      inventoryDigest: inventory.digest,
      inventory: inventory.ordered
    };
    const parsed = recoveryRequest(request);
    const signature = sign(null, Buffer.from(parsed.signed), identity.key).toString('base64');
    return { route, request: parsed.request, signature, inventory: inventory.ordered };
  }

  function checkSealed(sealed, expectedKind) {
    demand(sealed && verifySealed(sealed, seal), 'unverified_recovery_seal',
      '恢复凭据印鉴无法验证', 409);
    demand(sealed.statement.kind === expectedKind, 'recovery_statement',
      '恢复凭据类型与请求不符', 409);
    const note = sealed.statement;
    demand(note.receiver === identity.destination && note.from === identity.source,
      'recovery_binding', '恢复凭据不属于本站收发范围', 409);
  }

  function reconcile(stream, report) {
    const route = scope(stream);
    checkSealed(report, 'recovery-report');
    const note = report.statement;
    demand(note.stream === route, 'recovery_binding', '恢复报告的传输流不匹配', 409);
    demand(/^[a-f0-9]{64}$/.test(note.requestDigest), 'recovery_binding',
      '恢复报告缺少对原请求的绑定摘要', 409);
    demand(/^[a-f0-9]{64}$/.test(note.caseId), 'recovery_binding', '恢复报告事件编号无效', 409);
    const local = localInventory(route);
    demand(note.claimedInventoryDigest === local.digest,
      'inventory_digest', '接收端核对的本地清单摘要与当前发送簿不一致', 409);
    const localBySeq = new Map(local.ordered.map(entry => [entry.sequence, entry]));
    const receiverBySeq = new Map(note.items.map(item => [item.sequence, item]));
    const shared = [];
    const receiverOnly = [];
    const localOnly = [];
    const mismatches = [];
    for (const item of note.items) {
      const mine = localBySeq.get(item.sequence);
      if (!mine) {
        receiverOnly.push(item);
      } else if (mine.id === item.id && mine.digest === item.digest) {
        shared.push(item);
      } else {
        mismatches.push({ sequence: item.sequence, receiver: item, local: mine });
      }
    }
    for (const mine of local.ordered) {
      if (!receiverBySeq.has(mine.sequence)) {
        localOnly.push(mine);
      }
    }
    const chainCheck = verifyLocalChain(route);
    const result = {
      caseId: note.caseId,
      stream: route,
      watermark: note.watermark,
      headDigest: note.headDigest,
      frozen: note.frozen,
      receiverInventoryDigest: note.inventoryDigest,
      shared,
      receiverOnly,
      localOnly,
      mismatches,
      blocked: note.frozen || mismatches.length > 0,
      chainCheck,
      report
    };
    if (mismatches.length > 0) {
      result.blockReason = {
        code: 'digest_mismatch',
        message: '本地副本与接收端正本摘要对不上，停办待双方审阅',
        mismatches
      };
    } else if (note.frozen) {
      result.blockReason = { code: 'stream_frozen', message: '接收端该流已保全，待安全复核' };
    }
    return result;
  }

  function verifyLocalChain(stream) {
    const rows = db.prepare('SELECT seq,digest,document,id FROM outgoing WHERE stream=? ORDER BY seq').all(stream);
    const issues = [];
    let preceding = '0'.repeat(64);
    for (const row of rows) {
      const document = JSON.parse(row.document);
      if (document.claims.prior !== preceding) {
        issues.push({ sequence: row.seq, code: 'local_chain_break' });
      }
      preceding = row.digest;
    }
    return { checked: rows.length, issues };
  }

  function buildConfirmation(stream, caseId, acknowledgedAt) {
    const route = scope(stream);
    const confirmation = {
      version: RECOVERY_VERSION,
      from: identity.source,
      to: identity.destination,
      stream: route,
      caseId,
      acknowledgedAt,
      keyId: identity.keyId
    };
    const parsed = confirmationRequest(confirmation);
    const signature = sign(null, Buffer.from(parsed.signed), identity.key).toString('base64');
    return { confirmation: parsed.confirmation, signature };
  }

  function adoptAnchor(stream, anchor) {
    const route = scope(stream);
    checkSealed(anchor, 'recovery-anchor');
    const note = anchor.statement;
    demand(note.stream === route, 'recovery_binding', '接续承诺的传输流不匹配', 409);
    const expectedInventory = localInventory(route);
    const receiverInventory = digestInventory(
      note.items.map(item => ({ sequence: item.sequence, id: item.id, digest: item.digest })));
    demand(note.inventoryDigest === receiverInventory.digest,
      'anchor_inventory', '接续承诺内的清单摘要与其帧清单不一致', 409);
    const localBySeq = new Map(expectedInventory.ordered.map(entry => [entry.sequence, entry]));
    for (const item of note.items) {
      const mine = localBySeq.get(item.sequence);
      if (mine) {
        demand(mine.id === item.id && mine.digest === item.digest,
          'anchor_digest_mismatch', '接续承诺与本地副本在共有帧上摘要不一致，不能接续', 409);
      }
    }
    const previous = currentAnchor(route);
    if (previous) {
      demand(note.watermark >= previous.watermark, 'anchor_regression', '新接续承诺的水位不能倒退', 409);
    }
    instant(note.acknowledgedAt, '接续承诺时间');
    db.prepare(`INSERT INTO recovery_anchors
      (case_id,stream,watermark,head_digest,anchor_digest,anchor_json,anchor_signature,
       inventory_digest,confirmed_at)
      VALUES (?,?,?,?,?,?,?,?,?)
      ON CONFLICT(case_id) DO UPDATE SET
        watermark=excluded.watermark,
        head_digest=excluded.head_digest,
        anchor_digest=excluded.anchor_digest,
        anchor_json=excluded.anchor_json,
        anchor_signature=excluded.anchor_signature,
        inventory_digest=excluded.inventory_digest,
        confirmed_at=excluded.confirmed_at`).run(
      note.caseId, route, note.watermark, note.headDigest, anchor.digest,
      JSON.stringify(anchor.statement), anchor.signature, note.inventoryDigest, note.acknowledgedAt);
    // 对端见过而本地副本没有的帧：只登记为"对端已知帧"引用（摘要可查），
    // 不进本地 outgoing，绝不把对端见过的材料凭空当作本地新发件。
    const knownSeqs = new Set(expectedInventory.ordered.map(entry => entry.sequence));
    for (const item of note.items) {
      if (!knownSeqs.has(item.sequence)) {
        db.prepare(`INSERT INTO receiver_frames(stream,seq,id,digest,state)
          VALUES (?,?,?,?,?)
          ON CONFLICT(stream,seq) DO UPDATE SET id=excluded.id,digest=excluded.digest,state=excluded.state`)
          .run(route, item.sequence, item.id, item.digest, item.state);
      }
    }
    return currentAnchor(route);
  }

  // 接续后，新序号必须高于"对端已知最大序号"，防止重用对端已用序号
  function receiverMaxSeq(route) {
    const row = db.prepare('SELECT max(seq) AS seq FROM receiver_frames WHERE stream=?').get(route);
    const anchor = currentAnchor(route);
    return Math.max(row?.seq ?? 0, anchor?.watermark ?? 0);
  }

  // 解析某序号前一帧的摘要：优先本地 outgoing，其次对端已知帧引用，最后锚点链尾
  function predecessorDigest(route, sequence) {
    const priorSeq = sequence - 1;
    const local = db.prepare('SELECT digest FROM outgoing WHERE stream=? AND seq=?').get(route, priorSeq);
    if (local) {
      return local.digest;
    }
    const remote = db.prepare('SELECT digest FROM receiver_frames WHERE stream=? AND seq=?')
      .get(route, priorSeq);
    if (remote) {
      return remote.digest;
    }
    const anchor = currentAnchor(route);
    if (anchor && priorSeq <= anchor.watermark) {
      return anchor.headDigest;
    }
    return '0'.repeat(64);
  }

  function nextSequence(stream) {
    const route = scope(stream);
    const anchor = currentAnchor(route);
    const last = db.prepare('SELECT seq FROM outgoing WHERE stream=? ORDER BY seq DESC LIMIT 1').get(route);
    const floor = anchor ? receiverMaxSeq(route) : 0;
    const base = Math.max(floor, last?.seq ?? 0);
    return { sequence: base + 1, anchor, floor };
  }

  function guardStaging(stream, sequence, priorDigest) {
    const route = scope(stream);
    const anchor = currentAnchor(route);
    if (!anchor) {
      return null;
    }
    const ceiling = receiverMaxSeq(route);
    demand(sequence > ceiling, 'sequence_reuse',
      '恢复接续后序号不得重用接收端已知（含暂存、隔离）的序号', 409);
    demand(priorDigest === predecessorDigest(route, sequence), 'anchor_head_mismatch',
      '接续帧的前帧摘要必须等于前一序号（本地或对端已知）的正式摘要', 409);
    return anchor;
  }

  function rework(stream, localSequence, at) {
    const route = scope(stream);
    const anchor = currentAnchor(route);
    demand(anchor, 'recovery_required', '重发续传前必须先落定双方确认的接续承诺', 409);
    const known = new Set(anchor.anchor.statement.items.map(item => item.sequence));
    // 对端已见过的序号（含暂存、隔离、放行、拒绝）一律不能当作新发件重发
    demand(!known.has(localSequence), 'rework_unneeded',
      '接收端正本已包含该序号，不能把见过的材料当作新发件', 409);
    const source = db.prepare('SELECT * FROM outgoing WHERE stream=? AND seq=?').get(route, localSequence);
    demand(source, 'not_staged', '指定的本地旧序号不存在', 404);
    // 对端未见过的本地件：原序号、原编号、原签名凭据仍可查证，按原帧重发以维持哈希链
    const document = JSON.parse(source.document);
    const envelope = {
      claims: document.claims,
      signature: document.signature,
      content: Buffer.from(source.payload).toString('base64')
    };
    return {
      mode: 'original-sequence',
      envelope,
      record: {
        id: source.id,
        sequence: source.seq,
        stream: route,
        digest: source.digest,
        anchor: anchor.caseId
      }
    };
  }

  function reissue(stream, localSequence, info, content, at) {
    const route = scope(stream);
    shape(info, ['id', 'mediaType', 'handling']);
    const id = label(info.id, '新材料编号');
    const mediaType = member(info.mediaType, '媒体类型', MEDIA_TYPES);
    const handling = member(info.handling, '处置标记', LABELS);
    demand(Buffer.isBuffer(content) && content.length > 0 && content.length <= MAX_PAYLOAD_BYTES,
      'packet_size', '发送内容超出协议范围');
    const source = db.prepare('SELECT * FROM outgoing WHERE stream=? AND seq=?').get(route, localSequence);
    demand(source, 'not_staged', '指定的本地旧序号不存在', 404);
    const anchor = currentAnchor(route);
    demand(anchor, 'recovery_required', '重签续传前必须先落定双方确认的接续承诺', 409);
    demand(localSequence > anchor.watermark, 'reissue_below_watermark',
      '水位以内的原凭证应原样重发，不能在低位重签', 409);
    const claim = db.prepare('SELECT 1 FROM outgoing WHERE stream=? AND id=?').get(route, id);
    demand(!claim, 'packet_id_used', '新材料编号已被占用', 409);
    const payloadDigest = sha(content);
    const requested = sha(canonical({ mediaType, handling, payloadDigest }));
    const duplicate = db.prepare('SELECT 1 FROM outgoing WHERE stream=? AND request_digest=?')
      .get(route, requested);
    demand(!duplicate, 'packet_id_used', '同样正文与声明已存在，应原样重发而非重签', 409);
    const { sequence } = nextSequence(route);
    const prior = predecessorDigest(route, sequence);
    guardStaging(route, sequence, prior);
    const claims = {
      version: 1, from: identity.source, to: identity.destination, stream: route,
      id, seq: sequence, prior, sentAt: at, keyId: identity.keyId,
      mediaType, handling, payloadDigest
    };
    const signed = Buffer.from(canonical(claims));
    const signature = sign(null, signed, identity.key).toString('base64');
    const digest = sha(signed);
    const document = JSON.stringify({ claims, signature });
    db.prepare(`INSERT INTO outgoing(stream,seq,id,digest,request_digest,payload,document)
      VALUES (?,?,?,?,?,?,?)`).run(route, sequence, id, digest, requested, content, document);
    return {
      mode: 'new-sequence',
      id,
      sequence,
      stream: route,
      digest,
      reissuedFrom: { sequence: source.seq, id: source.id, digest: source.digest },
      anchor: anchor.caseId
    };
  }

  return {
    buildRequest,
    reconcile,
    buildConfirmation,
    adoptAnchor,
    currentAnchor,
    nextSequence,
    predecessor: (stream, sequence) => predecessorDigest(scope(stream), sequence),
    hasAnchor: stream => currentAnchor(scope(stream)) !== null,
    guardStaging,
    rework,
    reissue,
    localInventory: stream => localInventory(scope(stream))
  };
}
