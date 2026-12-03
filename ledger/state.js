import { ZERO } from '../wire/envelope.js';
import { demand } from '../wire/value.js';

export function stream(db, route, create = false) {
  if (create) {
    db.run(`INSERT OR IGNORE INTO streams (route, durable_digest) VALUES (?, ?)`, route, ZERO);
  }
  const row = db.one('SELECT * FROM streams WHERE route=?', route);
  if (!row) {
    return null;
  }
  return {
    route,
    sequence: row.durable_seq,
    digest: row.durable_digest,
    frozen: Boolean(row.frozen),
    freezeEvidence: row.freeze_evidence && JSON.parse(row.freeze_evidence)
  };
}

function unpack(row) {
  if (!row) {
    return null;
  }
  return {
    route: row.route,
    id: row.id,
    sequence: row.seq,
    digest: row.digest,
    prior: row.prior,
    state: row.state,
    claims: JSON.parse(row.claim_json),
    signature: row.signature,
    pin: row.pin,
    firstSeen: row.first_seen,
    holds: JSON.parse(row.holds_json),
    releasedAtIndex: row.release_order
  };
}

const fields = 'route,id,seq,digest,prior,state,claim_json,signature,pin,first_seen,holds_json,release_order';

export function getAt(db, route, sequence) {
  return unpack(db.one(`SELECT ${fields} FROM packets WHERE route=? AND seq=?`, route, sequence));
}

export function getId(db, route, id) {
  return unpack(db.one(`SELECT ${fields} FROM packets WHERE route=? AND id=?`, route, id));
}

export function buffered(db, route, after, limit) {
  return db.all(`SELECT ${fields} FROM packets WHERE route=? AND seq>? AND state IN ('buffered','held')
    ORDER BY seq LIMIT ?`, route, after, limit).map(unpack);
}

export function appendPacket(db, route, envelope, at, pin, reasons) {
  const { claims } = envelope;
  db.run(`INSERT INTO packets (route,id,seq,digest,prior,state,claim_json,signature,pin,first_seen,body,holds_json)
    VALUES (?,?,?,?,?,'buffered',?,?,?,?,?,?)`,
  route, claims.id, claims.seq, envelope.digest, claims.prior, JSON.stringify(claims), envelope.signature,
  pin, at, envelope.bytes, JSON.stringify(reasons));
  return getAt(db, route, claims.seq);
}

export function setDisposition(db, item, state, ordering = null) {
  const row = db.run(`UPDATE packets SET state=?,release_order=? WHERE route=? AND seq=? AND state=?`,
    state, ordering, item.route, item.sequence, item.state);
  demand(row.changes === 1, 'stale_disposition', '材料处置状态已变化', 409);
}

export function advance(db, current, item) {
  const row = db.run(`UPDATE streams SET durable_seq=?, durable_digest=?
    WHERE route=? AND durable_seq=? AND durable_digest=? AND frozen=0`,
  item.sequence, item.digest, current.route, current.sequence, current.digest);
  demand(row.changes === 1, 'stale_watermark', '传输流水位已变化', 409);
}

export function freeze(db, route, evidence) {
  db.run(`UPDATE streams SET frozen=1, freeze_evidence=? WHERE route=? AND frozen=0`,
    JSON.stringify(evidence), route);
}

export function pageReleased(db, route, after, limit) {
  return db.all(`SELECT ${fields} FROM packets WHERE route=? AND release_order>?
    AND state='released' ORDER BY release_order LIMIT ?`, route, after, limit).map(unpack);
}
