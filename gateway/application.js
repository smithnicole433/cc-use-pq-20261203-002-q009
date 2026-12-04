import { readFileSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { connect } from '../ledger/database.js';
import { listHolding, releasedMaterials, verifyLedger, watermarkAudit } from '../ledger/inspection.js';
import { createSeal, verifyReceipt } from '../ledger/receipt.js';
import { buildTrust } from '../trust/registry.js';
import { demand, parseJson, safeNum, shape, text } from '../wire/value.js';
import { readReceipt, receive, reviewHeld } from './ingress.js';
import {
  confirmRecoveryCase,
  listRecoveryCases,
  openRecoveryCase,
  readRecoveryCase,
  verifySealed
} from './recovery.js';

function readLocal(path, max) {
  const info = statSync(path);
  demand(info.isFile() && info.size <= max, 'file_bounds', '配置附件不是可读取的小文件');
  const bytes = readFileSync(path);
  demand(bytes.length <= max, 'file_bounds', '配置附件超过大小限制');
  return bytes;
}

export function loadConfig(path) {
  const absolute = resolve(path);
  const settings = parseJson(readLocal(absolute, 384_000));
  shape(settings, ['trust', 'database', 'sealKey', 'tls'], ['port']);
  shape(settings.tls, ['key', 'cert', 'ca']);
  const base = dirname(absolute);
  function file(relative) {
    return resolve(base, text(relative, '本地文件路径', 2000));
  }
  return {
    trust: settings.trust,
    database: file(settings.database),
    port: settings.port === undefined ? 7443 : safeNum(settings.port, '端口', 0, 65535),
    signingMaterial() {
      return readLocal(file(settings.sealKey), 8192);
    },
    tls() {
      return {
        key: readLocal(file(settings.tls.key), 16_384),
        cert: readLocal(file(settings.tls.cert), 65_536),
        ca: readLocal(file(settings.tls.ca), 65_536)
      };
    }
  };
}

export function openGateway(settings, now = () => new Date().toISOString()) {
  const trust = buildTrust(settings.trust);
  const db = connect(settings.database, trust.fingerprint);
  let cachedSeal;
  function seal() {
    cachedSeal ??= createSeal(settings.signingMaterial(), trust.seal, trust.localStation);
    return cachedSeal;
  }
  return {
    assertReady() {
      seal();
    },
    checkPeer(pin) {
      return trust.fromCertificate(pin);
    },
    receive(pin, raw) {
      return receive(db, trust, seal(), pin, raw, now());
    },
    receipt(pin, streamId, id) {
      return readReceipt(db, trust, pin, streamId, id);
    },
    review(from, streamId, details) {
      return reviewHeld(db, trust, seal(), from, streamId, details, now());
    },
    holdings(from, streamId, filters = {}) {
      return listHolding(db, trust, from, streamId, filters);
    },
    export(from, streamId, filters = {}) {
      return releasedMaterials(db, trust, from, streamId, filters);
    },
    audit(filters = {}) {
      return verifyLedger(db, trust, filters);
    },
    auditStream(from, streamId, filters = {}) {
      return watermarkAudit(db, trust, from, streamId, filters);
    },
    verifySignature(proof) {
      return verifyReceipt(proof, trust.seal);
    },
    recoverOpen(pin, body) {
      return openRecoveryCase(db, trust, seal(), pin, body, now());
    },
    recoverRead(pin, caseId) {
      return readRecoveryCase(db, trust, pin, caseId);
    },
    recoverConfirm(pin, body) {
      return confirmRecoveryCase(db, trust, seal(), pin, body, now());
    },
    recoverList(from, streamId, filters = {}) {
      return listRecoveryCases(db, trust, from, streamId, filters);
    },
    verifyRecoverySealed(sealed) {
      return verifySealed(sealed, trust.seal);
    },
    close() {
      db.close();
    }
  };
}
