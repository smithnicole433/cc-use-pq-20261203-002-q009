import { createPublicKey, verify } from 'node:crypto';
import { MEDIA_TYPES } from '../wire/envelope.js';
import { canonical, demand, distinct, hashText, instant, label, safeNum, sha, shape } from '../wire/value.js';

function publicSigner(pem) {
  demand(typeof pem === 'string' && pem.length <= 2048 && pem.startsWith('-----BEGIN PUBLIC KEY-----'),
    'bad_key', '登记的报文公钥应使用 PEM');
  let key;
  try {
    key = createPublicKey(pem);
  } catch {
    demand(false, 'bad_key', '无法读取报文公钥');
  }
  demand(key.asymmetricKeyType === 'ed25519', 'bad_key', '报文公钥须为 Ed25519');
  return key;
}

function trustStation(raw) {
  shape(raw, ['id', 'certificatePins', 'messageKeys']);
  const id = label(raw.id, '站点');
  const certificatePins = distinct(raw.certificatePins, 'TLS 指纹', item => hashText(item, 'TLS 指纹'), 8);
  demand(Array.isArray(raw.messageKeys) && raw.messageKeys.length > 0 && raw.messageKeys.length <= 8,
    'bad_key_list', '每站需要 1 到 8 个报文公钥');
  const keys = new Map();
  for (const item of raw.messageKeys) {
    shape(item, ['id', 'publicKey', 'notBefore', 'notAfter']);
    const keyId = label(item.id, '公钥编号');
    const notBefore = instant(item.notBefore, '启用时间');
    const notAfter = instant(item.notAfter, '停用时间');
    demand(notBefore < notAfter && !keys.has(keyId), 'bad_key_interval', '报文密钥生效区间或编号无效');
    const key = publicSigner(item.publicKey);
    keys.set(keyId, {
      key, notBefore, notAfter,
      fingerprint: sha(key.export({ type: 'spki', format: 'der' }))
    });
  }
  return { id, certificatePins, keys };
}

function nameFor(from, stream) {
  return `${from}/${stream}`;
}

export function buildTrust(raw) {
  shape(raw, ['localStation', 'maxAgeSeconds', 'futureSeconds', 'stations', 'routes', 'receiptSeal']);
  const localStation = label(raw.localStation, '接收站');
  const freshness = safeNum(raw.maxAgeSeconds, '接收窗口秒数', 1, 604800) * 1000;
  const future = safeNum(raw.futureSeconds, '可容忍时钟偏差秒数', 0, 300) * 1000;
  const stations = new Map();
  const byPin = new Map();
  const knownKeys = new Set();
  demand(Array.isArray(raw.stations) && raw.stations.length > 0 && raw.stations.length <= 100,
    'bad_station_list', '站点表为空或过大');
  for (const input of raw.stations) {
    const station = trustStation(input);
    demand(!stations.has(station.id) && station.id !== localStation,
      'invalid_station', '来源站重复或指向本接收站');
    stations.set(station.id, station);
    for (const { fingerprint } of station.keys.values()) {
      demand(!knownKeys.has(fingerprint), 'shared_message_key', '每个报文密钥只能绑定一个身份和编号');
      knownKeys.add(fingerprint);
    }
    for (const pin of station.certificatePins) {
      demand(!byPin.has(pin), 'shared_certificate', 'TLS 凭据的指纹须唯一归属');
      byPin.set(pin, station);
    }
  }
  const routes = new Map();
  demand(Array.isArray(raw.routes) && raw.routes.length > 0 && raw.routes.length <= 500,
    'bad_route_list', '路由表为空或过大');
  for (const line of raw.routes) {
    shape(line, ['from', 'stream', 'mediaTypes', 'maxAhead']);
    const from = label(line.from, '来源站');
    const stream = label(line.stream, '传输流');
    const maxAhead = safeNum(line.maxAhead, '最大暂存跨度', 1, 64);
    const mediaTypes = distinct(line.mediaTypes, '允许媒体类型', type => {
      demand(MEDIA_TYPES.includes(type), 'unknown_media', '路由中含未知媒体类型');
      return type;
    }, MEDIA_TYPES.length).sort();
    const key = nameFor(from, stream);
    demand(stations.has(from) && !routes.has(key), 'bad_route', '路由重复或来源站未登记');
    routes.set(key, { key, from, stream, maxAhead, mediaTypes });
  }
  shape(raw.receiptSeal, ['id', 'publicKey']);
  const sealId = label(raw.receiptSeal.id, '凭据印鉴编号');
  const sealKey = publicSigner(raw.receiptSeal.publicKey);
  const sealHash = sha(sealKey.export({ type: 'spki', format: 'der' }));
  demand(!knownKeys.has(sealHash), 'shared_receipt_key', '回执与来件应采用不同密钥');
  const fingerprint = sha(canonical({
    localStation,
    freshness,
    future,
    credentials: [...stations.values()].map(station => ({
      id: station.id,
      certificatePins: [...station.certificatePins].sort(),
      keys: [...station.keys.entries()].map(([id, key]) => ({
        id, fingerprint: key.fingerprint, notBefore: key.notBefore, notAfter: key.notAfter
      })).sort((a, b) => a.id.localeCompare(b.id))
    })).sort((a, b) => a.id.localeCompare(b.id)),
    routes: [...routes.values()].sort((a, b) => a.key.localeCompare(b.key)),
    sealId,
    sealHash
  }));
  return {
    localStation,
    fingerprint,
    seal: { id: sealId, key: sealKey },
    route(from, stream) {
      const found = routes.get(nameFor(from, stream));
      demand(found, 'route_unknown', '传输流未登记', 403);
      return found;
    },
    messageKey(from, keyId) {
      const station = stations.get(from);
      demand(station, 'station_not_allowed', '接收站未登记该来源站', 403);
      return station.keys.get(keyId) ?? null;
    },
    fromCertificate(pinned) {
      const station = byPin.get(pinned);
      demand(station, 'station_not_allowed', '接收站未登记该证书', 403);
      return station.id;
    },
    authenticate(peer, envelope) {
      const { claims } = envelope;
      const station = stations.get(peer);
      demand(station && peer === claims.from && claims.to === localStation,
        'station_binding', '连接站点与来件的通信范围不符', 403);
      const route = this.route(peer, claims.stream);
      const candidate = station.keys.get(claims.keyId);
      demand(candidate && envelope.sentAt >= candidate.notBefore && envelope.sentAt < candidate.notAfter,
        'key_inactive', '报文密钥在签发时点不适用', 403);
      demand(verify(null, Buffer.from(envelope.signed), candidate.key, envelope.signatureBytes),
        'signature_unverified', '报文签名未通过验证', 403);
      return route;
    },
    requireFresh(envelope, now) {
      const at = instant(now, '接收时间');
      demand(envelope.sentAt >= at - freshness && envelope.sentAt <= at + future,
        'packet_outside_window', '来件超出在线接收时窗', 422);
    }
  };
}

