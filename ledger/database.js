import { DatabaseSync } from 'node:sqlite';
import { demand, Refusal } from '../wire/value.js';

const SCHEMA = `
CREATE TABLE bindings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  fingerprint TEXT NOT NULL
) STRICT;

CREATE TABLE streams (
  route TEXT PRIMARY KEY,
  durable_seq INTEGER NOT NULL DEFAULT 0,
  durable_digest TEXT NOT NULL,
  frozen INTEGER NOT NULL DEFAULT 0 CHECK (frozen IN (0,1)),
  freeze_evidence TEXT,
  CHECK ((frozen = 1) = (freeze_evidence IS NOT NULL))
) STRICT;

CREATE TABLE packets (
  route TEXT NOT NULL REFERENCES streams(route),
  id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  digest TEXT NOT NULL,
  prior TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('buffered','held','released','denied')),
  claim_json TEXT NOT NULL,
  signature TEXT NOT NULL,
  pin TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  body BLOB NOT NULL,
  holds_json TEXT NOT NULL,
  release_order INTEGER,
  PRIMARY KEY (route, seq),
  UNIQUE (route, id),
  UNIQUE (release_order)
) STRICT;
CREATE INDEX packet_by_state ON packets(route, state, seq);

CREATE TABLE signed_receipts (
  idx INTEGER PRIMARY KEY,
  route TEXT NOT NULL REFERENCES streams(route),
  seq INTEGER NOT NULL,
  id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('buffered','held','released','denied','frozen')),
  at TEXT NOT NULL,
  prior TEXT NOT NULL,
  digest TEXT NOT NULL UNIQUE,
  body_json TEXT NOT NULL,
  signature TEXT NOT NULL,
  seal TEXT NOT NULL
) STRICT;
CREATE INDEX receipts_by_packet ON signed_receipts(route, id, idx);

CREATE TABLE recovery_cases (
  case_id TEXT PRIMARY KEY,
  route TEXT NOT NULL,
  source_station TEXT NOT NULL,
  state TEXT NOT NULL,
  request_digest TEXT NOT NULL UNIQUE,
  request_json TEXT NOT NULL,
  request_signature TEXT NOT NULL,
  report_statement_json TEXT,
  report_seal TEXT,
  report_digest TEXT,
  report_signature TEXT,
  anchor_statement_json TEXT,
  anchor_seal TEXT,
  anchor_digest TEXT,
  anchor_signature TEXT,
  block_reason TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
) STRICT;
CREATE INDEX recovery_cases_by_route ON recovery_cases(route, updated_at);
`;

export function connect(file, fingerprint) {
  const sqlite = new DatabaseSync(file);
  try {
    sqlite.exec('PRAGMA busy_timeout=4000; PRAGMA foreign_keys=ON;');
    sqlite.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; BEGIN IMMEDIATE;');
    const version = sqlite.prepare('PRAGMA user_version').get().user_version;
    demand(version === 0 || version === 1, 'unsupported_store', '不支持的传输库版本', 500);
    if (version === 0) {
      sqlite.exec(SCHEMA);
      sqlite.prepare('INSERT INTO bindings(id,fingerprint) VALUES(1,?)').run(fingerprint);
      sqlite.exec('PRAGMA user_version=1');
    } else {
      const migrated = sqlite.prepare(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_cases'").get();
      if (!migrated) {
        sqlite.exec(`
CREATE TABLE recovery_cases (
  case_id TEXT PRIMARY KEY,
  route TEXT NOT NULL,
  source_station TEXT NOT NULL,
  state TEXT NOT NULL,
  request_digest TEXT NOT NULL UNIQUE,
  request_json TEXT NOT NULL,
  request_signature TEXT NOT NULL,
  report_statement_json TEXT,
  report_seal TEXT,
  report_digest TEXT,
  report_signature TEXT,
  anchor_statement_json TEXT,
  anchor_seal TEXT,
  anchor_digest TEXT,
  anchor_signature TEXT,
  block_reason TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
) STRICT;
CREATE INDEX recovery_cases_by_route ON recovery_cases(route, updated_at);`);
      }
    }
    const binding = sqlite.prepare('SELECT fingerprint FROM bindings WHERE id=1').get();
    demand(binding?.fingerprint === fingerprint, 'trust_binding_changed',
      '信任目录已变化，不能在已有传输库上静默替换', 409);
    sqlite.exec('COMMIT');
  } catch (error) {
    sqlite.close();
    throw error;
  }

  const cache = new Map();
  function statement(sql) {
    if (!cache.has(sql)) {
      cache.set(sql, sqlite.prepare(sql));
    }
    return cache.get(sql);
  }

  function transaction(begin, execute) {
    let active = false;
    try {
      sqlite.exec(begin);
      active = true;
      const result = execute();
      sqlite.exec('COMMIT');
      return result;
    } catch (error) {
      if (active) {
        sqlite.exec('ROLLBACK');
      }
      if (error.errcode === 5 || error.errcode === 517) {
        throw new Refusal('ledger_busy', 503, '传输库忙，可原样重试');
      }
      throw error;
    }
  }

  return {
    one(sql, ...params) {
      return statement(sql).get(...params);
    },
    all(sql, ...params) {
      return statement(sql).all(...params);
    },
    run(sql, ...params) {
      return statement(sql).run(...params);
    },
    write(execute) {
      return transaction('BEGIN IMMEDIATE', execute);
    },
    read(execute) {
      return transaction('BEGIN', execute);
    },
    close() {
      sqlite.close();
    }
  };
}
