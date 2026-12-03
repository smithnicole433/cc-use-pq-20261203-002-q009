import { sign } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { openSender } from '../delivery/sender.js';
import { createLink } from '../delivery/link.js';
import { createTransport } from '../gateway/https.js';
import { openGateway } from '../gateway/application.js';
import { localAuthority, registry, sampleKeys } from '../samples/local-authority.js';
import { canonical, sha } from '../wire/value.js';
import { ZERO } from '../wire/envelope.js';

export const now = '2026-12-03T01:00:00.000Z';
export const fakePins = {
  factory: { pin: 'f'.repeat(64) },
  mediation: { pin: 'a'.repeat(64) }
};

export function fixture(t, actualTls = false) {
  const dir = mkdtempSync(join(tmpdir(), 'custody-case-'));
  const pins = actualTls ? localAuthority(dir) : fakePins;
  const factory = sampleKeys();
  const mediation = sampleKeys();
  const seal = sampleKeys();
  const trust = registry(pins, factory, mediation, seal);
  const database = join(dir, 'receiving.sqlite');
  let clock = now;
  const settings = { trust, database, signingMaterial: () => seal.privatePem };
  let receiver = openGateway(settings, () => clock);
  const senders = new Map();
  const servers = [];
  t.after(async () => {
    for (const server of servers) {
      await new Promise(resolve => server.close(resolve));
    }
    receiver.close();
    for (const sender of senders.values()) {
      sender.close();
    }
    rmSync(dir, { recursive: true, force: true });
  });

  return {
    dir, settings, pins, factory, mediation, seal,
    get gateway() {
      return receiver;
    },
    at(value) {
      clock = value;
    },
    reopen() {
      receiver.close();
      receiver = openGateway(settings, () => clock);
    },
    sendStation(source) {
      if (!senders.has(source)) {
        const streams = source === 'factory' ? ['design', 'identity'] : ['design'];
        const key = source === 'factory' ? factory : mediation;
        senders.set(source, openSender(join(dir, source + '.sqlite'),
          { source, destination: 'receiving', keyId: 'signing', streams }, key.privatePem,
          { id: 'receipt-seal', key: seal.publicKey }, () => clock));
      }
      return senders.get(source);
    },
    async transport() {
      const server = createTransport(receiver, pins.server);
      servers.push(server);
      server.listen(0, '127.0.0.1');
      await once(server, 'listening');
      return {
        client(source, overrides = {}) {
          return createLink({ ...pins[source], serverPin: pins.server.pin,
            port: server.address().port, ...overrides });
        }
      };
    }
  };
}

export function enc(key, patch = {}, value = '合成资料') {
  const bytes = typeof value === 'string' ? Buffer.from(value) : value;
  const claims = {
    version: 1, from: 'factory', to: 'receiving', stream: 'design', id: 'evidence-a',
    seq: 1, prior: ZERO, sentAt: now, keyId: 'signing', mediaType: 'text/plain',
    handling: 'routine', payloadDigest: sha(bytes), ...patch
  };
  const signature = sign(null, Buffer.from(canonical(claims)), key.privatePem).toString('base64');
  return { claims, signature, content: bytes.toString('base64') };
}

export const code = (name, status) => error => error.code === name && error.status === status;
