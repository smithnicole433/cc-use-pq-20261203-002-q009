import { createPublicKey } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { createLink } from './link.js';
import { demand, label, parseJson, shape } from '../wire/value.js';

export async function bounded(file, limit) {
  const status = await stat(file);
  demand(status.isFile() && status.size <= limit, 'input_bounds', '输入文件不存在或太大');
  const bytes = await readFile(file);
  demand(bytes.length <= limit, 'input_bounds', '输入文件超过大小限制');
  return bytes;
}

export async function loadSenderSetup(configPath) {
  const settings = parseJson(await bounded(configPath, 32_768));
  shape(settings, ['identity', 'database', 'signKey', 'receiverSeal', 'tls'],
    ['port', 'serverPin', 'servername']);
  shape(settings.tls, ['key', 'cert', 'ca']);
  shape(settings.receiverSeal, ['id', 'publicKey']);
  const directory = dirname(resolve(configPath));
  const file = pathname => resolve(directory, pathname);
  const key = createPublicKey(await bounded(file(settings.receiverSeal.publicKey), 8192));
  const receiver = { id: label(settings.receiverSeal.id, '接收章编号'), key };
  const database = file(settings.database);
  return { settings, directory, file, database, receiver };
}

export async function openLink(settings, file) {
  return createLink({
    port: settings.port,
    serverPin: settings.serverPin,
    servername: settings.servername,
    key: await bounded(file(settings.tls.key), 16_384),
    cert: await bounded(file(settings.tls.cert), 65_536),
    ca: await bounded(file(settings.tls.ca), 65_536)
  });
}
