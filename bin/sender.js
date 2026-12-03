import { createPublicKey } from 'node:crypto';
import { mkdir, readFile, stat } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { createLink } from '../delivery/link.js';
import { openSender } from '../delivery/sender.js';
import { MAX_PAYLOAD_BYTES } from '../wire/envelope.js';
import { demand, label, parseJson, shape } from '../wire/value.js';

async function bounded(file, limit) {
  const status = await stat(file);
  demand(status.isFile() && status.size <= limit, 'input_bounds', '输入文件不存在或太大');
  const bytes = await readFile(file);
  demand(bytes.length <= limit, 'input_bounds', '输入文件超过大小限制');
  return bytes;
}

async function main() {
  const [command, config, stream, id, ...extras] = process.argv.slice(2);
  demand(['stage', 'send', 'receipt'].includes(command) && config && stream && id,
    'sender_usage', '用法为 node bin/sender.js stage|send|receipt 配置文件 传输流 材料编号 [媒体类型 处置标记 文件]');
  const settings = parseJson(await bounded(config, 32_768));
  shape(settings, ['identity', 'database', 'signKey', 'receiverSeal', 'tls'],
    ['port', 'serverPin', 'servername']);
  shape(settings.tls, ['key', 'cert', 'ca']);
  shape(settings.receiverSeal, ['id', 'publicKey']);
  const directory = dirname(resolve(config));
  const file = pathname => resolve(directory, pathname);
  const key = createPublicKey(await bounded(file(settings.receiverSeal.publicKey), 8192));
  const receiver = { id: label(settings.receiverSeal.id, '接收章编号'), key };
  const database = file(settings.database);
  await mkdir(dirname(database), { recursive: true, mode: 0o700 });
  const sender = openSender(database, settings.identity, await bounded(file(settings.signKey), 8192), receiver);

  try {
    if (command === 'stage') {
      demand(extras.length === 3, 'sender_usage', '签发需要指定媒体类型、处置标记和文件');
      const [mediaType, handling, input] = extras;
      const bytes = await bounded(input, MAX_PAYLOAD_BYTES);
      console.log(JSON.stringify(sender.stage(stream, { id, mediaType, handling }, bytes), null, 2));
      return;
    }
    demand(extras.length === 0, 'sender_usage', '发件与查回执无额外参数');
    const link = createLink({
      port: settings.port,
      serverPin: settings.serverPin,
      servername: settings.servername,
      key: await bounded(file(settings.tls.key), 16_384),
      cert: await bounded(file(settings.tls.cert), 65_536),
      ca: await bounded(file(settings.tls.ca), 65_536)
    });
    const result = command === 'send' ? await link.transmit(sender.pending(stream, id)) : await link.receipt(stream, id);
    demand(!result.error && (result.data?.receipt || result.data?.alert),
      result.error?.code ?? 'receipt_missing', result.error?.message ?? '网关未返回可验证凭据', result.status);
    const note = result.data.alert ?? result.data.receipt;
    const recorded = sender.observe(stream, id, note);
    console.log(JSON.stringify(recorded, null, 2));
  } finally {
    sender.close();
  }
}

main().catch(error => {
  console.error(JSON.stringify({ error: { code: error.code ?? 'sender_failure', message: error.message } }));
  process.exitCode = 1;
});
