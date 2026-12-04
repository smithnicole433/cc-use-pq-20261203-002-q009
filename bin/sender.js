import { mkdir } from 'node:fs/promises';
import { openSender } from '../delivery/sender.js';
import { MAX_PAYLOAD_BYTES } from '../wire/envelope.js';
import { demand } from '../wire/value.js';
import { bounded, loadSenderSetup, openLink } from '../delivery/config.js';

async function main() {
  const [command, config, stream, id, ...extras] = process.argv.slice(2);
  demand(['stage', 'send', 'receipt'].includes(command) && config && stream && id,
    'sender_usage', '用法为 node bin/sender.js stage|send|receipt 配置文件 传输流 材料编号 [媒体类型 处置标记 文件]');
  const setup = await loadSenderSetup(config);
  const { settings, file, database, receiver } = setup;
  await mkdir(database.slice(0, database.lastIndexOf('/')), { recursive: true, mode: 0o700 });
  const sender = openSender(database, settings.identity,
    await bounded(file(settings.signKey), 8192), receiver);

  try {
    if (command === 'stage') {
      demand(extras.length === 3, 'sender_usage', '签发需要指定媒体类型、处置标记和文件');
      const [mediaType, handling, input] = extras;
      const bytes = await bounded(input, MAX_PAYLOAD_BYTES);
      console.log(JSON.stringify(sender.stage(stream, { id, mediaType, handling }, bytes), null, 2));
      return;
    }
    demand(extras.length === 0, 'sender_usage', '发件与查回执无额外参数');
    const link = await openLink(settings, file);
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
