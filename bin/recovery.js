import { mkdir } from 'node:fs/promises';
import { openSender } from '../delivery/sender.js';
import { bounded, loadSenderSetup, openLink } from '../delivery/config.js';
import { demand, parseJson } from '../wire/value.js';

const usage = {
  usage: 'node bin/recovery.js 命令 配置文件 传输流 [参数]',
  commands: [
    'request 配置文件 传输流                 签发并发送恢复请求，保存对账报告',
    'report 配置文件 传输流 事件编号          重新拉取指定恢复事件',
    'reconcile 配置文件 传输流 报告文件       仅本地核对恢复报告并列出正当待办',
    'confirm 配置文件 传输流 事件编号          双方确认并落定接续承诺',
    'anchor 配置文件 传输流                  查看当前接续水位',
    'rework 配置文件 传输流 旧序号                      按原序号原凭据重发对端未见件',
    'reissue 配置文件 传输流 旧序号 新材料编号 媒体类型 处置标记 文件  水位之后以新编号重签'
  ]
};

function output(data) {
  console.log(JSON.stringify(data, null, 2));
}

async function main() {
  const [action, config, stream, ...rest] = process.argv.slice(2);
  if (action === undefined || action === '--help') {
    output(usage);
    return;
  }
  demand(config && stream, 'recovery_usage', '需要指定配置文件和传输流');
  const setup = await loadSenderSetup(config);
  const { settings, file, database, receiver } = setup;
  await mkdir(database.slice(0, database.lastIndexOf('/')), { recursive: true, mode: 0o700 });
  const sender = openSender(database, settings.identity,
    await bounded(file(settings.signKey), 8192), receiver);
  try {
    const recovery = sender.recovery;
    const now = new Date().toISOString();
    if (action === 'request') {
      demand(rest.length === 0, 'recovery_usage', 'request 无额外参数');
      const link = await openLink(settings, file);
      const prepared = recovery.buildRequest(stream, now);
      const reply = await link.recoveryOpen({ request: prepared.request, signature: prepared.signature });
      demand(!reply.error, reply.error?.code ?? 'recovery_failed', reply.error?.message, reply.status);
      const outcome = reply.data;
      const reconciliation = recovery.reconcile(stream, outcome.report);
      output({
        delivered: true,
        status: reply.status,
        replayed: Boolean(outcome.replayed),
        caseId: outcome.caseId,
        state: outcome.state,
        blockReason: outcome.blockReason,
        reconciliation
      });
      return;
    }
    if (action === 'report') {
      const [caseId] = rest;
      demand(caseId, 'recovery_usage', '需要恢复事件编号');
      const link = await openLink(settings, file);
      const reply = await link.recoveryCase(caseId);
      demand(!reply.error, reply.error?.code ?? 'recovery_failed', reply.error?.message, reply.status);
      const outcome = reply.data;
      output({ case: outcome, reconciliation: recovery.reconcile(stream, outcome.report) });
      return;
    }
    if (action === 'reconcile') {
      const [reportPath] = rest;
      demand(reportPath, 'recovery_usage', '需要恢复报告文件');
      const sealed = parseJson(await bounded(reportPath, 1_048_576));
      output(recovery.reconcile(stream, sealed));
      return;
    }
    if (action === 'confirm') {
      const [caseId] = rest;
      demand(caseId, 'recovery_usage', '需要恢复事件编号');
      const link = await openLink(settings, file);
      const signed = recovery.buildConfirmation(stream, caseId, now);
      const reply = await link.recoveryConfirm(signed);
      demand(!reply.error, reply.error?.code ?? 'recovery_failed', reply.error?.message, reply.status);
      const outcome = reply.data;
      demand(outcome.anchor, 'anchor_missing', '接收端未返回接续承诺');
      const anchor = recovery.adoptAnchor(stream, outcome.anchor);
      output({ confirmed: true, replayed: Boolean(outcome.replayed), anchor });
      return;
    }
    if (action === 'anchor') {
      demand(rest.length === 0, 'recovery_usage', 'anchor 无额外参数');
      output({ stream, anchor: recovery.currentAnchor(stream), next: recovery.nextSequence(stream) });
      return;
    }
    if (action === 'rework') {
      const [oldSeqRaw] = rest;
      demand(oldSeqRaw, 'recovery_usage', '需要旧序号');
      const oldSeq = Number(oldSeqRaw);
      demand(Number.isSafeInteger(oldSeq) && oldSeq > 0, 'recovery_usage', '旧序号应为正整数');
      output(recovery.rework(stream, oldSeq, now));
      return;
    }
    if (action === 'reissue') {
      const [oldSeqRaw, newId, mediaType, handling, input] = rest;
      demand(oldSeqRaw && newId && mediaType && handling && input,
        'recovery_usage', '重签需要旧序号、新材料编号、媒体类型、处置标记和文件');
      const oldSeq = Number(oldSeqRaw);
      demand(Number.isSafeInteger(oldSeq) && oldSeq > 0, 'recovery_usage', '旧序号应为正整数');
      const content = await bounded(input, 196_608);
      output(recovery.reissue(stream, oldSeq,
        { id: newId, mediaType, handling }, content, now));
      return;
    }
    demand(false, 'recovery_usage', '未知恢复命令');
  } finally {
    sender.close();
  }
}

main().catch(error => {
  console.error(JSON.stringify({ error: { code: error.code ?? 'recovery_failure', message: error.message } }));
  process.exitCode = 1;
});
