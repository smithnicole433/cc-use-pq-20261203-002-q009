import { request } from 'node:https';
import { checkServerIdentity } from 'node:tls';
import { demand, hashText, label, parseJson, Refusal, safeNum } from '../wire/value.js';
import { fingerprint } from '../gateway/https.js';

const MAX_REPLY = 131_072;

export function createLink(raw) {
  const port = safeNum(raw.port, '接收端口', 1, 65535);
  const serverPin = hashText(raw.serverPin, '接收站 TLS 指纹');
  const servername = raw.servername ?? 'localhost';
  demand(typeof servername === 'string' && servername.length <= 253
    && /^[a-zA-Z0-9.-]+$/.test(servername), 'invalid_servername', '服务器证书名称无效');

  function call(method, path, body) {
    return new Promise((resolve, reject) => {
      const encoded = body === undefined ? null : Buffer.from(JSON.stringify(body));
      const headers = encoded ? { 'content-type': 'application/json', 'content-length': encoded.length } : {};
      const client = request({
        hostname: '127.0.0.1',
        servername,
        port,
        method,
        path,
        headers,
        key: raw.key,
        cert: raw.cert,
        ca: raw.ca,
        minVersion: 'TLSv1.3',
        rejectUnauthorized: true,
        agent: false,
        checkServerIdentity: (hostname, certificate) => {
          const certificateError = checkServerIdentity(hostname, certificate);
          if (certificateError) {
            return certificateError;
          }
          return fingerprint(certificate) === serverPin ? undefined
            : new Refusal('server_pin_mismatch', 403, '接收站证书指纹不符');
        }
      }, response => {
        let size = 0;
        const chunks = [];
        response.on('data', chunk => {
          size += chunk.length;
          if (size > MAX_REPLY) {
            response.destroy(new Refusal('oversize_receipt', 502, '返回的回执太大'));
            return;
          }
          chunks.push(chunk);
        });
        response.on('aborted', () => reject(new Refusal('receipt_incomplete', 502, '回执传输已中断')));
        response.on('error', reject);
        response.on('end', () => {
          try {
            const output = parseJson(Buffer.concat(chunks, size));
            resolve({ ...output, status: response.statusCode });
          } catch (error) {
            reject(error);
          }
        });
      });
      client.once('error', reject);
      client.setTimeout(6000, () => client.destroy(new Refusal('link_timeout', 504, '本次交换未在时窗内应答')));
      client.end(encoded ?? undefined);
    });
  }
  return {
    transmit(body) {
      return call('POST', '/v1/frames', body);
    },
    receipt(stream, id) {
      return call('GET', `/v1/receipts/${label(stream, '传输流')}/${label(id, '材料编号')}`);
    },
    recoveryOpen(body) {
      return call('POST', '/v1/recovery/requests', body);
    },
    recoveryConfirm(body) {
      return call('POST', '/v1/recovery/confirmations', body);
    },
    recoveryCase(caseId) {
      demand(/^[a-f0-9]{64}$/.test(caseId), 'invalid_case', '恢复事件编号无效');
      return call('GET', `/v1/recovery/cases/${caseId}`);
    }
  };
}
