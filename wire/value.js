import { createHash } from 'node:crypto';

export class Refusal extends Error {
  constructor(code, status, message) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

export function demand(condition, code, message, status = 400) {
  if (!condition) {
    throw new Refusal(code, status, message);
  }
}

export function shape(raw, keys, optional = []) {
  demand(raw && typeof raw === 'object' && !Array.isArray(raw), 'bad_object', '输入应为对象');
  for (const key of keys) {
    demand(Object.hasOwn(raw, key), 'required_property', `缺少 ${key}`);
  }
  for (const key of Object.keys(raw)) {
    demand(keys.includes(key) || optional.includes(key), 'unknown_property', `未知属性 ${key}`);
  }
  return raw;
}

export function label(value, field) {
  demand(typeof value === 'string' && /^[a-z][a-z0-9-]{0,47}$/.test(value),
    'invalid_label', `${field} 应为字母开头的简短小写编号`);
  return value;
}

export function hashText(value, field) {
  demand(typeof value === 'string' && /^[a-f0-9]{64}$/.test(value),
    'invalid_hash', `${field} 应为小写 SHA-256`);
  return value;
}

export function safeNum(value, field, min, max = Number.MAX_SAFE_INTEGER) {
  demand(Number.isSafeInteger(value) && value >= min && value <= max,
    'invalid_integer', `${field} 不在整数范围内`);
  return value;
}

export function text(value, field, max) {
  demand(typeof value === 'string' && value.trim().length > 0 && value.length <= max
    && !/[\x00-\x1f\x7f]/.test(value), 'invalid_text', `${field} 为空、太长或含控制字符`);
  return value.trim();
}

export function instant(value, field) {
  demand(typeof value === 'string' && /^[2-9]\d{3}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value),
    'invalid_time', `${field} 应为 UTC 时间`);
  const millis = Date.parse(value);
  demand(Number.isFinite(millis) && new Date(millis).toISOString() === value,
    'invalid_time', `${field} 不是有效时间`);
  return millis;
}

export function member(value, field, possibilities) {
  demand(possibilities.includes(value), 'invalid_choice', `${field} 取值无效`);
  return value;
}

export function distinct(raw, field, validate, limit = 100) {
  demand(Array.isArray(raw) && raw.length > 0 && raw.length <= limit, 'invalid_array', `${field} 数量无效`);
  const values = raw.map(validate);
  demand(new Set(values).size === values.length, 'duplicate_value', `${field} 有重复值`);
  return values;
}

export function base64(value, field, maximum) {
  demand(typeof value === 'string' && value.length > 0 && value.length <= 4 * Math.ceil(maximum / 3),
    'invalid_bytes', `${field} 为空或超过长度限制`);
  const bytes = Buffer.from(value, 'base64');
  demand(bytes.length > 0 && bytes.length <= maximum && bytes.toString('base64') === value,
    'invalid_bytes', `${field} 必须使用标准 Base64`);
  return bytes;
}

export function canonical(value) {
  if (Array.isArray(value)) {
    return '[' + value.map(canonical).join(',') + ']';
  }
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
  }
  return JSON.stringify(value);
}

export function sha(value) {
  return createHash('sha256').update(value).digest('hex');
}

export function parseJson(bytes) {
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new Refusal('invalid_json', 400, '正文应为有效的 UTF-8 JSON');
  }
}
