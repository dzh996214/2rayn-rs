#!/usr/bin/env node
// Extracts phase-2 protocol helpers (XHTTP padding validation and Shadowsocks AEAD key schedule)
// from the reference Worker script and records golden vectors in
// crates/v2rayn-core/tests/parity/phase2_vectors.json.
//
// Usage: node tools/parity/gen_phase2_vectors.mjs [path/to/_worker.js] [output.json]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';

// Node's WebCrypto rejects MD5 in subtle.digest; the Worker uses it for EVP_BytesToKey.
const origCrypto = globalThis.crypto;
const origSubtle = origCrypto.subtle;
Object.defineProperty(globalThis, 'crypto', {
  configurable: true,
  value: {
    getRandomValues: origCrypto.getRandomValues.bind(origCrypto),
    subtle: {
      digest: async (alg, data) => {
        if (String(alg).toUpperCase() === 'MD5') {
          return new Uint8Array(createHash('md5').update(new Uint8Array(data)).digest());
        }
        return origSubtle.digest(alg, data);
      },
      importKey: origSubtle.importKey.bind(origSubtle),
      exportKey: origSubtle.exportKey.bind(origSubtle),
      sign: origSubtle.sign.bind(origSubtle),
      encrypt: origSubtle.encrypt.bind(origSubtle),
      decrypt: origSubtle.decrypt.bind(origSubtle),
    },
  },
});

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const workerPath = process.argv[2] || path.join(os.homedir(), '.capy/work/proto-scan/_worker.js');
const outPath = process.argv[3] || path.join(repoRoot, 'crates/v2rayn-core/tests/parity/phase2_vectors.json');

function extractFunction(source, name) {
  const markers = [`async function ${name}(`, `function ${name}(`];
  let start = -1;
  for (const marker of markers) {
    const idx = source.indexOf(marker);
    if (idx >= 0) { start = idx; break; }
  }
  if (start < 0) throw new Error(`function not found: ${name}`);
  let i = source.indexOf('{', start);
  let depth = 0;
  let single = false, double = false, template = false, lineComment = false, blockComment = false;
  for (; i < source.length; i++) {
    const c = source[i];
    const next = source[i + 1];
    if (lineComment) { if (c === '\n') lineComment = false; continue; }
    if (blockComment) { if (c === '*' && next === '/') { blockComment = false; i++; } continue; }
    if (single) { if (c === '\\') { i++; continue; } if (c === "'") single = false; continue; }
    if (double) { if (c === '\\') { i++; continue; } if (c === '"') double = false; continue; }
    if (template) { if (c === '\\') { i++; continue; } if (c === '\u0060') template = false; continue; }
    if (c === '/' && next === '/') { lineComment = true; i++; continue; }
    if (c === '/' && next === '*') { blockComment = true; i++; continue; }
    if (c === "'") { single = true; continue; }
    if (c === '"') { double = true; continue; }
    if (c === '\u0060') { template = true; continue; }
    if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) return source.slice(start, i + 1); }
  }
  throw new Error(`unterminated function: ${name}`);
}

const source = fs.readFileSync(workerPath, 'utf8');
const names = [
  '获取本机标识',
  '校验埃克斯HTTP填充',
  'SS递增Nonce计数器',
  'SS派生主密钥',
  'SS派生会话密钥',
  'SSAEAD加密',
  'SSAEAD解密',
  '数据转Uint8Array',
  '拼接字节数据',
];
const functions = names.map((n) => extractFunction(source, n)).join('\n\n');
const moduleSource = `
const SSAEAD标签长度 = 16, SSNonce长度 = 12;
const SS子密钥信息 = new TextEncoder().encode('ss-subkey');
const SS文本编码器 = new TextEncoder(), SS文本解码器 = new TextDecoder(), SS主密钥缓存 = new Map();
${functions}
export { 获取本机标识, 校验埃克斯HTTP填充, SS递增Nonce计数器, SS派生主密钥, SS派生会话密钥, SSAEAD加密, SSAEAD解密, 数据转Uint8Array, 拼接字节数据 };
`;
const tmpModule = path.join(os.tmpdir(), `v2rayn-phase2-ref-${process.pid}.mjs`);
fs.writeFileSync(tmpModule, moduleSource);
const ref = await import(pathToFileURL(tmpModule).href);
fs.rmSync(tmpModule, { force: true });

const toHex = (bytes) => Buffer.from(bytes).toString('hex');
const enc = new TextEncoder();
const uuid = 'b831381d-6324-4d53-ad4f-8cda48b30811';
const password = uuid;

// ---- XHTTP ----
const identifiers = ref.获取本机标识(uuid);
const [headerName, key] = identifiers;
const b62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
function base62(seed, len) {
  let out = '';
  let x = seed >>> 0;
  for (let i = 0; i < len; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    out += b62[x % b62.length];
  }
  return out;
}
const p160 = base62(12345, 160);
const p130 = base62(54321, 130);
const p200 = base62(99999, 200);
const paddingCases = [
  { name: 'missing_header_missing_query', headerValue: null, queryValue: null },
  { name: 'missing_header_empty_query', headerValue: null, queryValue: '' },
  { name: 'missing_header_short_query', headerValue: null, queryValue: 'abc' },
  { name: 'missing_header_valid_query_160', headerValue: null, queryValue: p160 },
  { name: 'missing_header_invalid_long_query', headerValue: null, queryValue: 'a'.repeat(1400) },
  { name: 'raw_valid_base62_160', headerValue: p160, queryValue: null },
  { name: 'raw_valid_base62_200', headerValue: p200, queryValue: null },
  { name: 'raw_valid_zeros_1300', headerValue: '0'.repeat(1300), queryValue: null },
  { name: 'raw_valid_upper_1100', headerValue: 'A'.repeat(1100), queryValue: null },
  { name: 'raw_invalid_zeros_100', headerValue: '0'.repeat(100), queryValue: null },
  { name: 'raw_invalid_upper_100', headerValue: 'A'.repeat(100), queryValue: null },
  { name: 'raw_invalid_lower_100', headerValue: 'a'.repeat(100), queryValue: null },
  { name: 'raw_valid_lower_400', headerValue: 'a'.repeat(400), queryValue: null },
  { name: 'raw_invalid_long_1400', headerValue: 'a'.repeat(1400), queryValue: null },
  { name: 'raw_invalid_bang_50', headerValue: '!'.repeat(50), queryValue: null },
  { name: 'raw_invalid_upper_1200', headerValue: 'A'.repeat(1200), queryValue: null },
  { name: 'url_query_valid', headerValue: `https://x.invalid/?${key}=${p160}`, queryValue: null },
  { name: 'url_query_valid_130', headerValue: `https://x.invalid/?${key}=${p130}`, queryValue: null },
  { name: 'url_query_invalid_short', headerValue: `https://x.invalid/?${key}=abc`, queryValue: null },
  { name: 'url_query_invalid_long', headerValue: `https://x.invalid/?${key}=${'a'.repeat(1400)}`, queryValue: null },
  { name: 'url_relative_query_valid', headerValue: `/?${key}=${p160}`, queryValue: null },
  { name: 'url_wrong_key_valid_raw', headerValue: `https://x.invalid/?other=${p160}`, queryValue: null },
  { name: 'url_query_empty_value', headerValue: `https://x.invalid/?${key}=`, queryValue: null },
  { name: 'header_takes_precedence_over_query', headerValue: `https://x.invalid/?${key}=abc`, queryValue: p160 },
];
const paddingVectors = paddingCases.map((c) => {
  const request = {
    headers: { get: (name) => (name === headerName ? c.headerValue : null) },
    url: `https://example.com/x${c.queryValue !== null ? `?${key}=${c.queryValue}` : ''}`,
  };
  return {
    name: c.name,
    headerValue: c.headerValue,
    queryValue: c.queryValue,
    expectedValid: ref.校验埃克斯HTTP填充(request, headerName, key),
  };
});

// ---- Shadowsocks ----
const methods = [
  { method: 'aes-128-gcm', keyLen: 16, saltLen: 16, aesLength: 128, saltHex: toHex(Uint8Array.from({ length: 16 }, (_, i) => i)) },
  { method: 'aes-256-gcm', keyLen: 32, saltLen: 32, aesLength: 256, saltHex: toHex(Uint8Array.from({ length: 32 }, (_, i) => i)) },
];
const payload = enc.encode('hello shadowsocks over websocket');
const hmacKey = async (keyBytes) => crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
const hmacSha1 = async (keyBytes, data) => new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(keyBytes), data));
const ssVectors = [];
for (const m of methods) {
  const masterKey = await ref.SS派生主密钥(password, m.keyLen);
  const salt = Uint8Array.from(Buffer.from(m.saltHex, 'hex'));
  const prk = await hmacSha1(salt, masterKey);
  let prev = new Uint8Array(0);
  let subkey = new Uint8Array(0);
  let counter = 1;
  while (subkey.byteLength < m.keyLen) {
    const input = ref.拼接字节数据(prev, enc.encode('ss-subkey'), new Uint8Array([counter]));
    prev = await hmacSha1(prk, input);
    const next = new Uint8Array(subkey.byteLength + prev.byteLength);
    next.set(subkey, 0); next.set(prev, subkey.byteLength);
    subkey = next;
    counter += 1;
  }
  subkey = subkey.slice(0, m.keyLen);
  const config = { method: m.method, keyLen: m.keyLen, saltLen: m.saltLen, maxChunk: 0x3fff, aesLength: m.aesLength };
  const cryptoKey = await ref.SS派生会话密钥(config, masterKey, salt, ['encrypt']);
  const nonceCounter = new Uint8Array(12);
  const lengthPlain = new Uint8Array([(payload.length >> 8) & 0xff, payload.length & 0xff]);
  const lengthCipher = await ref.SSAEAD加密(cryptoKey, nonceCounter, lengthPlain);
  const payloadCipher = await ref.SSAEAD加密(cryptoKey, nonceCounter, payload);
  const frame = ref.拼接字节数据(salt, lengthCipher, payloadCipher);
  // Decrypt roundtrip through the reference decrypt path as a self-check.
  const decryptKey = await ref.SS派生会话密钥(config, masterKey, salt, ['decrypt']);
  const decNonce = new Uint8Array(12);
  const lenPlain = await ref.SSAEAD解密(decryptKey, decNonce, lengthCipher);
  const pt = await ref.SSAEAD解密(decryptKey, decNonce, payloadCipher);
  if (Buffer.from(pt).toString() !== 'hello shadowsocks over websocket') throw new Error('reference ss decrypt mismatch');
  if (lenPlain[0] !== 0 || lenPlain[1] !== payload.length) throw new Error('reference ss length mismatch');
  ssVectors.push({
    method: m.method,
    keyLen: m.keyLen,
    saltLen: m.saltLen,
    password,
    masterKeyHex: toHex(masterKey),
    saltHex: m.saltHex,
    subkeyHex: toHex(subkey),
    lengthPlainHex: toHex(lengthPlain),
    lengthCipherHex: toHex(lengthCipher),
    payloadPlainHex: toHex(payload),
    payloadCipherHex: toHex(payloadCipher),
    frameHex: toHex(frame),
    nonceAfterHex: toHex(nonceCounter),
  });
}

const output = {
  source: '_worker.js (EDTunnel line, Version 2026-12-15 15:09:14)',
  generatedBy: 'tools/parity/gen_phase2_vectors.mjs',
  uuid,
  password,
  xhttp: { headerName, key, paddingVectors },
  shadowsocks: ssVectors,
};
fs.writeFileSync(outPath, JSON.stringify(output, null, 2) + '\n');
console.log(`wrote ${outPath}: xhttpPadding=${paddingVectors.length} ss=${ssVectors.length}`);
