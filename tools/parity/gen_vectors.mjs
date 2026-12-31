#!/usr/bin/env node
// Extracts the protocol parsing functions from the reference Worker script and records
// golden vectors in crates/v2rayn-core/tests/parity/protocol_vectors.json.
//
// Usage: node tools/parity/gen_vectors.mjs [path/to/_worker.js] [output.json]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const workerPath = process.argv[2] || path.join(os.homedir(), '.capy/work/proto-scan/_worker.js');
const outPath = process.argv[3] || path.join(repoRoot, 'crates/v2rayn-core/tests/parity/protocol_vectors.json');

function extractFunction(source, name) {
  const markers = [`async function ${name}(`, `function ${name}(`];
  let start = -1;
  for (const marker of markers) {
    const idx = source.indexOf(marker);
    if (idx >= 0) {
      start = idx;
      break;
    }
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
    if (template) { if (c === '\\') { i++; continue; } if (c === '`') template = false; continue; }
    if (c === '/' && next === '/') { lineComment = true; i++; continue; }
    if (c === '/' && next === '*') { blockComment = true; i++; continue; }
    if (c === "'") { single = true; continue; }
    if (c === '"') { double = true; continue; }
    if (c === '`') { template = true; continue; }
    if (c === '{') depth++;
    else if (c === '}') {
      depth--;
      if (depth === 0) return source.slice(start, i + 1);
    }
  }
  throw new Error(`unterminated function: ${name}`);
}

const source = fs.readFileSync(workerPath, 'utf8');
const functionNames = [
  '读取十六进制半字节',
  '获取UUID字节',
  'UUID字节匹配',
  '数据转Uint8Array',
  '解析魏烈思请求',
  '解析木马请求',
  '是有效WS早期数据',
  '解码WS早期数据',
  'sha224',
];
const functions = functionNames.map((name) => extractFunction(source, name)).join('\n\n');
const moduleSource = `
const UUID字节缓存 = new Map();
const 魏烈思文本解码器 = new TextDecoder();
const 木马文本解码器 = new TextDecoder();
const WS早期数据最大字节 = 8 * 1024, WS早期数据最大头长度 = Math.ceil(WS早期数据最大字节 * 4 / 3) + 4;
${functions}
export { 解析魏烈思请求, 解析木马请求, 解码WS早期数据, 是有效WS早期数据, sha224, 获取UUID字节 };
`;
const tmpModule = path.join(os.tmpdir(), `v2rayn-worker-ref-${process.pid}.mjs`);
fs.writeFileSync(tmpModule, moduleSource);
const ref = await import(pathToFileURL(tmpModule).href);
fs.rmSync(tmpModule, { force: true });

const toHex = (bytes) => Buffer.from(bytes).toString('hex');
const fromHex = (hex) => Uint8Array.from(Buffer.from(hex, 'hex'));
const enc = new TextEncoder();

function uuidBytes(uuid) {
  const clean = uuid.replace(/-/g, '');
  return Uint8Array.from(Buffer.from(clean, 'hex'));
}

function buildVless({ uuid, version = 0, optLen = 0, addons = [], cmd = 1, port = 443, atyp = 3, addr = 'example.com', payload = [] }) {
  const out = [version, ...uuidBytes(uuid), optLen];
  for (let i = 0; i < optLen; i++) out.push(addons[i] ?? 0);
  out.push(cmd, (port >> 8) & 0xff, port & 0xff, atyp);
  if (atyp === 1) out.push(1, 2, 3, 4);
  else if (atyp === 2) { out.push(addr.length, ...enc.encode(addr)); }
  else if (atyp === 3) { for (let i = 0; i < 8; i++) out.push(0x20, 0x01, 0, i); }
  else if (atyp === 99) { out.push(0, 0, 0, 0); }
  out.push(...payload);
  return Uint8Array.from(out);
}

function buildTrojan({ password, cmd = 1, atyp = 1, addr = [1, 2, 3, 4], port = 80, payload = [], crlf = [0x0d, 0x0a], trailing = [0x0d, 0x0a] }) {
  const hash = ref.sha224(password);
  const out = [...enc.encode(hash), ...crlf, cmd, atyp];
  if (atyp === 1) out.push(...addr);
  else if (atyp === 3) out.push(addr.length, ...enc.encode(addr));
  else if (atyp === 4) for (let i = 0; i < 8; i++) out.push(0x20, 0x01, 0, i);
  else if (atyp === 2) out.push(...addr);
  out.push((port >> 8) & 0xff, port & 0xff, ...trailing, ...payload);
  return Uint8Array.from(out);
}

const uuid = 'b831381d-6324-4d53-ad4f-8cda48b30811';
const otherUuid = '00000000-0000-4000-8000-000000000000';
const password = uuid;

const vlessInputs = [];
const addVless = (name, data, u = uuid) => vlessInputs.push({ name, uuid: u, dataHex: toHex(data) });

addVless('valid_ipv4_tcp', buildVless({ uuid, atyp: 1, port: 80, payload: [...enc.encode('hello')] }));
addVless('valid_domain_tcp', buildVless({ uuid, atyp: 2, addr: 'example.com', port: 443 }));
addVless('valid_ipv6_tcp', buildVless({ uuid, atyp: 3, addr: 'ipv6', port: 8443, payload: [1, 2, 3] }));
addVless('valid_udp_53', buildVless({ uuid, atyp: 1, cmd: 2, port: 53, payload: [0, 5, 1, 2, 3, 4, 5] }));
addVless('valid_optlen3', buildVless({ uuid, optLen: 3, addons: [1, 2, 3], atyp: 1, port: 8080 }));
addVless('version_7', buildVless({ uuid, version: 7, atyp: 1, port: 8080 }));
addVless('wrong_uuid', buildVless({ uuid: otherUuid, atyp: 1, port: 80 }));
addVless('invalid_uuid_string', buildVless({ uuid, atyp: 1, port: 80 }), 'not-a-uuid');
addVless('short_0', new Uint8Array(0));
addVless('short_10', buildVless({ uuid, atyp: 1, port: 80 }).slice(0, 10));
addVless('short_23', buildVless({ uuid, atyp: 1, port: 80 }).slice(0, 23));
addVless('short_24', buildVless({ uuid, atyp: 1, port: 80 }).slice(0, 24));
addVless('truncated_after_cmd', buildVless({ uuid, atyp: 1, port: 80 }).slice(0, 19));
addVless('truncated_after_port', buildVless({ uuid, atyp: 1, port: 80 }).slice(0, 21));
addVless('bad_cmd_0', buildVless({ uuid, cmd: 0, atyp: 1, port: 80 }));
addVless('bad_cmd_3', buildVless({ uuid, cmd: 3, atyp: 1, port: 80 }));
addVless('bad_atyp_0', buildVless({ uuid, atyp: 0, port: 80, payload: [1, 2, 3, 4] }));
addVless('bad_atyp_99', buildVless({ uuid, atyp: 99, port: 80, payload: [1, 2, 3, 4] }));
addVless('truncated_ipv4', buildVless({ uuid, atyp: 1, port: 80 }).slice(0, 28));
addVless('empty_domain', buildVless({ uuid, atyp: 2, addr: '', port: 80, payload: [1, 2, 3, 4] }));
addVless('domain_truncated_len', buildVless({ uuid, atyp: 2, addr: 'example.com', port: 80 }).slice(0, 22));
addVless('domain_truncated_data', buildVless({ uuid, atyp: 2, addr: 'example.com', port: 80 }).slice(0, 26));
addVless('domain_invalid_utf8', (() => { const b = buildVless({ uuid, atyp: 2, addr: 'ab', port: 80, payload: [1, 2, 3, 4] }); b[23] = 0xff; b[24] = 0xfe; return b; })());
addVless('ipv6_truncated', buildVless({ uuid, atyp: 3, addr: 'ipv6', port: 80 }).slice(0, 30));
addVless('optlen_overruns', buildVless({ uuid, optLen: 30, addons: new Array(30).fill(0), atyp: 1, port: 80 }).slice(0, 30));

const trojanInputs = [];
const addTrojan = (name, data, pw = password) => trojanInputs.push({ name, password: pw, dataHex: toHex(data) });

addTrojan('valid_ipv4_tcp', buildTrojan({ password, port: 80, payload: [...enc.encode('hello')] }));
addTrojan('valid_domain_tcp', buildTrojan({ password, atyp: 3, addr: 'example.com', port: 443 }));
addTrojan('valid_ipv6_tcp', buildTrojan({ password, atyp: 4, port: 8443, payload: [9, 8, 7] }));
addTrojan('valid_udp_53', buildTrojan({ password, cmd: 3, atyp: 1, port: 53, payload: [0, 5, 1, 2, 3, 4, 5] }));
addTrojan('wrong_password', buildTrojan({ password: otherUuid, port: 80 }), password);
addTrojan('short_57', buildTrojan({ password, port: 80 }).slice(0, 57));
addTrojan('short_58', buildTrojan({ password, port: 80 }).slice(0, 58));
addTrojan('bad_crlf', buildTrojan({ password, port: 80, crlf: [0x0a, 0x0d] }));
addTrojan('bad_cmd_2', buildTrojan({ password, cmd: 2, port: 80 }));
addTrojan('bad_cmd_0', buildTrojan({ password, cmd: 0, port: 80 }));
addTrojan('bad_atyp_2', buildTrojan({ password, atyp: 2, addr: [1, 2], port: 80 }));
addTrojan('bad_atyp_5', buildTrojan({ password, atyp: 5, addr: [], port: 80 }));
addTrojan('empty_domain', buildTrojan({ password, atyp: 3, addr: '', port: 80 }));
addTrojan('truncated_s5_head', buildTrojan({ password, port: 80 }).slice(0, 63));
addTrojan('truncated_ipv4', buildTrojan({ password, port: 80 }).slice(0, 66));
addTrojan('truncated_domain_len', buildTrojan({ password, atyp: 3, addr: 'example.com', port: 80 }).slice(0, 60));
addTrojan('truncated_domain_data', buildTrojan({ password, atyp: 3, addr: 'example.com', port: 80 }).slice(0, 65));
addTrojan('domain_invalid_utf8', (() => { const b = buildTrojan({ password, atyp: 3, addr: 'ab', port: 80 }); b[61] = 0xff; b[62] = 0xfe; return b; })());
addTrojan('truncated_ipv6', buildTrojan({ password, atyp: 4, port: 80 }).slice(0, 70));
addTrojan('missing_trailing_crlf', buildTrojan({ password, port: 80 }).slice(0, 67));
addTrojan('payload_bytes', buildTrojan({ password, port: 443, payload: [0, 1, 2, 250, 251, 252] }));
addTrojan('unicode_password', buildTrojan({ password: '密码-pass', port: 443 }), '密码-pass');

const vlessVectors = vlessInputs.map((c) => {
  const result = ref.解析魏烈思请求(fromHex(c.dataHex), c.uuid);
  let expected;
  if (result.hasError) {
    expected = { hasError: true, message: result.message };
  } else {
    const raw = result.rawClientData;
    expected = {
      hasError: false,
      addressType: result.addressType,
      port: result.port,
      hostname: result.hostname,
      isUDP: result.isUDP,
      rawIndex: fromHex(c.dataHex).length - raw.length,
      version: result.version,
      rawClientDataHex: toHex(raw),
    };
  }
  return { name: c.name, uuid: c.uuid, dataHex: c.dataHex, expected };
});

const trojanVectors = trojanInputs.map((c) => {
  const result = ref.解析木马请求(fromHex(c.dataHex), c.password);
  let expected;
  if (result.hasError) {
    expected = { hasError: true, message: result.message };
  } else {
    const raw = result.rawClientData;
    expected = {
      hasError: false,
      addressType: result.addressType,
      port: result.port,
      hostname: result.hostname,
      isUDP: result.isUDP,
      rawIndex: fromHex(c.dataHex).length - raw.length,
      rawClientDataHex: toHex(raw),
    };
  }
  return { name: c.name, password: c.password, dataHex: c.dataHex, expected };
});

function b64url(bytes, pad = false) {
  let s = Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_');
  if (!pad) s = s.replace(/=+$/, '');
  return s;
}
function b64std(bytes) {
  return Buffer.from(bytes).toString('base64');
}

const earlyInputs = [];
const addEarly = (name, header) => earlyInputs.push({ name, header, uuid, password });

const vlessHeader = buildVless({ uuid, atyp: 1, port: 53, payload: [1, 2, 3] });
const trojanHeader = buildTrojan({ password, port: 80, payload: [4, 5, 6] });
addEarly('empty', '');
addEarly('vless_unpadded', b64url(vlessHeader));
addEarly('vless_padded', b64url(vlessHeader, true));
addEarly('vless_std_b64', b64std(vlessHeader));
addEarly('vless_plus_slash', b64std(new Uint8Array([...vlessHeader, 0xfb, 0xff])));
addEarly('trojan_unpadded', b64url(trojanHeader));
addEarly('trojan_padded', b64url(trojanHeader, true));
addEarly('wrong_uuid', b64url(buildVless({ uuid: otherUuid, atyp: 1, port: 53 })));
addEarly('wrong_trojan_password', b64url(buildTrojan({ password: otherUuid, port: 80 })));
addEarly('vless_17_bytes', b64url(vlessHeader.slice(0, 17)));
addEarly('vless_18_bytes', b64url(vlessHeader.slice(0, 18)));
addEarly('trojan_57_bytes', b64url(trojanHeader.slice(0, 57)));
addEarly('trojan_58_bytes', b64url(trojanHeader.slice(0, 58)));
addEarly('random_bytes', b64url(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])));
addEarly('invalid_base64', '!!!!not-base64!!!!');
addEarly('invalid_padding', 'A');
addEarly('whitespace', '   ');
addEarly('header_too_long', 'A'.repeat(10928));
addEarly('header_at_limit_garbage', 'A'.repeat(10927));
addEarly('decoded_over_8k', b64url(new Uint8Array([...vlessHeader, ...new Array(8192).fill(0x41)])));
addEarly('decoded_exactly_8k', b64url(new Uint8Array([...vlessHeader, ...new Array(8192 - vlessHeader.length).fill(0x41)])));
addEarly('vless_utf8_like', b64url(new Uint8Array([0, ...uuidBytes(uuid), 0, 1, 0, 53, 1, 1, 2, 3, 4, 0xff, 0xfe])));

const earlyVectors = earlyInputs.map((c) => {
  try {
    const result = ref.解码WS早期数据(c.header, c.uuid);
    return {
      name: c.name,
      header: c.header,
      uuid: c.uuid,
      password: c.password,
      expected: { error: null, bytesHex: result ? toHex(result) : null },
    };
  } catch (e) {
    return {
      name: c.name,
      header: c.header,
      uuid: c.uuid,
      password: c.password,
      expected: { error: String(e && e.message ? e.message : e), bytesHex: null },
    };
  }
});

const shaInputs = ['abc', '', uuid, '密码-pass', 'a'.repeat(200), 'The quick brown fox jumps over the lazy dog'];
const shaVectors = shaInputs.map((input) => ({ input, hex: ref.sha224(input) }));

const output = {
  source: '_worker.js (EDTunnel line, Version 2026-12-15 15:09:14)',
  generatedBy: 'tools/parity/gen_vectors.mjs',
  uuid,
  password,
  sha224: shaVectors,
  vlessParse: vlessVectors,
  trojanParse: trojanVectors,
  earlyData: earlyVectors,
};
fs.writeFileSync(outPath, JSON.stringify(output, null, 2) + '\n');
console.log(`wrote ${outPath}: sha224=${shaVectors.length} vless=${vlessVectors.length} trojan=${trojanVectors.length} early=${earlyVectors.length}`);
