// Derive every case input from the genuine evidence. Local only: nothing here
// touches the network. Each derived file gets a one-line note in NOTES.txt.
//
// Usage: node make-cases.mjs <evidenceDir> <casesDir>
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [, , E, C] = process.argv;
const read = (f) => readFileSync(join(E, f), 'utf8');
const A_RAW = read('model-report-a.json');
const G_RAW = read('gateway-report.json');
const D_RAW = read('model-report-d-qwen.json');
const OLD_MODEL_RAW = read('older-model-report-probe.json');
const OLD_GW_RAW = read('older-gateway-report-inventory.json');
for (const raw of [A_RAW, G_RAW, D_RAW]) {
  if (JSON.stringify(JSON.parse(raw)) !== raw) throw new Error('JSON does not round-trip; edits would change formatting');
}
const notes = [];
const sha = (s) => createHash('sha256').update(s).digest('hex');

function save(name, obj, note) {
  const text = typeof obj === 'string' ? obj : JSON.stringify(obj);
  writeFileSync(join(C, name), text);
  notes.push(`${name}\tsha256=${sha(text)}\t${note}`);
}
const flipHexChar = (s, i) => {
  const c = s[i];
  const n = c === '0' ? '1' : c === 'f' ? 'e' : (parseInt(c, 16) ^ 1).toString(16);
  return { out: s.slice(0, i) + n + s.slice(i + 1), from: c, to: n };
};

// Fresh client nonces for the local cases. They are never sent to a server.
let caseNonces = {};
const nonceFile = join(C, 'CASE-NONCES.json');
if (existsSync(nonceFile)) caseNonces = JSON.parse(readFileSync(nonceFile, 'utf8'));
for (const k of ['stale_new_nonce', 'replayed_other_nonce', 'replayed_gateway_other_nonce']) {
  caseNonces[k] ??= randomBytes(32).toString('hex');
}
writeFileSync(nonceFile, JSON.stringify(caseNonces, null, 2));

// ---------- altered: model report A ----------
{
  const a = JSON.parse(A_RAW);
  const ac = a.model_attestations[0].info.tcb_info.app_compose;
  const needle = '"name": "dstack-nvidia-0.5.11"';
  const i = ac.indexOf(needle);
  if (i < 0) throw new Error('app_compose needle missing');
  a.model_attestations[0].info.tcb_info.app_compose = ac.replace(needle, '"name": "dstack-nvidia-0.5.12"');
  save('altered-app-compose.json', a, `model-report-a.json; model_attestations[0].info.tcb_info.app_compose: one byte "0.5.11" -> "0.5.12" at char ${i + needle.length - 2}`);
}
{
  const a = JSON.parse(A_RAW);
  const ev = a.model_attestations[0].event_log;
  const idx = ev.findIndex((e) => e.imr === 3 && e.event === 'compose-hash');
  const f = flipHexChar(ev[idx].event_payload, 0);
  ev[idx].event_payload = f.out;
  save('altered-event-log-payload.json', a, `model-report-a.json; model_attestations[0].event_log[${idx}] (RTMR3 compose-hash) event_payload hex char 0 "${f.from}" -> "${f.to}"; stored digest left as is`);
}
{
  const a = JSON.parse(A_RAW);
  const ev = a.model_attestations[0].event_log;
  const idx = ev.findIndex((e) => e.imr === 3 && e.event === 'compose-hash');
  const f = flipHexChar(ev[idx].event_payload, 0);
  ev[idx].event_payload = f.out;
  const t = Buffer.alloc(4);
  t.writeUInt32LE(ev[idx].event_type);
  ev[idx].digest = createHash('sha384')
    .update(Buffer.concat([t, Buffer.from(':'), Buffer.from(ev[idx].event), Buffer.from(':'), Buffer.from(f.out, 'hex')]))
    .digest('hex');
  save('altered-event-log-consistent.json', a, `model-report-a.json; event_log[${idx}] compose-hash payload hex char 0 "${f.from}" -> "${f.to}" AND its digest recomputed so the entry is self-consistent (tests the RTMR3 replay against the quote)`);
}
{
  const a = JSON.parse(A_RAW);
  const q = a.model_attestations[0].intel_quote;
  const buf = Buffer.from(q, 'hex');
  if (buf.readUInt16LE(0) !== 4 || buf.readUInt32LE(4) !== 0x81) throw new Error('not a TDX v4 quote');
  buf[184] ^= 0x01; // TD report body starts at 48; MRTD at body offset 136
  a.model_attestations[0].intel_quote = buf.toString('hex');
  save('altered-quote-mrtd.json', a, 'model-report-a.json; model_attestations[0].intel_quote byte 184 (first MRTD byte in the signed TD report) XOR 0x01');
}
{
  const a = JSON.parse(A_RAW);
  const buf = Buffer.from(a.model_attestations[0].intel_quote, 'hex');
  buf[636] ^= 0x01; // after 48 header + 584 body + 4-byte signature-data length
  a.model_attestations[0].intel_quote = buf.toString('hex');
  save('altered-quote-signature.json', a, 'model-report-a.json; model_attestations[0].intel_quote byte 636 (first byte of the ECDSA quote signature) XOR 0x01');
}
{
  const a = JSON.parse(A_RAW);
  const f = flipHexChar(a.model_attestations[0].info.tcb_info.mrtd, 0);
  a.model_attestations[0].info.tcb_info.mrtd = f.out;
  save('altered-tcb-info-mrtd-json.json', a, `model-report-a.json; model_attestations[0].info.tcb_info.mrtd (unsigned JSON copy, not the quote) hex char 0 "${f.from}" -> "${f.to}"`);
}
{
  const a = JSON.parse(A_RAW);
  const s = a.model_attestations[0].signing_address;
  const f = flipHexChar(s, s.length - 1);
  a.model_attestations[0].signing_address = f.out;
  save('altered-signing-address.json', a, `model-report-a.json; model_attestations[0].signing_address last hex char "${f.from}" -> "${f.to}"`);
}
{
  const a = JSON.parse(A_RAW);
  const s = a.model_attestations[0].signing_public_key;
  const f = flipHexChar(s, s.length - 1);
  a.model_attestations[0].signing_public_key = f.out;
  save('altered-signing-public-key.json', a, `model-report-a.json; model_attestations[0].signing_public_key last hex char "${f.from}" -> "${f.to}"`);
}
{
  const a = JSON.parse(A_RAW);
  const act = a.model_attestations[0].compose_manager_attestation.actions[0];
  const before = act.action;
  act.action = `${before.slice(0, -1)}${before.endsWith('d') ? 'e' : 'd'}`;
  save('altered-compose-manager-action.json', a, `model-report-a.json; compose_manager_attestation.actions[0].action "${before}" -> "${act.action}" (one byte)`);
}
{
  const a = JSON.parse(A_RAW);
  const p = a.model_attestations[0].nvidia_payload;
  const parsed = JSON.parse(p);
  const ev0 = parsed.evidence_list[0].evidence;
  const bytes = Buffer.from(ev0, 'base64');
  const off = 200; // inside the SPDM measurement record, before the trailing signature
  bytes[off] ^= 0x01;
  const ev0b = bytes.toString('base64');
  if (ev0b.length !== ev0.length || p.split(ev0).length !== 2) throw new Error('unsafe evidence edit');
  a.model_attestations[0].nvidia_payload = p.replace(ev0, ev0b);
  save('altered-nvidia-evidence.json', a, `model-report-a.json; nvidia_payload.evidence_list[0].evidence (base64 SPDM report, ${bytes.length} bytes) byte ${off} XOR 0x01; rest of the payload string byte-identical`);
}
{
  const a = JSON.parse(A_RAW);
  const p = a.model_attestations[0].nvidia_payload;
  if (!p.startsWith('{"nonce":"')) throw new Error('payload layout');
  const at = '{"nonce":"'.length;
  const f = flipHexChar(p, at);
  a.model_attestations[0].nvidia_payload = f.out;
  save('altered-nvidia-payload-nonce.json', a, `model-report-a.json; nvidia_payload top-level "nonce" hex char 0 "${f.from}" -> "${f.to}"`);
}
{
  const a = JSON.parse(A_RAW);
  delete a.model_attestations[0].nvidia_payload;
  save('altered-nvidia-payload-removed.json', a, 'model-report-a.json; model_attestations[0].nvidia_payload field deleted (GPU evidence stripped)');
}

// ---------- altered: gateway report ----------
{
  const g = JSON.parse(G_RAW);
  const ac = g.gateway_attestation.info.tcb_info.app_compose;
  const needle = '"name": "dstack-0.5.12"';
  if (!ac.includes(needle)) throw new Error('gateway needle');
  g.gateway_attestation.info.tcb_info.app_compose = ac.replace(needle, '"name": "dstack-0.5.13"');
  save('altered-gateway-app-compose.json', g, 'gateway-report.json; gateway_attestation.info.tcb_info.app_compose: one byte "dstack-0.5.12" -> "dstack-0.5.13"');
}
{
  const g = JSON.parse(G_RAW);
  const buf = Buffer.from(g.gateway_attestation.intel_quote, 'hex');
  buf[184] ^= 0x01;
  g.gateway_attestation.intel_quote = buf.toString('hex');
  save('altered-gateway-quote-mrtd.json', g, 'gateway-report.json; gateway_attestation.intel_quote byte 184 (first MRTD byte) XOR 0x01');
}

// ---------- replayed: nonce echo rewritten by a lying server ----------
{
  const g = JSON.parse(G_RAW);
  g.gateway_attestation.request_nonce = caseNonces.replayed_gateway_other_nonce;
  save('replayed-gateway-echo-rewritten.json', g, `gateway-report.json; gateway_attestation.request_nonce (unsigned echo) set to case nonce replayed_gateway_other_nonce; quote and report_data untouched`);
}
{
  const a = JSON.parse(A_RAW);
  a.model_attestations[0].request_nonce = caseNonces.replayed_other_nonce;
  save('replayed-model-echo-rewritten.json', a, 'model-report-a.json; model_attestations[0].request_nonce (unsigned echo) set to case nonce replayed_other_nonce; quote, compose-manager and GPU payload untouched');
}

{
  const a = JSON.parse(A_RAW);
  a.model_attestations[0].request_nonce = caseNonces.replayed_other_nonce;
  delete a.model_attestations[0].nvidia_payload;
  save('replayed-model-echo-rewritten-cpu-only.json', a, 'model-report-a.json; request_nonce (unsigned echo) set to case nonce replayed_other_nonce AND nvidia_payload deleted, so only the CPU path decides; quote untouched');
}

// ---------- relay pairings ----------
{
  const a = JSON.parse(A_RAW);
  const d = JSON.parse(D_RAW);
  a.model_attestations[0].nvidia_payload = d.model_attestations[0].nvidia_payload;
  save('relay-cpuA-gpuD.json', a, 'model-report-a.json (DeepSeek-abliterated CVM fccd496a, 8 GPUs) with nvidia_payload replaced by the byte-identical nvidia_payload of model-report-d-qwen.json (Qwen CVM 577bdf69, 1 other GPU); both reports answer nonce e7b14c9a...');
}
{
  const a = JSON.parse(A_RAW);
  const d = JSON.parse(D_RAW);
  d.model_attestations[0].nvidia_payload = a.model_attestations[0].nvidia_payload;
  save('relay-cpuD-gpuA.json', d, 'model-report-d-qwen.json (Qwen CVM 577bdf69) with nvidia_payload replaced by the byte-identical nvidia_payload of model-report-a.json (DeepSeek-abliterated CVM, 8 GPUs); same nonce');
}

writeFileSync(join(C, 'NOTES.txt'), `${notes.join('\n')}\n`);
console.log(notes.join('\n'));
console.log('case nonces', caseNonces);
void OLD_MODEL_RAW;
void OLD_GW_RAW;
