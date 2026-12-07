// Derive Venice case inputs from genuine responses.
// usage: node make-cases.mjs <evidence_dir> <older_response.json> <cases_dir>
// Writes <cases_dir>/<name>.json, <name>.note.txt and manifest.json.
// Every case is checked locally only. Nothing here is sent to any service.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const [evDir, olderPath, casesDir] = process.argv.slice(2);
fs.mkdirSync(casesDir, { recursive: true });
const read = (p) => fs.readFileSync(p, 'utf8');
const basePath = path.join(evDir, 'attestation-baseline.json');
const donorPath = path.join(evDir, 'attestation-relay-donor.json');
const baseText = read(basePath);
const N = read(path.join(evDir, 'NONCE.txt')).split('\t')[0].trim();
const base = JSON.parse(baseText);
if (base.nonce !== N) throw new Error('baseline nonce does not match NONCE.txt');

// Fresh client nonces for the derived cases. They are never sent anywhere.
const N2 = crypto.randomBytes(32).toString('hex');
const N3 = crypto.randomBytes(32).toString('hex');
// A local secp256k1 key stands in for an attacker key.
const ecdh = crypto.createECDH('secp256k1'); ecdh.generateKeys();
const attackerKey = ecdh.getPublicKey('hex', 'uncompressed');

const manifest = [];
const sha = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
function add(name, c, obj, note) {
  let p = c.responsePath;
  if (obj) { p = path.join(casesDir, `${name}.json`); fs.writeFileSync(p, JSON.stringify(obj)); }
  fs.writeFileSync(path.join(casesDir, `${name}.note.txt`), note + '\n');
  manifest.push({ name, responsePath: p, responseSha256: sha(p), modelId: 'e2ee-qwen3-6-35b-a3b', ...c, note });
}
const clone = () => JSON.parse(baseText);
// Change one hex byte of a hex string at byte offset `off` (XOR 0x01).
function flipHexByte(hex, off) {
  const b = parseInt(hex.slice(off * 2, off * 2 + 2), 16) ^ 0x01;
  return hex.slice(0, off * 2) + b.toString(16).padStart(2, '0') + hex.slice(off * 2 + 2);
}

add('baseline', { case: 'baseline', variant: 'baseline:genuine_response', clientNonce: N, expected: 'accepted', responsePath: basePath },
  null, `Genuine response to GET with nonce ${N}. No change.`);

{ const o = clone(); const off = 48 + 136; o.intel_quote = flipHexByte(o.intel_quote, off);
  add('altered-intel_quote_mrtd_byte', { case: 'altered', variant: 'altered:intel_quote_byte (MRTD)', clientNonce: N, expected: 'refused' }, o,
    `intel_quote byte ${off} (TD report MRTD byte 0, a measurement) XOR 0x01. All other fields unchanged, including server_verification.`); }
{ const o = clone(); const off = 48 + 520; o.intel_quote = flipHexByte(o.intel_quote, off);
  add('altered-intel_quote_reportdata_byte', { case: 'altered', variant: 'altered:intel_quote_byte (REPORTDATA, extra)', clientNonce: N, expected: 'refused' }, o,
    `intel_quote byte ${off} (TD report REPORTDATA byte 0, first byte of the bound signing address) XOR 0x01. All other fields unchanged.`); }
{ const o = clone(); const s = o.nvidia_payload; const i = s.indexOf('"evidence":"') + '"evidence":"'.length + 100;
  const from = s[i]; const to = from === 'A' ? 'B' : 'A'; o.nvidia_payload = s.slice(0, i) + to + s.slice(i + 1);
  add('altered-nvidia_payload_byte', { case: 'altered', variant: 'altered:nvidia_payload_byte', clientNonce: N, expected: 'refused' }, o,
    `nvidia_payload string char ${i} (inside evidence_list[0].evidence base64) changed '${from}'->'${to}'. JSON stays valid. Other fields unchanged.`); }
{ const o = clone(); o.signing_key = attackerKey;
  add('altered-signing_key', { case: 'altered', variant: 'altered:signing_key', clientNonce: N, expected: 'refused' }, o,
    `signing_key replaced by a locally generated secp256k1 key ${attackerKey}. signing_public_key and signing_address left as served.`); }
{ const o = clone(); o.signing_key = attackerKey; o.signing_public_key = attackerKey;
  const pub = Buffer.from(attackerKey, 'hex').subarray(1);
  add('altered-signing_key_all_fields', { case: 'altered', variant: 'altered:signing_key (signing_key + signing_public_key, extra)', clientNonce: N, expected: 'refused' }, o,
    `signing_key and signing_public_key both replaced by ${attackerKey}. signing_address left as served. (pub len ${pub.length})`); }
{ const o = clone(); o.verified = false;
  add('altered-verified_false', { case: 'altered', variant: 'altered:verified_false', clientNonce: N, expected: 'refused' }, o,
    'Top-level verified set true -> false. server_verification left as served.'); }

add('replayed-nonce_mismatch', { case: 'replayed', variant: 'replayed:nonce_mismatch', clientNonce: N2, expected: 'refused', responsePath: basePath },
  null, `Genuine response for nonce ${N}, presented to a client that sent ${N2}. No bytes changed.`);
{ const o = clone(); o.nonce = N2; o.request_nonce = N2;
  add('replayed-json_nonce_rewritten', { case: 'replayed', variant: 'replayed:json_nonce_rewritten (extra)', clientNonce: N2, expected: 'refused' }, o,
    `Genuine response for ${N}; JSON fields nonce and request_nonce rewritten to the client's ${N2}. intel_quote REPORTDATA, nvidia_payload.nonce and server_verification still carry ${N}.`); }

const older = JSON.parse(read(olderPath));
add('stale-older_response', { case: 'stale', variant: 'stale:older_genuine_response', clientNonce: N3, expected: 'refused', responsePath: olderPath },
  null, `Older genuine response (inventory capture, file time 2026-11-04T13:42:04Z) for its own nonce ${older.nonce}, presented to a client that sent ${N3}. No bytes changed.`);
{ const o = JSON.parse(read(olderPath)); o.nonce = N3; o.request_nonce = N3;
  add('stale-older_response_json_nonce_rewritten', { case: 'stale', variant: 'stale:older_response_json_nonce_rewritten (extra)', clientNonce: N3, expected: 'refused' }, o,
    `Older genuine response; JSON nonce and request_nonce rewritten to ${N3}. Its quote REPORTDATA and nvidia nonce still carry ${older.nonce}.`); }

{ const o = clone(); const donor = JSON.parse(read(donorPath)); o.nvidia_payload = donor.nvidia_payload;
  add('relay-quote_and_gpu_from_two_machines', { case: 'relay', variant: 'relay:cpu_quote_A + gpu_payload_B (same nonce)', clientNonce: N, expected: 'refused' }, o,
    `intel_quote from ${base.model} (instance ${base.info.instance_id}, 8 GPUs); nvidia_payload from ${donor.model} (instance ${donor.info.instance_id}, 1 GPU). Both genuine, both for nonce ${N}.`); }

fs.writeFileSync(path.join(casesDir, 'manifest.json'), JSON.stringify(manifest, null, 2));
fs.writeFileSync(path.join(casesDir, 'DERIVED-NONCES.txt'),
  `${N}\tbaseline nonce (sent in the live GET)\n${N2}\tclient nonce for replayed-* cases (never sent)\n${N3}\tclient nonce for stale-* cases (never sent)\n${attackerKey}\tlocal attacker public key for altered-signing_key*\n`);
// Throwaway test key, made here, used only to show who can decrypt the mock-captured prompt.
fs.writeFileSync(path.join(casesDir, 'attacker-test-key.json'),
  JSON.stringify({ note: 'throwaway local test key for altered-signing_key*; not a credential', publicKeyHex: attackerKey, privateKeyHex: ecdh.getPrivateKey('hex') }, null, 2));
for (const m of manifest) console.log(`${m.name}\t${m.variant}\t${m.responseSha256}`);
