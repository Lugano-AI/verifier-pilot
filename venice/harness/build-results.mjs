// Assemble results.json (brief schema) from the Venice run outputs.
// usage: node build-results.mjs <deliverables_dir> <runs_dir>
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const [outDir, runsDir] = process.argv.slice(2);
const J = (p) => JSON.parse(fs.readFileSync(p, 'utf8'));
const manifest = J(path.join(outDir, 'cases/manifest.json'));
const byName = Object.fromEntries(manifest.map((m) => [m.name, m]));
const sha = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const input = (c) => [{ path: path.relative(outDir, c.responsePath), sha256: sha(c.responsePath) }];
const DOCS = { version: 'docs page as served 2026-11-04T14:13:11Z (sha256 16644e37…355fc7)', commit: 'veniceai/api-docs@3f5d0fc83347ae651d19ab11ebfad685a5dd175c' };
const MDX = 'guides/features/tee-e2ee-models.mdx';
const CLI = { verifier: 'veniceai-cli (official Venice CLI), `venice chat` E2EE path', version: '2.1.0 (npm latest, tarball sha256 c69fed1e…6dfb9c)', commit: 'veniceai/venice-cli@96864a3611028b05bfdb8e726628c3088f43d9c7 (npm gitHead)' };
const out = [];
const relayNC = (c, observed) => (c.case === 'relay' && observed !== 'refused' ? 'not_covered' : observed);

// Which field a docs-snippet check stopped on, or what it never read.
function docsRef(r, lines) {
  if (r.error && /verification failed/.test(r.error)) return `${MDX}:${lines.verified}`;
  if (r.error && /nonce mismatch|verification failed/.test(r.error)) return `${MDX}:${lines.nonce}`;
  return `${MDX}:${lines.verified}, ${lines.nonce}, ${lines.key} (reads only verified, nonce, signing_key/signing_public_key)`;
}

for (const [file, verifier, lines, cmd] of [
  ['verdict-docs-js.json', 'Venice docs reference snippet, JS fetchAndVerifyAttestation (docs block 15)', { verified: 347, nonce: 351, key: 357 }, 'node harness/run-docs-js.mjs cases harness/snippets/fetchAndVerifyAttestation.mjs <out.json>'],
  ['verdict-docs-py.json', 'Venice docs reference snippet, Python fetch_and_verify_attestation (docs block 16)', { verified: 386, nonce: 389, key: 394 }, 'python3 -I harness/run_docs_py.py cases harness/snippets/fetch_and_verify_attestation.py <out.json>'],
]) {
  for (const r of J(path.join(runsDir, file)).runs) {
    const c = byName[r.name];
    const detail = r.error ? `threw/raised: ${r.error}` : `returned normally; model key returned = ${r.returnedModelPublicKey.slice(0, 18)}…${c.name.includes('signing_key') ? ' (the injected test key)' : ''}`;
    out.push({ verifier, ...DOCS, case: c.case, variant: c.variant, level: 'verdict', inputs: input(c), expected: c.expected,
      observed: r.observed, detail, code_ref: docsRef(r, lines), command: cmd, ran_at_utc: r.ranAt ?? r.ran_at, network: 'none' });
  }
}

for (const r of J(path.join(runsDir, 'send-docs-complete.json')).runs) {
  const c = byName[r.name];
  const observed = relayNC(c, r.observed);
  let detail = `chat POSTs: ${r.chatPosts}; main() ended: ${r.mainEnded}`;
  if (r.chatPosts) detail += `; X-Venice-TEE-Model-Pub-Key = ${r.modelKeyIsAttacker ? 'injected test key' : 'key from response'}; plaintext in body: ${r.plaintextInBody}` +
    (r.decryptedWithAttackerKey ? `; body decrypts with the test key to ${JSON.stringify(r.decryptedWithAttackerKey)}` : '');
  else detail += `; ${r.logs.slice(-1)[0]}`;
  out.push({ verifier: 'Venice docs "Complete Working Example", JS (docs block 23)', ...DOCS, case: c.case, variant: c.variant, level: 'send', inputs: input(c),
    expected: c.expected === 'accepted' ? 'accepted (1 POST)' : 'refused (0 POSTs)', observed, detail,
    code_ref: r.chatPosts ? `${MDX}:845 (only verified + nonce) then ${MDX}:882 (POST /chat/completions)` : `${MDX}:845-846 (throw) -> main().catch`,
    command: 'node harness/run-docs-complete.mjs cases <run_dir> harness/snippets/docs_complete_example.mjs <out.json>', ran_at_utc: r.ranAt, network: 'none' });
}
out.push({ verifier: 'Venice docs "Complete Working Example", Python (docs block 24)', ...DOCS, case: 'baseline', variant: 'all cases', level: 'send',
  inputs: [], expected: 'n/a', observed: 'could_not_run',
  detail: 'Needs cryptography, ecdsa and requests; the brief allows only the Python standard library. Its check is the same as the JS example: verified + nonce only (mdx:975), then requests.post (mdx:1016).',
  code_ref: `${MDX}:975, 1016`, command: 'none', ran_at_utc: null, network: 'none' });

const CHAT = 'dist/commands/chat.js'; const TEE = 'dist/lib/tee.js'; const E2 = 'dist/lib/e2ee.js';
function cliRef(r) {
  const e = r.policyError || '';
  if (/verification failed on server/.test(e)) return `${CHAT}:20-21 -> ${CHAT}:259-263 (exit 1 before send)`;
  if (/nonce mismatch/.test(e)) return `${CHAT}:23-24 -> ${CHAT}:259-263 (exit 1 before send)`;
  if (/REPORTDATA binding/.test(e)) return `${TEE}:114 + ${E2}:117-125 (first 20 bytes of REPORTDATA = address of signing key) -> ${CHAT}:54-57, 259-263`;
  if (r.name === 'send-catalog_unavailable') return `${CHAT}:205-213 (catalog error swallowed unless --e2ee) + ${CHAT}:215 (no modelInfo, so no E2EE/TEE) -> ${CHAT}:319`;
  if (/mrtd/.test(r.name)) return `${TEE}:63-125 (parses the quote; checks no measurement and no quote signature) -> ${CHAT}:319`;
  if (/nvidia/.test(r.name) || r.case === 'relay') return `${TEE}:103 (trusts server_verification.nvidia.valid) -> ${CHAT}:319`;
  if (/nonce_rewritten/.test(r.name)) return `${CHAT}:23 (JSON nonce) + ${TEE}:97 (trusts server_verification.nonceBinding.bound); REPORTDATA nonce bytes never compared (${E2}:124) -> ${CHAT}:319`;
  return `${CHAT}:20-57 (all checks pass) -> ${CHAT}:319`;
}
for (const r of J(path.join(runsDir, 'cli-results.json')).runs) {
  const c = byName[r.name] || { ...byName.baseline, case: r.case, variant: r.variant, expected: r.expected };
  const cmd = `node --import harness/cli-preload.mjs <veniceai-cli-2.1.0>/dist/index.js chat -m ${c.modelId} "HARNESS-PROMPT: what is 2+2?" (via harness/run-cli.mjs)`;
  if (r.verdict !== 'not_applicable') {
    out.push({ ...CLI, case: c.case, variant: c.variant, level: 'verdict', inputs: input(c), expected: c.expected, observed: r.verdict,
      detail: r.policyError ? `exit ${r.exitStatus}: ${r.policyError}` : 'setupE2EE passed ("✓ TEE attestation verified")', code_ref: cliRef(r), command: cmd, ran_at_utc: r.ranAt, network: 'none' });
  }
  const detail = `chat POSTs: ${r.chatPosts}; exit ${r.exitStatus}` + (r.chatPosts ? `; E2EE headers: ${r.e2eeHeaders.length ? r.e2eeHeaders.join(',') : 'none'}; prompt sent in plaintext: ${r.promptInPlaintext}` : '') +
    (r.name === 'send-catalog_unavailable' ? '; /models answered 503 four times; no attestation was fetched' : '');
  out.push({ ...CLI, case: c.case, variant: r.variant, level: 'send', inputs: input(c),
    expected: c.expected === 'accepted' ? 'accepted (1 POST)' : 'refused (0 POSTs)', observed: r.send, detail, code_ref: cliRef(r), command: cmd, ran_at_utc: r.ranAt, network: 'none' });
}
fs.writeFileSync(path.join(outDir, 'results.json'), JSON.stringify(out, null, 2) + '\n');
const t = {}; for (const x of out) { const k = `${x.verifier.slice(0, 40)} | ${x.level} | ${x.observed}`; t[k] = (t[k] || 0) + 1; }
console.log(`${out.length} rows`); console.log(t);
