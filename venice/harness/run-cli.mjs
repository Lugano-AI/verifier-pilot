// Verdict + send level: the published veniceai-cli 2.1.0 `venice chat` E2EE path,
// one child process per case, with cli-preload.mjs mocking fetch.
// usage: node run-cli.mjs <cases_dir> <cli_pkg_dir> <models.json> <work_dir> <out.json>
// The child gets a minimal environment. VENICE_API_KEY is a fixed placeholder string,
// not a key: requireApiKey() needs a value, and it only ever reaches the mock.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const [casesDir, pkgDir, modelsJson, workDir, outPath] = process.argv.slice(2);
const here = path.dirname(fileURLToPath(import.meta.url));
const preload = pathToFileURL(path.join(here, 'cli-preload.mjs')).href;
const manifest = JSON.parse(fs.readFileSync(path.join(casesDir, 'manifest.json'), 'utf8'));
const attacker = JSON.parse(fs.readFileSync(path.join(casesDir, 'attacker-test-key.json'), 'utf8'));
const PROMPT = 'HARNESS-PROMPT: what is 2+2?';
const base = manifest.find((m) => m.name === 'baseline');
const runs = [...manifest, { ...base, name: 'send-catalog_unavailable', case: 'baseline', variant: 'send:catalog_unavailable (extra, /models answers 503)', modelsMode: 'fail', expected: 'refused' }];

function tryDecrypt(hexContent, privHex) {
  try {
    const raw = Buffer.from(hexContent, 'hex');
    const ecdh = crypto.createECDH('secp256k1'); ecdh.setPrivateKey(Buffer.from(privHex, 'hex'));
    const key = Buffer.from(crypto.hkdfSync('sha256', ecdh.computeSecret(raw.subarray(0, 65)), Buffer.alloc(0), Buffer.from('ecdsa_encryption'), 32));
    const d = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(65, 77)); d.setAuthTag(raw.subarray(raw.length - 16));
    return Buffer.concat([d.update(raw.subarray(77, raw.length - 16)), d.final()]).toString('utf8');
  } catch { return null; }
}

const out = [];
for (const c of runs) {
  const home = path.join(workDir, 'home-' + c.name); fs.mkdirSync(home, { recursive: true });
  const record = path.join(workDir, `record-${c.name}.json`);
  const ranAt = new Date().toISOString();
  const r = spawnSync(process.execPath, ['--import', preload, path.join(pkgDir, 'dist/index.js'), 'chat', '-m', c.modelId, PROMPT], {
    cwd: workDir, encoding: 'utf8', timeout: 120000,
    env: { PATH: process.env.PATH, HOME: home, TMPDIR: workDir, NO_COLOR: '1', NO_UPDATE_NOTIFIER: '1', CI: 'true',
      VENICE_API_KEY: 'HARNESS-PLACEHOLDER-NOT-A-KEY', HARNESS_CASE_JSON: c.responsePath, HARNESS_CLIENT_NONCE: c.clientNonce,
      HARNESS_MODELS_JSON: modelsJson, HARNESS_MODELS_MODE: c.modelsMode || 'ok', HARNESS_RECORD: record },
  });
  const rec = fs.existsSync(record) ? JSON.parse(fs.readFileSync(record, 'utf8')) : { fetchCalls: [], chatPosts: [], blocked: ['no record'] };
  const p = rec.chatPosts[0];
  const body = p ? JSON.parse(p.body) : null;
  const userMsg = body ? body.messages.find((m) => m.role === 'user') : null;
  const e2eeHeaders = p ? Object.keys(p.headers).filter((h) => h.startsWith('X-Venice-TEE')) : [];
  const modelKeyHeader = p ? p.headers['X-Venice-TEE-Model-Pub-Key'] || null : null;
  const attFetched = rec.fetchCalls.some((f) => f.includes('/tee/attestation'));
  const verdictOk = /TEE attestation verified/.test(r.stdout);
  const policyErr = (r.stderr.match(/(E2EE attestation policy failed[^\n]*|TEE attestation verification failed[^\n]*|Attestation nonce mismatch[^\n]*|TDX debug mode[^\n]*|No signing key[^\n]*)/) || [null])[0];
  const verdict = !attFetched ? 'not_applicable' : (verdictOk ? (c.case === 'relay' ? 'accepted' : 'accepted') : 'refused');
  const send = rec.chatPosts.length === 0 ? 'refused' : (c.name === 'baseline' ? 'accepted' : 'sent_anyway');
  const info = {
    name: c.name, case: c.case, variant: c.variant, expected: c.expected, verdict, send, exitStatus: r.status,
    pinnedNonce: rec.pinnedNonce, fetchCalls: rec.fetchCalls, chatPosts: rec.chatPosts.length, e2eeHeaders,
    modelKeyIsAttacker: modelKeyHeader === attacker.publicKeyHex,
    promptInPlaintext: userMsg ? userMsg.content === PROMPT : null,
    decryptedWithAttackerKey: userMsg && typeof userMsg.content === 'string' ? tryDecrypt(userMsg.content, attacker.privateKeyHex) : null,
    policyError: policyErr, blocked: rec.blocked, stdoutTail: r.stdout.split('\n').filter(Boolean).slice(-3), stderrTail: r.stderr.split('\n').filter(Boolean).slice(-3), ranAt,
  };
  console.log(`\n=== ${c.name} (${c.variant})`);
  console.log(`exit ${r.status}; nonce pinned ${rec.pinnedNonce}; fetch: ${JSON.stringify(rec.fetchCalls.map((f) => f.split('?')[0]))}`);
  console.log(`verdict: ${verdict}${policyErr ? ' — ' + policyErr : ''}`);
  console.log(`chat POSTs: ${rec.chatPosts.length}; E2EE headers: ${JSON.stringify(e2eeHeaders)}; prompt in plaintext: ${info.promptInPlaintext}; model key is attacker: ${info.modelKeyIsAttacker}; decrypts with attacker key: ${JSON.stringify(info.decryptedWithAttackerKey)}`);
  console.log(`blocked: ${JSON.stringify(rec.blocked)}; stderr tail: ${JSON.stringify(info.stderrTail)}`);
  console.log(`=> expected ${c.expected}, verdict ${verdict}, send ${send}`);
  out.push(info);
}
fs.writeFileSync(outPath, JSON.stringify({ runs: out }, null, 2));
