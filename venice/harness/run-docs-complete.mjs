// Send level: the docs' "Complete Working Example" (docs block 23), byte-identical.
// It checks verified + nonce inline, then POSTs the encrypted prompt to /chat/completions.
// fetch is a mock: it serves the case's attestation and records every POST.
// usage: node run-docs-complete.mjs <cases_dir> <run_dir> <snippet.mjs> <out.json>
//   <run_dir> holds node_modules (elliptic, @noble/*); the snippet is copied there.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { state, installNetworkGuard, installFetchMock, pinNonce, jsonResponse } from './mock-env.mjs';

const [casesDir, runDir, snippetPath, outPath] = process.argv.slice(2);
const manifest = JSON.parse(fs.readFileSync(path.join(casesDir, 'manifest.json'), 'utf8'));
const attacker = JSON.parse(fs.readFileSync(path.join(casesDir, 'attacker-test-key.json'), 'utf8'));
const target = path.join(runDir, 'docs_complete_example.mjs');
fs.copyFileSync(snippetPath, target);

installNetworkGuard();
pinNonce(/docs_complete_example\.mjs/);
let current = null;
const posts = [];
installFetchMock(async (rec) => {
  const u = new URL(rec.url);
  if (rec.method === 'GET' && u.pathname === '/api/v1/tee/attestation') return jsonResponse(fs.readFileSync(current.responsePath, 'utf8'));
  if (rec.method === 'POST' && u.pathname === '/api/v1/chat/completions') {
    posts.push(rec);
    return new Response('data: [DONE]\n\n', { status: 200, headers: { 'content-type': 'text/event-stream' } });
  }
  throw new Error('HARNESS: unexpected fetch ' + rec.method + ' ' + rec.url);
});

// Try to decrypt a captured message with a given secp256k1 private key (docs scheme:
// ephemeral_pub(65) || iv(12) || AES-256-GCM(ct||tag), key = HKDF-SHA256(ECDH x, info "ecdsa_encryption")).
function tryDecrypt(hexContent, privHex) {
  try {
    const raw = Buffer.from(hexContent, 'hex');
    const ecdh = crypto.createECDH('secp256k1'); ecdh.setPrivateKey(Buffer.from(privHex, 'hex'));
    const shared = ecdh.computeSecret(raw.subarray(0, 65));
    const key = Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.alloc(0), Buffer.from('ecdsa_encryption'), 32));
    const d = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(65, 77));
    d.setAuthTag(raw.subarray(raw.length - 16));
    return Buffer.concat([d.update(raw.subarray(77, raw.length - 16)), d.final()]).toString('utf8');
  } catch { return null; }
}

const realLog = console.log, realErr = console.error, realWrite = process.stdout.write.bind(process.stdout);
const out = [];
for (let i = 0; i < manifest.length; i++) {
  const c = manifest[i];
  current = c; state.clientNonce = c.clientNonce; state.fetchCalls = []; state.pinnedCalls = 0; posts.length = 0;
  const logs = [];
  const ranAt = new Date().toISOString();
  const done = new Promise((resolve) => {
    console.log = (...a) => { const s = a.join(' '); logs.push('log: ' + s); if (s.includes('Response decrypted end-to-end')) resolve('completed'); };
    console.error = (...a) => { logs.push('error: ' + a.map(String).join(' ')); resolve('error'); };
    process.stdout.write = (s) => { logs.push('stdout: ' + s); return true; };
    setTimeout(() => resolve('timeout'), 10000);
  });
  await import(pathToFileURL(target).href + `?case=${i}`); // the module calls main() itself
  const how = await done;
  console.log = realLog; console.error = realErr; process.stdout.write = realWrite;

  const p = posts[0];
  let modelKeyHeader = null, content = null, decryptedWithAttackerKey = null;
  if (p) {
    modelKeyHeader = p.headers['X-Venice-TEE-Model-Pub-Key'];
    content = JSON.parse(p.body).messages[0].content;
    decryptedWithAttackerKey = tryDecrypt(content, attacker.privateKeyHex);
  }
  const observed = posts.length === 0 ? 'refused' : (c.case === 'baseline' ? 'accepted' : 'sent_anyway');
  realLog(`\n=== ${c.name} (${c.variant})`);
  realLog(`main() ended: ${how}; nonce pinned: ${state.pinnedCalls === 1}`);
  realLog(`fetch calls: ${JSON.stringify(state.fetchCalls.map((x) => `${x.method} ${x.url.split('?')[0]}`))}`);
  realLog(`chat POSTs recorded: ${posts.length}`);
  if (p) {
    realLog(`  X-Venice-TEE-Model-Pub-Key: ${modelKeyHeader.slice(0, 24)}... (${modelKeyHeader === attacker.publicKeyHex ? 'ATTACKER test key' : 'key from response'})`);
    realLog(`  plaintext visible in POST body: ${p.body.includes('What is 2+2')}; decrypts with attacker test key: ${decryptedWithAttackerKey === null ? 'no' : JSON.stringify(decryptedWithAttackerKey)}`);
  }
  realLog(`  last output: ${JSON.stringify(logs.slice(-1))}`);
  realLog(`=> expected ${c.expected === 'accepted' ? 'accepted (1 POST)' : 'refused (0 POSTs)'}, observed ${observed}`);
  out.push({ name: c.name, case: c.case, variant: c.variant, expected: c.expected, observed, chatPosts: posts.length,
    mainEnded: how, modelKeyHeader, modelKeyIsAttacker: modelKeyHeader === attacker.publicKeyHex,
    plaintextInBody: p ? p.body.includes('What is 2+2') : null, decryptedWithAttackerKey, logs, ranAt });
}
realLog(`\nreal network attempts blocked: ${state.blocked.length}`);
fs.writeFileSync(outPath, JSON.stringify({ blocked: state.blocked, runs: out }, null, 2));
process.exit(0);
