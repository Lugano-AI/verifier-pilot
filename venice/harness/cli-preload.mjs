// Preload for driving the published veniceai-cli 2.1.0 offline:
//   node --import ./cli-preload.mjs <pkg>/dist/index.js chat -m <model> "<prompt>"
// - Blocks every real network API and child_process (update-notifier spawns a checker).
// - globalThis.fetch is a mock: GET /models -> recorded catalog, GET /tee/attestation ->
//   the case's recorded response, POST /chat/completions -> recorded, answered "data: [DONE]".
// - Pins the CLI's own client nonce (generateClientNonce -> crypto.getRandomValues on 32 bytes).
// - Sets process.stdout.isTTY = true so the CLI takes its normal pretty + streaming E2EE path.
// - Writes everything it saw to $HARNESS_RECORD on exit.
import fs from 'node:fs';
import { createRequire, syncBuiltinESMExports } from 'node:module';

const require = createRequire(import.meta.url);
const env = process.env;
const rec = { fetchCalls: [], chatPosts: [], blocked: [], pinnedNonce: 0 };
const deny = (what) => function () { rec.blocked.push(what); throw new Error(`HARNESS: blocked ${what}`); };
for (const m of ['http', 'https']) { const mod = require(m); mod.request = deny(`${m}.request`); mod.get = deny(`${m}.get`); }
const net = require('net'); net.connect = deny('net.connect'); net.createConnection = deny('net.createConnection');
require('tls').connect = deny('tls.connect');
require('dns').lookup = deny('dns.lookup');
const cp = require('child_process');
for (const f of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork']) cp[f] = deny(`child_process.${f}`);
syncBuiltinESMExports();

const nonceBytes = Buffer.from(env.HARNESS_CLIENT_NONCE, 'hex');
const realGRV = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
Object.defineProperty(globalThis.crypto, 'getRandomValues', {
  configurable: true,
  value: (arr) => {
    const caller = new Error().stack.split('\n')[2] || '';
    if (arr && arr.length === 32 && /generateClientNonce/.test(caller)) { rec.pinnedNonce++; arr.set(nonceBytes); return arr; }
    return realGRV(arr);
  },
});

Object.defineProperty(process.stdout, 'isTTY', { value: true, configurable: true });

globalThis.fetch = async (url, init = {}) => {
  const u = new URL(String(url));
  const method = (init.method || 'GET').toUpperCase();
  rec.fetchCalls.push(`${method} ${u.origin}${u.pathname}${u.search ? '?' + u.searchParams.toString() : ''}`);
  if (u.origin !== 'https://api.venice.ai') throw new Error('HARNESS: unexpected origin ' + u.origin);
  if (u.pathname === '/api/v1/models') {
    if (env.HARNESS_MODELS_MODE === 'fail') return new Response('{"error":"unavailable"}', { status: 503 });
    if (method === 'HEAD') return new Response(null, { status: 200 });
    // Only the default (text) catalog was fetched live. listModels() also asks for
    // ?type=asr|embedding|image|tts|upscale|inpaint|video and relabels text entries it
    // finds there, so those typed queries get an empty list rather than the text catalog.
    const type = u.searchParams.get('type');
    const body = !type || type === 'text' ? fs.readFileSync(env.HARNESS_MODELS_JSON, 'utf8') : '{"object":"list","data":[]}';
    return new Response(body, { status: 200, headers: { 'content-type': 'application/json' } });
  }
  if (method === 'GET' && u.pathname === '/api/v1/tee/attestation') {
    return new Response(fs.readFileSync(env.HARNESS_CASE_JSON, 'utf8'), { status: 200, headers: { 'content-type': 'application/json' } });
  }
  if (method === 'POST' && u.pathname === '/api/v1/chat/completions') {
    rec.chatPosts.push({ headers: init.headers, body: init.body });
    return new Response('data: [DONE]\n\n', { status: 200, headers: { 'content-type': 'text/event-stream' } });
  }
  throw new Error(`HARNESS: unexpected fetch ${method} ${u.pathname}`);
};

process.on('exit', (code) => {
  rec.exitCode = code;
  fs.writeFileSync(env.HARNESS_RECORD, JSON.stringify(rec, null, 2));
});
