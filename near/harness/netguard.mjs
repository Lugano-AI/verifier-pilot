// Network guard. Preload it before the SDK: node --import ./netguard.mjs ...
// dcap-qvl captures globalThis.fetch at load time
// (node_modules/@phala/dcap-qvl/src/collateral.js:5), so this must run first.
//
// Every fetch is logged to NETGUARD_LOG (JSON lines). Rules:
// - 127.0.0.1 / localhost: passed through (the local mock).
// - Intel PCS and Intel certificate hosts, NVIDIA JWKS: GET only. Served from
//   the recording when present; otherwise fetched live once and recorded,
//   but only when NETGUARD_LIVE=1.
// - NVIDIA NRAS POST: served from the recording keyed by the body SHA-256.
//   A live POST happens only when NETGUARD_LIVE=1 AND the body SHA-256 is in
//   NETGUARD_NRAS_ALLOW (hashes of byte-identical genuine payloads).
//   With NETGUARD_NRAS_INJECT=<sha>, an unrecorded body gets the recorded
//   response for <sha> instead (labelled "injected" in the log).
// - Everything else, including cloud-api.near.ai, is blocked.
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const realFetch = globalThis.fetch.bind(globalThis);
const REC = process.env.NETGUARD_RECORDINGS;
const LOG = process.env.NETGUARD_LOG;
const LIVE = process.env.NETGUARD_LIVE === '1';
const NRAS_ALLOW = new Set((process.env.NETGUARD_NRAS_ALLOW ?? '').split(',').filter(Boolean));
const NRAS_INJECT = process.env.NETGUARD_NRAS_INJECT ?? '';
if (!REC || !LOG) throw new Error('netguard: set NETGUARD_RECORDINGS and NETGUARD_LOG');
mkdirSync(REC, { recursive: true });

const GET_HOSTS = new Set([
  'api.trustedservices.intel.com',
  'certificates.trustedservices.intel.com',
  'nras.attestation.nvidia.com',
]);
const NRAS_POST = 'https://nras.attestation.nvidia.com/v3/attest/gpu';

const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const keyOf = (method, url, bodySha) => sha256(`${method} ${url} ${bodySha ?? ''}`);
const recPath = (k) => join(REC, `${k}.json`);

// Replay pack (added 2026-12-07): freeze the clock. The recorded Intel TCB
// info and NVIDIA tokens carry 4 Nov 2026 validity windows; verification at
// the real clock refuses them as expired, which is not what is being tested.
// NETGUARD_FROZEN_UTC pins the instant the replay re-runs at.
const RealDate = Date;
const REAL_NOW = new RealDate();
globalThis.__netguardRealNow = () => new RealDate().toISOString();
if (process.env.NETGUARD_FROZEN_UTC) {
  const fixed = new RealDate(process.env.NETGUARD_FROZEN_UTC).getTime();
  if (Number.isNaN(fixed)) throw new Error('netguard: bad NETGUARD_FROZEN_UTC');
  class FrozenDate extends RealDate {
    constructor(...args) {
      if (args.length === 0) super(fixed);
      else super(...args);
    }
    static now() {
      return fixed;
    }
  }
  globalThis.Date = FrozenDate;
  appendFileSync(LOG, JSON.stringify({ at: REAL_NOW.toISOString(), action: 'clock-frozen', frozen_utc: process.env.NETGUARD_FROZEN_UTC }) + '\n');
}
let currentLabel = 'unlabelled';
globalThis.__netguardSetLabel = (label) => {
  currentLabel = label;
};
globalThis.__netguardEvents = [];

function log(event) {
  const e = { at: new Date().toISOString(), label: currentLabel, ...event };
  globalThis.__netguardEvents.push(e);
  appendFileSync(LOG, `${JSON.stringify(e)}\n`);
}

function replay(rec) {
  const headers = new Headers();
  for (const [k, v] of rec.headers) {
    if (!['content-encoding', 'content-length', 'transfer-encoding'].includes(k)) headers.append(k, v);
  }
  return new Response(Buffer.from(rec.bodyB64, 'base64'), { status: rec.status, headers });
}

async function liveAndRecord(request, method, url, bodySha, body) {
  const res = await realFetch(url, { method, headers: request.headers, body });
  const buf = Buffer.from(await res.arrayBuffer());
  const rec = {
    method,
    url,
    reqBodySha256: bodySha ?? null,
    status: res.status,
    headers: [...res.headers.entries()],
    bodyB64: buf.toString('base64'),
    bodySha256: sha256(buf),
    recordedAt: new Date().toISOString(),
  };
  writeFileSync(recPath(keyOf(method, url, bodySha)), JSON.stringify(rec, null, 1));
  return rec;
}

globalThis.fetch = async (input, init) => {
  const request = new Request(input, init);
  const url = request.url;
  const u = new URL(url);
  const method = request.method;
  if (u.hostname === '127.0.0.1' || u.hostname === 'localhost') {
    log({ action: 'local', method, url });
    return realFetch(request);
  }
  if (method === 'GET' && GET_HOSTS.has(u.hostname)) {
    const k = keyOf(method, url);
    if (existsSync(recPath(k))) {
      const rec = JSON.parse(readFileSync(recPath(k), 'utf8'));
      log({ action: 'replay', method, url, status: rec.status });
      return replay(rec);
    }
    if (!LIVE) {
      log({ action: 'blocked_unrecorded', method, url });
      throw new Error(`netguard: unrecorded GET blocked (offline): ${url}`);
    }
    const rec = await liveAndRecord(request, method, url);
    log({ action: 'live', method, url, status: rec.status, bodySha256: rec.bodySha256 });
    return replay(rec);
  }
  if (method === 'POST' && url === NRAS_POST) {
    const body = Buffer.from(await request.arrayBuffer());
    const bodySha = sha256(body);
    const k = keyOf(method, url, bodySha);
    if (existsSync(recPath(k))) {
      const rec = JSON.parse(readFileSync(recPath(k), 'utf8'));
      log({ action: 'replay', method, url, reqBodySha256: bodySha, status: rec.status });
      return replay(rec);
    }
    if (LIVE && NRAS_ALLOW.has(bodySha)) {
      const rec = await liveAndRecord(request, method, url, bodySha, body);
      // This machine's clock runs about 2-3 s behind Intel's and NVIDIA's
      // (Date headers in the recordings). NRAS sets nbf = iat = its own now,
      // and the SDK allows no clock skew. NETGUARD_NRAS_DELAY_MS holds the
      // live response back so the SDK checks the token after its nbf.
      const delay = Number(process.env.NETGUARD_NRAS_DELAY_MS ?? 0);
      if (delay > 0) await new Promise((r) => setTimeout(r, delay));
      log({ action: 'live', method, url, reqBodySha256: bodySha, status: rec.status, heldBackMs: delay });
      return replay(rec);
    }
    if (NRAS_INJECT) {
      const ik = keyOf(method, url, NRAS_INJECT);
      if (!existsSync(recPath(ik))) throw new Error('netguard: inject source not recorded');
      const rec = JSON.parse(readFileSync(recPath(ik), 'utf8'));
      log({ action: 'injected', method, url, reqBodySha256: bodySha, injectedFrom: NRAS_INJECT, status: rec.status });
      return replay(rec);
    }
    log({ action: 'blocked_nras', method, url, reqBodySha256: bodySha });
    throw new Error(`netguard: NRAS POST blocked; body ${bodySha} is not an allowed genuine payload`);
  }
  log({ action: 'blocked', method, url });
  throw new Error(`netguard: blocked ${method} ${url}`);
};
