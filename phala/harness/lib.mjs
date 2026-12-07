// Shared helpers for the Phala / RedPill ACI verifier pilot.
// Lugano Labs, 2026-11-04. Public evidence only; no credentials.
//
// Replay pack (added 2026-12-07): PHALA_FROZEN_UTC freezes the clock inside
// the 2026-11-04 validity windows of the recorded PCCS collateral (Intel TCB
// info, CRLs). Without it, every genuine-quote check refuses as expired,
// which is not what is being tested. ran_at_utc still reports real time.
const REAL_NOW_ISO = new Date().toISOString();
globalThis.__pilotRealNow = () => new Date(REAL_NOW_ISO).toISOString();
if (process.env.PHALA_FROZEN_UTC) {
  const RealDate = Date;
  const fixed = new RealDate(process.env.PHALA_FROZEN_UTC).getTime();
  if (Number.isNaN(fixed)) throw new Error('bad PHALA_FROZEN_UTC');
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
}
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

export const HARNESS = dirname(fileURLToPath(import.meta.url));
export const OUT = join(HARNESS, '..');
export const EVIDENCE = join(OUT, 'evidence');
export const CASES = join(OUT, 'cases');
// Replay pack: vendor checkouts and scratch live in pack/vendor/phala
// (created by bootstrap/phala.sh), relative to this file. The original 4 Nov
// 2026 scratchpad path is long gone.
export const WORK = join(HARNESS, '..', '..', 'vendor', 'phala');
export const SRC = join(WORK, 'src');
export const VERIFIER_TS = join(SRC, 'private-ai-gateway/clients/verifier-ts');
export const DIST = join(VERIFIER_TS, 'dist');

export const VERIFIER = '@phala/aci-verifier';
export const VERSION = '0.11.0';
export const COMMIT = 'b8808773fc22b6306eae40524549a960b03d3993';

export const HOSTS = {
  phala: { host: 'inference.phala.com', file: 'phala-aci.json' },
  redpill: { host: 'tee.redpill.ai', file: 'redpill-aci.json' },
};

export function sha256(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

export function fileRef(path) {
  return { path: relative(OUT, path), sha256: sha256(readFileSync(path)) };
}

export function loadJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

export function nonces() {
  const out = {};
  for (const line of readFileSync(join(EVIDENCE, 'nonce.txt'), 'utf8').trim().split('\n')) {
    const [name, nonce] = line.split(' ');
    out[name] = nonce;
  }
  return out;
}

/** The genuine report and the nonce we sent for it. */
export function genuine(hostKey) {
  const h = HOSTS[hostKey];
  const path = join(EVIDENCE, h.file);
  return { ...h, path, report: loadJson(path), nonce: nonces()[h.file.replace('.json', '')] };
}

/** Flip one hex character at index `i` of a hex string (0<->1 style, stays hex). */
export function flipHex(hex, i) {
  const c = hex[i];
  const v = parseInt(c, 16) ^ 0x1;
  return hex.slice(0, i) + v.toString(16) + hex.slice(i + 1);
}

/** Flip the low bit of byte `byteIndex` in a hex-encoded blob. */
export function flipHexByte(hex, byteIndex) {
  return flipHex(hex, byteIndex * 2 + 1);
}

// ---------------------------------------------------------------- results
// Each script writes its own part file; merge-results.mjs joins them into results.json.
let RESULTS = join(OUT, 'results.json');
export function setResultsFile(name) {
  RESULTS = join(WORK, 'work', name);
}

export function recordResult(row) {
  const rows = existsSync(RESULTS) ? JSON.parse(readFileSync(RESULTS, 'utf8')) : [];
  rows.push({
    verifier: VERIFIER,
    version: VERSION,
    commit: COMMIT,
    ran_at_utc: globalThis.__pilotRealNow ? globalThis.__pilotRealNow() : new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    ...row,
  });
  writeFileSync(RESULTS, JSON.stringify(rows, null, 2) + '\n');
}

export function log(...args) {
  console.log(...args);
}

// ---------------------------------------------------------------- network guard
// Every fetch in this process passes through here. Loopback is always allowed.
// A call that carries an undici dispatcher is the pinned transport, which the
// send harness routes through a local CONNECT proxy that never dials out.
// Any other host is refused unless it is on the live allowlist for this run.
export const netLog = [];
let liveAllow = new Set();
export function allowLive(hosts) {
  liveAllow = new Set(hosts);
}
let recorder = null;
export function setRecorder(fn) {
  recorder = fn;
}
const realFetch = globalThis.fetch;
globalThis.fetch = async function guardedFetch(input, init) {
  const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
  const loopback = url.hostname === '127.0.0.1' || url.hostname === 'localhost';
  const viaDispatcher = Boolean(init && init.dispatcher);
  if (!loopback && !viaDispatcher && !liveAllow.has(url.hostname)) {
    netLog.push({ url: url.toString(), blocked: true });
    throw new Error(`pilot network guard: blocked ${url.hostname}`);
  }
  const entry = {
    url: url.toString(),
    status: null,
    live: !loopback && !viaDispatcher,
    via_dispatcher: viaDispatcher,
    at: new Date().toISOString(),
  };
  netLog.push(entry);
  let res;
  try {
    res = await realFetch(input, init);
  } catch (e) {
    entry.error = e.cause?.message ?? e.message;
    throw e;
  }
  entry.status = res.status;
  if (entry.live && recorder) await recorder(url, res.clone(), entry);
  return res;
};

// ---------------------------------------------------------------- PCCS replay
// Serves PCCS responses recorded during the live baseline. Unknown paths get 404.
export const PCCS_DIR = join(EVIDENCE, 'pccs');

export function pccsKey(url) {
  const u = new URL(url);
  return sha256(u.pathname + u.search).slice(0, 16);
}

export async function startPccsReplay() {
  const misses = [];
  const hits = [];
  const server = http.createServer((req, res) => {
    const file = join(PCCS_DIR, `${pccsKey('http://x' + req.url)}.json`);
    if (!existsSync(file)) {
      misses.push(req.url);
      res.writeHead(404).end();
      return;
    }
    const rec = loadJson(file);
    hits.push(req.url);
    res.writeHead(rec.status, rec.headers);
    res.end(Buffer.from(rec.body_b64, 'base64'));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${server.address().port}`;
  return { url, misses, hits, close: () => new Promise((r) => server.close(r)) };
}

export async function recordPccs(url, res, entry) {
  mkdirSync(PCCS_DIR, { recursive: true });
  const body = Buffer.from(await res.arrayBuffer());
  const headers = {};
  for (const [k, v] of res.headers) {
    if (k.startsWith('sgx-') || k.startsWith('tcb-') || k === 'content-type') headers[k] = v;
  }
  const file = join(PCCS_DIR, `${pccsKey(url)}.json`);
  if (!existsSync(file)) {
    writeFileSync(
      file,
      JSON.stringify({ url: url.toString(), status: res.status, headers, body_b64: body.toString('base64') }, null, 1),
    );
  }
  entry.sha256 = sha256(body);
  appendFileSync(
    join(EVIDENCE, 'FETCH-LOG.txt'),
    `${entry.at.replace(/\.\d{3}Z$/, 'Z')} GET ${url} HTTP ${res.status} sha256=${entry.sha256} bytes=${body.length} file=evidence/pccs/${pccsKey(url)}.json (dcap-qvl collateral, default PCCS)\n`,
  );
}

// ---------------------------------------------------------------- dcap-qvl status injection
// The ACI verifier imports getCollateralAndVerify from the CommonJS package
// @phala/dcap-qvl. Patching module.exports before the first ESM import of the
// verifier makes report.js bind the wrapper. The wrapper calls the real
// function and, only when an override is armed, rewrites the TCB status string
// on its result (or throws the error dcap-qvl throws for an invalid status).
const requireFromDist = createRequire(join(DIST, 'report.js'));
export const dcapPath = requireFromDist.resolve('@phala/dcap-qvl');
const dcap = requireFromDist('@phala/dcap-qvl');
const realVerify = dcap.getCollateralAndVerify;
let tcbOverride = null;
export const dcapCalls = [];
dcap.getCollateralAndVerify = async function wrapped(quote, pccsUrl) {
  dcapCalls.push({ pccsUrl: pccsUrl ?? '(default)', override: tcbOverride });
  if (tcbOverride === 'Revoked') {
    // dcap-qvl verify.js:355-357 throws for an invalid status such as Revoked.
    await realVerify(quote, pccsUrl);
    throw new Error('TCB status is invalid: Revoked');
  }
  const r = await realVerify(quote, pccsUrl);
  if (tcbOverride) r.status = tcbOverride;
  return r;
};
export function setTcbOverride(status) {
  tcbOverride = status;
}

// ---------------------------------------------------------------- verifier imports (after the patch)
export async function loadVerifier() {
  const index = await import(join(DIST, 'index.js'));
  const connection = await import(join(DIST, 'runtime/connection.js'));
  const node = await import(join(DIST, 'node/index.js'));
  return { ...index, connectAciWithTransport: connection.connectAciWithTransport, connectAci: node.connectAci };
}
