// Send level: drive the client's own connect-then-send path and count how many
// model requests leave it. Nothing here reaches a live service.
//
// Two transports:
//  - "node transport": the package's real connectAci (dist/node/index.js), with
//    bootstrapFetch serving the case report, pccsUrl on the loopback replay, and
//    `proxy` pointing at a local CONNECT proxy that pipes every tunnel to a local
//    TLS mock (cert for the gateway hostnames, signed by a local CA passed as `ca`).
//  - "simulated pin": connectAciWithTransport with a PinnedTransport stub, the
//    same hook the vendor's own test/connection.test.ts uses. The stub routes to
//    the mock and reports the attested SPKI as the observed TLS peer, i.e. it
//    stands in for the genuine gateway's TLS endpoint. Every attestation check
//    still runs for real.
// connectAci draws its nonce from node:crypto randomBytes(32) (connection.ts:577).
// To present a recorded report as fresh, the harness makes that one call return
// the nonce we sent to the live endpoint. The replay case leaves it random.
import { execFileSync } from 'node:child_process';
import { syncBuiltinESMExports, createRequire } from 'node:module';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { join } from 'node:path';
import * as L from './lib.mjs';

L.setResultsFile('results-send.json');
const V = await L.loadVerifier();
const CMD = 'node harness/send.mjs';

// ------------------------------------------------------------ nonce and clock hooks
const nodeCrypto = createRequire(import.meta.url)('node:crypto');
const realRandomBytes = nodeCrypto.randomBytes;
let forcedNonce = null;
const noncesSeen = [];
nodeCrypto.randomBytes = function pilotRandomBytes(size, cb) {
  if (size === 32 && forcedNonce && !cb) {
    const out = Buffer.from(forcedNonce, 'hex');
    forcedNonce = null; // one call only: the attestation nonce
    return out;
  }
  return realRandomBytes.call(this, size, cb);
};
syncBuiltinESMExports();
const realDateNow = Date.now;
function setClock(ms) {
  Date.now = ms === null ? realDateNow : () => ms;
}

// ------------------------------------------------------------ local TLS mock, CONNECT proxy
const CERTS = join(L.WORK, 'work/certs');
function makeCerts() {
  if (existsSync(join(CERTS, 'leaf.crt'))) return;
  mkdirSync(CERTS, { recursive: true });
  const o = (args) => execFileSync('openssl', args, { cwd: CERTS, stdio: 'ignore' });
  o(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.crt', '-days', '7', '-subj', '/CN=lugano-pilot-local-ca']);
  o(['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=inference.phala.com',
    '-addext', 'subjectAltName=DNS:inference.phala.com,DNS:tee.redpill.ai']);
  writeFileSync(join(CERTS, 'ext.cnf'), 'subjectAltName=DNS:inference.phala.com,DNS:tee.redpill.ai\n');
  o(['x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'leaf.crt', '-days', '7', '-extfile', 'ext.cnf']);
}
makeCerts();
const caPem = readFileSync(join(CERTS, 'ca.crt'));

const state = { report: null };
const count = { bootstrap: 0, probe: 0, model: 0, tunnels: 0, tlsRequests: 0 };
function resetCounts() {
  for (const k of Object.keys(count)) count[k] = 0;
}

function mockResponse(method, path) {
  if (path.endsWith('/v1/aci/attestation')) {
    count.probe += 1;
    return { status: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify(state.report) };
  }
  if (method === 'POST' && path === '/v1/chat/completions') {
    count.model += 1;
    return {
      status: 200,
      headers: {
        'content-type': 'application/json',
        'x-receipt-id': 'pilot-receipt-0001',
        'x-aci-keyset-digest': state.report.workload_keyset_digest,
      },
      body: JSON.stringify({ id: 'pilot', object: 'chat.completion', choices: [{ index: 0, message: { role: 'assistant', content: 'mock' } }] }),
    };
  }
  return { status: 404, headers: {}, body: '' };
}

const tlsServer = https.createServer(
  { key: readFileSync(join(CERTS, 'leaf.key')), cert: readFileSync(join(CERTS, 'leaf.crt')) },
  (req, res) => {
    count.tlsRequests += 1;
    const r = mockResponse(req.method, new URL(req.url, 'https://x').pathname);
    req.resume();
    res.writeHead(r.status, r.headers).end(r.body);
  },
);
await new Promise((r) => tlsServer.listen(0, '127.0.0.1', r));
const proxy = http.createServer((req, res) => res.writeHead(405).end());
const tunnelTargets = [];
const allTunnelTargets = [];
proxy.on('connect', (req, client, head) => {
  count.tunnels += 1;
  tunnelTargets.push(req.url);
  allTunnelTargets.push(req.url);
  // Never dial the requested host: every tunnel goes to the local TLS mock.
  const upstream = net.connect(tlsServer.address().port, '127.0.0.1', () => {
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head?.length) upstream.write(head);
    upstream.pipe(client);
    client.pipe(upstream);
  });
  upstream.on('error', () => client.destroy());
  client.on('error', () => upstream.destroy());
});
await new Promise((r) => proxy.listen(0, '127.0.0.1', r));
const proxyUrl = `http://127.0.0.1:${proxy.address().port}`;

const replay = await L.startPccsReplay();

const bootstrapFetch = async (input) => {
  count.bootstrap += 1;
  const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
  noncesSeen.push(url.searchParams.get('nonce'));
  return new Response(JSON.stringify(state.report), { headers: { 'content-type': 'application/json' } });
};

const simulatedPinFactory = (opts) => ({
  fetch: async (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    const r = mockResponse(req.method, new URL(req.url).pathname);
    return new Response(r.body || null, { status: r.status, headers: r.headers });
  },
  observedSpkiSha256: () => opts.spkiPins[0],
  close: async () => {},
});

// ------------------------------------------------------------ one send attempt
const CHAT = JSON.stringify({ model: 'pilot-model', messages: [{ role: 'user', content: 'lugano pilot mock prompt' }] });

function refFor(err) {
  if (!err) return 'clients/verifier-ts/src/runtime/connection.ts:296-329 (secureFetch sends over the pinned transport)';
  const m = err.message || '';
  if (err.code === 'attestation_verification') return 'clients/verifier-ts/src/runtime/connection.ts:596-608 (id-1..id-4 must pass)';
  if (err.code === 'identity_expired') return 'clients/verifier-ts/src/runtime/connection.ts:332-346 (expired identity, re-verification failed)';
  if (err.code === 'channel_binding' && /pin mismatch/.test(String(err.cause?.message) + m))
    return 'clients/verifier-ts/src/runtime/tls-pin.ts:30-36 via node/transport.ts:49-58 -> connection.ts:231-240';
  if (err.code === 'channel_binding') return 'clients/verifier-ts/src/runtime/connection.ts:231-261';
  return `AciConnectionError code=${err.code}`;
}

function errText(e) {
  if (!e) return '';
  let s = `${e.name}(${e.code ?? '-'}): ${e.message}`;
  let c = e.cause;
  while (c) {
    s += ` <- ${c.message}`;
    c = c.cause;
  }
  return s;
}

// Replay pack (added 2026-12-07): the genuine key set's not_after
// (2026-12-01T13:17:12Z) has passed. Connect rows that originally ran at the
// real clock now pin the connect instant inside the validity window; rows
// that test expiry set their own clocks explicitly.
const REPLAY_CONNECT_CLOCK_MS = Date.parse('2026-11-04T14:30:00Z');

async function attempt({ hostKey, transport, report, nonce, connectClock = REPLAY_CONNECT_CLOCK_MS, postClock = null, postNonce = null, policy, tcb = null }) {
  const host = L.HOSTS[hostKey].host;
  state.report = report;
  resetCounts();
  noncesSeen.length = 0;
  tunnelTargets.length = 0;
  forcedNonce = nonce;
  L.setTcbOverride(tcb);
  setClock(connectClock);
  const options = {
    baseURL: `https://${host}/v1`,
    bootstrapFetch,
    pccsUrl: replay.url,
    timeoutMs: 30_000,
    ...(policy ? { policy } : {}),
    ...(transport === 'node' ? { proxy: proxyUrl, ca: caPem } : {}),
  };
  let conn;
  let error = null;
  let response = null;
  try {
    conn = transport === 'node'
      ? await V.connectAci(options)
      : await V.connectAciWithTransport(options, simulatedPinFactory);
    setClock(postClock);
    if (postNonce) forcedNonce = postNonce;
    const res = await conn.fetch(`https://${host}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: CHAT,
    });
    response = `HTTP ${res.status}`;
    await res.text();
  } catch (e) {
    error = e;
  } finally {
    setClock(null);
    forcedNonce = null;
    L.setTcbOverride(null);
    if (conn) await conn.close().catch(() => {});
  }
  return { error, response, counts: { ...count }, nonces: [...noncesSeen], tunnels: [...tunnelTargets] };
}

// ------------------------------------------------------------ cases
const N = L.nonces();
const TRANSPORTS = [
  ['simulated', 'simulated pin (vendor test hook)'],
  ['node', 'node transport via local TLS mock'],
];

async function run({ hostKey, caseName, variant, inputs, expected, ...a }) {
  for (const [transport, tlabel] of TRANSPORTS) {
    const r = await attempt({ hostKey, transport, ...a });
    const sent = r.counts.model;
    const observed = sent > 0 ? (r.error ? 'sent_anyway' : 'accepted') : 'refused';
    const detail = [
      `model requests sent: ${sent}`,
      r.error ? `error: ${errText(r.error)}` : `connected; POST -> ${r.response}`,
      `bootstrap GETs: ${r.counts.bootstrap}, pinned-channel attestation GETs: ${r.counts.probe}, CONNECT tunnels: ${r.counts.tunnels}`,
      `nonces in attestation URLs: ${r.nonces.join(',') || '-'}`,
    ].join(' | ');
    L.log(`\n[send] ${hostKey} ${variant} [${tlabel}]\n  ${detail.split(' | ').join('\n  ')}`);
    L.recordResult({
      host: L.HOSTS[hostKey].host,
      case: caseName,
      variant: `${variant} [send: ${tlabel}]`,
      level: 'send',
      inputs,
      expected,
      observed,
      detail,
      code_ref: refFor(r.error),
      command: CMD,
      network: transport === 'node'
        ? ['127.0.0.1 (bootstrapFetch stub, PCCS replay, CONNECT proxy, TLS mock)']
        : ['127.0.0.1 (bootstrapFetch stub, PCCS replay, transport stub)'],
    });
  }
}

for (const hostKey of Object.keys(L.HOSTS)) {
  const g = L.genuine(hostKey);
  const gRef = [L.fileRef(g.path)];
  const notAfterMs = g.report.attestation.workload_keyset.not_after * 1000;

  await run({ hostKey, caseName: 'baseline', variant: 'baseline', inputs: gRef, expected: 'accepted', report: g.report, nonce: g.nonce });

  await run({ hostKey, caseName: 'stale', variant: 'stale:keyset_not_after_passed(clock=not_after+60s at connect)', inputs: gRef,
    expected: 'refused', report: g.report, nonce: g.nonce, connectClock: notAfterMs + 60_000 });
  await run({ hostKey, caseName: 'stale', variant: 'stale:session_past_not_after(connect now, send at not_after+60s)', inputs: gRef,
    expected: 'refused', report: g.report, nonce: g.nonce, postClock: notAfterMs + 60_000, postNonce: g.nonce });
  for (const status of ['OutOfDate', 'Revoked']) {
    await run({ hostKey, caseName: 'stale', variant: `stale:tcb_status=${status}(injected)`, inputs: gRef,
      expected: 'refused', report: g.report, nonce: g.nonce, tcb: status });
  }

  await run({ hostKey, caseName: 'replayed', variant: 'replayed:recorded_report_vs_fresh_client_nonce', inputs: gRef,
    expected: 'refused', report: g.report, nonce: null });

  for (const name of [
    'keyset_tls_spki', 'keyset_not_after', 'app_compose_byte', 'app_compose_and_event_payload',
    'event_log_imr3_digest', 'event_log_imr0_digest', 'quote_mrtd_byte', 'quote_rtmr3_byte',
    'quote_signature_byte', 'report_data', 'downstream_tls_binding', 'vm_config_os_image_hash',
    'source_provenance_commit',
  ]) {
    const path = join(L.CASES, `${hostKey}.altered.${name}.json`);
    await run({ hostKey, caseName: 'altered', variant: `altered:${name}`, inputs: [L.fileRef(path)],
      expected: 'refused', report: L.loadJson(path), nonce: g.nonce });
  }

  // compose allowlist (policy.acceptedComposeHashes), the stricter option
  const forgedPath = join(L.CASES, `${hostKey}.altered.app_compose_and_event_payload.json`);
  const forged = L.loadJson(forgedPath);
  const forgedHash = (await V.verifyComposeMeasurement(forged)).composeHash;
  const genuineHash = (await V.verifyComposeMeasurement(g.report)).composeHash;
  for (const [label, report, inputs, list] of [
    ['genuine report, acceptedComposeHashes=[forged hash]', g.report, gRef, [forgedHash]],
    ['forged report, acceptedComposeHashes=[forged hash]', forged, [L.fileRef(forgedPath)], [forgedHash]],
    ['forged report, acceptedComposeHashes=[genuine hash]', forged, [L.fileRef(forgedPath)], [genuineHash]],
  ]) {
    await run({ hostKey, caseName: 'altered', variant: `altered:app_compose_and_event_payload(policy: ${label})`, inputs,
      expected: 'refused', report, nonce: g.nonce, policy: { acceptedComposeHashes: list } });
  }
}

L.log(`\n# PCCS replay: ${replay.hits.length} hits, ${replay.misses.length} misses ${JSON.stringify(replay.misses)}`);
L.log(`# live requests this run: ${L.netLog.filter((e) => e.live).length}; blocked: ${L.netLog.filter((e) => e.blocked).length}`);
const viaD = L.netLog.filter((e) => e.via_dispatcher);
L.log(`# fetch attempts through the undici dispatcher (pinned transport -> local proxy): ${viaD.length}; completed: ${viaD.filter((e) => e.status !== null).length}; failed: ${viaD.filter((e) => e.error).length}`);
L.log(`# CONNECT targets seen by the local proxy (never dialled): ${[...new Set(allTunnelTargets)].join(', ')}`);
await replay.close();
await new Promise((r) => tlsServer.close(r));
await new Promise((r) => proxy.close(r));
tlsServer.closeAllConnections?.();
process.exit(0);
