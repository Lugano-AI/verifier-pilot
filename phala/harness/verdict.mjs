// Verdict level: call the verifier's own functions on each case.
//   verifyReportBinding(report, nonce, {now}), verifyComposeMeasurement(report),
//   verifyQuote(report, pccsUrl), and reportTranscript(...) -> computeVerdict.
// Phase 1 makes one live verifyQuote per host against the library's default
// PCCS (pccsUrl undefined) and records the collateral. Phase 2 replays that
// collateral from a loopback server, so no case input reaches a live service.
import { join } from 'node:path';
import * as L from './lib.mjs';

const V = await L.loadVerifier();
const OFFLINE = process.argv.includes('--offline');
const CMD = 'node harness/verdict.mjs';

function failing(lines) {
  return lines.filter((l) => l.status === 'fail').map((l) => `${l.id}: ${l.detail}`);
}

function summarize(t) {
  return t.lines.map((l) => `${l.id}=${l.status}`).join(' ');
}

// Map the first failing line to the code that decided it.
function codeRefFor(t, binding, compose, quote) {
  const fail = t.lines.find((l) => l.status === 'fail');
  if (!fail) return null;
  switch (fail.id) {
    case 'id-1':
      return quote.detail?.startsWith('quote did not verify')
        ? 'clients/verifier-ts/src/report.ts:217-221 (getCollateralAndVerify threw) -> transcript.ts:214-219'
        : 'clients/verifier-ts/src/report.ts:232-236 (quote report_data != report) -> transcript.ts:214-219';
    case 'id-2': {
      const c = binding.checks.find((x) => !x.ok);
      return c?.name === 'workload_keyset_digest'
        ? 'clients/verifier-ts/src/report.ts:76-77 (recomputed keyset digest) -> transcript.ts:222-228'
        : 'clients/verifier-ts/src/report.ts:78-79 (report_data != H(digest, nonce)) -> transcript.ts:222-228';
    }
    case 'id-3':
      return 'clients/verifier-ts/src/report.ts:90-96 (now < not_after) -> transcript.ts:240-251';
    case 'id-4': {
      const c = compose?.checks?.find((x) => !x.ok);
      if (c?.name === 'rtmr3') return 'clients/verifier-ts/src/report.ts:133-135 (event log RTMR3 != quote RTMR3) -> transcript.ts:297-298';
      if (c?.name === 'compose_hash') return 'clients/verifier-ts/src/report.ts:140-149 (sha256(app_compose) != measured) -> transcript.ts:297-298';
      return 'clients/verifier-ts/src/transcript.ts:293-307 (accepted compose list)';
    }
    default:
      return `clients/verifier-ts/src/transcript.ts (${fail.id})`;
  }
}

async function runCase({ hostKey, caseName, variant, report, inputs, nonce, now, pccsUrl, expected, acceptedNote, network, extraOpts = {} }) {
  const out = {};
  out.binding = await V.verifyReportBinding(report, nonce, now === undefined ? {} : { now });
  try {
    out.compose = await V.verifyComposeMeasurement(report);
  } catch (e) {
    out.compose = { ok: false, error: e.message };
  }
  out.quote = await V.verifyQuote(report, pccsUrl);
  const t = await V.reportTranscript(report, nonce, {
    pccsUrl,
    ...(now === undefined ? {} : { now }),
    ...extraOpts,
  });
  const verified = t.verdict.verified;
  const observed = verified ? 'accepted' : 'refused';
  const detail = [
    `verdict: ${t.verdict.line}`,
    `lines: ${summarize(t)}`,
    `verifyReportBinding.ok=${out.binding.ok} [${out.binding.checks.map((c) => `${c.name}:${c.ok}`).join(',')}]`,
    `verifyComposeMeasurement.ok=${out.compose.ok}${out.compose.composeHash ? ` composeHash=${out.compose.composeHash}` : ''}`,
    `verifyQuote.ok=${out.quote.ok} status=${out.quote.status ?? '-'}${out.quote.detail ? ` detail=${out.quote.detail}` : ''}`,
    ...failing(t.lines),
  ].join(' | ');
  L.log(`\n[verdict] ${hostKey} ${variant}\n  ${detail.split(' | ').join('\n  ')}`);
  L.recordResult({
    host: L.HOSTS[hostKey].host,
    case: caseName,
    variant,
    level: 'verdict',
    inputs,
    expected,
    observed,
    detail,
    code_ref: verified ? acceptedNote : codeRefFor(t, out.binding, out.compose, out.quote),
    command: CMD,
    network,
  });
  return { t, out };
}

// ------------------------------------------------------------ phase 1: default PCCS
// Original run: one live verifyQuote per host against the library's default PCCS
// (pccs.phala.network), recorded to evidence/pccs/. Replay: the same check with
// the recorded collateral served on 127.0.0.1 (zero non-loopback traffic).
L.setResultsFile('results-live.json');
let replay = null;
if (OFFLINE) {
  replay = await L.startPccsReplay();
  L.log('# phase 1 (replay): verifyQuote with the recorded default-PCCS collateral on 127.0.0.1');
  for (const hostKey of Object.keys(L.HOSTS)) {
    const g = L.genuine(hostKey);
    const before = L.netLog.length;
    const r = await V.verifyQuote(g.report, replay.url);
    const calls = L.netLog.slice(before);
    L.log(`[replay] ${hostKey} verifyQuote(report, pccs-replay) -> ${JSON.stringify(r)}`);
    L.recordResult({
      host: g.host,
      case: 'baseline',
      variant: 'baseline:verifyQuote(default PCCS, live)',
      level: 'verdict',
      inputs: [L.fileRef(g.path)],
      expected: 'accepted',
      observed: r.ok ? 'accepted' : 'refused',
      detail: `verifyQuote(report) with pccsUrl = 127.0.0.1 replay of the 2026-11-04 default PCCS (pccs.phala.network) recording; dcap-qvl default PCCS https://pccs.phala.network; ${calls.length} GETs; the 4 Nov run fetched this collateral live once and recorded it`,
      code_ref: 'clients/verifier-ts/src/report.ts:197-241; @phala/dcap-qvl 0.7.0 src/collateral.js:326 (PHALA_PCCS_URL default)',
      command: `${CMD} --offline`,
      network: [...new Set(calls.map((c) => new URL(c.url).hostname))],
    });
  }
} else {
L.log('# phase 1: live verifyQuote with the default PCCS (pccsUrl undefined), recorded');
L.allowLive(['pccs.phala.network']);
L.setRecorder(L.recordPccs);
const live = {};
for (const hostKey of Object.keys(L.HOSTS)) {
  const g = L.genuine(hostKey);
  const before = L.netLog.length;
  live[hostKey] = await V.verifyQuote(g.report);
  const calls = L.netLog.slice(before);
  L.log(`[live] ${hostKey} verifyQuote(report) default PCCS -> ${JSON.stringify(live[hostKey])}`);
  for (const c of calls) L.log(`   GET ${c.url} -> ${c.status}`);
  L.recordResult({
    host: g.host,
    case: 'baseline',
    variant: 'baseline:verifyQuote(default PCCS, live)',
    level: 'verdict',
    inputs: [L.fileRef(g.path)],
    expected: 'accepted',
    observed: live[hostKey].ok ? 'accepted' : 'refused',
    detail: `verifyQuote(report) with pccsUrl undefined -> ${JSON.stringify(live[hostKey])}; dcap-qvl default PCCS https://pccs.phala.network; ${calls.length} GETs`,
    code_ref: 'clients/verifier-ts/src/report.ts:197-241; @phala/dcap-qvl 0.7.0 src/collateral.js:326 (PHALA_PCCS_URL default)',
    command: CMD,
    network: [...new Set(calls.map((c) => new URL(c.url).hostname))],
  });
}
}
L.allowLive([]);
L.setRecorder(null);
L.setResultsFile('results-verdict.json');

// ------------------------------------------------------------ phase 2: offline cases
L.log('\n# phase 2: all cases with collateral replayed from 127.0.0.1');
const replay2 = replay ?? (await L.startPccsReplay());
const pccsUrl = replay2.url;
const NET = ['127.0.0.1 (PCCS replay)'];
const N = L.nonces();

const ACCEPTED_NOTES = {
  baseline: 'clients/verifier-ts/src/transcript.ts:126-144 (computeVerdict: no fail, id-1 pass)',
  'altered:app_compose_and_event_payload':
    'clients/verifier-ts/src/report.ts:174-185 replays the served event.digest and report.ts:140-149 reads event_payload; no check that digest = SHA384(type:name:payload). Contrast crates/aci-verify/src/dstack.rs:160-173',
  'altered:event_log_imr0_digest': 'clients/verifier-ts/src/report.ts:174-177 (replays imr==3 only; RTMR0-2 not appraised)',
  'altered:downstream_tls_binding': 'no reader in clients/verifier-ts/src; clients/architecture.md:61-63',
  'altered:vm_config_os_image_hash': 'no reader of vm_config in clients/verifier-ts/src; transcript.ts:60-65 (requireProductionOs deprecated, ignored)',
  'altered:source_provenance_commit': 'clients/verifier-ts/src/transcript.ts:259-264 (provenance is presence-only; the compose is what is measured)',
  'stale:tcb_status=OutOfDate(injected)': 'clients/verifier-ts/src/report.ts:238-241 (status returned, not gated); transcript.ts:215-217',
};

for (const hostKey of Object.keys(L.HOSTS)) {
  const g = L.genuine(hostKey);
  const otherNonce = hostKey === 'phala' ? N['redpill-aci'] : N['phala-aci'];
  const notAfter = g.report.attestation.workload_keyset.not_after;
  const gRef = [L.fileRef(g.path)];

  // baseline
  const base = await runCase({ hostKey, caseName: 'baseline', variant: 'baseline', report: g.report, inputs: gRef,
    nonce: g.nonce, pccsUrl, expected: 'accepted', acceptedNote: ACCEPTED_NOTES.baseline, network: NET });

  // baseline through verifyService (online), with and without a channel SPKI
  const mockFetch = async () => Response.json(g.report);
  for (const withChannel of [false, true]) {
    const pin = g.report.attestation.workload_keyset.tls_public_keys.find((k) => k.domain === g.host).spki_sha256;
    const t = await V.verifyService(`https://${g.host}`, {
      nonce: g.nonce, fetchImpl: mockFetch, pccsUrl,
      ...(withChannel ? { channel: { observedSpkiSha256: pin, host: g.host } } : {}),
    });
    const variant = `baseline:verifyService(${withChannel ? 'channel=attested SPKI' : 'no channel'})`;
    L.log(`\n[verdict] ${hostKey} ${variant}\n  ${t.verdict.line}\n  ${summarize(t)}\n  ${failing(t.lines).join('\n  ')}`);
    L.recordResult({ host: g.host, case: 'baseline', variant, level: 'verdict', inputs: gRef,
      expected: 'accepted', observed: t.verdict.verified ? 'accepted' : 'refused',
      detail: `verdict: ${t.verdict.line} | lines: ${summarize(t)} | ${failing(t.lines).join(' | ')}`,
      code_ref: withChannel ? ACCEPTED_NOTES.baseline : 'clients/verifier-ts/src/transcript.ts:396-403 (online, no channel: id-6 fail)',
      command: CMD, network: ['none (injected fetchImpl)', ...NET] });
  }

  // stale: clock at not_after (check is now < not_after) and one year later
  for (const [label, now] of [['now=not_after', notAfter], ['now=not_after+365d', notAfter + 365 * 86400]]) {
    await runCase({ hostKey, caseName: 'stale', variant: `stale:keyset_not_after_passed(${label})`, report: g.report,
      inputs: gRef, nonce: g.nonce, now, pccsUrl, expected: 'refused', network: NET });
  }

  // stale: TCB status, injected at the dcap-qvl return value
  for (const status of ['OutOfDate', 'OutOfDateConfigurationNeeded', 'SWHardeningNeeded', 'Revoked']) {
    L.setTcbOverride(status);
    const variant = `stale:tcb_status=${status}(injected)`;
    await runCase({ hostKey, caseName: 'stale', variant, report: g.report, inputs: gRef, nonce: g.nonce, pccsUrl,
      expected: 'refused',
      acceptedNote: ACCEPTED_NOTES['stale:tcb_status=OutOfDate(injected)'],
      network: NET });
    L.setTcbOverride(null);
  }

  // replayed: genuine report, a nonce the client did not send for it
  await runCase({ hostKey, caseName: 'replayed', variant: 'replayed:wrong_nonce(other host nonce)', report: g.report,
    inputs: gRef, nonce: otherNonce, pccsUrl, expected: 'refused', network: NET });

  // altered
  for (const name of [
    'keyset_tls_spki', 'keyset_not_after', 'app_compose_byte', 'app_compose_and_event_payload',
    'event_log_imr3_digest', 'event_log_imr0_digest', 'quote_mrtd_byte', 'quote_rtmr3_byte',
    'quote_signature_byte', 'report_data', 'downstream_tls_binding', 'vm_config_os_image_hash',
    'source_provenance_commit',
  ]) {
    const path = join(L.CASES, `${hostKey}.altered.${name}.json`);
    const variant = `altered:${name}`;
    await runCase({ hostKey, caseName: 'altered', variant, report: L.loadJson(path), inputs: [L.fileRef(path)],
      nonce: g.nonce, pccsUrl, expected: 'refused', acceptedNote: ACCEPTED_NOTES[variant], network: NET });
  }

  // altered compose forgery against a compose allowlist (the stricter option)
  {
    const path = join(L.CASES, `${hostKey}.altered.app_compose_and_event_payload.json`);
    const forged = L.loadJson(path);
    const forgedHash = (await V.verifyComposeMeasurement(forged)).composeHash;
    const genuineHash = base.out.compose.composeHash;
    for (const [label, report, inputs, list] of [
      ['genuine report, acceptedComposeHashes=[forged hash]', g.report, gRef, [forgedHash]],
      ['forged report, acceptedComposeHashes=[forged hash]', forged, [L.fileRef(path)], [forgedHash]],
      ['forged report, acceptedComposeHashes=[genuine hash]', forged, [L.fileRef(path)], [genuineHash]],
    ]) {
      await runCase({ hostKey, caseName: 'altered', variant: `altered:app_compose_and_event_payload(policy: ${label})`,
        report, inputs, nonce: g.nonce, pccsUrl, expected: 'refused',
        acceptedNote: ACCEPTED_NOTES['altered:app_compose_and_event_payload'], network: NET,
        extraOpts: { acceptedComposeHashes: list } });
    }
  }
}

L.log(`\n# dcap-qvl wrapper calls: ${L.dcapCalls.length} (module ${L.dcapPath})`);
L.log(`# PCCS replay: ${replay.hits.length} hits, ${replay.misses.length} misses ${JSON.stringify(replay.misses)}`);
L.log(`# live requests this run: ${L.netLog.filter((e) => e.live).length}; blocked: ${L.netLog.filter((e) => e.blocked).length}`);
await replay.close();
