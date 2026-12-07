// Verdict level: what verifyModelAttestation / verifyGatewayAttestation return.
// Run with the network guard preloaded:
//   node --enable-source-maps --import ./harness/netguard.mjs harness/run-verdict.mjs [--only v1,v2] [--out file]
//
// Decoding uses the SDK's own AttestationClient against the local mock, so the
// SDK's wire decoder (js/src/boundaries/cloud-api.ts) maps the JSON. The nonce
// queue makes that client ask for the report's own nonce, so decoding reaches
// the verifier; the verifier is then told the case's client nonce.
// Verification uses the SDK defaults: no custom verifiers, no policy, unless a
// case says otherwise. Default DCAP fetches Intel collateral and the default
// GPU verifier posts to NVIDIA NRAS; the network guard decides what happens.
import { appendFileSync, readFileSync } from 'node:fs';
import { AttestationClient, verifyGatewayAttestation, verifyModelAttestation } from '@nearai/inference-sdk';
import { CASES, OUT, pinDeploymentToA } from './cases.mjs';
import { describeError, MODEL, nonceUses, queueNonces, sha256, startMock } from './lib.mjs';

const args = process.argv.slice(2);
const only = args.includes('--only') ? args[args.indexOf('--only') + 1].split(',') : null;
const out = args.includes('--out') ? args[args.indexOf('--out') + 1] : null;
const command = `node --enable-source-maps --import ./harness/netguard.mjs harness/run-verdict.mjs ${args.join(' ')}`.trim();
const env = `NETGUARD_LIVE=${process.env.NETGUARD_LIVE ?? '0'}${process.env.NETGUARD_NRAS_INJECT ? ` NETGUARD_NRAS_INJECT=${process.env.NETGUARD_NRAS_INJECT}` : ''}`;

function isHarnessBlock(err) {
  let c = err;
  for (let i = 0; i < 6 && c; i++) {
    if (String(c.message ?? '').startsWith('netguard:')) return String(c.message);
    c = c.cause;
  }
  return null;
}

async function runOne(k) {
  const raw = readFileSync(k.file);
  const report = JSON.parse(raw);
  const reportNonce = k.kind === 'gateway' ? report.gateway_attestation.request_nonce : report.model_attestations[0].request_nonce;
  const mock = await startMock(k.kind === 'gateway' ? { gateway: () => raw } : { model: () => raw });
  globalThis.__netguardSetLabel(`verdict:${k.variant}`);
  const evStart = globalThis.__netguardEvents.length;
  const ranAt = globalThis.__netguardRealNow ? globalThis.__netguardRealNow() : new Date().toISOString();
  let observed;
  let detail;
  let codeRef = null;
  let stage = 'decode';
  // Optional simulated clock for the stale design check: shifts Date.now for
  // this case only, so DCAP checks the recorded collateral at a later time
  // (js/src/utils/intel.ts:74-78 passes Date.now to dcap-qvl).
  const realNow = Date.now;
  if (k.clockOffsetDays) Date.now = () => realNow() + k.clockOffsetDays * 86400000;
  try {
    queueNonces(reportNonce);
    const client = new AttestationClient({ baseUrl: mock.baseUrl });
    if (k.kind === 'gateway') {
      const fetched = await client.fetchGatewayAttestation({ signingAlgo: 'ecdsa', includeSpkiFingerprint: false });
      stage = 'verify';
      const v = await verifyGatewayAttestation({
        attestation: fetched.attestation,
        clientBinding: { nonce: k.nonce },
        ...(k.policy ? { policy: k.policy } : {}),
      });
      observed = 'accepted';
      detail = { signer: v.signer, tcbStatus: v.tcbStatus, advisoryIds: v.advisoryIds, tlsBinding: v.tlsBinding, deploymentProvenance: v.deploymentProvenance, osImageHash: v.deployment.runtimeMeasurements.osImageHash, composeHash: v.deployment.runtimeMeasurements.composeHash };
    } else {
      const fetched = await client.fetchModelAttestations({ model: MODEL, signingAlgo: 'ecdsa' });
      stage = 'verify';
      const results = [];
      for (const attestation of fetched.attestations) {
        const v = await verifyModelAttestation({
          attestation,
          clientBinding: { nonce: k.nonce },
          ...(k.policy ? { policy: k.policy } : {}),
          ...(k.strict ? { policy: { gpuEvidence: 'required' }, verifiers: { deployment: pinDeploymentToA } } : {}),
        });
        results.push({ signer: v.signer, tcbStatus: v.tcbStatus, advisoryIds: v.advisoryIds, gpuEvidence: v.gpuEvidence, deploymentProvenance: v.deploymentProvenance, signingPublicKey: v.signingPublicKey ? `${v.signingPublicKey.slice(0, 16)}...` : undefined, composeManager: v.deployment.composeManager ? { actions: v.deployment.composeManager.actions.length, tcbStatus: v.deployment.composeManager.tcbStatus } : undefined, osImageHash: v.deployment.runtimeMeasurements.osImageHash, composeHash: v.deployment.runtimeMeasurements.composeHash });
      }
      observed = 'accepted';
      detail = results.length === 1 ? results[0] : results;
    }
  } catch (err) {
    const blocked = isHarnessBlock(err);
    const d = describeError(err);
    observed = blocked ? 'could_not_run' : 'refused';
    detail = { stage, ...d, ...(blocked ? { harness: blocked } : {}) };
    codeRef = d.sdk_error?.code_ref ?? d.code_ref;
  } finally {
    Date.now = realNow;
    await mock.close();
  }
  const events = globalThis.__netguardEvents.slice(evStart);
  const hosts = [...new Set(events.filter((x) => x.action !== 'local').map((x) => `${new URL(x.url).hostname}(${x.action})`))];
  return {
    verifier: '@nearai/inference-sdk (JS)',
    version: '0.2.1',
    commit: '8c66d8e2fdea4e99b277201a9ea5e05ea8295ff1',
    case: k.case,
    variant: k.variant,
    level: 'verdict',
    inputs: [{ path: k.file.replace(OUT + '/', ''), sha256: sha256(raw) }],
    expected: k.expected,
    observed,
    detail,
    code_ref: codeRef,
    command: `${env} ${command}`,
    ran_at_utc: ranAt,
    network: hosts.length ? hosts.join(', ') : 'none (local mock only)',
    nonce_client_expected: k.nonce,
    nonce_in_report: reportNonce,
    nonce_draws: [...nonceUses],
    ...(k.clockOffsetDays ? { simulated_clock_offset_days: k.clockOffsetDays } : {}),
    report_age_at_run: (() => { const t = { 'older-gateway-report-inventory.json': '2026-11-04T13:42Z (approx., inventory capture)', 'older-model-report-probe.json': '2026-11-04T14:02Z (approx., founder probe)', 'model-report-a.json': '2026-11-04T14:15:23Z', 'gateway-report.json': '2026-11-04T14:15:22Z' }[k.file.split('/').pop()]; return t ? `report fetched ${t}` : undefined; })(),
  };
}

for (const k of CASES) {
  if (only && !only.includes(k.variant)) continue;
  if (!only && k.later) continue;
  if (!only && k.nrasPolicy === 'inject' && !process.env.NETGUARD_NRAS_INJECT) continue;
  if (k.nrasPolicy === 'inject' && !process.env.NETGUARD_NRAS_INJECT) continue;
  const r = await runOne(k);
  const line = `[verdict] ${r.variant} -> ${r.observed}${r.detail?.code ? ` (${r.detail.code}${r.detail.details ? ` ${JSON.stringify(r.detail.details)}` : ''})` : ''} @ ${r.code_ref ?? '-'} | net: ${r.network}`;
  console.log(line);
  console.log(`  detail: ${JSON.stringify(r.detail)}`);
  if (out) appendFileSync(out, `${JSON.stringify(r)}\n`);
}
