// Send level: drive the SDK's own client path and count inference requests.
//   node --enable-source-maps --import ./harness/netguard.mjs harness/run-send.mjs [--only v1,v2] [--out file]
//
// Client: InferenceClient from '@nearai/inference-sdk' (js/src/core/inference-client.ts:1013),
// the package's default export in Node. Options: baseUrl = local mock,
// signingAlgo = 'ecdsa' (the evidence was fetched with signing_algo=ecdsa),
// everything else default unless a case says so. The call is the documented
// client.chat.completions.create(). The mock answers the Gateway report, the
// model metadata and the model report, and counts POST /v1/chat/completions.
// Nothing reaches NEAR: the network guard blocks cloud-api.near.ai.
import { appendFileSync, readFileSync } from 'node:fs';
import { InferenceClient } from '@nearai/inference-sdk';
import { C, CASES, E, NG, NM, OUT, pinDeploymentToA } from './cases.mjs';
import { describeError, MODEL, nonceUses, queueNonces, sha256, startMock } from './lib.mjs';

const args = process.argv.slice(2);
const only = args.includes('--only') ? args[args.indexOf('--only') + 1].split(',') : null;
const out = args.includes('--out') ? args[args.indexOf('--out') + 1] : null;
const command = `node --enable-source-maps --import ./harness/netguard.mjs harness/run-send.mjs ${args.join(' ')}`.trim();
const env = `NETGUARD_LIVE=${process.env.NETGUARD_LIVE ?? '0'}${process.env.NETGUARD_NRAS_INJECT ? ` NETGUARD_NRAS_INJECT=${process.env.NETGUARD_NRAS_INJECT}` : ''}`;

const G = readFileSync(`${E}/gateway-report.json`);
const A = readFileSync(`${E}/model-report-a.json`);
const META = readFileSync(`${E}/model-metadata.json`);

// A lying server that echoes whatever nonce the client sent.
const echoRewrite = (raw, kind) => (url) => {
  const j = JSON.parse(raw);
  const n = url.searchParams.get('nonce');
  if (kind === 'gateway') j.gateway_attestation.request_nonce = n;
  else j.model_attestations[0].request_nonce = n;
  return JSON.stringify(j);
};

// Build the send-level plan from the verdict case table.
const fromCase = (variant) => CASES.find((k) => k.variant === variant);
const plan = [];
for (const k of CASES) {
  if (k.variant.startsWith('stale:') && k.variant.includes('own_nonce')) continue; // see notApplicable
  const p = { ...k, gateway: () => G, model: () => A, gatewayFile: `${E}/gateway-report.json`, modelFile: `${E}/model-report-a.json`, queue: [NG, NM], options: {} };
  const raw = readFileSync(k.file);
  if (k.kind === 'gateway') {
    p.gateway = () => raw;
    p.gatewayFile = k.file;
  } else {
    p.model = () => raw;
    p.modelFile = k.file;
  }
  if (k.variant === 'stale:old_model_report_new_nonce' || k.variant === 'replayed:model_other_nonce') p.queue = [NG];
  if (k.variant === 'stale:old_gateway_report_new_nonce' || k.variant === 'replayed:gateway_other_nonce') p.queue = [];
  if (k.variant === 'replayed:model_echo_rewritten' || k.variant === 'replayed:model_echo_rewritten_cpu_path_only') {
    p.queue = [NG];
    p.model = echoRewrite(raw, 'model');
  }
  if (k.variant === 'replayed:gateway_echo_rewritten') {
    p.queue = [];
    p.gateway = echoRewrite(raw, 'gateway');
  }
  if (k.policy) p.options = { modelVerification: { policy: k.policy } };
  if (k.strict) p.options = { modelVerification: { policy: { gpuEvidence: 'required' } }, deploymentPolicy: ({ deployment }) => pinDeploymentToA(deployment) };
  plan.push(p);
}
// Extra send-only variants.
{
  const k = fromCase('stale:old_model_report_new_nonce');
  const raw = readFileSync(k.file);
  plan.push({ ...k, variant: 'stale:old_model_report_new_nonce+server_echoes_client_nonce', gateway: () => G, model: echoRewrite(raw, 'model'), gatewayFile: `${E}/gateway-report.json`, modelFile: k.file, queue: [NG], options: {} });
}
// README's example turns on field-level E2EE (js/README.md:33-36). The
// preflight is the same; E2EE only changes what the sent request carries.
for (const v of ['baseline:model', 'relay:cpu_deepseekA_gpu_qwenD']) {
  const base = plan.find((x) => x.variant === v);
  plan.push({ ...base, variant: `${v}(e2ee: true)`, options: { ...base.options, e2ee: true }, e2ee: true });
}
plan.push({ case: 'stale', variant: 'stale:attestation_session_cache(default TTL)', kind: 'model', file: `${E}/model-report-a.json`, expected: 'design observation', gateway: () => G, model: () => A, gatewayFile: `${E}/gateway-report.json`, modelFile: `${E}/model-report-a.json`, queue: [NG, NM], options: {}, calls: 2 });

async function runOne(p) {
  const mock = await startMock({ gateway: p.gateway, model: p.model, metadata: () => META });
  globalThis.__netguardSetLabel(`send:${p.variant}`);
  const evStart = globalThis.__netguardEvents.length;
  const ranAt = globalThis.__netguardRealNow ? globalThis.__netguardRealNow() : new Date().toISOString();
  queueNonces(...p.queue);
  let observed;
  let detail = {};
  let codeRef = null;
  const errors = [];
  try {
    const client = new InferenceClient({ baseUrl: mock.baseUrl, signingAlgo: 'ecdsa', ...p.options });
    for (let i = 0; i < (p.calls ?? 1); i++) {
      try {
        const r = await client.chat.completions.create({ model: MODEL, messages: [{ role: 'user', content: 'verifier pilot: local mock only' }] });
        detail[`call${i + 1}`] = { ok: true, id: r.id };
      } catch (err) {
        const d = describeError(err);
        errors.push(d);
        detail[`call${i + 1}`] = { ok: false, ...d };
        codeRef ??= d.sdk_error?.code_ref ?? d.code_ref;
      }
    }
  } finally {
    await mock.close();
  }
  const sent = mock.state.chatRequests;
  const attestationFetches = mock.state.requests.filter((r) => r.path === '/v1/attestation/report').length;
  const blocked = errors.some((d) => [d.message, ...d.causes.map((c) => c.message)].some((m) => String(m).startsWith('netguard:')));
  // With E2EE the mock cannot encrypt a reply, so the client fails while
  // decrypting the response. That happens after the request has left.
  const onlyAfterSend = p.e2ee && sent > 0 && errors.every((d) => /e2ee|decrypt|encrypt/i.test(`${d.sdk_error?.code ?? ''} ${d.message} ${d.causes.map((c) => c.message).join(' ')}`));
  if (blocked && sent === 0) observed = 'could_not_run';
  else if (onlyAfterSend) observed = 'accepted';
  else if (sent === 0) observed = 'refused';
  else if (errors.length === 0) observed = 'accepted';
  else observed = 'sent_anyway';
  const events = globalThis.__netguardEvents.slice(evStart);
  const hosts = [...new Set(events.filter((x) => x.action !== 'local').map((x) => `${new URL(x.url).hostname}(${x.action})`))];
  return {
    verifier: '@nearai/inference-sdk (JS)',
    version: '0.2.1',
    commit: '8c66d8e2fdea4e99b277201a9ea5e05ea8295ff1',
    case: p.case,
    variant: p.variant,
    level: 'send',
    inputs: [
      { role: 'gateway report served', path: p.gatewayFile.replace(OUT + '/', ''), sha256: sha256(readFileSync(p.gatewayFile)), echo_rewritten_by_mock: p.variant.includes('gateway_echo') },
      { role: 'model report served', path: p.modelFile.replace(OUT + '/', ''), sha256: sha256(readFileSync(p.modelFile)), echo_rewritten_by_mock: p.variant.includes('model_echo') || p.variant.includes('server_echoes') },
    ],
    expected: p.expected,
    observed,
    inference_requests_sent: sent,
    attestation_fetches: attestationFetches,
    detail,
    code_ref: codeRef,
    command: `${env} ${command}`,
    ran_at_utc: ranAt,
    network: hosts.length ? hosts.join(', ') : 'none beyond the local mock',
    mock_requests: mock.state.requests.map((r) => `${r.method} ${r.path}${r.query ? ' ?' + [...new URLSearchParams(r.query).keys()].join('&') : ''}`),
    nonce_draws: [...nonceUses],
  };
}

for (const p of plan) {
  if (only && !only.includes(p.variant)) continue;
  if (p.nrasPolicy === 'inject' && !process.env.NETGUARD_NRAS_INJECT) continue;
  if (p.nrasPolicy !== 'inject' && process.env.NETGUARD_NRAS_INJECT) continue;
  const r = await runOne(p);
  const firstErr = Object.values(r.detail).find((d) => !d.ok);
  console.log(`[send] ${r.variant} -> ${r.observed}; inference requests sent=${r.inference_requests_sent}; attestation fetches=${r.attestation_fetches}${firstErr ? `; ${firstErr.sdk_error?.code ?? firstErr.name} ${firstErr.sdk_error?.details ? JSON.stringify(firstErr.sdk_error.details) : ''} @ ${firstErr.sdk_error?.code_ref ?? firstErr.code_ref} (caller sees: ${firstErr.name}: ${firstErr.message})` : ''} | net: ${r.network}`);
  console.log(`  mock: ${r.mock_requests.join(' ; ')}`);
  if (out) appendFileSync(out, `${JSON.stringify(r)}\n`);
}
void C;
