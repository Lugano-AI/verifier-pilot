// Merge the per-run JSON lines into results.json and print the case table.
// Usage: node assemble-results.mjs <workDir> <outDir>
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [, , W, O] = process.argv;
const load = (f) => (existsSync(join(W, f)) ? readFileSync(join(W, f), 'utf8').trim().split('\n').filter(Boolean).map(JSON.parse) : []);

// The live runs' env, as typed (run-verdict records only NETGUARD_LIVE).
const LIVE_ENV = {
  'baseline:gateway': 'NETGUARD_LIVE=1 NETGUARD_NRAS_ALLOW=8815339ffd911af2c4ce74bdd3ac3856d41bfd88de73b05a451089a892f0323e,24edbfa7485dc3ad16a36d420140a6d4a945814096c4a16a62ef21d3bc2c6601',
  'baseline:model': 'NETGUARD_LIVE=1 NETGUARD_NRAS_ALLOW=8815339ffd911af2c4ce74bdd3ac3856d41bfd88de73b05a451089a892f0323e,24edbfa7485dc3ad16a36d420140a6d4a945814096c4a16a62ef21d3bc2c6601',
  'relay:cpu_deepseekA_gpu_qwenD': 'NETGUARD_LIVE=1 NETGUARD_NRAS_DELAY_MS=5000 NETGUARD_NRAS_ALLOW=24edbfa7485dc3ad16a36d420140a6d4a945814096c4a16a62ef21d3bc2c6601',
  'relay:cpu_qwenD_gpu_deepseekA': 'NETGUARD_LIVE=1 NETGUARD_NRAS_ALLOW=',
};
const LIVE_NOTE = {
  'baseline:model': 'First live run of the default path. NRAS returned overall-att-result true for our nonce, but its token nbf (14:19:49Z) was ahead of this machine\'s clock (about 2.5 s slow), and the SDK allows no skew. Re-verified offline with the same NVIDIA token a few seconds later: accepted (see baseline:model).',
  'relay:cpu_deepseekA_gpu_qwenD': 'Live: the SDK default GPU verifier posted the byte-identical Qwen payload to NRAS; the harness held the response 5 s so the token was checked after its nbf.',
  'relay:cpu_qwenD_gpu_deepseekA': 'Live only for one Intel PCS GET (TCB info for the Qwen CPU FMSPC 00A06D080000); the DeepSeek GPU payload verdict came from the recording.',
  'baseline:gateway': 'Live Intel PCS collateral fetch, no GPU part.',
};
const live = load('verdict-live.jsonl').map((r) => ({
  ...r,
  variant: `${r.variant} [live run]`,
  command: r.command.replace(/^NETGUARD_LIVE=1/, LIVE_ENV[r.variant] ?? 'NETGUARD_LIVE=1'),
  note: LIVE_NOTE[r.variant],
}));
const verdict = [...load('verdict-final.jsonl'), ...load('verdict-inject.jsonl'), ...load('verdict-later.jsonl')];
const send = [...load('send-final.jsonl'), ...load('send-inject.jsonl')];

const base = { verifier: '@nearai/inference-sdk (JS)', version: '0.2.1', commit: '8c66d8e2fdea4e99b277201a9ea5e05ea8295ff1' };
const synth = [];
for (const v of ['stale:old_model_report_own_nonce', 'stale:old_gateway_report_own_nonce', 'stale:old_gateway_report_own_nonce(clock +25 days)', 'stale:old_gateway_report_own_nonce(clock +31 days)']) {
  synth.push({
    ...base,
    case: 'stale',
    variant: v,
    level: 'send',
    inputs: [],
    expected: 'design observation',
    observed: 'not_applicable',
    detail: 'The client draws a fresh 32-byte random nonce for every Gateway and model preflight and rejects any report that does not echo it, so a server cannot make the client verify an old report against its own old nonce. The nearest real-world freshness gap is the session cache (see stale:attestation_session_cache).',
    code_ref: 'js/src/core/cloud-api.ts:199 and :237 (generateNonce per fetch); js/src/utils/common.ts:71-75; js/src/core/cloud-api.ts:219-225 and :264-268 (echo check)',
    command: 'none (code reading)',
    ran_at_utc: null,
    network: 'none',
  });
}
synth.push({
  ...base,
  case: 'baseline',
  variant: 'baseline(NodeInferenceClient from @nearai/inference-sdk/node, TLS-pinned default)',
  level: 'send',
  inputs: [],
  expected: 'accepted',
  observed: 'could_not_run',
  detail: 'The /node client (the README example) defaults to includeSpkiFingerprint=true. It asks for a TLS-bound Gateway report and pins later requests to the attested TLS key, so a local mock cannot stand in for the Gateway with genuine evidence. Observed (harness/node-client-probe.mjs): it asked for include_tls_fingerprint=true, then stopped with api.invalid_response (gateway_attestation.tls_cert_fingerprint missing) at js/src/core/cloud-api.ts:255; 0 inference requests. Its model-attestation path is the same code as the client we drove (InferenceClientBase.verifyModels), so the model-level send results carry over.',
  code_ref: 'js/src/node/inference-client.ts:12-39; js/src/core/cloud-api.ts:252-263; js/src/core/inference-client.ts:846-1009',
  command: 'NETGUARD_LIVE=0 node --enable-source-maps --import ./harness/netguard.mjs harness/node-client-probe.mjs',
  ran_at_utc: '2026-11-04T14:38:43Z',
  inference_requests_sent: 0,
  network: 'none',
});

const all = [...verdict, ...live, ...send, ...synth];
writeFileSync(join(O, 'results.json'), `${JSON.stringify(all, null, 2)}\n`);

// Case table: one row per variant, verdict and send side by side.
const variants = [];
for (const r of [...verdict, ...send, ...synth]) if (!variants.includes(r.variant)) variants.push(r.variant);
const pick = (lvl, v) => [...verdict, ...send, ...synth].filter((r) => r.level === lvl && r.variant === v).pop();
const lines = ['| case | variant | verdict | send (inference requests sent) | deciding code_ref |', '| --- | --- | --- | --- | --- |'];
for (const v of variants) {
  const a = pick('verdict', v);
  const b = pick('send', v);
  const ref = a?.code_ref ?? b?.code_ref ?? '';
  const code = a?.detail?.code ?? b?.detail?.call1?.sdk_error?.code ?? '';
  lines.push(`| ${(a ?? b).case} | \`${v}\` | ${a ? a.observed : 'n/a'} | ${b ? `${b.observed}${b.inference_requests_sent !== undefined ? ` (${b.inference_requests_sent})` : ''}` : 'n/a'} | ${code ? `\`${code}\` ` : ''}${ref ? `\`${ref}\`` : ''} |`);
}
console.log(lines.join('\n'));
console.log(`\nrows: ${all.length} (verdict ${verdict.length}, live ${live.length}, send ${send.length}, synthesized ${synth.length})`);
