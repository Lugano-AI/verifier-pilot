// Case table shared by the verdict and send runners.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// Replay pack: resolve the provider directory relative to this file instead of
// the original 4 Nov 2026 scratchpad checkout (long gone).
export const OUT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const E = join(OUT, 'evidence');
export const C = join(OUT, 'cases');

const nonceOf = (name) => {
  const line = readFileSync(join(E, 'NONCES.txt'), 'utf8')
    .split('\n')
    .find((l) => l.split('\t')[1] === name);
  return line.split('\t')[2];
};
export const NG = nonceOf('gateway-report');
export const NM = nonceOf('model-report-a');
export const CASE_NONCES = JSON.parse(readFileSync(join(C, 'CASE-NONCES.json'), 'utf8'));
const OLD_MODEL_NONCE = JSON.parse(readFileSync(join(E, 'older-model-report-probe.json'), 'utf8')).model_attestations[0].request_nonce;
const OLD_GW_NONCE = JSON.parse(readFileSync(join(E, 'older-gateway-report-inventory.json'), 'utf8')).gateway_attestation.request_nonce;

const e = (f) => join(E, f);
const c = (f) => join(C, f);

// kind: which report the case replaces. nonce: the client nonce the verifier is
// told it sent. The send runner uses `send` to decide what the mock serves.
export const CASES = [
  { case: 'baseline', variant: 'baseline:gateway', kind: 'gateway', file: e('gateway-report.json'), nonce: NG, expected: 'accepted' },
  { case: 'baseline', variant: 'baseline:model', kind: 'model', file: e('model-report-a.json'), nonce: NM, expected: 'accepted' },

  { case: 'stale', variant: 'stale:old_model_report_new_nonce', kind: 'model', file: e('older-model-report-probe.json'), nonce: CASE_NONCES.stale_new_nonce, expected: 'refused' },
  { case: 'stale', variant: 'stale:old_gateway_report_new_nonce', kind: 'gateway', file: e('older-gateway-report-inventory.json'), nonce: CASE_NONCES.stale_new_nonce, expected: 'refused' },
  { case: 'stale', variant: 'stale:old_model_report_own_nonce', kind: 'model', file: e('model-report-a.json'), nonce: NM, expected: 'design observation: no clock check', later: true },
  { case: 'stale', variant: 'stale:old_gateway_report_own_nonce', kind: 'gateway', file: e('older-gateway-report-inventory.json'), nonce: OLD_GW_NONCE, expected: 'design observation: no clock check' },
  { case: 'stale', variant: 'stale:old_gateway_report_own_nonce(clock +25 days)', kind: 'gateway', file: e('older-gateway-report-inventory.json'), nonce: OLD_GW_NONCE, expected: 'design observation: no clock check', clockOffsetDays: 25 },
  { case: 'stale', variant: 'stale:old_gateway_report_own_nonce(clock +31 days)', kind: 'gateway', file: e('older-gateway-report-inventory.json'), nonce: OLD_GW_NONCE, expected: 'refused only once the collateral expires', clockOffsetDays: 31 },

  { case: 'replayed', variant: 'replayed:model_other_nonce', kind: 'model', file: e('model-report-a.json'), nonce: CASE_NONCES.replayed_other_nonce, expected: 'refused' },
  { case: 'replayed', variant: 'replayed:gateway_other_nonce', kind: 'gateway', file: e('gateway-report.json'), nonce: CASE_NONCES.replayed_gateway_other_nonce, expected: 'refused' },
  { case: 'replayed', variant: 'replayed:model_echo_rewritten', kind: 'model', file: c('replayed-model-echo-rewritten.json'), nonce: CASE_NONCES.replayed_other_nonce, expected: 'refused' },
  { case: 'replayed', variant: 'replayed:model_echo_rewritten_cpu_path_only', kind: 'model', file: c('replayed-model-echo-rewritten-cpu-only.json'), nonce: CASE_NONCES.replayed_other_nonce, expected: 'refused' },
  { case: 'replayed', variant: 'replayed:gateway_echo_rewritten', kind: 'gateway', file: c('replayed-gateway-echo-rewritten.json'), nonce: CASE_NONCES.replayed_gateway_other_nonce, expected: 'refused' },

  { case: 'altered', variant: 'altered:app_compose', kind: 'model', file: c('altered-app-compose.json'), nonce: NM, expected: 'refused' },
  { case: 'altered', variant: 'altered:event_log_payload', kind: 'model', file: c('altered-event-log-payload.json'), nonce: NM, expected: 'refused' },
  { case: 'altered', variant: 'altered:event_log_consistent_rtmr3', kind: 'model', file: c('altered-event-log-consistent.json'), nonce: NM, expected: 'refused' },
  { case: 'altered', variant: 'altered:quote_mrtd_byte', kind: 'model', file: c('altered-quote-mrtd.json'), nonce: NM, expected: 'refused' },
  { case: 'altered', variant: 'altered:quote_signature_byte', kind: 'model', file: c('altered-quote-signature.json'), nonce: NM, expected: 'refused' },
  { case: 'altered', variant: 'altered:tcb_info_mrtd_unsigned_json_copy', kind: 'model', file: c('altered-tcb-info-mrtd-json.json'), nonce: NM, expected: 'accepted (field is not read by the SDK)' },
  { case: 'altered', variant: 'altered:signing_address', kind: 'model', file: c('altered-signing-address.json'), nonce: NM, expected: 'refused' },
  { case: 'altered', variant: 'altered:signing_public_key', kind: 'model', file: c('altered-signing-public-key.json'), nonce: NM, expected: 'refused' },
  { case: 'altered', variant: 'altered:compose_manager_action', kind: 'model', file: c('altered-compose-manager-action.json'), nonce: NM, expected: 'refused' },
  { case: 'altered', variant: 'altered:nvidia_payload_nonce', kind: 'model', file: c('altered-nvidia-payload-nonce.json'), nonce: NM, expected: 'refused' },
  { case: 'altered', variant: 'altered:nvidia_payload_evidence_byte', kind: 'model', file: c('altered-nvidia-evidence.json'), nonce: NM, expected: 'refused (by NRAS)', nrasPolicy: 'block' },
  { case: 'altered', variant: 'altered:nvidia_payload_evidence_byte+injected_genuine_nras_verdict', kind: 'model', file: c('altered-nvidia-evidence.json'), nonce: NM, expected: 'shows what the SDK itself checks', nrasPolicy: 'inject' },
  { case: 'altered', variant: 'altered:nvidia_payload_removed(default policy)', kind: 'model', file: c('altered-nvidia-payload-removed.json'), nonce: NM, expected: 'refused' },
  { case: 'altered', variant: 'altered:nvidia_payload_removed(policy gpuEvidence=required)', kind: 'model', file: c('altered-nvidia-payload-removed.json'), nonce: NM, expected: 'refused', policy: { gpuEvidence: 'required' } },
  { case: 'altered', variant: 'altered:gateway_app_compose', kind: 'gateway', file: c('altered-gateway-app-compose.json'), nonce: NG, expected: 'refused' },
  { case: 'altered', variant: 'altered:gateway_quote_mrtd_byte', kind: 'gateway', file: c('altered-gateway-quote-mrtd.json'), nonce: NG, expected: 'refused' },

  { case: 'relay', variant: 'relay:cpu_deepseekA_gpu_qwenD', kind: 'model', file: c('relay-cpuA-gpuD.json'), nonce: NM, expected: 'refused' },
  { case: 'relay', variant: 'relay:cpu_qwenD_gpu_deepseekA', kind: 'model', file: c('relay-cpuD-gpuA.json'), nonce: NM, expected: 'refused' },
  { case: 'relay', variant: 'relay:cpu_deepseekA_gpu_qwenD(strict: gpuEvidence=required + deployment pinned to A)', kind: 'model', file: c('relay-cpuA-gpuD.json'), nonce: NM, expected: 'refused', strict: true },
  { case: 'relay', variant: 'relay:whole_model_report_from_qwen_cvm', kind: 'model', file: e('model-report-d-qwen.json'), nonce: NM, expected: 'refused (wrong deployment for the requested model)' },
  { case: 'relay', variant: 'relay:whole_model_report_from_qwen_cvm(strict: gpuEvidence=required + deployment pinned to A)', kind: 'model', file: e('model-report-d-qwen.json'), nonce: NM, expected: 'refused', strict: true },
];

// The stricter documented options: GPU evidence required, and a deployment
// policy that pins the RTMR3-authenticated compose and OS image hashes of the
// genuine DeepSeek-abliterated CVM (model-report-a.json info.tcb_info).
export const PIN_A = {
  composeHash: 'ae66f844658a7aee331dcb9fb59bd40323d71d192d37719e022cc4af8389265b',
  osImageHash: '91fd5d69ccee3e5ea4f2aeb8c9b632c4358c4ecfc29ba1aa6fb1e402af209829',
};
export function pinDeploymentToA(deployment) {
  const m = deployment.runtimeMeasurements;
  if (m.composeHash !== PIN_A.composeHash || m.osImageHash !== PIN_A.osImageHash) {
    throw new Error(`deployment not approved: compose ${m.composeHash} os ${m.osImageHash}`);
  }
}

void OLD_MODEL_NONCE;
