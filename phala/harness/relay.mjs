// Relay (TEE.fail pairing). The ACI client verifies one CPU TDX quote for the
// gateway and no GPU evidence, so there is nothing to pair. Recorded as
// not_covered after checking the code and the served reports.
import { execFileSync } from 'node:child_process';
import * as L from './lib.mjs';

L.setResultsFile('results-relay.json');
let grep = '';
try {
  grep = execFileSync('grep', ['-rniE', 'gpu|nvidia|nras', `${L.VERIFIER_TS}/src`]).toString();
} catch (e) {
  grep = e.stdout?.toString() ?? '';
}
const srcHits = grep.trim() ? grep.trim().split('\n').length : 0;
for (const hostKey of Object.keys(L.HOSTS)) {
  const g = L.genuine(hostKey);
  const ev = g.report.attestation.evidence;
  const vm = JSON.parse(ev.vm_config);
  const facts = [
    `tee_type=${g.report.attestation.tee_type}`,
    `evidence keys: ${Object.keys(ev).join(',')}`,
    `vm_config num_gpus=${vm.num_gpus}, num_nvswitches=${vm.num_nvswitches}`,
    `grep -niE "gpu|nvidia|nras" clients/verifier-ts/src: ${srcHits} hits`,
    'checks run: id-1..id-6 (transcript.ts:92-99), none GPU',
    'Phala docs (evidence/phala-docs-providers.html): a GPU attestation alone "does not establish its binding to the serving CPU TEE"',
  ].join(' | ');
  L.log(`[relay] ${hostKey}: ${facts}`);
  for (const level of ['verdict', 'send']) {
    L.recordResult({
      host: g.host, case: 'relay', variant: 'relay:cpu_quote_x_gpu_attestation', level,
      inputs: [L.fileRef(g.path), L.fileRef(`${L.EVIDENCE}/phala-docs-providers.html`)],
      expected: 'refused', observed: 'not_covered', detail: facts,
      code_ref: 'clients/verifier-ts/src/transcript.ts:92-99 (check ids), report.ts:197-207 (tdx quote only); connection.ts:596 (gate = id-1..id-4)',
      command: 'node harness/relay.mjs (code and report inspection; nothing to run)',
      network: 'none',
    });
  }
}
