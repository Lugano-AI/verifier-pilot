// Cross-check the TS compose result against Phala's own Rust mechanism in the
// same repo and commit (crates/aci-verify, verify_dstack_event_log +
// verify_dstack_compose_measurement). See harness/rust/pilot_compose.rs.
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import * as L from './lib.mjs';

L.setResultsFile('results-crosscheck.json');
const BIN = join(L.WORK, 'work/target-aci/debug/examples/pilot_compose');
const files = [];
for (const h of Object.keys(L.HOSTS)) {
  files.push([`${h}`, 'baseline', 'baseline', join(L.EVIDENCE, L.HOSTS[h].file)]);
  for (const v of ['app_compose_and_event_payload', 'app_compose_byte', 'event_log_imr3_digest', 'event_log_imr0_digest']) {
    files.push([h, 'altered', `altered:${v}`, join(L.CASES, `${h}.altered.${v}.json`)]);
  }
}
for (const [h, caseName, variant, path] of files) {
  const line = execFileSync(BIN, [path]).toString().trim();
  L.log(`[crosscheck] ${line.replace(L.OUT + '/', '')}`);
  const ok = / ACCEPT /.test(line);
  L.recordResult({
    verifier: 'private-ai-gateway crates/aci-verify (Rust), dstack compose mechanism only',
    version: '0.1.0',
    host: L.HOSTS[h].host,
    case: caseName,
    variant: `${variant} [Rust cross-check, compose/RTMR3 only]`,
    level: 'verdict',
    inputs: [L.fileRef(path)],
    expected: caseName === 'baseline' ? 'accepted' : 'refused',
    observed: ok ? 'accepted' : 'refused',
    detail: line.slice(line.indexOf(': ') + 2),
    code_ref: 'crates/aci-verify/src/dstack.rs:43-59 (RTMR3 replay), :145-173 (digest recomputed from type:name:payload), :102-141 (compose)',
    command: 'cargo run --locked -p aci-verify --example pilot_compose -- <file>',
    network: 'none',
  });
}
