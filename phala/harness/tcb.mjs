// TCB checks.
// 1. The shipped dcap-qvl sample `tdx_quote_outdated` with its shipped collateral,
//    through the npm 0.7.0 that the ACI lockfile installs, the repo's
//    dcap-qvl-js at v0.7.1, and the Rust crate v0.7.1 (cargo --locked example).
//    Clocks: inside the collateral window, and today.
// 2. The live gateway quotes with the collateral recorded from the default PCCS,
//    through the Rust crate's default verify() and its QuotePolicy::strict.
//    This is the only stricter TCB option we found; the ACI client does not use it.
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import * as L from './lib.mjs';

L.setResultsFile('results-tcb.json');
const CMD = 'node harness/tcb.mjs';
const SAMPLE = join(L.SRC, 'dcap-qvl/sample');
const JS070 = join(L.SRC, 'private-ai-gateway/clients/node_modules/@phala/dcap-qvl');
const JS071 = join(L.WORK, 'work/dcapjs071');
const RUST = join(L.WORK, 'work/target-dcap/debug/examples/pilot_tcb');
const WINDOW = Date.parse('2026-03-01T00:00:00Z') / 1000; // inside 2026-02-18 .. 2026-03-20
const TODAY = Math.floor(Date.now() / 1000);

const quoteFile = join(SAMPLE, 'tdx_quote_outdated');
const collFile = join(SAMPLE, 'tdx_quote_outdated_collateral.json');
const inputs = [
  { path: 'dcap-qvl@v0.7.1:sample/tdx_quote_outdated', sha256: L.sha256(require('fs').readFileSync(quoteFile)) },
  { path: 'dcap-qvl@v0.7.1:sample/tdx_quote_outdated_collateral.json', sha256: L.sha256(require('fs').readFileSync(collFile)) },
];

function require(m) {
  return createRequire(import.meta.url)(m);
}

for (const [label, now] of [['clock inside collateral window 2026-03-01', WINDOW], ['clock today', TODAY]]) {
  for (const [impl, dir] of [['npm @phala/dcap-qvl 0.7.0 (ACI lockfile)', JS070], ['dcap-qvl-js v0.7.1 (repo tag)', JS071]]) {
    const out = JSON.parse(execFileSync('node', [join(L.HARNESS, 'dcap-sample.cjs'), dir, quoteFile, collFile, String(now)]).toString());
    L.log(`[tcb] sample tdx_quote_outdated | ${impl} | ${label} -> ${out.ok ? `ok status=${out.status}` : `error: ${out.error}`}`);
    L.recordResult({
      verifier: impl, version: dir === JS070 ? '0.7.0' : '0.7.1',
      commit: dir === JS070 ? 'npm tarball (clients/package-lock.json)' : '05c200b752ecb824b73e5b1ae63cc047f1702ab2',
      host: '(none: shipped sample)', case: 'stale',
      variant: `stale:dcap_sample_tdx_quote_outdated(${impl}; ${label})`, level: 'verdict', inputs,
      expected: 'refused', observed: out.ok ? 'accepted' : 'refused',
      detail: out.ok ? `verify() ok, TCB status ${out.status}` : `verify() threw: ${out.error}`,
      code_ref: out.ok ? 'dcap-qvl-js src/verify.js (returns status)' :
        /No matching TCB level/.test(out.error) ? 'dcap-qvl-js src/verify.js findTcbLevel: throw "No matching TCB level found"' :
          'dcap-qvl-js src/verify.js:116-117 ("TCBInfo expired")',
      command: `node harness/dcap-sample.cjs ${dir} sample/tdx_quote_outdated sample/tdx_quote_outdated_collateral.json ${now}`,
      network: 'none',
    });
  }
  const lines = execFileSync(RUST, [quoteFile, collFile, String(now)]).toString().trim().split('\n').map((l) => JSON.parse(l));
  for (const r of lines) {
    L.log(`[tcb] sample tdx_quote_outdated | Rust dcap-qvl 0.7.1 ${r.policy} | ${label} -> ${r.ok ? `ok status=${r.status}` : `error: ${r.error}`}`);
    L.recordResult({
      verifier: 'dcap-qvl (Rust crate)', version: '0.7.1', commit: '05c200b752ecb824b73e5b1ae63cc047f1702ab2',
      host: '(none: shipped sample)', case: 'stale',
      variant: `stale:dcap_sample_tdx_quote_outdated(Rust dcap-qvl 0.7.1 ${r.policy}; ${label})`, level: 'verdict', inputs,
      expected: 'refused', observed: r.ok ? 'accepted' : 'refused',
      detail: r.ok ? `ok, TCB status ${r.status}` : `error: ${r.error}`,
      code_ref: 'dcap-qvl src/verify.rs (verify / verify_with_policy); src/policy/simple.rs:201-260',
      command: `harness/rust/pilot_tcb.rs (cargo run --locked --example pilot_tcb) sample/tdx_quote_outdated sample/tdx_quote_outdated_collateral.json ${now}`,
      network: 'none',
    });
  }
}

// Live quotes, recorded default-PCCS collateral, Rust default vs strict.
const replay = await L.startPccsReplay();
const dcap = createRequire(join(L.DIST, 'report.js'))('@phala/dcap-qvl');
const hex = (a) => Buffer.from(a).toString('hex');
for (const hostKey of Object.keys(L.HOSTS)) {
  const g = L.genuine(hostKey);
  const qb = Buffer.from(g.report.attestation.evidence.quote, 'hex');
  const c = await dcap.getCollateral(replay.url, qb);
  const coll = {
    pck_crl_issuer_chain: c.pck_crl_issuer_chain,
    root_ca_crl: hex(c.root_ca_crl),
    pck_crl: hex(c.pck_crl),
    tcb_info_issuer_chain: c.tcb_info_issuer_chain,
    tcb_info: c.tcb_info,
    tcb_info_signature: hex(c.tcb_info_signature),
    qe_identity_issuer_chain: c.qe_identity_issuer_chain,
    qe_identity: c.qe_identity,
    qe_identity_signature: hex(c.qe_identity_signature),
    ...(c.pck_certificate_chain ? { pck_certificate_chain: c.pck_certificate_chain } : {}),
  };
  const qf = join(L.WORK, 'work', `${hostKey}.quote.bin`);
  const cf = join(L.WORK, 'work', `${hostKey}.collateral.json`);
  writeFileSync(qf, qb);
  writeFileSync(cf, JSON.stringify(coll));
  const tcb = JSON.parse(coll.tcb_info);
  const qe = JSON.parse(coll.qe_identity);
  L.log(`[tcb] ${hostKey} recorded collateral: fmspc ${tcb.fmspc}, tcbInfo ${tcb.issueDate} .. ${tcb.nextUpdate}, qeIdentity ${qe.issueDate} .. ${qe.nextUpdate}, tcbEvaluationDataNumber ${tcb.tcbEvaluationDataNumber}`);
  const lines = execFileSync(RUST, [qf, cf, String(TODAY)]).toString().trim().split('\n').map((l) => JSON.parse(l));
  for (const r of lines) {
    L.log(`[tcb] ${hostKey} live quote | Rust dcap-qvl 0.7.1 ${r.policy} -> ${r.ok ? `ok status=${r.status}` : `error: ${r.error}`}`);
    L.recordResult({
      verifier: 'dcap-qvl (Rust crate)', version: '0.7.1', commit: '05c200b752ecb824b73e5b1ae63cc047f1702ab2',
      host: g.host, case: 'baseline',
      variant: `baseline:live quote under Rust dcap-qvl 0.7.1 ${r.policy} (not used by the ACI client)`, level: 'verdict',
      inputs: [L.fileRef(g.path)], expected: 'accepted', observed: r.ok ? 'accepted' : 'refused',
      detail: r.ok ? `ok, TCB status ${r.status}` : `error: ${r.error}`,
      code_ref: 'dcap-qvl src/policy/simple.rs:109-112 (strict: UpToDate only), :201-320 (validate)',
      command: CMD, network: ['127.0.0.1 (PCCS replay)'],
    });
  }
}
await replay.close();
