// dcap-qvl JS on the shipped sample quotes, with the shipped collateral, at a
// chosen clock. Runs the npm 0.7.0 that the ACI verifier's lockfile installs and
// the repo's dcap-qvl-js at tag v0.7.1.
// Usage: node dcap-sample.cjs <dcap-qvl-js dir> <quote file> <collateral json> <now_secs>
'use strict';
const fs = require('fs');
const path = require('path');

const [dir, quoteFile, collFile, nowArg] = process.argv.slice(2);
const dcap = require(path.resolve(dir));
const pkg = require(path.join(path.resolve(dir), 'package.json'));
const quote = fs.readFileSync(quoteFile);
const collateral = JSON.parse(fs.readFileSync(collFile, 'utf8'));
const now = Number(nowArg);

// Decode the TCB inputs so a "no matching level" result can be explained.
const q = dcap.Quote.parse(quote);
const td = q.report.asTd10 ? q.report.asTd10() : null;
const tcbInfo = JSON.parse(collateral.tcb_info);
const out = {
  package: `${pkg.name}@${pkg.version}`,
  quote: path.basename(quoteFile),
  now,
  now_iso: new Date(now * 1000).toISOString(),
  tee_tcb_svn: td ? Buffer.from(td.teeTcbSvn).toString('hex') : null,
  collateral_fmspc: tcbInfo.fmspc,
  collateral_window: [tcbInfo.issueDate, tcbInfo.nextUpdate],
  tdx_module_identities: (tcbInfo.tdxModuleIdentities || []).map((m) => ({
    id: m.id,
    levels: m.tcbLevels.map((l) => `${l.tcb.isvsvn}:${l.tcbStatus}`),
  })),
  tcb_levels: tcbInfo.tcbLevels.map((l) => ({
    status: l.tcbStatus,
    tdx: (l.tcb.tdxtcbcomponents || []).map((c) => c.svn).join(','),
    pcesvn: l.tcb.pcesvn,
  })),
};
try {
  const r = dcap.verify(quote, collateral, now);
  out.ok = true;
  out.status = r.status;
  out.advisory_ids = r.advisoryIds;
} catch (e) {
  out.ok = false;
  out.error = e.message + (e.cause ? ` (cause: ${e.cause.message})` : '');
}
console.log(JSON.stringify(out));
