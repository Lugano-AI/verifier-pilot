// Compare the 4 November 2026 observed matrix (pack/<p>/results.json) with
// the replay output (replay/<p>/run/results.json), row for row.
//
// Rows match on host|variant(stripped of " [live run]")|level and compare the
// set of observed outcome words. Original rows that only exist as 4 Nov live
// runs (near) are expected to be absent from the replay and are reported as
// such, not as failures.
//
// Usage: node compare.mjs PACK_DIR REPLAY_DIR OUT_JSON
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [, , packDir, replayDir, outPath] = process.argv;
const PROVIDERS = ['tinfoil', 'maple', 'near', 'phala', 'venice'];
const norm = (v) => String(v).replace(' [live run]', '');
const key = (r) => [r.verifier ?? '', r.host ?? '', norm(r.variant), r.level].join('|');

const report = { generated_at: new Date().toISOString(), providers: {} };
let failures = 0;

for (const p of PROVIDERS) {
  const orig = JSON.parse(readFileSync(join(packDir, p, 'results.json'), 'utf8'));
  const rep = JSON.parse(readFileSync(join(replayDir, p, 'run', 'results.json'), 'utf8'));

  const oMap = new Map();
  for (const r of orig) {
    const k = key(r);
    if (!oMap.has(k)) oMap.set(k, { observed: new Set(), live: false });
    oMap.get(k).observed.add(r.observed);
    if (String(r.variant).includes('[live run]')) oMap.get(k).live = true;
  }
  const rMap = new Map();
  for (const r of rep) {
    const k = key(r);
    if (!rMap.has(k)) rMap.set(k, new Set());
    rMap.get(k).add(r.observed);
  }

  const matched = [], mismatches = [], missing = [], extra = [];
  for (const [k, o] of oMap) {
    const rv = rMap.get(k);
    if (!rv) {
      if (o.live) missing.push({ key: k, kind: 'live-run-only in the 4 Nov record; not reproducible offline (expected)' });
      else { missing.push({ key: k, kind: 'MISSING in replay' }); failures++; }
      continue;
    }
    const bad = [...rv].filter((x) => !o.observed.has(x));
    if (bad.length) { mismatches.push({ key: k, original: [...o.observed], replay: [...rv] }); failures++; }
    else matched.push(k);
  }
  for (const k of rMap.keys()) {
    if (!oMap.has(k)) { extra.push({ key: k, kind: 'EXTRA row in replay' }); failures++; }
  }
  report.providers[p] = {
    original_rows: orig.length,
    replay_rows: rep.length,
    matched: matched.length,
    mismatches,
    missing,
    extra,
    status: mismatches.length || missing.some((m) => m.kind.startsWith('MISSING')) || extra.length ? 'MISMATCH' : 'MATCH',
  };
  console.log(`${p}: ${report.providers[p].status}  (matched ${matched.length}/${oMap.size} keys; replay rows ${rep.length} vs original ${orig.length})`);
  for (const m of mismatches) console.log(`  MISMATCH ${m.key}: original [${m.original}] replay [${m.replay}]`);
  for (const m of missing) console.log(`  missing  ${m.key}: ${m.kind}`);
  for (const e of extra) console.log(`  extra    ${e.key}`);
}

report.failures = failures;
writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n');
console.log(`comparison written to ${outPath}`);
process.exit(failures ? 1 : 0);
