// Derive the published outcome matrix from a results.json set and compare it
// with the article's table (tools/published-matrix-reference.json).
//
// The derivation is intentionally mechanical and lossy: it produces the
// outcome-word level of each cell (Yes / Partly / No / No GPU check /
// No, by design / not_applicable). The article's exact prose is the
// reference; a cell PASSES when the outcome word matches the reference's
// leading word, and prose differences are listed for human review.
//
// Usage: node matrix.mjs PACK_DIR REPLAY_DIR OUT_DIR
//   reads  PACK_DIR/<p>/results.json      (4 Nov observed)
//          REPLAY_DIR/<p>/run/results.json (replay)
//   writes OUT_DIR/matrix.json, OUT_DIR/matrix.md
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

const [, , packDir, replayDir, outDir] = process.argv;
mkdirSync(outDir, { recursive: true });
const reference = JSON.parse(readFileSync(join(packDir, 'tools', 'published-matrix-reference.json'), 'utf8'));

// Which verifier rows in a results file belong to each published row, and
// which result rows decide each cell.
const CONFIG = {
  tinfoil: {
    label: 'Tinfoil Go SDK, pre-release 511d10c',
    match: (r) => /tinfoil/i.test(r.verifier ?? '') && !/go-sev-guest/.test(r.verifier ?? ''),
  },
  maple: {
    label: 'Maple SDK at 22163fde',
    match: (r) => /Maple SDK/.test(r.verifier ?? ''),
    gpuCellNote: ("Carried code-reading record assertion: the relay row this cell derives from "
      + "(maple relay|verdict, observed not_applicable, code_ref sdk/src/lib/attestation.ts:14-24, "
      + "document schema has no GPU field) is regenerated from the record, not replayed at runtime. "
      + "Independently code-verifiable at the pinned commit."),
  },
  near: {
    label: 'NEAR AI JS SDK 0.2.1',
    dir: 'near',
    match: (r) => /@nearai\/inference-sdk \(JS\)/.test(r.verifier ?? ''),
    gpuByDesign: true, // its relay row pairs genuine CPU and GPU evidence by nonce
  },
  phala: {
    label: 'Phala TS verifier 0.11.0',
    match: (r) => /@phala\/aci-verifier/.test(r.verifier ?? ''),
  },
  'venice-cli': {
    label: 'Venice CLI 2.1.0',
    dir: 'venice',
    match: (r) => /veniceai-cli/.test(r.verifier ?? ''),
  },
  'venice-docs': {
    label: 'Venice docs snippet',
    dir: 'venice',
    match: (r) => /Venice docs reference snippet, JS/.test(r.verifier ?? ''),
  },
};

function cellOutcome(rows, caseName, { excludeControls = true } = {}) {
  let relevant = rows.filter(
    (r) => r.case === caseName && r.level === 'verdict' && (!excludeControls || !String(r.variant).startsWith('control:')),
  );
  if (!relevant.length) return { symbol: 'n/a', basis: [] };
  // Design-observation and boundary-control rows (expected is not a plain
  // accepted/refused) inform the prose but do not change the cell symbol.
  const runnable = relevant.filter((r) => r.expected === 'accepted' || r.expected === 'refused');
  if (runnable.length) relevant = runnable;
  const accepted = relevant.filter((r) => String(r.observed).startsWith('accepted'));
  const refused = relevant.filter((r) => String(r.observed).startsWith('refused'));
  const symbol = accepted.length === 0 ? 'Yes' : refused.length > 0 || accepted.length !== relevant.length ? 'Partly' : 'No';
  return { symbol, basis: relevant.map((r) => `${r.variant}=${r.observed}`) };
}

function gpuCell(rows, cfg) {
  const relays = rows.filter((r) => r.case === 'relay' && r.level === 'verdict');
  if (!relays.length) return { symbol: 'n/a', basis: [] };
  const anyAccepted = relays.some((r) => String(r.observed).startsWith('accepted'));
  const anyNotCovered = relays.some((r) => r.observed === 'not_covered');
  // An accepted relay means the verifier did not appraise GPU evidence at
  // all ("No GPU check"); only a provider that reads GPU evidence and
  // accepts a cross-machine pairing gets "No, by design" (NEAR).
  const symbol = anyAccepted
    ? cfg.gpuByDesign
      ? 'No, by design'
      : 'No GPU check'
    : anyNotCovered
      ? 'No GPU check'
      : relays.every((r) => r.observed === 'not_applicable')
        ? 'No GPU'
        : 'No GPU check';
  return { symbol, basis: relays.map((r) => `${r.variant}=${r.observed}`) };
}

function derive(resultsFile, cfg) {
  const rows = JSON.parse(readFileSync(resultsFile, 'utf8')).filter(cfg.match);
  const stale = cellOutcome(rows, 'stale');
  const replayed = cellOutcome(rows, 'replayed');
  const altered = cellOutcome(rows, 'altered');
  const gpu = gpuCell(rows, cfg);
  return { stale, replayed, altered, gpu };
}

const lead = (s) => String(s).split(':')[0].split(',')[0].trim();
const md = [];
md.push('# Published outcome matrix, derived from replay output', '');
md.push(`Reference: ${reference.source}. ${reference.caption}.`, '');
md.push('| Verifier tested | Stale refused | Replayed refused | Altered refused | GPU tied to CPU |');
md.push('| --- | --- | --- | --- | --- |');

const out = { generated_at: new Date().toISOString(), reference: reference.source, rows: [], cell_status: [], cell_notes: [] };
let failures = 0;

for (const refRow of reference.rows) {
  const cfg = CONFIG[Object.keys(CONFIG).find((k) => CONFIG[k].label === refRow.verifier)];
  const dir = cfg.dir ?? Object.keys(CONFIG).find((k) => CONFIG[k].label === refRow.verifier);
  const rep = derive(join(replayDir, dir, 'run', 'results.json'), cfg);
  const orig = derive(join(packDir, dir, 'results.json'), cfg);
  const cells = [rep.stale.symbol, rep.replayed.symbol, rep.altered.symbol, rep.gpu.symbol];
  const origCells = [orig.stale.symbol, orig.replayed.symbol, orig.altered.symbol, orig.gpu.symbol];
  const rowStatus = [];
  for (let i = 0; i < 4; i++) {
    const vsRef = cells[i] === refRow.cells[i] || lead(refRow.cells[i]) === cells[i] || (cells[i] === 'No GPU' && lead(refRow.cells[i]) === 'No GPU');
    const vsOrig = origCells[i] === cells[i];
    if (!vsRef || !vsOrig) failures++;
    rowStatus.push({ column: reference.columns[i], replay: cells[i], original: origCells[i], reference: refRow.cells[i], matches_reference_symbol: vsRef, matches_original: vsOrig });
  }
  out.rows.push({
    verifier: refRow.verifier,
    replay_cells: cells,
    original_cells: origCells,
    reference_cells: refRow.cells,
    status: rowStatus.every((s) => s.matches_reference_symbol && s.matches_original) ? 'MATCH' : 'MISMATCH',
    basis: { stale: rep.stale.basis, replayed: rep.replayed.basis, altered: rep.altered.basis, gpu: rep.gpu.basis },
  });
  out.cell_status.push(...rowStatus.map((s) => ({ verifier: refRow.verifier, ...s })));
  if (cfg.gpuCellNote) {
    out.cell_notes.push({ verifier: refRow.verifier, column: 'GPU tied to CPU', note: cfg.gpuCellNote });
  }
  md.push(`| ${refRow.verifier} | ${cells[0]} | ${cells[1]} | ${cells[2]} | ${cells[3]} |`);
  const bad = rowStatus.filter((s) => !s.matches_reference_symbol || !s.matches_original);
  for (const b of bad) {
    console.log(`MISMATCH [${refRow.verifier}] ${b.column}: replay=${b.replay} original=${b.original} reference=${b.reference}`);
  }
}

out.failures = failures;
if (out.cell_notes.length) {
  md.push('', '## Cell provenance notes', '');
  for (const n of out.cell_notes) md.push(`- **${n.verifier} — ${n.column}:** ${n.note}`);
  md.push('', 'All other cells derive from replayed verdict-level rows.');
}
writeFileSync(join(outDir, 'matrix.json'), JSON.stringify(out, null, 2) + '\n');
writeFileSync(join(outDir, 'matrix.md'), md.join('\n') + '\n');
console.log(`matrix: ${out.rows.filter((r) => r.status === 'MATCH').length}/${out.rows.length} rows match at outcome level; ${failures} cell mismatches`);
process.exit(failures ? 1 : 0);
