// Carry the dstack-verifier could_not_run row from the 4 Nov record (path-redacted
// only)
// 4 Nov 2026 record into the replay merge. The dstack Rust verifier did not
// build on macOS on 4 Nov 2026; the row is kept as could_not_run with its
// original provenance rather than re-attempted, so no code-reading or
// build-failure result silently becomes a runtime result.
//
// Usage: node phala-dstack-carry.mjs RUN_DIR
// (RUN_DIR/results.json must still be the pristine record copy, i.e. this
// runs before harness/merge-results.mjs overwrites it.)
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';

const W = process.argv[2];
const rows = JSON.parse(readFileSync(join(W, 'results.json'), 'utf8'));
const row = rows.find((r) => String(r.variant).includes('dstack-verifier oneshot'));
if (!row) {
  console.error('dstack-verifier row not found in the pristine record');
  process.exit(1);
}
const work = join(W, '..', 'vendor', 'phala', 'work');
mkdirSync(work, { recursive: true });
writeFileSync(join(work, 'results-dstack.json'), JSON.stringify([row], null, 2) + '\n');
console.log('carried dstack-verifier row (could_not_run, 2026-11-04 provenance) into results-dstack.json');
