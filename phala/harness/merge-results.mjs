// Join the per-script part files into results.json, in run order.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { OUT, WORK } from './lib.mjs';

const parts = ['results-live.json', 'results-verdict.json', 'results-tcb.json', 'results-send.json',
  'results-relay.json', 'results-crosscheck.json', 'results-dstack.json'];
const rows = [];
for (const p of parts) {
  const f = join(WORK, 'work', p);
  if (existsSync(f)) rows.push(...JSON.parse(readFileSync(f, 'utf8')));
}
writeFileSync(join(OUT, 'results.json'), JSON.stringify(rows, null, 2) + '\n');
console.log(`results.json: ${rows.length} rows`);
const tally = {};
for (const r of rows) tally[`${r.level}:${r.observed}`] = (tally[`${r.level}:${r.observed}`] ?? 0) + 1;
console.log(tally);
