// Verdict level: the docs' JS fetchAndVerifyAttestation (docs block 15), unchanged
// except an appended export. fetch is a mock that serves the case's recorded response.
// usage: node run-docs-js.mjs <cases_dir> <snippet.mjs> <out.json>
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { state, installNetworkGuard, installFetchMock, pinNonce, jsonResponse } from './mock-env.mjs';

const [casesDir, snippetPath, outPath] = process.argv.slice(2);
const manifest = JSON.parse(fs.readFileSync(path.join(casesDir, 'manifest.json'), 'utf8'));
installNetworkGuard();
pinNonce(new RegExp(path.basename(snippetPath).replace('.', '\\.')));
let current = null;
installFetchMock(async (rec) => {
  const u = new URL(rec.url);
  if (rec.method === 'GET' && u.pathname === '/api/v1/tee/attestation') return jsonResponse(fs.readFileSync(current.responsePath, 'utf8'));
  throw new Error('HARNESS: unexpected fetch ' + rec.method + ' ' + rec.url);
});
const { fetchAndVerifyAttestation } = await import(pathToFileURL(snippetPath).href);

const out = [];
for (const c of manifest) {
  current = c; state.clientNonce = c.clientNonce; state.fetchCalls = []; state.pinnedCalls = 0;
  const ranAt = new Date().toISOString();
  let ret = null, err = null;
  try { ret = await fetchAndVerifyAttestation(c.modelId, undefined); } catch (e) { err = e.message; }
  const observed = err ? 'refused' : (c.case === 'relay' ? 'not_covered' : 'accepted');
  const sentNonce = state.fetchCalls[0] ? new URL(state.fetchCalls[0].url).searchParams.get('nonce') : null;
  console.log(`\n=== ${c.name} (${c.variant})`);
  console.log(`client nonce pinned: ${state.pinnedCalls === 1}; nonce in mock GET: ${sentNonce}`);
  console.log(err ? `threw: ${err}` : `returned: modelPublicKey=${ret.modelPublicKey.slice(0, 20)}... signingAddress=${ret.signingAddress}`);
  console.log(`=> expected ${c.expected}, observed ${observed}`);
  out.push({ name: c.name, case: c.case, variant: c.variant, expected: c.expected, observed, error: err,
    returnedModelPublicKey: ret ? ret.modelPublicKey : null, sentNonce, pinned: state.pinnedCalls === 1, ranAt });
}
console.log(`\nreal network attempts blocked: ${state.blocked.length}`);
fs.writeFileSync(outPath, JSON.stringify({ blocked: state.blocked, runs: out }, null, 2));
