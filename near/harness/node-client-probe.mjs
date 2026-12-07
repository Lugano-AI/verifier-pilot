// Try the README's client (@nearai/inference-sdk/node, TLS-pinned by default)
// against the local plain-HTTP mock with the genuine recorded evidence.
// Expected: it cannot pass, because the genuine Gateway report is not
// TLS-bound to this mock. Local only.
import { readFileSync } from 'node:fs';
import { InferenceClient } from '@nearai/inference-sdk/node';
import { E, NG, NM } from './cases.mjs';
import { describeError, MODEL, queueNonces, startMock } from './lib.mjs';

const G = readFileSync(`${E}/gateway-report.json`);
const A = readFileSync(`${E}/model-report-a.json`);
const META = readFileSync(`${E}/model-metadata.json`);
const mock = await startMock({ gateway: () => G, model: () => A, metadata: () => META });
queueNonces(NG, NM);
try {
  const client = new InferenceClient({ baseUrl: mock.baseUrl, signingAlgo: 'ecdsa' });
  await client.chat.completions.create({ model: MODEL, messages: [{ role: 'user', content: 'verifier pilot: local mock only' }] });
  console.log('[node-client] sent');
} catch (err) {
  const d = describeError(err);
  console.log(`[node-client] refused before send: ${d.sdk_error?.code} ${JSON.stringify(d.sdk_error?.details)} @ ${d.sdk_error?.code_ref}`);
} finally {
  await mock.close();
}
console.log(`[node-client] inference requests sent=${mock.state.chatRequests}; mock saw: ${mock.state.requests.map((r) => `${r.method} ${r.path}${r.query}`).join(' ; ').replace(/nonce=[0-9a-f]+/g, 'nonce=...')}`);
