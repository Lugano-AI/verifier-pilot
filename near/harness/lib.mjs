// Shared helpers: local mock of the NEAR Cloud API, nonce queue, error capture.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';

export const MODEL = 'deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated';
export const sha256 = (b) => createHash('sha256').update(b).digest('hex');
export const sha256File = (p) => sha256(readFileSync(p));
export const readJson = (p) => JSON.parse(readFileSync(p, 'utf8'));

// --- nonce queue -----------------------------------------------------------
// The SDK draws each client nonce from globalThis.crypto.getRandomValues on a
// 32-byte array (js/src/utils/common.ts:71-75). The harness can queue the
// nonce it sent when it fetched the recorded report, so the SDK's own fetch
// path asks for, and checks, that nonce. With an empty queue the real RNG runs.
const nonceQueue = [];
export const nonceUses = [];
const realGetRandomValues = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
globalThis.crypto.getRandomValues = (array) => {
  if (array instanceof Uint8Array && array.length === 32 && nonceQueue.length > 0) {
    const hex = nonceQueue.shift();
    array.set(Buffer.from(hex, 'hex'));
    nonceUses.push({ source: 'queued', nonce: hex });
    return array;
  }
  const out = realGetRandomValues(array);
  if (array instanceof Uint8Array && array.length === 32) {
    nonceUses.push({ source: 'random', nonce: Buffer.from(array).toString('hex') });
  }
  return out;
};
export function queueNonces(...hex) {
  nonceQueue.length = 0;
  nonceQueue.push(...hex);
  nonceUses.length = 0;
}

// --- local mock of cloud-api.near.ai/v1 ------------------------------------
// handlers: { gateway(url) -> Buffer|string, model(url) -> Buffer|string,
//             metadata(url) -> Buffer|string }
// Counts POST /v1/chat/completions and answers with a canned completion.
// Nothing is forwarded anywhere.
export async function startMock(handlers) {
  const state = { chatRequests: 0, requests: [] };
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks);
    state.requests.push({ method: req.method, path: url.pathname, query: url.search, bodyBytes: body.length });
    const send = (status, payload) => {
      const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(typeof payload === 'string' ? payload : JSON.stringify(payload));
      res.writeHead(status, { 'content-type': 'application/json', 'content-length': buf.length });
      res.end(buf);
    };
    try {
      if (req.method === 'GET' && url.pathname === '/v1/attestation/report') {
        const isModel = url.searchParams.has('model');
        const h = isModel ? handlers.model : handlers.gateway;
        if (!h) return send(404, { error: 'no handler' });
        return send(200, await h(url));
      }
      if (req.method === 'GET' && url.pathname.startsWith('/v1/model/')) {
        if (!handlers.metadata) return send(404, { error: 'no handler' });
        return send(200, await handlers.metadata(url));
      }
      if (req.method === 'POST' && url.pathname === '/v1/chat/completions') {
        state.chatRequests += 1;
        return send(200, {
          id: `chatcmpl-mock-${state.chatRequests}`,
          object: 'chat.completion',
          created: Math.floor(Date.now() / 1000),
          model: MODEL,
          choices: [{ index: 0, message: { role: 'assistant', content: 'mock reply' }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 1, completion_tokens: 2, total_tokens: 3 },
        });
      }
      return send(404, { error: 'not mocked' });
    } catch (e) {
      return send(500, { error: String(e) });
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}/v1`,
    state,
    close: () => new Promise((r) => server.close(r)),
  };
}

// --- error capture -----------------------------------------------------------
// Map a stack frame from the bundled dist (source maps enabled) back to the
// repo path js/src/... at commit 8c66d8e. The published dist's source maps
// embed sources that are byte-identical to that commit (checked in SOURCE.md).
function frameRef(stack) {
  if (!stack) return null;
  for (const line of stack.split('\n').slice(1)) {
    const m = line.match(/inference-sdk\/src\/(.+?\.ts):(\d+):\d+/);
    if (m && !m[1].startsWith('utils/errors.ts')) return `js/src/${m[1]}:${m[2]}`;
  }
  for (const line of stack.split('\n').slice(1)) {
    const m = line.match(/node_modules\/(@phala\/dcap-qvl\/src\/[^:]+):(\d+):\d+/);
    if (m) return `node_modules/${m[1]}:${m[2]}`;
  }
  return null;
}

function callChain(stack) {
  if (!stack) return [];
  const out = [];
  for (const line of stack.split('\n').slice(1)) {
    const m = line.match(/at (?:async )?([\w.<>$]+)? ?\(?.*inference-sdk\/src\/(.+?\.ts):(\d+):\d+/);
    if (m && !m[2].startsWith('utils/errors.ts')) out.push(`${m[1] ?? '?'} js/src/${m[2]}:${m[3]}`);
    if (out.length >= 4) break;
  }
  return out;
}

export function describeError(err) {
  const out = {
    name: err?.name,
    code: err?.failure?.code ?? null,
    details: err?.failure?.details ?? null,
    message: err?.message,
    code_ref: frameRef(err?.stack),
    call_chain: callChain(err?.stack),
    causes: [],
  };
  let c = err?.cause;
  let depth = 0;
  while (c && depth < 5) {
    out.causes.push({
      name: c?.name,
      code: c?.failure?.code ?? null,
      details: c?.failure?.details ?? null,
      message: String(c?.message ?? c).slice(0, 300),
      code_ref: frameRef(c?.stack),
      call_chain: callChain(c?.stack),
    });
    c = c.cause;
    depth += 1;
  }
  // The OpenAI wrapper inside the client reports a thrown SDK error as
  // "Connection error." with the SDK error as its cause. Surface the first
  // SDK error in the chain.
  const sdk = [out, ...out.causes].find((x) => x.code);
  out.sdk_error = sdk ? { code: sdk.code, details: sdk.details, code_ref: sdk.code_ref, call_chain: sdk.call_chain } : null;
  return out;
}
