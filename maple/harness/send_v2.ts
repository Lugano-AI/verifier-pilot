// Send level, Transport V2 (the path every encrypted SDK call takes at
// 22163fde): call the SDK's own requestPasswordReset (an anonymous
// encryptedApiCall) with globalThis.fetch replaced by a counting mock.
//
// The client's first request is POST /v2/session, which carries only a fresh
// 32-byte challenge and the client's ephemeral public key; the enclave answers
// with the attestation document. The mock answers with CASE_JSON's document.
// A genuine V2 document must carry the client's challenge as its nonce and
// the client's key in user_data, so only the live enclave can make one; this
// run can therefore only show what the client does with evidence that is not
// bound to its challenge. Every other request is counted as sent after
// attestation.
//
// Usage: bun --preload <sdk preloads> send_v2.ts CASE_JSON
import { readFileSync } from "node:fs";

const SDK = process.env.MAPLE_SDK!;
const [casePath] = process.argv.slice(2);
const caseDoc: string = JSON.parse(readFileSync(casePath, "utf8")).attestation_document;
const API = "https://enclave.trymaple.ai";

const requests: string[] = [];
const counts = { session_posts: 0, after_attestation_requests: 0 };
globalThis.fetch = (async (input: any, init?: any) => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
  const method = (init?.method || "GET").toUpperCase();
  const u = new URL(url);
  const bodyLen = typeof init?.body === "string" ? init.body.length : init?.body?.byteLength ?? 0;
  requests.push(`${method} ${u.origin}${u.pathname} body=${bodyLen}B`);
  if (method === "POST" && u.origin === API && u.pathname === "/v2/session") {
    counts.session_posts++;
    const sessionId = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("hex");
    return new Response(
      JSON.stringify({ version: 2, session_id: sessionId, attestation_document: caseDoc, expires_in_seconds: 3600 }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  }
  counts.after_attestation_requests++;
  return new Response("{}", { status: 500, headers: { "content-type": "application/json" } });
}) as typeof fetch;

const api = await import(`${SDK}/src/lib/api.ts`);
const sdkLog: string[] = [];
const keep = { log: console.log, error: console.error, warn: console.warn };
console.log = (...a: any[]) => sdkLog.push(a.map(String).join(" ").slice(0, 300));
console.error = console.log;
console.warn = console.log;

const out: any = {
  path: "api.requestPasswordReset -> encryptedApiCall -> transportV2Runtime.request -> TransportV2Client.establish",
  case: casePath,
  ran_at_utc: new Date().toISOString()
};
api.setApiUrl(API);
try {
  await api.requestPasswordReset("pilot@example.invalid", "0".repeat(64), "00000000-0000-0000-0000-000000000000");
  out.call_succeeded = true;
} catch (e: any) {
  out.call_succeeded = false;
  out.error_name = e?.name;
  out.error = String(e?.message ?? e);
}
Object.assign(console, keep);
out.requests = requests;
out.counts = counts;
out.sdk_log_tail = sdkLog.filter((l) => /challenge|nonce|Transport v2|attestation|Error/.test(l)).slice(-4);
console.log(JSON.stringify(out));
