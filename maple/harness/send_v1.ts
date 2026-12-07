// Send level, legacy V1 handshake: drive getAttestationWithDependencies (the
// function behind getAttestation in sdk/src/lib/getAttestation.ts) with its
// real verifyAttestation, validatePcr0Hash, keyExchange, key generation and
// session-key decryption. Only randomUUID is injected, so the client's nonce
// can equal the recorded document's nonce.
//
// globalThis.fetch is replaced by a counting mock before the SDK runs, so no
// request leaves the process. The mock serves the case document at
// /attestation/<nonce>, the recorded signed PCR history for the GitHub URL,
// and counts every other request (key_exchange and anything after it).
//
// Usage: bun --preload <sdk preloads> send_v1.ts CASE_JSON INJECT_NONCE|none PCR_HISTORY_JSON [no-remote]
import { readFileSync } from "node:fs";

const SDK = process.env.MAPLE_SDK!;
const [casePath, inject, pcrHistoryPath, pcrMode] = process.argv.slice(2);

// Replay pack: MAPLE_CLOCK pins the clock. The original run used the real
// clock while the fresh document's certificate was valid (2026-11-04); that
// window closed, so replay pins the fetch instant 2026-11-04T14:20:57Z.
const RealDate2 = Date;
const MAPLE_CLOCK = process.env.MAPLE_CLOCK;
if (MAPLE_CLOCK) {
  const fixed2 = new RealDate2(MAPLE_CLOCK).getTime();
  if (Number.isNaN(fixed2)) throw new Error("bad MAPLE_CLOCK");
  class FixedDate2 extends RealDate2 {
    constructor(...args: any[]) {
      if (args.length === 0) super(fixed2);
      else super(...(args as [any]));
    }
    static now() {
      return fixed2;
    }
  }
  globalThis.Date = FixedDate2 as DateConstructor;
}
const caseBody = readFileSync(casePath, "utf8");
const pcrHistory = readFileSync(pcrHistoryPath, "utf8");
const API = "https://enclave.trymaple.ai";

const log: string[] = [];
const counts = { attestation_gets: 0, pcr_history_gets: 0, after_attestation_requests: 0 };
const attestationNonces: string[] = [];
const afterAttestation: string[] = [];

globalThis.fetch = (async (input: any, init?: any) => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
  const method = (init?.method || (typeof input === "object" && "method" in input ? input.method : "GET")).toUpperCase();
  log.push(`${method} ${url}`);
  const u = new URL(url);
  if (method === "GET" && u.origin === API && u.pathname.startsWith("/attestation/")) {
    counts.attestation_gets++;
    attestationNonces.push(decodeURIComponent(u.pathname.slice("/attestation/".length)));
    return new Response(caseBody, { status: 200, headers: { "content-type": "application/json" } });
  }
  if (method === "GET" && u.hostname === "raw.githubusercontent.com" && u.pathname.endsWith("/pcrProdHistory.json")) {
    counts.pcr_history_gets++;
    return new Response(pcrHistory, { status: 200, headers: { "content-type": "text/plain" } });
  }
  counts.after_attestation_requests++;
  const body = typeof init?.body === "string" ? init.body : "";
  afterAttestation.push(`${method} ${u.pathname} body=${body.length}B`);
  if (u.pathname === "/key_exchange") {
    // A real enclave would seal a session key to the client's key. The mock
    // cannot, so it answers with random bytes; decryption must then fail.
    const junk = crypto.getRandomValues(new Uint8Array(60));
    return new Response(
      JSON.stringify({ encrypted_session_key: Buffer.from(junk).toString("base64"), session_id: "lugano-pilot-mock" }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  }
  return new Response("{}", { status: 404, headers: { "content-type": "application/json" } });
}) as typeof fetch;

const getAtt = await import(`${SDK}/src/lib/getAttestation.ts`);
const att = await import(`${SDK}/src/lib/attestation.ts`);
const pcr = await import(`${SDK}/src/lib/pcr.ts`);
const api = await import(`${SDK}/src/lib/api.ts`);
const nacl = (await import(`${SDK}/node_modules/tweetnacl/nacl-fast.js`)).default;
const { ChaCha20Poly1305 } = await import(`${SDK}/node_modules/@stablelib/chacha20poly1305/lib/chacha20poly1305.js`);
const { decode } = await import(`${SDK}/node_modules/@stablelib/base64/lib/base64.js`);

// Same bodies as the SDK's private defaults in getAttestation.ts:53-86.
const deps = {
  verifyAttestation: att.verifyAttestation,
  validatePcr0Hash: pcr.validatePcr0Hash,
  keyExchange: api.keyExchange,
  generateNaclKeyPair: () => nacl.box.keyPair(),
  decryptSessionKey: (enc: string, sk: Uint8Array, pk: Uint8Array) => {
    const shared = nacl.scalarMult(sk, pk);
    const data = decode(enc);
    return new ChaCha20Poly1305(shared).open(data.slice(0, 12), data.slice(12));
  },
  randomUUID: () => (inject === "none" ? crypto.randomUUID() : inject)
};

const pcrConfig = pcrMode === "no-remote" ? { remoteAttestation: false } : undefined;
const quiet = { log: console.log, error: console.error, warn: console.warn, groupCollapsed: console.groupCollapsed, groupEnd: console.groupEnd };
const sdkLog: string[] = [];
console.log = (...a: any[]) => sdkLog.push(a.map(String).join(" ").slice(0, 300));
console.error = console.log;
console.warn = console.log;
console.groupCollapsed = () => {};
console.groupEnd = () => {};

const result: any = {
  handshake: "getAttestationWithDependencies (V1: GET /attestation/<uuid>, then POST /key_exchange)",
  case: casePath,
  inject_nonce: inject,
  pcr_config: pcrConfig ?? "default (production; embedded PCR0 list plus signed remote history)",
  clock: MAPLE_CLOCK ? `fixed ${MAPLE_CLOCK} (replay; original run: real clock inside the certificate window)` : "real",
  ran_at_utc: new Date().toISOString()
};
try {
  const a = await getAtt.getAttestationWithDependencies(true, API, pcrConfig, deps);
  result.session_established = true;
  result.session_id = a.sessionId;
} catch (e: any) {
  result.session_established = false;
  result.error_name = e?.name;
  result.error_code = e?.code;
  result.error = String(e?.message ?? e);
}
Object.assign(console, quiet);
result.requests = log;
result.attestation_nonces = attestationNonces;
result.counts = counts;
result.after_attestation = afterAttestation;
result.sdk_log_tail = sdkLog.filter((l) => /PCR|nonce|Nonce|Signature verified|expired|valid|Error|error/.test(l)).slice(-6);
console.log(JSON.stringify(result));
