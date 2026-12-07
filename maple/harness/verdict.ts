// Verdict level for Maple: call authenticate / authenticateBytes /
// assertChainValidAt / requireTrustedPcr0 from the SDK source directly.
//
// Usage: bun --preload <sdk preloads> verdict.ts FN CASE_JSON NONCE CLOCK [PCR]
//   FN     authenticate | authenticateBytes | assertChainValidAt
//   NONCE  the nonce the client sent (UUID text; authenticateBytes uses its UTF-8 bytes)
//   CLOCK  "real", or an ISO time. A fixed clock replaces globalThis.Date so
//          the SDK's own `new Date()` (attestation.ts:284) reads it. The
//          document's signed timestamp is never changed.
//   PCR    optional, after a passing authenticate: "default" runs
//          requireTrustedPcr0 with the default production policy (embedded
//          list, then the signed history by a live GET to raw.githubusercontent.com);
//          "no-remote" passes { remoteAttestation: false }.
import { readFileSync } from "node:fs";

const SDK = process.env.MAPLE_SDK!;
const [fn, casePath, nonce, clock, pcrMode] = process.argv.slice(2);
const b64: string = JSON.parse(readFileSync(casePath, "utf8")).attestation_document;

const RealDate = Date;
if (clock !== "real") {
  const fixed = new RealDate(clock).getTime();
  if (Number.isNaN(fixed)) throw new Error("bad clock");
  class FixedDate extends RealDate {
    constructor(...args: any[]) {
      if (args.length === 0) super(fixed);
      else super(...(args as [any]));
    }
    static now() {
      return fixed;
    }
  }
  globalThis.Date = FixedDate as DateConstructor;
}

const att = await import(`${SDK}/src/lib/attestation.ts`);
const pcr = await import(`${SDK}/src/lib/pcr.ts`);
const awsRoot: Uint8Array = (await import(`${SDK}/src/assets/aws_root.der`)).default;
const { X509Certificate, X509ChainBuilder } = await import(`${SDK}/node_modules/@peculiar/x509/build/x509.es.js`);

// Replay pack (added 2026-12-07): no live network. The "default" PCR policy
// fetches the signed image history from raw.githubusercontent.com; when
// MAPLE_PCRHISTORY is set, serve the 2026-11-04 recording instead. Every
// other non-loopback fetch throws.
if (process.env.MAPLE_PCRHISTORY) {
  const history = readFileSync(process.env.MAPLE_PCRHISTORY, "utf8");
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: any, init?: any) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const u = new URL(url);
    if (u.hostname === "raw.githubusercontent.com" && u.pathname.endsWith("/pcrProdHistory.json")) {
      return new Response(history, { status: 200, headers: { "content-type": "text/plain" } });
    }
    if (u.hostname === "127.0.0.1" || u.hostname === "localhost") return realFetch(input, init);
    throw new Error(`replay guard: blocked non-loopback fetch ${u.hostname}`);
  }) as typeof fetch;
}

const sdkLog: string[] = [];
const keep = { log: console.log, error: console.error };
console.log = (...a: any[]) => sdkLog.push(a.map(String).join(" ").slice(0, 300));
console.error = console.log;

const out: any = {
  fn,
  case: casePath,
  nonce,
  clock: clock === "real" ? `real (${new RealDate().toISOString()})` : `fixed ${new RealDate(clock).toISOString()}`,
  ran_at_utc: new RealDate().toISOString()
};
const fail = (e: any) => {
  out.accepted = false;
  out.error_name = e?.name;
  if (e?.code) out.error_code = e.code;
  out.error = String(e?.message ?? e);
};
try {
  if (fn === "authenticate" || fn === "authenticateBytes") {
    const doc =
      fn === "authenticate"
        ? await att.authenticate(b64, awsRoot, nonce)
        : await att.authenticateBytes(b64, awsRoot, new TextEncoder().encode(nonce));
    out.accepted = true;
    out.pcr0 = Buffer.from(doc.pcrs.get(0)).toString("hex");
    out.doc_timestamp = new RealDate(doc.timestamp).toISOString();
    if (pcrMode) {
      const cfg = pcrMode === "no-remote" ? { remoteAttestation: false } : undefined;
      out.pcr_policy = cfg ?? "default (production)";
      try {
        const r = await pcr.requireTrustedPcr0(doc.pcrs, cfg);
        out.pcr_accepted = true;
        out.pcr_result = r.validation;
      } catch (e: any) {
        out.pcr_accepted = false;
        out.pcr_error = `${e?.name} ${e?.code ?? ""} ${e?.message}`;
      }
    }
  } else if (fn === "assertChainValidAt") {
    // Build the chain exactly as authenticate does (attestation.ts:238-259),
    // then call the exported validity check with the chosen clock.
    const cose = await att.parseDocumentData(b64);
    const doc = await att.parseDocumentPayload(cose.payload);
    const certs = doc.cabundle.map((d: Uint8Array) => new X509Certificate(d));
    const chain = await new X509ChainBuilder({ certificates: certs }).build(new X509Certificate(doc.certificate));
    att.assertChainValidAt(chain, new Date(), new RealDate(doc.timestamp));
    out.accepted = true;
    out.chain_len = chain.length;
  } else {
    throw new Error("unknown fn");
  }
} catch (e) {
  fail(e);
}
console.log = keep.log;
console.error = keep.error;
out.sdk_log_tail = sdkLog.filter((l) => /Nonce|nonce|Signature verified|valid at|PCR|Error|error|match/.test(l)).slice(-4);
console.log(JSON.stringify(out));
