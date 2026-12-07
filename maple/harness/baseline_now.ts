// Baseline at the real clock: authenticate(docB64, awsRoot, nonce) with no time patch.
import { readFileSync } from "node:fs";
const SDK = process.env.MAPLE_SDK!;
const att = await import(`${SDK}/src/lib/attestation.ts`);
const awsRoot = (await import(`${SDK}/src/assets/aws_root.der`)).default;
const [src, nonce] = process.argv.slice(2);
const b64 = JSON.parse(readFileSync(src, "utf8")).attestation_document;
const started = new Date().toISOString();
const silent = { log: console.log, error: console.error };
console.log = () => {}; console.error = () => {};
let out: any = { call: "authenticate(docB64, awsRoot, nonce)", clock: "real (new Date())", started_utc: started };
try {
  const d = await att.authenticate(b64, awsRoot, nonce);
  out.accepted = true; out.pcr0 = Buffer.from(d.pcrs.get(0)).toString("hex"); out.timestamp = new Date(d.timestamp).toISOString();
} catch (e: any) { out.accepted = false; out.error_name = e?.name; out.error = String(e?.message ?? e); }
console.log = silent.log;
console.log(JSON.stringify(out));
