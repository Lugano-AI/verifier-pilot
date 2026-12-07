// Compare each document's cabundle[0] with the SDK's pinned AWS root.
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
const SDK = process.env.MAPLE_SDK!;
const att = await import(`${SDK}/src/lib/attestation.ts`);
const root: Uint8Array = (await import(`${SDK}/src/assets/aws_root.der`)).default;
const h = (u: Uint8Array) => createHash("sha256").update(u).digest("hex");
console.log("pinned root", root.length, h(root));
for (const p of process.argv.slice(2)) {
  const b64 = JSON.parse(readFileSync(p, "utf8")).attestation_document;
  const d = await att.parseDocumentPayload((await att.parseDocumentData(b64)).payload);
  console.log(p, "cabundle[0]", d.cabundle[0].length, h(d.cabundle[0]), "equal:", h(d.cabundle[0]) === h(root));
}
