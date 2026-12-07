// Inspect the genuine Maple (AWS Nitro) document and derive the case inputs.
// Usage: bun --preload <sdk preloads> make_cases.ts GENUINE_JSON NONCE OUT_DIR
// MAPLE_SDK must point at the SDK root (Maple/sdk at the pinned commit).
//
// Every derived document is the genuine COSE_Sign1 bytes with exactly one
// byte flipped (XOR 0x01). Offsets are found by locating the decoded field's
// bytes inside the raw document, and each location must be unique.
import { X509Certificate } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const SDK = process.env.MAPLE_SDK!;
const att = await import(`${SDK}/src/lib/attestation.ts`);
const { encode, decode } = await import(`${SDK}/node_modules/@stablelib/base64/lib/base64.js`);

const [src, nonce, out] = process.argv.slice(2);
const b64: string = JSON.parse(readFileSync(src, "utf8")).attestation_document;
const raw: Uint8Array = decode(b64);
const cose = await att.parseDocumentData(b64);
const doc = await att.parseDocumentPayload(cose.payload);

function hex(u: Uint8Array) {
  return Buffer.from(u).toString("hex");
}
function findUnique(hay: Uint8Array, needle: Uint8Array): number {
  const h = Buffer.from(hay);
  const first = h.indexOf(Buffer.from(needle));
  if (first < 0) throw new Error("needle not found");
  if (h.indexOf(Buffer.from(needle), first + 1) >= 0) throw new Error("needle not unique");
  return first;
}

const certs = [...doc.cabundle, doc.certificate].map((der: Uint8Array, i: number) => {
  const c = new X509Certificate(Buffer.from(der));
  return {
    index: i,
    role: i === doc.cabundle.length ? "leaf (document certificate)" : `cabundle[${i}]`,
    subject: c.subject.replace(/\n/g, ", "),
    notBefore: new Date(c.validFrom).toISOString(),
    notAfter: new Date(c.validTo).toISOString()
  };
});
const summary = {
  sha256_of_json: new Bun.CryptoHasher("sha256").update(readFileSync(src)).digest("hex"),
  cose_bytes: raw.length,
  module_id: doc.module_id,
  timestamp_ms: doc.timestamp,
  timestamp_iso: new Date(doc.timestamp).toISOString(),
  nonce_text: doc.nonce ? new TextDecoder().decode(doc.nonce) : null,
  nonce_matches_request: doc.nonce ? new TextDecoder().decode(doc.nonce) === nonce : false,
  pcr0: hex(doc.pcrs.get(0)),
  pcr_indices: [...doc.pcrs.keys()],
  public_key_bytes: doc.public_key ? doc.public_key.length : null,
  user_data: doc.user_data ? hex(doc.user_data) : null,
  cabundle_len: doc.cabundle.length,
  signature_bytes: cose.signature.length,
  certs
};
writeFileSync(`${out}/genuine-summary.json`, JSON.stringify(summary, null, 2) + "\n");
console.log(JSON.stringify(summary, null, 2));

type Case = { name: string; offset: number; note: string };
const cases: Case[] = [];
const pcr0At = findUnique(raw, doc.pcrs.get(0));
cases.push({ name: "altered-pcr0-byte", offset: pcr0At, note: "PCR0 value byte 0" });
const pkAt = findUnique(raw, doc.public_key);
cases.push({ name: "altered-payload-public-key-byte", offset: pkAt + 5, note: "payload public_key byte 5 (outside the PCRs)" });
// module_id also appears in the leaf certificate's CN, so anchor on the CBOR
// key "module_id" (0x69 + 9 bytes) and the value's text header (0x78, len).
const modBytes = new TextEncoder().encode(doc.module_id);
if (modBytes.length < 24 || modBytes.length > 255) throw new Error("unexpected module_id length");
const modNeedle = new Uint8Array([0x69, ...new TextEncoder().encode("module_id"), 0x78, modBytes.length, ...modBytes]);
const modAt = findUnique(raw, modNeedle) + 12;
cases.push({ name: "altered-payload-module-id-byte", offset: modAt + 2, note: "payload module_id character 2 (outside the PCRs)" });
// The last cabundle entry is the intermediate closest to the leaf. Flip a
// byte in the middle of its DER (inside its TBS or signature, not its tag).
const lastCa = doc.cabundle[doc.cabundle.length - 1];
const caAt = findUnique(raw, lastCa);
cases.push({
  name: "altered-cabundle-cert-byte",
  offset: caAt + lastCa.length - 10,
  note: `cabundle[${doc.cabundle.length - 1}] DER byte ${lastCa.length - 10} of ${lastCa.length} (inside its signature value)`
});
const sigAt = findUnique(raw, cose.signature);
if (sigAt + cose.signature.length !== raw.length) throw new Error("signature is not the last field");
cases.push({ name: "altered-cose-signature-byte", offset: sigAt + 10, note: "COSE_Sign1 signature byte 10 of 96" });

const notes: Record<string, string> = {};
for (const c of cases) {
  const copy = new Uint8Array(raw);
  const before = copy[c.offset];
  copy[c.offset] ^= 0x01;
  const caseB64 = encode(copy);
  writeFileSync(`${out}/${c.name}.json`, JSON.stringify({ attestation_document: caseB64 }) + "\n");
  const note = `${c.note}: COSE byte offset ${c.offset} 0x${before.toString(16).padStart(2, "0")} -> 0x${copy[c.offset].toString(16).padStart(2, "0")}. Nothing else changed.`;
  writeFileSync(`${out}/${c.name}.note.txt`, note + "\n");
  notes[c.name] = note;
}
const otherNonce = crypto.randomUUID();
writeFileSync(`${out}/replayed-different-nonce.nonce.txt`, otherNonce + "\n");
notes["replayed-different-nonce"] = `Genuine document unchanged; the verifier is told the client sent nonce ${otherNonce} (fresh random UUID).`;
writeFileSync(`${out}/replayed-different-nonce.note.txt`, notes["replayed-different-nonce"] + "\n");
writeFileSync(`${out}/notes.json`, JSON.stringify(notes, null, 2) + "\n");
console.log(JSON.stringify(notes, null, 2));
