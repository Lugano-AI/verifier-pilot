// Copy the SDK's shipped 2024 production document into a case file, unchanged.
import { writeFileSync } from "node:fs";
const SDK = process.env.MAPLE_SDK!;
const f = await import(`${SDK}/src/lib/test/fixtures/nitroAttestationDocument2024.ts`);
const out = process.argv[2];
writeFileSync(`${out}/stale-2024-fixture.json`, JSON.stringify({ attestation_document: f.NITRO_ATTESTATION_DOCUMENT_2024 }) + "\n");
writeFileSync(`${out}/stale-2024-fixture.nonce.txt`, f.NITRO_ATTESTATION_DOCUMENT_2024_NONCE + "\n");
writeFileSync(`${out}/stale-2024-fixture.note.txt`,
  `Unchanged copy of NITRO_ATTESTATION_DOCUMENT_2024 from sdk/src/lib/test/fixtures/nitroAttestationDocument2024.ts ` +
  `(captured from production 2024-10-28; signed timestamp ${new Date(f.NITRO_ATTESTATION_DOCUMENT_2024_TIMESTAMP_MS).toISOString()}; nonce ${f.NITRO_ATTESTATION_DOCUMENT_2024_NONCE}).\n`);
console.log("ok", f.NITRO_ATTESTATION_DOCUMENT_2024_NONCE);
