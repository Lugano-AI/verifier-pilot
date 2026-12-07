// Identify the machines behind each genuine report, offline.
// CPU side: FMSPC and PCK certificate serial from the quote's own PCK chain
// (dcap-qvl's parser), plus dstack instance_id. GPU side: leaf certificate
// serial numbers from the NVIDIA payload. Local only.
// Usage: node machine-ids.mjs <report.json> [...]
import { createRequire } from 'node:module';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';

const require = createRequire(import.meta.url);
const { Quote } = require('@phala/dcap-qvl');
const utils = require('@phala/dcap-qvl/src/utils.js');

function cpu(quoteHex) {
  const q = Quote.parse(Buffer.from(quoteHex, 'hex'));
  const pem = Buffer.from(q.rawCertChain()).toString('utf8');
  const der = utils.extractCerts(Buffer.from(pem))[0];
  const fmspc = Buffer.from(utils.getFmspc(utils.getIntelExtension(der))).toString('hex').toUpperCase();
  const pck = new X509Certificate(der);
  return { fmspc, pckSerial: pck.serialNumber, pckSubject: pck.subject.replace(/\n/g, ', ') };
}

for (const file of process.argv.slice(2)) {
  const r = JSON.parse(readFileSync(file, 'utf8'));
  const rows = [];
  if (r.gateway_attestation) rows.push({ part: 'gateway', instance: r.gateway_attestation.info.instance_id, ...cpu(r.gateway_attestation.intel_quote) });
  for (const m of r.model_attestations ?? []) {
    const gpus = m.nvidia_payload
      ? JSON.parse(m.nvidia_payload).evidence_list.map((e) => {
          const pem = Buffer.from(e.certificate, 'base64').toString().match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/)[0];
          return new X509Certificate(pem).serialNumber;
        })
      : [];
    rows.push({ part: `model ${m.model_name}`, instance: m.info.instance_id, signer: m.signing_address, ...cpu(m.intel_quote), gpuCount: gpus.length, gpuLeafSerials: gpus });
  }
  console.log(JSON.stringify({ file: file.split('/').pop(), rows }, null, 1));
}
