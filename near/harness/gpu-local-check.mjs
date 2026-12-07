// Local GPU evidence check. This is our own code, not the SDK, and it is not a
// full NVIDIA verifier: it checks only the SPDM GET_MEASUREMENTS signature of
// each evidence item against the first certificate in that item's chain, plus
// that the signed request carries the payload nonce. It never sends anything.
// Usage: node gpu-local-check.mjs <report.json> [more.json ...]
import { createVerify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';

const REQ_LEN = 37; // SPDM 1.1 GET_MEASUREMENTS: 4-byte header + 32-byte nonce + slot id
const SIG_LEN = 96; // ECDSA P-384 r||s

function rawToDer(raw) {
  const int = (b) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    let v = b.subarray(i);
    if (v[0] & 0x80) v = Buffer.concat([Buffer.from([0]), v]);
    return Buffer.concat([Buffer.from([0x02, v.length]), v]);
  };
  const r = int(raw.subarray(0, 48));
  const s = int(raw.subarray(48));
  const body = Buffer.concat([r, s]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

for (const file of process.argv.slice(2)) {
  const report = JSON.parse(readFileSync(file, 'utf8'));
  const att = report.model_attestations[0];
  if (!att.nvidia_payload) {
    console.log(`${file}: no nvidia_payload`);
    continue;
  }
  const payload = JSON.parse(att.nvidia_payload);
  const results = payload.evidence_list.map((item, i) => {
    const ev = Buffer.from(item.evidence, 'base64');
    const pem = Buffer.from(item.certificate, 'base64').toString();
    const leafPem = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/)[0];
    const leaf = new X509Certificate(leafPem);
    const signed = ev.subarray(0, ev.length - SIG_LEN);
    const sig = ev.subarray(ev.length - SIG_LEN);
    const v = createVerify('SHA384');
    v.update(signed);
    const sigOk = v.verify(leaf.publicKey, rawToDer(sig));
    const reqNonce = ev.subarray(4, 36).toString('hex');
    return { i, sigOk, nonceInSignedRequest: reqNonce === payload.nonce, leafSerial: leaf.serialNumber, leafSubject: leaf.subject.replace(/\n/g, ', ') };
  });
  console.log(JSON.stringify({ file: file.split('/').pop(), payloadNonce: payload.nonce, requestLen: REQ_LEN, results }, null, 1));
}
