// Fetch genuine NEAR evidence with read-only GETs. No API key, no account.
// This script never imports the SDK and never sends a chat request.
//
// Usage:
//   node fetch-evidence.mjs <evidenceDir> <name> <kind> [nonceHex] [model]
//     kind = metadata | gateway | model
//   A new random nonce is generated and logged when nonceHex is "new".
//   The URL shape copies what the SDK's own client sends
//   (js/src/core/cloud-api.ts:174, :199-217, :237-246).
import { createHash, randomBytes } from 'node:crypto';
import { appendFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const BASE = 'https://cloud-api.near.ai/v1/';
const [, , dir, name, kind, nonceArg = 'new', model] = process.argv;
if (!dir || !name || !kind) {
  console.error('usage: fetch-evidence.mjs <dir> <name> <kind> [nonce|new] [model]');
  process.exit(2);
}

const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const now = () => new Date().toISOString();

let url;
const headers = {};
let nonce;
if (kind === 'metadata') {
  url = new URL(`model/${encodeURIComponent(model)}`, BASE);
} else {
  nonce = nonceArg === 'new' ? randomBytes(32).toString('hex') : nonceArg;
  if (!/^[0-9a-f]{64}$/.test(nonce)) throw new Error('bad nonce');
  appendFileSync(
    join(dir, 'NONCES.txt'),
    `${now()}\t${name}\t${nonce}\t${nonceArg === 'new' ? 'generated with crypto.randomBytes(32)' : 'reused, see earlier line'}\n`,
  );
  url = new URL('attestation/report', BASE);
  if (kind === 'gateway') {
    url.searchParams.set('nonce', nonce);
    url.searchParams.set('signing_algo', 'ecdsa');
    url.searchParams.set('include_tls_fingerprint', 'false');
  } else if (kind === 'model') {
    url.searchParams.set('model', model);
    url.searchParams.set('provider', 'near');
    url.searchParams.set('nonce', nonce);
    url.searchParams.set('include_tls_fingerprint', 'false');
    url.searchParams.set('signing_algo', 'ecdsa');
    headers['x-no-aliasing'] = 'true';
  } else {
    throw new Error(`unknown kind ${kind}`);
  }
}

if (url.hostname !== 'cloud-api.near.ai') throw new Error('host not allowed');
const startedAt = now();
const res = await fetch(url, { method: 'GET', headers });
const body = Buffer.from(await res.arrayBuffer());
const file = join(dir, `${name}.json`);
writeFileSync(file, body);
const line = [
  startedAt,
  'GET',
  url.toString(),
  res.status,
  `sha256=${sha256(body)}`,
  `bytes=${body.length}`,
  `file=${name}.json`,
  nonce ? `nonce=${nonce}` : '',
].join('\t');
appendFileSync(join(dir, 'FETCH-LOG.txt'), `${line}\n`);
console.log(line);
