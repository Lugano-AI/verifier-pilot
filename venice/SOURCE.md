# Venice: source and build

Venice ships no standalone verifier library. The study names the docs' reference snippet. We tested that, and also the official CLI, which performs the same check in shipped code.

## 1. Docs reference snippet (the study's named target)

- Source: `https://docs.venice.ai/guides/features/tee-e2ee-models`, fetched 2026-11-04T14:13:11Z, 200, sha256 `16644e37…355fc7`. Saved as `evidence/docs-tee-e2ee-models.html`.
- Not pinnable by itself. The page is built from `veniceai/api-docs@3f5d0fc83347ae651d19ab11ebfad685a5dd175c`, file `guides/features/tee-e2ee-models.mdx` (last commit 2026-11-04T08:45:58Z).
- We extracted the rendered `<pre>` blocks with `harness/extract_snippets.py` (Python standard library only). Blocks 15 (JS `fetchAndVerifyAttestation`), 16 (Python `fetch_and_verify_attestation`), 23 (complete JS example) and 24 (complete Python example) are byte-identical to that file's code fences 15, 16, 23 and 24. See `harness/snippets/verbatim/` and the comparison in `RUN-LOG.txt`.
- The copies we run are in `harness/snippets/`. `harness/snippets/SNIPPET-DIFF.txt` records the only change: one appended `export { fetchAndVerifyAttestation }` on the JS block-15 copy. The Python and block-23 copies are unchanged. We did not edit `fetch`: the harness swaps it for a mock.

## 2. Official CLI (shipped code that calls the check)

- Package: `veniceai-cli` 2.1.0, npm `latest`. Tarball sha256 `c69fed1e…6dfb9c`, `gitHead` `96864a3611028b05bfdb8e726628c3088f43d9c7` (`veniceai/venice-cli`).
- Deciding files, as published: `dist/commands/chat.js` (`setupE2EE`, the chat action), `dist/lib/tee.js` (`evaluateE2EEAttestationPolicy`), `dist/lib/e2ee.js` (`verifyKeyBinding`).
- We also read the repo HEAD (`efa0d6c`). It splits the same checks the same way. We report 2.1.0, the version a user installs.
- We ran the shipped `dist/` unchanged, through the CLI's real entry point `dist/index.js chat`.

## Toolchain

- Node v22.22.3, npm 10.9.8, Python 3.13.11, macOS (darwin).
- Docs JS example deps (the docs give no versions): `elliptic@6.6.1`, `@noble/ciphers@2.4.0`, `@noble/hashes@2.4.0` (`npm install --ignore-scripts`).
- CLI runtime deps (no lockfile in the tarball): installed with `npm install --ignore-scripts --omit=dev`. Key ones: `@noble/ciphers@1.3.0`, `@noble/hashes@1.8.0`, `elliptic@6.6.1`, `commander@12.1.0`, `update-notifier@7.3.1`.

## Evidence capture (read-only)

See `evidence/FETCH-LOG.txt`. GETs to `api.venice.ai` needed no API key, as the inventory found. Each is one request.

- `GET /api/v1/tee/attestation?model=e2ee-qwen3-6-35b-a3b&nonce=<N>` (baseline). Our nonce N is in `evidence/NONCE.txt`.
- `GET /api/v1/models` (the public model list; used to pick a second E2EE model and to feed the CLI's catalog mock).
- `GET /api/v1/tee/attestation?model=e2ee-qwen3-8-27b&nonce=<N>` (relay donor, same nonce, a different enclave instance).
- `GET https://api.github.com/orgs/veniceai/repos` and `git clone --depth 1` of 5 Venice repos (source only).

The older response is `evidence/attestation-older-inventory-capture-2026-11-04T134204Z.json` (the inventory's `venice-nokey.json`, nonce `903a1f…5339d9`).

No altered, spliced or replayed input was ever sent to Venice. Every case input is checked locally.

## How to re-run

```sh
O=output/verifier-pilot-2026-11-04/venice
python3 -I $O/harness/extract_snippets.py $O/evidence/docs-tee-e2ee-models.html /tmp/blocks
node $O/harness/make-cases.mjs $O/evidence $O/evidence/attestation-older-inventory-capture-2026-11-04T134204Z.json $O/cases
node        $O/harness/run-docs-js.mjs       $O/cases $O/harness/snippets/fetchAndVerifyAttestation.mjs $O/runs/verdict-docs-js.json
python3 -I  $O/harness/run_docs_py.py        $O/cases $O/harness/snippets/fetch_and_verify_attestation.py $O/runs/verdict-docs-py.json
node        $O/harness/run-docs-complete.mjs $O/cases <docs_deps_dir> $O/harness/snippets/docs_complete_example.mjs $O/runs/send-docs-complete.json
node        $O/harness/run-cli.mjs           $O/cases <veniceai-cli-2.1.0> $O/evidence/models.json <work_dir> $O/runs/cli-results.json
node        $O/harness/build-results.mjs     $O $O/runs
```

`<docs_deps_dir>` and `<veniceai-cli-2.1.0>` hold the installed `node_modules`.

## Harness notes

- `harness/mock-env.mjs` (JS) and `harness/run_docs_py.py` (Python) make every real network API throw and count attempts. The CLI runs under `harness/cli-preload.mjs`, which also blocks `child_process` (`update-notifier` spawns a checker). Every run counted 0 real network attempts.
- The mock serves the case's recorded response for `GET /tee/attestation`, records every `POST /chat/completions`, and answers it with `data: [DONE]`.
- The harness pins the snippet's own client nonce (`crypto.randomBytes(32)` / `secrets.token_hex(32)` / the CLI's `generateClientNonce`) to the case's nonce, so the nonce check can be exercised both ways.
- `send-level` for the complete example and the CLI tries to decrypt the recorded POST body with the injected test key (`altered:signing_key`), to show who could read the prompt.
- No API key is used. The CLI needs a non-empty `VENICE_API_KEY`, so the harness sets a fixed placeholder string that only ever reaches the mock.
- One CLI run was invalid: the first catalog mock served the text list for every typed `/models?type=` query, so the CLI misread the model as non-E2EE. The fix and the corrected run are in `RUN-LOG.txt`; the invalid output is kept as `runs/cli-results-INVALID-mock-bug.json`.
