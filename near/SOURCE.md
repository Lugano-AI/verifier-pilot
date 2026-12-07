# NEAR AI verifier pilot: source and build

## What we tested

- **Verifier:** NEAR AI's JavaScript SDK, `@nearai/inference-sdk` **0.2.1**.
- **Repo:** `https://github.com/nearai/inference-sdk`
- **Tags:** `go/v0.2.1` and `v0.2.1`. Both are lightweight tags on the same commit.
- **Commit:** `8c66d8e2fdea4e99b277201a9ea5e05ea8295ff1` (2026-10-30 00:29:06 +0800).
- **JS source:** `js/src/` at that commit. Every `code_ref` in `results.json` and `RESULTS.md` points there.

GitHub confirms the tag mapping:

```
$ git ls-remote https://github.com/nearai/inference-sdk refs/tags/go/v0.2.1 refs/tags/v0.2.1
8c66d8e2fdea4e99b277201a9ea5e05ea8295ff1	refs/tags/go/v0.2.1
8c66d8e2fdea4e99b277201a9ea5e05ea8295ff1	refs/tags/v0.2.1
```

### Version check against the essay

The essay says "NEAR AI's own SDKs, at version 0.2.1". At this commit:

| SDK | Version source | Version |
| --- | --- | --- |
| JavaScript | `js/package.json:3` | 0.2.1 |
| Python | `py/pyproject.toml:3` | 0.2.1 |
| Rust | `rs/Cargo.toml:3` | 0.2.1 |
| Go | module tag `go/v0.2.1` | 0.2.1 |

The npm registry agrees. `npm view @nearai/inference-sdk@0.2.1` gives:

- `version` 0.2.1
- `gitHead` `8c66d8e2fdea4e99b277201a9ea5e05ea8295ff1`
- `dist.integrity` `sha512-RQPbJjW9n6tk3rqYmbdR59XJYNVs9y8LmR23tP+n7NyQMkuyRYmS1miHoxdX1oREN1FzPOtQfMF0TTroIaFf6A==`
- `dist.shasum` `03da5a9cdead4a0760bd07560d6b24ca6d33fbb1`
- `dist-tags`: `latest` 0.2.1, `next` 0.2.1-rc.1
- `engines.node` `>=24.22.1`
- published `2026-10-29T16:50:18Z` (`npm view @nearai/inference-sdk time`)

So "version 0.2.1" is right for JS. The Python and Rust manifests and the Go tag say 0.2.1 too. We did not check PyPI or crates.io.

### The published package matches the source

We ran the **published npm package**, because a client runs that. Then we checked it against the repo. The dist source maps (`dist/index.js.map`, `dist/node.js.map`) embed the TypeScript they came from. All 34 SDK sources in `index.js.map` and all 38 in `node.js.map` are byte-identical to `js/src/` at `8c66d8e`. Dependencies are not bundled; npm installs them separately.

## Toolchain

- macOS 27.2 (build 26B118), Darwin 27.2.0, arm64
- Node.js v22.22.3, npm 10.9.8
- OpenSSL 3.6.3 (only used to read CRL dates)

**Engine mismatch.** The package asks for Node `>=24.22.1`. This machine has Node 22, and the brief forbids system installs. npm printed `EBADENGINE` and installed anyway. The SDK imported and ran on Node 22. The genuine baseline passed at both levels, so the mismatch did not block the tests. We did not test Node 24.

## How we built it

No Docker, no Go, no build step. Scripts were disabled for every install.

```sh
W=<redacted-scratchpad>/verifier-pilot/near

# 1. Source for reading and for code_ref, from the inventory clone, pinned.
git clone -q .../scratchpad/verifier-inventory/nearai-inference-sdk $W/src
git -C $W/src checkout -q 8c66d8e2fdea4e99b277201a9ea5e05ea8295ff1

# 2. The published package, in a fresh harness project.
mkdir -p $W/run && cd $W/run
#    package.json: {"name":"near-verifier-pilot-harness","private":true,"type":"module","version":"0.0.0"}
npm install --ignore-scripts --no-audit --no-fund --save-exact @nearai/inference-sdk@0.2.1
```

**Lockfile note.** NEAR's repo ships `js/pnpm-lock.yaml`, not an npm lockfile. A consumer install has no lockfile, so we used `npm install --ignore-scripts`. It wrote `package-lock.json` (copied to `harness/package-lock.json`, SHA-256 `d409c4da329803e418fdee6b2aeccc74b2f1b35faa9936af8af0c44a23b111df`, 63 packages). All 15 runtime dependencies resolved to the same versions as NEAR's `pnpm-lock.yaml`:

| Dependency | Version |
| --- | --- |
| `@phala/dcap-qvl` | 0.7.0 |
| `jose` | 6.2.13 |
| `valibot` | 1.5.0 |
| `ethers` | 6.17.0 |
| `@noble/hashes` | 1.8.0 |
| `@noble/ciphers` | 1.3.0 |
| `buffer` | 6.0.3 |
| `openai` | 7.39.0 |
| `@anthropic-ai/sdk` | 1.3.0 |
| `hpke` | 1.1.7 |
| `ohttp-ts` | 0.6.1 |
| `yaml` | 2.9.1 |
| `tweetnacl` | 1.0.3 |
| `ed2curve` | 0.3.0 |
| `@freedomofpress/sigstore-browser` | 0.1.15 |

We did not use the Rust SDK. Every check we needed ran in JS.

## How to run the harness

Copy `harness/` into a folder that holds the `node_modules` from step 2 (we ran it from `$W/run/harness/`). `cases.mjs` holds absolute paths to this output folder.

```sh
cd $W/run
export NETGUARD_RECORDINGS=$W/rec NETGUARD_LOG=$W/netlog.jsonl

# Evidence (read-only GETs to cloud-api.near.ai; never imports the SDK).
node harness/fetch-evidence.mjs $OUT/evidence model-metadata metadata x deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated
node harness/fetch-evidence.mjs $OUT/evidence gateway-report gateway new
node harness/fetch-evidence.mjs $OUT/evidence model-report-a model new deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated
node harness/fetch-evidence.mjs $OUT/evidence model-report-b model <nonce of a> deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated
node harness/fetch-evidence.mjs $OUT/evidence model-report-c-other-model model <nonce of a> deepseek/deepseek-v4.1-flash   # 503
node harness/fetch-evidence.mjs $OUT/evidence model-report-d-qwen model <nonce of a> Qwen/Qwen3.8-27B-abliterated

# Derived case inputs (local only).
node harness/make-cases.mjs $OUT/evidence $OUT/cases

# Live runs: the SDK's own default verifiers fetch Intel collateral and post
# byte-identical genuine GPU payloads to NVIDIA NRAS. Allowed payload hashes only.
NETGUARD_LIVE=1 NETGUARD_NRAS_ALLOW=8815339f...,24edbfa7... \
  node --enable-source-maps --import ./harness/netguard.mjs harness/run-verdict.mjs --only baseline:gateway,baseline:model --out $W/verdict-live.jsonl
NETGUARD_LIVE=1 NETGUARD_NRAS_DELAY_MS=5000 NETGUARD_NRAS_ALLOW=24edbfa7... \
  node --enable-source-maps --import ./harness/netguard.mjs harness/run-verdict.mjs --only relay:cpu_deepseekA_gpu_qwenD --out $W/verdict-live.jsonl
NETGUARD_LIVE=1 NETGUARD_NRAS_ALLOW= \
  node --enable-source-maps --import ./harness/netguard.mjs harness/run-verdict.mjs --only relay:cpu_qwenD_gpu_deepseekA --out $W/verdict-live.jsonl

# Everything else offline, from the recordings only.
NETGUARD_LIVE=0 node --enable-source-maps --import ./harness/netguard.mjs harness/run-verdict.mjs --out $W/verdict-final.jsonl
NETGUARD_LIVE=0 node --enable-source-maps --import ./harness/netguard.mjs harness/run-send.mjs --out $W/send-final.jsonl
NETGUARD_LIVE=0 NETGUARD_NRAS_INJECT=8815339ffd911af2c4ce74bdd3ac3856d41bfd88de73b05a451089a892f0323e \
  node --enable-source-maps --import ./harness/netguard.mjs harness/run-verdict.mjs --out $W/verdict-inject.jsonl
NETGUARD_LIVE=0 NETGUARD_NRAS_INJECT=8815339ffd911af2c4ce74bdd3ac3856d41bfd88de73b05a451089a892f0323e \
  node --enable-source-maps --import ./harness/netguard.mjs harness/run-send.mjs --out $W/send-final.jsonl
NETGUARD_LIVE=0 node --enable-source-maps --import ./harness/netguard.mjs harness/run-verdict.mjs --only stale:old_model_report_own_nonce --out $W/verdict-later.jsonl

# Our own local checks (not the SDK).
node harness/gpu-local-check.mjs $OUT/evidence/model-report-a.json $OUT/cases/altered-nvidia-evidence.json $OUT/evidence/model-report-d-qwen.json
node harness/machine-ids.mjs $OUT/evidence/model-report-a.json $OUT/evidence/model-report-d-qwen.json $OUT/evidence/gateway-report.json

NETGUARD_LIVE=0 node --enable-source-maps --import ./harness/netguard.mjs harness/node-client-probe.mjs

node harness/assemble-results.mjs $W $OUT
```

## Harness files

| File | Role |
| --- | --- |
| `netguard.mjs` | Preloaded before the SDK. Logs every fetch. Allows only the local mock, Intel PCS GETs, NVIDIA JWKS GET, and NRAS POSTs of allow-listed genuine payloads. Blocks `cloud-api.near.ai` and everything else. Records live responses and replays them offline. |
| `lib.mjs` | Local mock of the Cloud API (`127.0.0.1`, counts `POST /v1/chat/completions`), nonce queue, error capture. |
| `cases.mjs` | The case table and the strict deployment pin. |
| `fetch-evidence.mjs` | Read-only evidence GETs. Logs nonce, URL, time, status, SHA-256. |
| `make-cases.mjs` | Builds every derived input from the genuine evidence. Writes `cases/NOTES.txt`. |
| `run-verdict.mjs` | Verdict level: `verifyModelAttestation` / `verifyGatewayAttestation`. |
| `run-send.mjs` | Send level: `InferenceClient.chat.completions.create()` against the mock. |
| `gpu-local-check.mjs` | Our own SPDM signature check of the GPU evidence. Not the SDK. |
| `machine-ids.mjs` | Reads CPU FMSPC and PCK serials and GPU certificate serials from the reports. |
| `node-client-probe.mjs` | Tries the README's TLS-pinned `/node` client against the plain-HTTP mock once. |
| `assemble-results.mjs` | Builds `results.json`. |

### Two harness hooks, and why

1. **Nonce queue** (`lib.mjs`). The SDK draws each client nonce from `globalThis.crypto.getRandomValues` on a 32-byte array (`js/src/utils/common.ts:71-75`). The harness can queue the nonce we really sent when we fetched a recorded report. The SDK's own fetch path then asks for that nonce and checks it. With an empty queue the real RNG runs. `nonce_draws` in each result shows which happened.
2. **Network guard** (`netguard.mjs`). `@phala/dcap-qvl` captures `globalThis.fetch` when it loads (`node_modules/@phala/dcap-qvl/src/collateral.js:5`), so the guard loads first with `--import`. The SDK's default verifiers run unchanged; the guard only decides whether a request goes live, comes from a recording, or is blocked.

## Network actually used

From `netguard` and `FETCH-LOG.txt`:

- `cloud-api.near.ai`: 6 GETs, all by `fetch-evidence.mjs`, no key. The harness itself sent nothing there; the guard saw 0 requests to any `near.ai` host.
- Intel: 5 GETs to `api.trustedservices.intel.com`, 1 GET to `certificates.trustedservices.intel.com`.
- NVIDIA: 1 GET of the NRAS JWKS. 2 POSTs to NRAS, both byte-identical genuine payloads: the baseline DeepSeek payload (`8815339f...`) and the relay's Qwen payload (`24edbfa7...`).
- The SDK tried to post the altered GPU payload to NRAS 4 times. The guard blocked all 4. Nothing altered, spliced or replayed left this machine.
- No chat or inference request went to NEAR. All 22 chat POSTs (21 in the main runs, 1 in a dry run) went to the local mock on `127.0.0.1`.
