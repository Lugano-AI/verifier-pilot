# Maple / OpenSecret: source and build

## Code under test

- Maple monorepo: https://github.com/MaplePrivacyLabs/Maple, SDK at `sdk/`.
  - Pinned commit `22163fde9a0d49efc045ffe3a6b97ac5040a7c6e` (2026-11-04).
  - Tag `v3.4.6` points at `6f67e8fb577eff691f76e1e42af360c317456439`. The pin is 21 commits later (`git describe`: `v3.4.6-21-g22163fde`). Between them, 25 files under `sdk/` changed. None of `attestation.ts`, `attestationClock.ts`, `getAttestation.ts`, `pcr.ts` or `transportV2/` changed. `api.ts` and `encryptedApi.ts` changed only to carry a client-app header (`setApiUrl` gained a `clientApp` argument); `fetchAttestationDocument` and `keyExchange` did not change.
  - SDK package: `@mapleai/sdk` 4.3.0 at the pin (4.2.3 at the tag).
  - Key dependencies (exact, from `sdk/bun.lock`): `@peculiar/x509` 1.14.3, `cbor2` 1.12.0, `@stablelib/base64` 2.0.1, `@stablelib/chacha20poly1305` 2.0.1, `tweetnacl` 1.0.3, `zod` 4.6.7.
  - The SDK switched to Transport V2 in `6c8a89ba` (2026-09-14, "feat: switch TypeScript SDK to transport v2"). That commit is in `v3.4.6`.
- OpenSecret-SDK, comparison only: https://github.com/OpenSecretCloud/OpenSecret-SDK.
  - Pinned commit `904fcc7917564e1c95e52150fa2da3085e69d746` ("docs: point retired repository to Maple").
  - Tag `v3.2.0` points at `e5271fcb0012c1163b30913d5663c0e066368faf`. The pin is 60 commits later.
  - Package `@opensecret/react` 3.5.2 at the pin. `@peculiar/x509` 1.14.3.

## Toolchain

- Bun 1.3.14 (already on the machine at `/usr/local/bin/bun`; the SDK declares `bun@1.3.5`). Node 22.22.3 and npm 10.9.8 for `npm ci`.
- No global installs. Caches and `HOME` point at the scratchpad.

## Install

```sh
MP=<redacted-scratchpad>/verifier-pilot/maple
cd $MP
git clone --filter=blob:none --sparse https://github.com/MaplePrivacyLabs/Maple Maple
git -C Maple sparse-checkout set sdk
git -C Maple checkout 22163fde9a0d49efc045ffe3a6b97ac5040a7c6e
(cd Maple/sdk && env HOME=$MP/home BUN_INSTALL_CACHE_DIR=$MP/bun-cache \
   bun install --frozen-lockfile --ignore-scripts)          # 283 packages

git clone https://github.com/OpenSecretCloud/OpenSecret-SDK opensecret-sdk
git -C opensecret-sdk checkout 904fcc7917564e1c95e52150fa2da3085e69d746
(cd opensecret-sdk && env HOME=$MP/home npm_config_cache=$MP/npm-cache \
   npm ci --ignore-scripts --no-audit --no-fund)
```

Maple's `sdk/` has no `package-lock.json`, so `npm ci` cannot run there. I used Bun with the lockfile frozen and scripts off. The SDK's own `bunfig.toml` also sets `ignoreScripts = true` and `frozenLockfile = true`.

No build step. The harness imports the TypeScript sources directly with Bun.

## Runs

Every run uses `env -i` (no shell variables reach the SDK) and the SDK's own test preloads: `src/lib/test/preload.ts` (window and sessionStorage stand-ins) and `src/lib/test/der-loader.ts` (loads `aws_root.der` as bytes).

```sh
P="--preload $MP/Maple/sdk/src/lib/test/preload.ts --preload $MP/Maple/sdk/src/lib/test/der-loader.ts"
curl -sS -o evidence/maple-attestation.json https://enclave.trymaple.ai/attestation/74618ffc-b440-4503-b3a0-f360989da6e4
curl -sS -o evidence/maple-dev-attestation.json https://enclave.secretgpt.ai/attestation/429c0a00-90e9-4c9f-83d3-805d6d1b3ead
curl -sS -o evidence/pcrProdHistory.json https://raw.githubusercontent.com/MaplePrivacyLabs/Maple/master/services/opensecret/pcrProdHistory.json
MAPLE_SDK=$MP/Maple/sdk bun $P harness/make_cases.ts evidence/maple-attestation.json 74618ffc-b440-4503-b3a0-f360989da6e4 cases
MAPLE_SDK=$MP/Maple/sdk bun harness/export_fixture.ts cases
sh harness/run_verdict.sh $MP > verdict.log
sh harness/run_send.sh $MP > send.log
MAPLE_SDK=$MP/Maple/sdk bun $P harness/send_v2.ts evidence/maple-attestation.json > send_v2.log
sh harness/run_opensecret_compare.sh $MP > opensecret-compare.log
sh harness/run_late.sh $MP          # waits for 2026-11-04T15:06:30Z, then the real-clock stale rows
python3 -I harness/gen_results.py $MP output/verifier-pilot-2026-11-04/maple
```

## Harness

- `verdict.ts` calls `authenticate`, `authenticateBytes`, `assertChainValidAt` and `requireTrustedPcr0` from the SDK source. A fixed clock, when asked for, replaces `globalThis.Date` so the SDK's own `new Date()` (`attestation.ts:284`) reads it. The document's signed timestamp is never changed.
- `send_v1.ts` drives `getAttestationWithDependencies` (the function behind the legacy `getAttestation`) with its real dependencies. Only `randomUUID` is injected, so the client's nonce can match the recorded document. `globalThis.fetch` is a counting mock.
- `send_v2.ts` calls the SDK's own `requestPasswordReset` (dummy values), which takes the Transport V2 path every encrypted call takes at this commit. `globalThis.fetch` is a counting mock.
- `make_cases.ts` flips one byte per case at an offset it finds by locating the decoded field inside the raw COSE bytes.
- `run_*.sh` are the exact command lists. `gen_results.py` builds `results.json`.
- `baseline_now.ts` and `cmp_root.ts` are small diagnostics. `cmp_root.ts` confirmed that both documents carry the pinned AWS root byte for byte (see the quarantined run in `RUN-LOG.txt`).
