# Source and build: Phala / RedPill ACI verifier

Run on 2026-11-04 by the Lugano Labs verifier pilot. macOS 27.2 on arm64.

## Code under test

| Item | Value |
| --- | --- |
| Package | `@phala/aci-verifier` 0.11.0 (`clients/verifier-ts`) |
| Repo | https://github.com/Dstack-TEE/private-ai-gateway |
| Commit | `b8808773fc22b6306eae40524549a960b03d3993` (2026-11-03). `git describe`: `desktop-v0.8.0-1-gb880877`. The tag `desktop-v0.8.0` is the parent, `9425a528bd8a…`. |
| Quote verifier the package uses | npm `@phala/dcap-qvl` **0.7.0**, a pure JavaScript port (`dcap-qvl-js`). Pinned by `clients/package-lock.json`, integrity `sha512-b69KL2nr…CK+A==`. The manifest asks for `^0.7.0`. npm lists 0.7.1 as `latest` (registry modified 2026-11-03), so a fresh install outside this lockfile would get 0.7.1. |
| Other deps | `undici` 7.30.1; `typescript` 7.0.2 (build only) |
| dcap-qvl | https://github.com/Phala-Network/dcap-qvl, tag `v0.7.1`, commit `05c200b752ecb824b73e5b1ae63cc047f1702ab2` |
| dstack | https://github.com/Dstack-TEE/dstack, tag `verifier-v0.6.3`, commit `dad8326f89a76e60e5d4b61c424a3329c92f60e9` (2026-11-02). The inventory names `d7e15dc…`; that commit is `verifier-v0.6.3-10`, ten commits later. |

Lockfile SHA-256:

- `private-ai-gateway/clients/package-lock.json`: `2b0efb3b194a5603820e9e8021e11f0dcf85960a93d71524336aef80ef65eda3`
- `private-ai-gateway/Cargo.lock`: `0ce87d2eab1418efdd398cdf816db36485899b6c0234611d6d573b2a3815dd99`
- `dcap-qvl/Cargo.lock`: `980354867f2bb734cd85066fee204d62e12ec8de5aff57d4f006e1e2ece5e97a`
- `dcap-qvl/dcap-qvl-js/package-lock.json`: `98563f7f77e040f9f90b98633f5e7a2eb8fb675d965ef61dd336f53abaedd2a0`

## Toolchain

- Node v22.22.3, npm 10.9.8
- rustc 1.94.0 (`4a4ef493e`), cargo 1.94.0 (`85eff7c80`), rustup `stable`
- OpenSSL 3.6.3 (only to make the local mock's test CA and leaf certificate)
- bun 1.3.14 is installed but was not used. The package asks for bun >= 1.4.0.

## Where the code lives

All work files are in
`<redacted-scratchpad>/verifier-pilot/phala/`
(`src/` for clones, `work/` for builds and part results). Let `$W` stand for that path.

## Exact commands

```sh
# Clones: local clones of the inventory checkouts, then the pinned refs.
INV=<redacted-scratchpad>/verifier-inventory
cd $W/src
git clone -q $INV/private-ai-gateway private-ai-gateway
git clone -q $INV/dcap-qvl dcap-qvl
git clone -q $INV/dstack dstack
git -C private-ai-gateway checkout -q b8808773fc22b6306eae40524549a960b03d3993
git -C dcap-qvl checkout -q v0.7.1
git -C dstack checkout -q verifier-v0.6.3
# dstack is a blob:none partial clone; missing blobs came from GitHub:
git -C dstack remote set-url origin https://github.com/Dstack-TEE/dstack
git -C dstack config remote.origin.promisor true
git -C dstack config remote.origin.partialclonefilter blob:none
git -C dstack checkout -q -- .

# ACI verifier. The lockfile is at the workspace root clients/, not in
# clients/verifier-ts, so npm ci runs there. No install scripts ran.
cd $W/src/private-ai-gateway/clients
npm ci --ignore-scripts            # added 106 packages
cd verifier-ts
npm run build                      # the package's own script: tsc -p tsconfig.json -> dist/

# dcap-qvl-js at v0.7.1 (a copy, so the clone stays clean)
cp -R $W/src/dcap-qvl/dcap-qvl-js/. $W/work/dcapjs071/
cd $W/work/dcapjs071 && npm ci --ignore-scripts

# dcap-qvl Rust v0.7.1: harness/rust/pilot_tcb.rs copied to dcap-qvl/examples/.
# The cli/ crate has no committed Cargo.lock, so it cannot build with --locked.
cd $W/src/dcap-qvl
CARGO_TARGET_DIR=$W/work/target-dcap cargo build --locked --example pilot_tcb

# Phala's Rust compose mechanism, for a cross-check: harness/rust/pilot_compose.rs
# copied to private-ai-gateway/crates/aci-verify/examples/.
cd $W/src/private-ai-gateway
CARGO_TARGET_DIR=$W/work/target-aci cargo build --locked -p aci-verify --example pilot_compose

# Harness (from output/verifier-pilot-2026-11-04/phala/)
node harness/make-cases.mjs      # derived inputs -> cases/
node harness/verdict.mjs         # verdict level; one live default-PCCS fetch per host
node harness/tcb.mjs             # dcap-qvl samples, live quote under Rust policies
node harness/send.mjs            # send level; local mocks only
node harness/relay.mjs           # relay: code and report inspection
node harness/crosscheck.mjs      # Rust aci-verify compose cross-check
node harness/merge-results.mjs   # -> results.json
```

The dstack verifier build is described in `RESULTS.md` under what did not run.

## Network use

- Genuine evidence: one GET to each ACI attestation endpoint, plus one GET of
  Phala's providers docs page. See `evidence/FETCH-LOG.txt`.
- Quote collateral: `verifyQuote(report)` with `pccsUrl` left undefined, so
  dcap-qvl used its default PCCS, `https://pccs.phala.network`. One call per
  host, 4 GETs each, 8 in all. The harness recorded the responses in
  `evidence/pccs/`. Every later quote check used those recordings, served from
  127.0.0.1.
- Package registries and GitHub for source and crates.
- No request carried case input to a live service. A fetch guard in
  `harness/lib.mjs` refused every non-loopback host outside the live phase. The
  send harness's CONNECT proxy never dialled the hosts that were asked for.
