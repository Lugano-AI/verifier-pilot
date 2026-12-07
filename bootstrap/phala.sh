#!/bin/sh
# Bootstrap the Phala replay (NETWORK PHASE: clones, npm/cargo builds).
# Usage: phala.sh RUN_DIR   (RUN_DIR = replay/phala/run)
#
# Vendor checkouts live in replay/phala/vendor/phala (see harness/lib.mjs
# WORK). The dstack verifier clone is intentionally skipped: on 4 Nov 2026 it
# did not build on macOS, the only dstack result row is could_not_run, and
# that row is carried from the original record (path-redacted only) by
# tools/phala-dstack-carry.mjs.
set -eu
RUN=$1
[ -d "$RUN/harness" ] || { echo "run dir missing: $RUN" >&2; exit 2; }

WORK=$(cd "$RUN/.." && pwd)/vendor/phala
mkdir -p "$WORK/work" "$WORK/src"
rm -rf "$WORK/src/private-ai-gateway" "$WORK/src/dcap-qvl" "$WORK/work/dcapjs071" "$WORK/work/target-dcap" "$WORK/work/target-aci"

git clone -q https://github.com/Dstack-TEE/private-ai-gateway "$WORK/src/private-ai-gateway"
git -C "$WORK/src/private-ai-gateway" checkout -q b8808773fc22b6306eae40524549a960b03d3993

git clone -q https://github.com/Phala-Network/dcap-qvl "$WORK/src/dcap-qvl"
git -C "$WORK/src/dcap-qvl" checkout -q 05c200b752ecb824b73e5b1ae63cc047f1702ab2

# ACI verifier: lockfile is at the clients/ workspace root. No install scripts.
(cd "$WORK/src/private-ai-gateway/clients" && npm ci --ignore-scripts --no-audit --no-fund)
(cd "$WORK/src/private-ai-gateway/clients/verifier-ts" && npm run build)

# dcap-qvl-js v0.7.1 as a copy (keeps the clone clean), exactly as on 4 Nov.
cp -R "$WORK/src/dcap-qvl/dcap-qvl-js/." "$WORK/work/dcapjs071/"
(cd "$WORK/work/dcapjs071" && npm ci --ignore-scripts --no-audit --no-fund)

# Rust cross-check binaries (the two examples the harness ships).
mkdir -p "$WORK/src/dcap-qvl/examples" "$WORK/src/private-ai-gateway/crates/aci-verify/examples"
cp "$RUN/harness/rust/pilot_tcb.rs" "$WORK/src/dcap-qvl/examples/"
(cd "$WORK/src/dcap-qvl" && CARGO_TARGET_DIR="$WORK/work/target-dcap" cargo build --locked --example pilot_tcb)
cp "$RUN/harness/rust/pilot_compose.rs" "$WORK/src/private-ai-gateway/crates/aci-verify/examples/"
(cd "$WORK/src/private-ai-gateway" && CARGO_TARGET_DIR="$WORK/work/target-aci" cargo build --locked -p aci-verify --example pilot_compose)
echo "phala bootstrapped: private-ai-gateway $(git -C "$WORK/src/private-ai-gateway" rev-parse --short=7 HEAD), dcap-qvl $(git -C "$WORK/src/dcap-qvl" rev-parse --short=7 HEAD)"
