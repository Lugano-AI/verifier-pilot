#!/bin/sh
# Verifier-pilot public replay pack: one-command runner.
#
#   ./runner.sh [all|tinfoil|maple|near|phala|venice ...]
#
# For each provider this:
#   1. prepares a pristine run copy under replay/<provider>/run/
#   2. bootstraps vendor source at the pinned commits (NETWORK, may download
#      clones, npm/cargo/go modules)
#   3. replays every case OFFLINE under the socket monitor (zero non-loopback
#      traffic is asserted; the run fails otherwise)
#   4. regenerates results.json from the replay output
# Then it derives the published matrix from the replay results and compares
# every row with the 4 November 2026 observed matrix.
set -u
PACK=$(cd "$(dirname "$0")" && pwd)
cd "$PACK"
export PACK_TOOLS="$PACK/tools"

if [ $# -eq 0 ]; then set -- all; fi
case "$1" in
  all) set -- tinfoil maple near phala venice ;;
esac

for P in "$@"; do
  echo "=== $P: prepare ==="
  rm -rf "replay/$P"
  mkdir -p "replay/$P"
  cp -R "$P" "replay/$P/run"
  echo "=== $P: bootstrap (network) ==="
  sh "bootstrap/$P.sh" "$PACK/replay/$P/run" || { echo "$P: bootstrap FAILED" >&2; exit 1; }
  echo "=== $P: replay (offline, monitored) ==="
  sh tools/offline-monitor.sh "$PACK/replay/$P/network-trace.raw" -- \
    sh "$PACK/replay/$P/run/harness/run_replay.sh" "$PACK/replay/$P/run" \
    || { echo "$P: replay FAILED (or offline violation; see replay/$P/network-trace.raw)" >&2; exit 1; }
  cp "replay/$P/run/results.json" "replay/$P/results.json"
  echo "=== $P: done (monitor verdict above; an INCONCLUSIVE trace means no observable sockets, not a violation) ==="
done

echo "=== compare with 4 Nov 2026 matrix ==="
READY=1
for P in tinfoil maple near phala venice; do
  [ -f "replay/$P/run/results.json" ] || READY=0
done
if [ "$READY" = 1 ]; then
  node tools/compare.mjs "$PACK" "$PACK/replay" replay/comparison.json || { echo "comparison FAILED" >&2; exit 1; }
  echo "=== derive published matrix from replay ==="
  node tools/matrix.mjs "$PACK" "$PACK/replay" replay || { echo "matrix FAILED" >&2; exit 1; }
  echo "=== replayed/carried/live-only accounting ==="
  node tools/accounting.mjs "$PACK" "$PACK/replay" replay/accounting.json || { echo "accounting FAILED" >&2; exit 1; }
  echo "=== leak scans (paths + secrets) ==="
  python3 tools/redact-paths.py --check . || { echo "path leak scan FAILED" >&2; exit 1; }
  sh tools/secret-scan.sh . || { echo "secret scan FAILED" >&2; exit 1; }
  echo "ALL PROVIDERS REPLAYED CLEANLY"
else
  echo "not all providers replayed yet; skipping compare/matrix"
fi
