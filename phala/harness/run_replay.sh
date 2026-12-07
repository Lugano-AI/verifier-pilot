#!/bin/sh
# Phala replay (added 2026-12-07). Fully offline: verdict.mjs --offline serves
# the recorded default-PCCS collateral on 127.0.0.1; tcb.mjs uses shipped
# dcap-qvl samples; send.mjs drives the verifier through a local TLS mock and
# a CONNECT proxy that never dials out.
#
# Usage: run_replay.sh WORKDIR
set -eu
W=$1
cd $W
VENDOR=$(cd "$W/.." && pwd)/vendor/phala
[ -d "$VENDOR/src/private-ai-gateway/clients/verifier-ts/dist" ] || { echo "bootstrap first (bootstrap/phala.sh)" >&2; exit 2; }
# The recorded PCCS collateral carries 2026-11-04 validity windows; pin the
# replay instant inside them (send.mjs sets its own per-case clocks on top).
export PHALA_FROZEN_UTC=2026-11-04T14:30:00Z

node harness/make-cases.mjs
rm -f "$VENDOR/work"/results-*.json
node harness/verdict.mjs --offline 2>&1 | tee runs-verdict-replay.log | tail -5
node harness/tcb.mjs 2>&1 | tee runs-tcb-replay.log
node harness/send.mjs 2>&1 | tee runs-send-replay.log | tail -8
node harness/relay.mjs
node harness/crosscheck.mjs
# The dstack-verifier row stays could_not_run (it did not build on macOS on
# 4 Nov 2026); carry it verbatim from the pristine record copy in this dir.
# PACK_TOOLS is set by runner.sh to the pack's tools/ directory.
node "${PACK_TOOLS:?runner must set PACK_TOOLS}/phala-dstack-carry.mjs" "$W"
node harness/merge-results.mjs
echo "phala replay results: $W/results.json ($(python3 -c "import json;print(len(json.load(open('$W/results.json'))))") rows)"
