#!/bin/sh
# NEAR AI replay (added 2026-12-07). Fully offline: the network guard serves
# Intel/NVIDIA collateral from the 4 Nov recordings (NETGUARD_LIVE=0), blocks
# everything else, and the inference client talks only to the local mock.
#
# The original run's four [live run] rows (genuine NRAS POSTs and live Intel
# collateral, all with byte-identical genuine payloads) are not reproducible
# offline and are absent from this replay; their offline twins are present
# and must match. See PROVENANCE.md.
#
# Usage: run_replay.sh WORKDIR
set -eu
W=$1
cd $W
[ -d harness/node_modules ] || { echo "bootstrap first (bootstrap/near.sh)" >&2; exit 2; }

export NETGUARD_RECORDINGS=$W/evidence/recordings
export NETGUARD_LOG=$W/netguard-replay.log
# The recordings carry 4 Nov 2026 validity windows (Intel TCB info, NVIDIA
# token nbf/exp); pin the replay instant inside all of them, as the original
# run was. ran_at_utc fields still report the real time.
export NETGUARD_FROZEN_UTC=2026-11-04T14:25:00Z
: > "$NETGUARD_LOG"
rm -rf work
mkdir -p work

node harness/make-cases.mjs evidence cases

NETGUARD_LIVE=0 node --enable-source-maps --import ./harness/netguard.mjs harness/run-verdict.mjs --out work/verdict-final.jsonl
NETGUARD_LIVE=0 NETGUARD_NRAS_INJECT=8815339ffd911af2c4ce74bdd3ac3856d41bfd88de73b05a451089a892f0323e \
  node --enable-source-maps --import ./harness/netguard.mjs harness/run-verdict.mjs \
  --only altered:nvidia_payload_evidence_byte+injected_genuine_nras_verdict --out work/verdict-inject.jsonl
# The case table marks this row `later`: it needs its own pass.
NETGUARD_LIVE=0 node --enable-source-maps --import ./harness/netguard.mjs harness/run-verdict.mjs \
  --only stale:old_model_report_own_nonce --out work/verdict-later.jsonl
NETGUARD_LIVE=0 node --enable-source-maps --import ./harness/netguard.mjs harness/run-send.mjs --out work/send-final.jsonl
NETGUARD_LIVE=0 NETGUARD_NRAS_INJECT=8815339ffd911af2c4ce74bdd3ac3856d41bfd88de73b05a451089a892f0323e \
  node --enable-source-maps --import ./harness/netguard.mjs harness/run-send.mjs --out work/send-inject.jsonl

# Sanity probe of the README's TLS-pinned client (its result row is the
# synthesized could_not_run row in assemble-results.mjs).
node --enable-source-maps --import ./harness/netguard.mjs harness/node-client-probe.mjs > work/node-client-probe.log 2>&1 || true

node harness/assemble-results.mjs work .
echo "near replay results: $W/results.json ($(python3 -c "import json;print(len(json.load(open('$W/results.json'))))") rows)"
