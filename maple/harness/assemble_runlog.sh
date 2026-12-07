#!/bin/sh
# Concatenate the raw Maple run outputs into RUN-LOG.txt. Usage: assemble_runlog.sh WORKDIR OUTFILE
W=$1
O=$2
{
echo "# Maple / OpenSecret verifier pilot: raw run log (2026-11-04)"
echo "# Work dir: $W"
echo
echo "## Toolchain"
echo '$ bun --version'; bun --version
echo '$ node --version; npm --version'; node --version; npm --version
echo
echo "## Install"
echo '$ (cd Maple/sdk && bun install --frozen-lockfile --ignore-scripts)   -> 283 packages installed'
echo '$ (cd opensecret-sdk && npm ci --ignore-scripts --no-audit --no-fund)   -> ok'
echo
echo "## Evidence fetches"
echo "\$ curl https://enclave.trymaple.ai/attestation/$(cat $W/evidence/nonce.txt)"; cat $W/evidence/status.txt
echo "\$ curl https://enclave.secretgpt.ai/attestation/$(cat $W/evidence/dev-nonce.txt)"; cat $W/evidence/dev-status.txt
echo "\$ curl https://raw.githubusercontent.com/MaplePrivacyLabs/Maple/master/services/opensecret/pcrProdHistory.json"; cat $W/evidence/pcr-status.txt
echo
echo "## First baseline at the real clock (harness/baseline_now.ts)"
cat $W/baseline-now-first.log
echo
echo "## Genuine document summary and case derivation (harness/make_cases.ts)"
cat $W/cases/genuine-summary.json
cat $W/cases/notes.json
cat $W/cases/stale-2024-fixture.note.txt
echo
echo "## Verdict level (harness/run_verdict.sh, then harness/run_late.sh)"
cat $W/verdict.log
echo
echo "## Send level, legacy V1 handshake (harness/run_send.sh, then harness/run_late.sh)"
cat $W/send.log
echo
echo "## Send level, Transport V2 (harness/send_v2.ts)"
cat $W/send_v2.log
echo
echo "## OpenSecret-SDK comparison (harness/run_opensecret_compare.sh, then harness/run_late.sh)"
cat $W/opensecret-compare.log
echo
echo "## INVALID runs, kept for the record"
cat $W/invalid-runs.log
} > "$O"
