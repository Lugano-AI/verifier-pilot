#!/bin/sh
# Verdict level for Maple. Real-clock rows must run while the fresh
# document's leaf certificate is valid. Usage: run_verdict.sh WORKDIR
set -u
W=$1
SDK=$W/Maple/sdk
DOC=$W/evidence/maple-attestation.json
N=$(cat $W/evidence/nonce.txt)
NR=$(cat $W/cases/replayed-different-nonce.nonce.txt)
FIX=$W/cases/stale-2024-fixture.json
NF=$(cat $W/cases/stale-2024-fixture.nonce.txt)
run() { c=$1; v=$2; shift 2
  printf '### case=%s variant=%s\n$ bun verdict.ts %s\n' "$c" "$v" "$*"
  env -i PATH=/usr/bin:/bin:/usr/local/bin HOME=$W/home MAPLE_SDK=$SDK bun --preload $SDK/src/lib/test/preload.ts --preload $SDK/src/lib/test/der-loader.ts $W/harness/verdict.ts "$@" 2>&1 | tail -1
}
run baseline "baseline:authenticate+pcr_default_remote_history" authenticate $DOC $N real default
run baseline "baseline:authenticate+pcr_remoteAttestation_false" authenticate $DOC $N real no-remote
run baseline "baseline:authenticateBytes"           authenticateBytes $DOC $N real
run baseline "baseline:authenticate@fetch_time"     authenticate $DOC $N 2026-11-04T14:20:57Z
run baseline "baseline:assertChainValidAt@real"     assertChainValidAt $DOC $N real
run stale "stale:shipped_2024_fixture@real"         authenticate $FIX $NF real
run control "control:shipped_2024_fixture@its_timestamp" authenticate $FIX $NF 2024-10-28T18:54:16.206Z
run stale "stale:leaf_not_after_plus_1s"            authenticate $DOC $N 2026-11-04T15:06:22Z
run control "control:leaf_not_after_exact"          authenticate $DOC $N 2026-11-04T15:06:21Z
run stale "stale:assertChainValidAt@leaf_not_after_plus_1s" assertChainValidAt $DOC $N 2026-11-04T15:06:22Z
run replayed "replayed:different_nonce"             authenticate $DOC $NR real
run replayed "replayed:different_nonce_authenticateBytes" authenticateBytes $DOC $NR real
for a in pcr0-byte cabundle-cert-byte cose-signature-byte payload-public-key-byte payload-module-id-byte; do
  run altered "altered:$(echo $a | tr - _)" authenticate $W/cases/altered-$a.json $N real
done
