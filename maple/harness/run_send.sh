#!/bin/sh
# Send level for Maple: legacy V1 handshake against the counting fetch mock.
# Runs at the real clock, so it must run while the fresh document's leaf
# certificate is valid. Usage: run_send.sh WORKDIR
set -u
W=$1
SDK=$W/Maple/sdk
DOC=$W/evidence/maple-attestation.json
N=$(cat $W/evidence/nonce.txt)
PCRH=$W/evidence/pcrProdHistory.json
run() { c=$1; v=$2; shift 2
  printf '### case=%s variant=%s\n$ bun send_v1.ts %s\n' "$c" "$v" "$*"
  env -i PATH=/usr/bin:/bin:/usr/local/bin HOME=$W/home MAPLE_SDK=$SDK bun --preload $SDK/src/lib/test/preload.ts --preload $SDK/src/lib/test/der-loader.ts $W/harness/send_v1.ts "$@" 2>&1 | tail -1
}
run baseline baseline                                  $DOC $N $PCRH
run baseline "baseline+remoteAttestation:false option" $DOC $N $PCRH no-remote
run stale stale:shipped_2024_fixture                   $W/cases/stale-2024-fixture.json $(cat $W/cases/stale-2024-fixture.nonce.txt) $PCRH
run replayed replayed:different_nonce                  $DOC none $PCRH
for a in pcr0-byte cabundle-cert-byte cose-signature-byte payload-public-key-byte payload-module-id-byte; do
  run altered "altered:$(echo $a | tr - _)" $W/cases/altered-$a.json $N $PCRH
done
