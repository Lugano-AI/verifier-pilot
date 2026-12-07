#!/bin/sh
# Comparison only: the same inputs through OpenSecret-SDK's older authenticate
# (src/lib/attestation.ts:135, strict device clock, no notBefore leeway).
# Reuses verdict.ts with MAPLE_SDK pointed at the OpenSecret-SDK checkout.
set -u
W=$1
OS=$W/opensecret-sdk
DOC=$W/evidence/maple-attestation.json
N=$(cat $W/evidence/nonce.txt)
NR=$(cat $W/cases/replayed-different-nonce.nonce.txt)
run() { c=$1; v=$2; shift 2
  printf '### case=%s variant=%s\n$ bun verdict.ts %s   [MAPLE_SDK=opensecret-sdk]\n' "$c" "$v" "$*"
  env -i PATH=/usr/bin:/bin:/usr/local/bin HOME=$W/home MAPLE_SDK=$OS bun --preload $OS/src/lib/test/preload.ts --preload $OS/src/lib/test/der-loader.ts $W/harness/verdict.ts "$@" 2>&1 | tail -1
}
run baseline "opensecret:baseline" authenticate $DOC $N real
run stale "opensecret:stale:shipped_2024_fixture@real" authenticate $W/cases/stale-2024-fixture.json $(cat $W/cases/stale-2024-fixture.nonce.txt) real
run stale "opensecret:stale:leaf_not_after_plus_1s" authenticate $DOC $N 2026-11-04T15:06:22Z
run replayed "opensecret:replayed:different_nonce" authenticate $DOC $NR real
for a in pcr0-byte cabundle-cert-byte cose-signature-byte payload-public-key-byte payload-module-id-byte; do
  run altered "opensecret:altered:$(echo $a | tr - _)" authenticate $W/cases/altered-$a.json $N real
done
