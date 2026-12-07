#!/bin/sh
# Send level (replay, 2026-12-07). Drives the SDK's own client against the
# local TLS mock; every connection is dialed to 127.0.0.1.
#
# Two documented substitutions, same physics the original run recorded:
#  - enclave-tls and enclave-ehbp rows pass verify.WithFreshnessMaxAge(100000h)
#    so the expired 2026-11-10 freshness witnesses do not decide every row
#    before the intended check runs. CRL and VCEK windows still apply
#    (CRL next_update 2026-12-09T01:00:00Z bounds this replay's validity).
#  - quickstart rows (tinfoil.NewClient has no verifier hook) cannot be
#    replayed after 2026-11-10 and are carried from the 4 Nov record
#    (path-redacted only) by run_replay.sh.
# Usage: run_send_replay.sh WORKDIR
set -u
W=$1
B=$W/bin/tinfoilpilot
DOC=$W/evidence/tinfoil-v3-capture.json
N=$(cat $W/evidence/nonce-capture.txt)
NR=$(cat $W/cases/replayed-different-nonce.nonce.txt)
mkdir -p $W/home

run() { # case variant args...
  c=$1; v=$2; shift 2
  printf '### case=%s variant=%s\n$ tinfoilpilot send %s\n' "$c" "$v" "$*"
  env -i PATH=/usr/bin:/bin HOME=$W/home TINFOIL_USER_CACHE_SECRET=lugano-pilot-not-a-secret "$B" send "$@"
}

RELAXED=100000h
for m in enclave-ehbp enclave-tls; do
  run baseline baseline/$m                    -mode $m -doc $DOC -inject-nonce $N -freshness-max-age $RELAXED
  run replayed replayed:different_nonce/$m    -mode $m -doc $DOC -freshness-max-age $RELAXED
  run replayed replayed:nonce_field_rewritten/$m -mode $m -doc $W/cases/replayed-nonce-field-rewritten.json -inject-nonce $NR -freshness-max-age $RELAXED
  for a in measurement-byte quote-byte signature-byte crypto-material-hpke-key crypto-material-hpke-key-rehashed crypto-material-tls-key-rehashed; do
    run altered "altered:$(echo $a | tr - _)/$m" -mode $m -doc $W/cases/altered-$a.json -inject-nonce $N -freshness-max-age $RELAXED
  done
done
# Stale with the stricter one-hour freshness option, real clock: the witnesses
# are weeks old now, so both client modes refuse (as on 4 Nov).
for m in enclave-ehbp enclave-tls; do
  run stale "stale:freshness_max_age_1h_option/$m" -mode $m -doc $DOC -inject-nonce $N -freshness-max-age 1h
done
