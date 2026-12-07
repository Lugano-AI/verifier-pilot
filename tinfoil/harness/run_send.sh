#!/bin/sh
# Send level: drive the SDK's own client against the local TLS mock.
# Every connection is dialed to 127.0.0.1. The environment is emptied so no
# OPENAI_* or TINFOIL_* value from the shell reaches the client, and HOME points
# at a scratch folder (the router client may write ~/.tinfoil/user_cache_secret).
# Usage: run_send.sh WORKDIR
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

for m in enclave-ehbp enclave-tls quickstart; do
  run baseline baseline/$m                    -mode $m -doc $DOC -inject-nonce $N
  # The client draws its own random nonce; the mock replays the recorded document.
  run replayed replayed:different_nonce/$m    -mode $m -doc $DOC
  run replayed replayed:nonce_field_rewritten/$m -mode $m -doc $W/cases/replayed-nonce-field-rewritten.json -inject-nonce $NR
  for a in measurement-byte quote-byte signature-byte crypto-material-hpke-key crypto-material-hpke-key-rehashed crypto-material-tls-key-rehashed; do
    run altered "altered:$(echo $a | tr - _)/$m" -mode $m -doc $W/cases/altered-$a.json -inject-nonce $N
  done
done
# Stale with the real clock needs a stricter, documented option: witnesses are
# about 17 to 19 hours old now, so a 1-hour bound makes them stale.
for m in enclave-ehbp enclave-tls; do
  run stale "stale:freshness_max_age_1h_option/$m" -mode $m -doc $DOC -inject-nonce $N -freshness-max-age 1h
done
