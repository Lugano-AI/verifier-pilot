#!/bin/sh
# Verdict level (replay, 2026-12-07). Same cases as run_verdict.sh. One
# substitution: baseline:now_VerifyV3 cannot use the real clock because the
# document's freshness witnesses expired on 2026-11-10; VerifyV3(doc) is
# VerifyV3At(doc, now), so the replay verifies the same call at 2026-11-04
# 14:14:42Z, four minutes after capture, as the original run did.
# Usage: run_verdict_replay.sh WORKDIR
set -u
W=$1
B=$W/bin/tinfoilpilot
DOC=$W/evidence/tinfoil-v3-capture.json
N=$(cat $W/evidence/nonce-capture.txt)
NB=$(cat $W/evidence/nonce-curl.txt)
NR=$(cat $W/cases/replayed-different-nonce.nonce.txt)
CAP=1793801442                 # capture instant, 2026-11-04T14:10:42Z
FEXP=2026-11-10T19:38:12Z      # FreshnessExpiresAt reported at baseline
LONG=87600h                    # verify.WithFreshnessMaxAge(10 years): non-default option

run() { # case variant args...
  c=$1; v=$2; shift 2
  printf '### case=%s variant=%s\n$ tinfoilpilot verdict %s\n' "$c" "$v" "$*"
  "$B" verdict "$@"
}

run baseline baseline:capture_time            -doc $DOC -nonce $N -at $CAP
run baseline baseline:now_VerifyV3            -doc $DOC -nonce $N -at 2026-11-04T14:14:42Z
run baseline baseline:second_document         -doc $W/evidence/tinfoil-v3-curl.json -nonce $NB -at 2026-11-04T14:11:09Z
run stale stale:freshness_expired             -doc $DOC -nonce $N -at 2026-11-10T19:38:13Z
run stale stale:freshness_at_expiry_instant   -doc $DOC -nonce $N -at $FEXP
run stale stale:crl_next_update_passed        -doc $DOC -nonce $N -at 2026-12-09T01:00:01Z
run stale stale:crl_next_update_passed+freshness_max_age_10y -doc $DOC -nonce $N -at 2026-12-09T01:00:01Z -freshness-max-age $LONG
run control control:crl_next_update_minus_1s+freshness_max_age_10y -doc $DOC -nonce $N -at 2026-12-09T00:59:59Z -freshness-max-age $LONG
run stale stale:vcek_not_after_passed         -doc $DOC -nonce $N -at 2033-08-24T19:19:37Z
run stale stale:vcek_not_after_passed+freshness_max_age_10y -doc $DOC -nonce $N -at 2033-08-24T19:19:37Z -freshness-max-age $LONG
run replayed replayed:different_nonce         -doc $DOC -nonce $NR -at $CAP
run replayed replayed:nonce_field_rewritten   -doc $W/cases/replayed-nonce-field-rewritten.json -nonce $NR -at $CAP
for a in measurement-byte quote-byte signature-byte crypto-material-hpke-key crypto-material-hpke-key-rehashed crypto-material-tls-key-rehashed; do
  run altered "altered:$(echo $a | tr - _)" -doc $W/cases/altered-$a.json -nonce $N -at $CAP
done
