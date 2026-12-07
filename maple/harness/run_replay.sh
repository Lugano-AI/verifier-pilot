#!/bin/sh
# Maple replay (added 2026-12-07). Regenerates verdict.log, send.log,
# send_v2.log and opensecret-compare.log in WORKDIR, then gen_results.py
# builds results.json. Offline: fetch mocks replace every network call; the
# signed PCR history is served from evidence/pcrProdHistory.json (the
# 2026-11-04 recording) and the clock is pinned, because the genuine
# document's certificate window closed on 2026-11-04.
#
# Rows originally run at the real clock inside that window now run with the
# clock fixed at the fetch instant 2026-11-04T14:20:57Z (rows whose outcome
# is a time refusal keep the real clock). See PROVENANCE.md.
#
# Usage: run_replay.sh WORKDIR
set -u
W=$1
SDK=$W/Maple/sdk
OS=$W/opensecret-sdk
DOC=$W/evidence/maple-attestation.json
N=$(cat $W/evidence/nonce.txt)
NR=$(cat $W/cases/replayed-different-nonce.nonce.txt)
FIX=$W/cases/stale-2024-fixture.json
NF=$(cat $W/cases/stale-2024-fixture.nonce.txt)
PCRH=$W/evidence/pcrProdHistory.json
FIXCLOCK=2026-11-04T14:20:57Z
mkdir -p $W/home
: > $W/verdict.log; : > $W/send.log; : > $W/send_v2.log; : > $W/opensecret-compare.log

vrun() { c=$1; v=$2; shift 2
  { printf '### case=%s variant=%s\n$ bun verdict.ts %s\n' "$c" "$v" "$*"
    env -i PATH=/usr/bin:/bin:/usr/local/bin HOME=$W/home MAPLE_SDK=$SDK MAPLE_PCRHISTORY=$PCRH \
      bun --preload $SDK/src/lib/test/preload.ts --preload $SDK/src/lib/test/der-loader.ts \
      $W/harness/verdict.ts "$@" 2>&1 | tail -1; } >> $W/verdict.log
}

# --- verdict.log: rows that must ACCEPT ran at the real clock on 2026-11-04
# now run at the fixed fetch instant; time-refusal rows keep the real clock.
vrun baseline "baseline:authenticate+pcr_default_remote_history" authenticate $DOC $N $FIXCLOCK default
vrun baseline "baseline:authenticate+pcr_remoteAttestation_false" authenticate $DOC $N $FIXCLOCK no-remote
vrun baseline "baseline:authenticateBytes"           authenticateBytes $DOC $N $FIXCLOCK
vrun baseline "baseline:authenticate@fetch_time"     authenticate $DOC $N 2026-11-04T14:20:57Z
vrun baseline "baseline:assertChainValidAt@real"     assertChainValidAt $DOC $N $FIXCLOCK
vrun stale "stale:shipped_2024_fixture@real"         authenticate $FIX $NF real
vrun control "control:shipped_2024_fixture@its_timestamp" authenticate $FIX $NF 2024-10-28T18:54:16.206Z
vrun stale "stale:leaf_not_after_plus_1s"            authenticate $DOC $N 2026-11-04T15:06:22Z
vrun control "control:leaf_not_after_exact"          authenticate $DOC $N 2026-11-04T15:06:21Z
vrun stale "stale:assertChainValidAt@leaf_not_after_plus_1s" assertChainValidAt $DOC $N 2026-11-04T15:06:22Z
vrun replayed "replayed:different_nonce"             authenticate $DOC $NR $FIXCLOCK
vrun replayed "replayed:different_nonce_authenticateBytes" authenticateBytes $DOC $NR $FIXCLOCK
for a in pcr0-byte cabundle-cert-byte cose-signature-byte payload-public-key-byte payload-module-id-byte; do
  vrun altered "altered:$(echo $a | tr - _)" authenticate $W/cases/altered-$a.json $N $FIXCLOCK
done
vrun altered altered:measurement_genuine_dev_enclave_doc authenticate $W/cases/altered-measurement-genuine-dev-enclave.json $(cat $W/evidence/dev-nonce.txt) $FIXCLOCK default
# This row is a real-clock row by definition; today the leaf has expired, so
# the real clock reproduces the original post-expiry refusal.
vrun stale "stale:fresh_doc_real_clock_after_leaf_expiry" authenticate $DOC $N real

srun() { c=$1; v=$2; shift 2
  { printf '### case=%s variant=%s\n$ bun send_v1.ts %s\n' "$c" "$v" "$*"
    env -i PATH=/usr/bin:/bin:/usr/local/bin HOME=$W/home MAPLE_SDK=$SDK MAPLE_CLOCK=$FIXCLOCK \
      bun --preload $SDK/src/lib/test/preload.ts --preload $SDK/src/lib/test/der-loader.ts \
      $W/harness/send_v1.ts "$@" 2>&1 | tail -1; } >> $W/send.log
}
# Rows that are time refusals by definition keep the real clock.
srun_real() { c=$1; v=$2; shift 2
  { printf '### case=%s variant=%s\n$ bun send_v1.ts %s   [real clock]\n' "$c" "$v" "$*"
    env -i PATH=/usr/bin:/bin:/usr/local/bin HOME=$W/home MAPLE_SDK=$SDK \
      bun --preload $SDK/src/lib/test/preload.ts --preload $SDK/src/lib/test/der-loader.ts \
      $W/harness/send_v1.ts "$@" 2>&1 | tail -1; } >> $W/send.log
}

# --- send.log (legacy V1 handshake against the counting fetch mock).
srun baseline baseline                                  $DOC $N $PCRH
srun baseline "baseline+remoteAttestation:false option" $DOC $N $PCRH no-remote
srun stale stale:shipped_2024_fixture                   $FIX $NF $PCRH
srun_real stale stale:fresh_doc_real_clock_after_leaf_expiry $DOC $N $PCRH
srun replayed replayed:different_nonce                  $DOC none $PCRH
for a in pcr0-byte cabundle-cert-byte cose-signature-byte payload-public-key-byte payload-module-id-byte; do
  srun altered "altered:$(echo $a | tr - _)" $W/cases/altered-$a.json $N $PCRH
done
srun altered altered:measurement_genuine_dev_enclave_doc $W/cases/altered-measurement-genuine-dev-enclave.json $(cat $W/evidence/dev-nonce.txt) $PCRH

# --- send_v2.log (Transport V2; the mock answers the V1 document).
{ printf '### case=replayed variant=v2:replayed:v1_document_served_as_v2_session_evidence\n$ bun send_v2.ts %s\n' $DOC
  env -i PATH=/usr/bin:/bin:/usr/local/bin HOME=$W/home MAPLE_SDK=$SDK \
    bun --preload $SDK/src/lib/test/preload.ts --preload $SDK/src/lib/test/der-loader.ts \
    $W/harness/send_v2.ts $DOC 2>&1 | tail -1; } >> $W/send_v2.log

orun() { c=$1; v=$2; shift 2
  { printf '### case=%s variant=%s\n$ bun verdict.ts %s   [MAPLE_SDK=opensecret-sdk]\n' "$c" "$v" "$*"
    env -i PATH=/usr/bin:/bin:/usr/local/bin HOME=$W/home MAPLE_SDK=$OS MAPLE_PCRHISTORY=$PCRH \
      bun --preload $OS/src/lib/test/preload.ts --preload $OS/src/lib/test/der-loader.ts \
      $W/harness/verdict.ts "$@" 2>&1 | tail -1; } >> $W/opensecret-compare.log
}

# --- opensecret-compare.log (OpenSecret-SDK comparison).
orun baseline "opensecret:baseline" authenticate $DOC $N $FIXCLOCK
orun stale "opensecret:stale:shipped_2024_fixture@real" authenticate $FIX $NF real
orun stale "opensecret:stale:leaf_not_after_plus_1s" authenticate $DOC $N 2026-11-04T15:06:22Z
orun replayed "opensecret:replayed:different_nonce" authenticate $DOC $NR $FIXCLOCK
for a in pcr0-byte cabundle-cert-byte cose-signature-byte payload-public-key-byte payload-module-id-byte; do
  orun altered "opensecret:altered:$(echo $a | tr - _)" authenticate $W/cases/altered-$a.json $N $FIXCLOCK
done
# Post-expiry real-clock row (kept from the original run_late.sh).
orun stale "opensecret:stale:fresh_doc_real_clock_after_leaf_expiry" authenticate $DOC $N real

python3 -I $W/harness/gen_results.py $W $W
