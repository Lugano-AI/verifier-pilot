#!/bin/sh
# Real-clock stale run: the same fresh document and nonce, after its leaf
# certificate's notAfter (2026-11-04T15:06:21Z) has passed. Usage: run_late.sh WORKDIR
set -u
W=$1
SDK=$W/Maple/sdk
OS=$W/opensecret-sdk
DOC=$W/evidence/maple-attestation.json
N=$(cat $W/evidence/nonce.txt)
while [ $(date +%s) -lt 1793804790 ]; do sleep 5; done
{ printf '### case=stale variant=stale:fresh_doc_real_clock_after_leaf_expiry\n$ bun verdict.ts authenticate %s %s real\n' $DOC $N
  env -i PATH=/usr/bin:/bin:/usr/local/bin HOME=$W/home MAPLE_SDK=$SDK bun --preload $SDK/src/lib/test/preload.ts --preload $SDK/src/lib/test/der-loader.ts $W/harness/verdict.ts authenticate $DOC $N real 2>&1 | tail -1; } >> $W/verdict.log
{ printf '### case=stale variant=stale:fresh_doc_real_clock_after_leaf_expiry\n$ bun send_v1.ts %s %s %s\n' $DOC $N $W/evidence/pcrProdHistory.json
  env -i PATH=/usr/bin:/bin:/usr/local/bin HOME=$W/home MAPLE_SDK=$SDK bun --preload $SDK/src/lib/test/preload.ts --preload $SDK/src/lib/test/der-loader.ts $W/harness/send_v1.ts $DOC $N $W/evidence/pcrProdHistory.json 2>&1 | tail -1; } >> $W/send.log
{ printf '### case=stale variant=opensecret:stale:fresh_doc_real_clock_after_leaf_expiry\n$ bun verdict.ts authenticate %s %s real   [MAPLE_SDK=opensecret-sdk]\n' $DOC $N
  env -i PATH=/usr/bin:/bin:/usr/local/bin HOME=$W/home MAPLE_SDK=$OS bun --preload $OS/src/lib/test/preload.ts --preload $OS/src/lib/test/der-loader.ts $W/harness/verdict.ts authenticate $DOC $N real 2>&1 | tail -1; } >> $W/opensecret-compare.log
date -u
