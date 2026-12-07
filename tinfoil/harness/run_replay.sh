#!/bin/sh
# Tinfoil replay (added 2026-12-07; hardened 2026-12-07). Regenerates the case
# documents, reruns the verdict level (VerifyV3At pins the clock, so it is
# durable), and rebuilds results.json. Fully offline: the send level dials
# only 127.0.0.1.
#
# Documented substitutions vs the 4 Nov run (see PROVENANCE.md):
#  - baseline:now_VerifyV3 verified at 2026-11-04T14:14:42Z (witnesses expired
#    2026-11-10; VerifyV3 has no clock argument).
#  - Send-level enclave rows run with verify.WithFreshnessMaxAge(100000h) so
#    the expired witnesses do not pre-empt the intended check.
#
# CRL time-boundedness: the client path reads the real clock, and the pinned
# SDK (511d10c) exposes no clock or collateral override, so the AMD CRL
# window check in the send level is bounded by the CRL carried in the
# document. This script reads that CRL's nextUpdate and:
#  - before it: replays the send level and carries only the quickstart rows
#    (tinfoil.NewClient has no verifier hook; not replayable after
#    2026-11-10);
#  - after it: carries ALL send-level rows from the pristine record with a
#    clear notice, keeping verdict-level reproduction and the matrix durable.
# TINFOIL_PILOT_ASSUME_UTC (epoch seconds) overrides the clock for tests.
#
# Usage: run_replay.sh WORKDIR
set -eu
W=$1
B=$W/bin/tinfoilpilot
[ -x "$B" ] || { echo "bootstrap first (bootstrap/tinfoil.sh)" >&2; exit 2; }

# Preserve the pristine 4 November record before anything overwrites it.
[ -f "$W/results.json.orig" ] || cp "$W/results.json" "$W/results.json.orig"

DOC=$W/evidence/tinfoil-v3-capture.json

# The AMD CRL carried in the genuine document bounds the send-level replay.
CRL_NEXT_EPOCH=$(python3 - "$DOC" <<'EOF'
import json, base64, subprocess, sys, datetime
doc = json.load(open(sys.argv[1]))
crl = next(c for c in doc["collateral"] if c["id"] == "cpu-crl")
der = base64.b64decode(crl["data"]["crl_der_base64"])
out = subprocess.run(["openssl", "crl", "-inform", "DER", "-noout", "-nextupdate"],
                     input=der, capture_output=True, check=True)
ts = " ".join(out.stdout.decode().split("=", 1)[1].split())
dt = datetime.datetime.strptime(ts, "%b %d %H:%M:%S %Y GMT").replace(tzinfo=datetime.timezone.utc)
print(int(dt.timestamp()))
EOF
)
NOW_EPOCH=${TINFOIL_PILOT_ASSUME_UTC:-$(date -u +%s)}
CRL_NEXT_UTC=$(date -u -r "$CRL_NEXT_EPOCH" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || python3 -c "import datetime;print(datetime.datetime.fromtimestamp($CRL_NEXT_EPOCH,datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))")

python3 -I $W/harness/make_cases.py $DOC $(cat $W/evidence/nonce-capture.txt) $W/cases
mkdir -p $W/runs $W/home
date -u +%Y-%m-%dT%H:%M:%SZ > $W/runs/verdict-ran-at.txt
sh $W/harness/run_verdict_replay.sh $W > $W/runs/verdict.log 2>&1

if [ "$NOW_EPOCH" -lt "$CRL_NEXT_EPOCH" ]; then
  sh $W/harness/run_send_replay.sh $W > $W/runs/send.log 2>&1
  SEND_MODE=replayed
  echo "tinfoil send level: replayed (AMD CRL next_update $CRL_NEXT_UTC still in the future)"
else
  : > $W/runs/send.log
  SEND_MODE=carried
  echo "tinfoil send level: CARRIED from the 4 Nov record (AMD CRL next_update $CRL_NEXT_UTC has passed;"
  echo "  the pinned SDK has no clock or collateral override; verdict level and the matrix stay replay-derived)"
fi

python3 -I $W/harness/gen_results.py $W $W

# Carry send rows that were not replayed, from the 4 Nov record with only
# the documented path redactions applied (tools/redact-paths.py).
python3 - "$W" "$SEND_MODE" <<'EOF'
import json, sys
w, mode = sys.argv[1], sys.argv[2]
fresh = json.load(open(f"{w}/results.json"))
orig = json.load(open(f"{w}/results.json.orig"))
if mode == "replayed":
    candidates = [r for r in orig if r["level"] == "send" and r["variant"].endswith("/quickstart")]
    label = "quickstart"
else:
    candidates = [r for r in orig if r["level"] == "send"]
    label = "all send-level (CRL window closed)"
existing = {(r["variant"], r["level"]) for r in fresh}
carried = [r for r in candidates if (r["variant"], r["level"]) not in existing]
assert carried, "no carried rows found in the pristine record"
fresh.extend(carried)
json.dump(fresh, open(f"{w}/results.json", "w"), indent=2)
open(f"{w}/results.json", "a").write("\n")
with open(f"{w}/runs/replay-mode.txt", "w") as f:
    f.write(f"send_level={mode}\ncarried={label}\n")
print(f"carried {len(carried)} {label} send rows from the 4 Nov record")
EOF
echo "tinfoil replay results: $W/results.json ($(python3 -c "import json;print(len(json.load(open('$W/results.json'))))") rows, send level: $SEND_MODE)"
