#!/bin/sh
# Offline network monitor (sampling backstop — NOT the primary guarantee).
#
# The primary offline guarantee is the audited harness interception: every
# provider's harness replaces or guards its runtime's network APIs (tinfoil
# reroutes every dial to the 127.0.0.1 mock; maple/venice replace fetch;
# near's netguard and phala's guard wrap fetch and record every attempt;
# nothing altered is ever sent). This monitor samples the command's whole
# process tree with lsof as an independent backstop.
#
# Behavior:
#   - samples ALL TCP states (so a real loopback mock's LISTEN/TIME_WAIT
#     sockets are observed, not just long-lived connections) plus UDP,
#     before, during and after the workload;
#   - non-loopback ESTABLISHED/SYN_SENT/TIME_WAIT/connected-UDP lines are
#     violations -> exit 3 with the evidence (positive-detection tested);
#   - if no socket was observable at all (fetch-level mocks leave no socket
#     trace and dial windows can be shorter than the sampling interval),
#     it says so and marks the trace INCONCLUSIVE instead of claiming the
#     workload was verified offline by sampling.
#
# Usage: offline-monitor.sh TRACE_FILE -- CMD [ARGS...]
set -u
TRACE=$1; shift
[ "${1:-}" = "--" ] && shift
: > "$TRACE"

descendants() {
  seen=" $1" ; out=$1 ; queue=$1
  while [ -n "$queue" ]; do
    nxt=""
    for p in $queue; do
      for c in $(pgrep -P "$p" 2>/dev/null); do
        case "$seen" in *" $c "*) continue ;; esac
        seen="$seen $c "; out="$out $c"; nxt="$nxt $c"
      done
    done
    queue=$nxt
  done
  echo $out
}

sample() {
  PIDS=$(descendants "$WPID")
  [ -n "$PIDS" ] || return 0
  PLIST=$(echo "$PIDS" | tr ' ' ',')
  { lsof -a -nP -iTCP -p "$PLIST" 2>/dev/null
    lsof -a -nP -iUDP -p "$PLIST" 2>/dev/null; } >> "$TRACE"
}

"$@" &
WPID=$!
sample                       # pre-sample
(
  while :; do
    sleep 0.3
    sample
  done
) &
MON=$!
wait "$WPID" 2>/dev/null; RC=$?
kill "$MON" 2>/dev/null; wait "$MON" 2>/dev/null
sample                       # post-sample

# Violations: any non-loopback socket that is not an unconnected (*:*)
# endpoint and not a LISTEN listener. LISTEN on *: is local binding; the
# danger states are actual traffic to non-loopback addresses.
VIOL=$(grep -vE '^COMMAND|127\.0\.0\.1|\[::1\]|\*:\*|^\s*$' "$TRACE" | grep -vE '\(LISTEN\)' || true)
if [ -n "$VIOL" ]; then
  echo "OFFLINE VIOLATION: non-loopback traffic detected:" >&2
  echo "$VIOL" | sort -u >&2
  exit 3
fi
SAMPLES=$(grep -cE '^[a-zA-Z]' "$TRACE" || true)
if [ "$SAMPLES" -eq 0 ]; then
  echo "socket trace INCONCLUSIVE: no TCP/UDP socket was observable for this workload (fetch-level mocks leave no socket trace, and dial windows can be shorter than the sampling interval). The primary offline guarantee is the audited harness interception; this empty trace is not evidence of offline operation."
  echo "# INCONCLUSIVE: 0 socket samples observed" >> "$TRACE"
  exit "$RC"
fi
echo "offline backstop OK: $SAMPLES socket samples observed, all loopback (sampling backstop only; the primary offline guarantee is the audited harness interception)"
exit "$RC"
