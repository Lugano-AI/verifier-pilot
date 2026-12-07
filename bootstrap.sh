#!/bin/sh
# Bootstrap only (network phase), without replay. Same preparation as
# runner.sh. Usage: ./bootstrap.sh [all|tinfoil|maple|near|phala|venice ...]
set -u
PACK=$(cd "$(dirname "$0")" && pwd)
cd "$PACK"
if [ $# -eq 0 ]; then set -- all; fi
case "$1" in
  all) set -- tinfoil maple near phala venice ;;
esac
for P in "$@"; do
  rm -rf "replay/$P"
  mkdir -p "replay/$P"
  cp -R "$P" "replay/$P/run"
  sh "bootstrap/$P.sh" "$PACK/replay/$P/run" || { echo "$P: bootstrap FAILED" >&2; exit 1; }
done
