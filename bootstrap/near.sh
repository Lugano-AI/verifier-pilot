#!/bin/sh
# Bootstrap the NEAR AI replay (NETWORK PHASE: one npm ci from the pinned
# harness lockfile, the same one the 4 Nov run wrote and hash-recorded).
# Usage: near.sh RUN_DIR
set -eu
RUN=$1
[ -d "$RUN/harness" ] || { echo "run dir missing: $RUN" >&2; exit 2; }

# The lockfile is part of the evidence pack; verify its recorded SHA-256 first.
HASH=$(shasum -a 256 "$RUN/harness/package-lock.json" | cut -d' ' -f1)
[ "$HASH" = "d409c4da329803e418fdee6b2aeccc74b2f1b35faa9936af8af0c44a23b111df" ] || {
  echo "near harness/package-lock.json SHA-256 mismatch: $HASH" >&2; exit 1; }
(cd "$RUN/harness" && npm ci --ignore-scripts --no-audit --no-fund)
echo "near bootstrapped: @nearai/inference-sdk $(node -p "require('$RUN/harness/node_modules/@nearai/inference-sdk/package.json').version")"
