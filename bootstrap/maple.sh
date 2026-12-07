#!/bin/sh
# Bootstrap the Maple replay (NETWORK PHASE).
# Usage: maple.sh RUN_DIR
set -eu
RUN=$1
[ -d "$RUN/harness" ] || { echo "run dir missing: $RUN" >&2; exit 2; }

rm -rf "$RUN/Maple" "$RUN/opensecret-sdk"
git clone -q https://github.com/MaplePrivacyLabs/Maple "$RUN/Maple"
git -C "$RUN/Maple" checkout -q 22163fde9a0d49efc045ffe3a6b97ac5040a7c6e
if [ -f "$RUN/Maple/sdk/bun.lock" ]; then
  (cd "$RUN/Maple/sdk" && bun install --frozen-lockfile) || (cd "$RUN/Maple/sdk" && npm install --ignore-scripts --no-audit --no-fund)
else
  (cd "$RUN/Maple/sdk" && npm ci --ignore-scripts --no-audit --no-fund)
fi

git clone -q https://github.com/OpenSecretCloud/OpenSecret-SDK "$RUN/opensecret-sdk"
git -C "$RUN/opensecret-sdk" checkout -q 904fcc7917564e1c95e52150fa2da3085e69d746
if [ -f "$RUN/opensecret-sdk/package-lock.json" ]; then
  (cd "$RUN/opensecret-sdk" && npm ci --ignore-scripts --no-audit --no-fund)
else
  (cd "$RUN/opensecret-sdk" && npm install --ignore-scripts --no-audit --no-fund)
fi
echo "maple bootstrapped: Maple $(git -C "$RUN/Maple" rev-parse --short=7 HEAD), opensecret $(git -C "$RUN/opensecret-sdk" rev-parse --short=7 HEAD)"
