#!/bin/sh
# Bootstrap the Venice replay (NETWORK PHASE: npm tarball + deps).
# Usage: venice.sh RUN_DIR
set -eu
RUN=$1
[ -d "$RUN/harness" ] || { echo "run dir missing: $RUN" >&2; exit 2; }

cd "$RUN"
rm -rf cli-pkg cli-tarball venice-cli-2.1.0.tgz
mkdir -p cli-pkg cli-tarball
# Download the exact npm tarball the 4 Nov run used and check its SHA-256.
npm pack veniceai-cli@2.1.0 --pack-destination cli-tarball >/dev/null 2>&1
mv cli-tarball/veniceai-cli-2.1.0.tgz ./venice-cli-2.1.0.tgz
HASH=$(shasum -a 256 venice-cli-2.1.0.tgz | cut -d' ' -f1)
case "$HASH" in
  c69fed1e*6dfb9c) : ;;   # prefix/suffix recorded in SOURCE.md
  *) echo "veniceai-cli 2.1.0 tarball SHA-256 $HASH does not match the recorded c69fed1e…6dfb9c" >&2; exit 1 ;;
esac
tar -xzf venice-cli-2.1.0.tgz -C cli-pkg --strip-components=1
(cd cli-pkg && npm install --ignore-scripts --omit=dev --no-audit --no-fund)

# Docs "Complete Working Example" deps (versions the docs page names; the 4 Nov
# run recorded these exact versions in SOURCE.md).
if [ ! -f harness/snippets/package.json ]; then
  cp harness/snippets/docs-example-package.json harness/snippets/package.json
fi
(cd harness/snippets && npm install --ignore-scripts --no-audit --no-fund)
echo "venice bootstrapped: CLI $(node -p "require('$RUN/cli-pkg/package.json').version") tarball sha256 $HASH"
