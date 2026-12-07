#!/bin/sh
# Write SHA256SUMS.txt for the sanitized pack. Covers every file except:
#   - vendor/ and replay/ (bootstrap/run outputs, not part of the record)
#   - SHA256SUMS.txt itself (a manifest cannot list its own final hash)
#   - verification/manifest.txt and verification/manifest-check.txt (logs
#     about the manifest, written after it, so they cannot be part of it)
# tools/manifest-check.sh verifies completeness against exactly this rule.
# Usage: manifest.sh [PACK_DIR]
set -eu
PACK=${1:-$(cd "$(dirname "$0")/.." && pwd)}
cd "$PACK"
find . \( -path ./vendor -o -path ./replay -o -name SHA256SUMS.txt \
        -o -path ./verification/manifest.txt \
        -o -path ./verification/manifest-check.txt \) -prune -o -type f -print \
  | sed 's|^\./||' | LC_ALL=C sort \
  | while IFS= read -r f; do shasum -a 256 "$f"; done > SHA256SUMS.txt
echo "manifest: $(wc -l < SHA256SUMS.txt | tr -d ' ') files"
