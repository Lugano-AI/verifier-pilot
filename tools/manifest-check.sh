#!/bin/sh
# Independent completeness check for SHA256SUMS.txt.
# Verifies, against the documented manifest rule:
#   1. every listed file exists and its SHA-256 matches
#   2. every file on disk is either listed or an allowed exclusion
#      (vendor/, replay/, SHA256SUMS.txt, verification/manifest.txt,
#      verification/manifest-check.txt)
# Exits non-zero on any discrepancy.
# Usage: manifest-check.sh [PACK_DIR]
set -u
PACK=${1:-$(cd "$(dirname "$0")/.." && pwd)}
cd "$PACK" || exit 2
FAIL=0

# 1. listed files exist and hash.
MISS=0; BAD=0; OK=0
while read -r hash file; do
  [ -f "$file" ] || { echo "MISSING listed file: $file"; MISS=$((MISS+1)); continue; }
  actual=$(shasum -a 256 "$file" | cut -d' ' -f1)
  if [ "$actual" = "$hash" ]; then OK=$((OK+1)); else echo "HASH MISMATCH: $file"; BAD=$((BAD+1)); fi
done < SHA256SUMS.txt
echo "listed: $OK verified, $MISS missing, $BAD bad"
[ "$MISS" -eq 0 ] && [ "$BAD" -eq 0 ] || FAIL=1

# 2. no unlisted files outside the documented exclusions.
UNLISTED=$(find . \( -path ./vendor -o -path ./replay -o -name SHA256SUMS.txt \
        -o -path ./verification/manifest.txt \
        -o -path ./verification/manifest-check.txt \) -prune -o -type f -print \
  | sed 's|^\./||' | LC_ALL=C sort > /tmp/.manifest-disk.$$
LC_ALL=C sed -E 's/^[0-9a-f]{64} +//' SHA256SUMS.txt | LC_ALL=C sort > /tmp/.manifest-listed.$$
comm -13 /tmp/.manifest-listed.$$ /tmp/.manifest-disk.$$)
rm -f /tmp/.manifest-disk.$$ /tmp/.manifest-listed.$$
if [ -n "$UNLISTED" ]; then
  echo "UNLISTED FILES:"; echo "$UNLISTED"; FAIL=1
else
  echo "disk sweep: no unlisted files outside the documented exclusions"
fi
[ "$FAIL" -eq 0 ] && echo "manifest check: COMPLETE" || echo "manifest check: FAIL"
exit "$FAIL"
