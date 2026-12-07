#!/bin/sh
# Credential/secret scan over the sanitized pack. Exits non-zero if a likely
# secret is found. Excludes vendor/ and replay/ (bootstrap/run outputs).
# Usage: secret-scan.sh [PACK_DIR]
set -u
PACK=${1:-$(cd "$(dirname "$0")/.." && pwd)}
cd "$PACK"

PATTERNS='BEGIN (RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{20,}|-----BEGIN [A-Z ]*CERTIFICATE-----.*PRIVATE|Bearer [A-Za-z0-9._~+/-]{24,}={0,2}|api[_-]?key["'"'"' ]*[:=]["'"'"' ]*[A-Za-z0-9._-]{16,}|password["'"'"' ]*[:=]["'"'"' ]*[^ "'

HITS=$(grep -rInE "$PATTERNS" . \
  --exclude-dir=vendor --exclude-dir=replay --exclude-dir=node_modules \
  --exclude=SHA256SUMS.txt 2>/dev/null | head -40)

# Known-safe placeholders used by the harnesses (documented, not secrets).
FILTERED=$(echo "$HITS" | grep -vE 'HARNESS-PLACEHOLDER-NOT-A-KEY|lugano-pilot-not-a-secret|TINFOIL_USER_CACHE_SECRET' || true)

if [ -n "$FILTERED" ]; then
  echo "POSSIBLE SECRETS FOUND:" >&2
  echo "$FILTERED" >&2
  exit 1
fi
echo "secret scan: clean (checked $(find . -path ./vendor -prune -o -path ./replay -prune -o -type f -print | wc -l | tr -d ' ') files)"
