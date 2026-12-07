#!/bin/sh
# Venice replay (added 2026-12-07). Fully offline: every runner installs a
# network guard or an explicit fetch mock; the CLI child process gets a
# placeholder API key and a mocked catalog/attestation/chat surface.
#
# Usage: run_replay.sh WORKDIR
set -eu
W=$1
cd $W
[ -d cli-pkg/dist ] || { echo "bootstrap first (bootstrap/venice.sh)" >&2; exit 2; }

mkdir -p runs work
# run-docs-complete.mjs copies the snippet into runs/; make the docs example
# dependencies resolvable from there.
[ -e runs/node_modules ] || ln -s ../harness/snippets/node_modules runs/node_modules
# Point the copied manifest at this run dir (it still names the 4 Nov
# scratchpad checkout, which no longer exists).
MANIFEST_BACKUP=$W/cases/manifest.json.orig
[ -f "$MANIFEST_BACKUP" ] || cp cases/manifest.json "$MANIFEST_BACKUP"
MANIFEST_ROOT=$(python3 -c "
import json
m = json.load(open('$MANIFEST_BACKUP'))
print(m[0]['responsePath'].split('/verifier-pilot-2026-11-04/venice/')[0] + '/verifier-pilot-2026-11-04/venice/')
")
python3 - "$W" "$MANIFEST_ROOT" <<'EOF'
import json, sys
w, root = sys.argv[1], sys.argv[2]
m = json.load(open(f'{w}/cases/manifest.json.orig'))
for c in m:
    assert c['responsePath'].startswith(root), c['responsePath']
    c['responsePath'] = w + '/' + c['responsePath'][len(root):]
json.dump(m, open(f'{w}/cases/manifest.json', 'w'), indent=2)
EOF

node harness/run-docs-js.mjs cases harness/snippets/fetchAndVerifyAttestation.mjs runs/verdict-docs-js.json
python3 -I harness/run_docs_py.py cases harness/snippets/fetch_and_verify_attestation.py runs/verdict-docs-py.json
node harness/run-docs-complete.mjs cases runs harness/snippets/docs_complete_example.mjs runs/send-docs-complete.json
# Absolute paths: the CLI child runs with cwd=workDir.
node harness/run-cli.mjs cases "$W/cli-pkg" "$W/evidence/models.json" "$W/work" runs/cli-results.json
node harness/build-results.mjs "$W" runs
echo "venice replay results: $W/results.json ($(python3 -c "import json;print(len(json.load(open('$W/results.json'))))") rows)"
