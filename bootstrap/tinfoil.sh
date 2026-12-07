#!/bin/sh
# Bootstrap the Tinfoil replay (NETWORK PHASE: clones and module downloads).
# Usage: tinfoil.sh RUN_DIR   (RUN_DIR = replay/tinfoil/run)
set -eu
RUN=$1
[ -d "$RUN/harness" ] || { echo "run dir missing: $RUN" >&2; exit 2; }

rm -rf "$RUN/tinfoil-go"
git clone -q https://github.com/tinfoilsh/tinfoil-go "$RUN/tinfoil-go"
git -C "$RUN/tinfoil-go" checkout -q 511d10c2a2d8450097f196eece86f524f1c06bf5
(cd "$RUN/tinfoil-go" && GOTOOLCHAIN=local CGO_ENABLED=0 go mod download && GOTOOLCHAIN=local CGO_ENABLED=0 go mod verify)

mkdir -p "$RUN/bin" "$RUN/runs" "$RUN/home"
# harness/go.mod: replace github.com/tinfoilsh/tinfoil-go => ../tinfoil-go
(cd "$RUN/harness" && GOTOOLCHAIN=local CGO_ENABLED=0 go build -o "$RUN/bin/tinfoilpilot" .)
echo "tinfoil bootstrapped: $(GOTOOLCHAIN=local go version) $(git -C "$RUN/tinfoil-go" rev-parse --short=7 HEAD)"
