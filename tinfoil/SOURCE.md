# Tinfoil: source and build

## Code under test

- Repository: https://github.com/tinfoilsh/tinfoil-go (Go module `github.com/tinfoilsh/tinfoil-go`).
- Pinned commit: `511d10c2a2d8450097f196eece86f524f1c06bf5` (2026-11-03, "feat(conformance): add approval and timestamp block stages (#301)").
- Tag: `v0.17.0-rc.7` points at `d6ce494a2a199b29de3cb1f8afa8e88344593350`, one commit earlier. `git describe` gives `v0.17.0-rc.7-1-g511d10c`. The one extra commit changes only conformance files (`verify/conformance/*`, `verify/internal/endorsement/overrides_conformance.go`). It does not touch the code paths tested here.
- The SDK reports itself as `tinfoil-go 0.17.0-rc.7.0.20261104045103-511d10c2a2d8` in its fetch headers (conformance tool build). The harness build reports `tinfoil-go devel` because it uses a `replace` directive.
- Key dependencies, from `go.mod` at the pin: `github.com/tinfoilsh/go-sev-guest v0.0.0-20260818055935-bec7bdb637fd`, `github.com/google/go-tdx-guest v0.3.1`, `github.com/sigstore/sigstore-go v1.2.2`, `github.com/tinfoilsh/encrypted-http-body-protocol v0.4.1`, `github.com/openai/openai-go/v3 v3.80.0`. The full list is in `harness/go.mod` and `harness/go.sum`.

## Toolchain

- Go `go1.27.3 darwin/arm64` (the version `go.mod` requires). No Go was installed on the machine.
- Downloaded `https://go.dev/dl/go1.27.3.darwin-arm64.tar.gz` (redirects to dl.google.com).
- SHA-256 `dd3908cf20959d798c1e06ebe5b72213f0505ce01373b40ce3110975a6cd99c2`. It matches the value in `https://go.dev/dl/?mode=json`. Checked before extraction.
- Extracted into the scratchpad. Environment for every command:

```sh
SP=<redacted-scratchpad>/verifier-pilot/tinfoil
export GOROOT=$SP/toolchain/go GOPATH=$SP/gopath GOMODCACHE=$SP/gopath/pkg/mod GOCACHE=$SP/gocache
export GOTOOLCHAIN=local GOFLAGS=-mod=mod CGO_ENABLED=0 PATH=$SP/toolchain/go/bin:$PATH
```

- Python 3 (system, run with `-I`) only builds the case files. No Docker, no Homebrew, no `go generate` (the SEV package has `//go:generate curl ...` lines; they were not run).

## Build

```sh
cd $SP
curl -sS -o godl/go-dl-stable.json 'https://go.dev/dl/?mode=json'
curl -sSL -o godl/go1.27.3.darwin-arm64.tar.gz https://go.dev/dl/go1.27.3.darwin-arm64.tar.gz
shasum -a 256 godl/go1.27.3.darwin-arm64.tar.gz      # compare with the index
tar -xzf godl/go1.27.3.darwin-arm64.tar.gz -C toolchain

git clone https://github.com/tinfoilsh/tinfoil-go tinfoil-go
git -C tinfoil-go checkout 511d10c2a2d8450097f196eece86f524f1c06bf5
(cd tinfoil-go && go mod download && go mod verify)  # "all modules verified"
(cd tinfoil-go && go build -mod=readonly -tags tinfoil_conformance -o ../bin/tinfoil-conformance ./cmd/tinfoil-conformance)

# harness/ sits next to tinfoil-go/ (go.mod: replace github.com/tinfoilsh/tinfoil-go => ../tinfoil-go)
(cd harness && go mod tidy && go vet . && go build -o ../bin/tinfoilpilot .)
```

I used the module cache with checksum checks instead of `go mod vendor`. The effect on what runs is the same.

## Evidence capture

```sh
GODEBUG=http2debug=1 bin/tinfoil-conformance capture -host inference.tinfoil.sh \
  -repo tinfoilsh/confidential-model-router -id lugano-pilot-2026-11-04 \
  -nonce 0a00cc48706fd77d5bc77b9a70587bcaa0c5aca6a1f8c8e1d9910c119bbe6b05 \
  -out evidence/tinfoil-v3-capture-fixture.json
# exit 0: the tool verified the document at capture time before freezing it
curl -sS -D evidence/curl-headers.txt -o evidence/tinfoil-v3-curl.json \
  'https://inference.tinfoil.sh/.well-known/tinfoil-attestation?nonce=f14436ec2e2224afeaacdf856004810f26e5047c94172e492963582fdc22f540'
```

The repo pin `tinfoilsh/confidential-model-router` is the SDK's own default for `inference.tinfoil.sh` (`internal/router/router.go:20`).

## Runs

```sh
python3 -I harness/make_cases.py evidence/tinfoil-v3-capture.json 0a00cc48...6b05 cases
sh harness/run_verdict.sh $SP > runs/verdict.log
sh harness/run_send.sh $SP > runs/send.log
python3 -I harness/gen_results.py $SP output/verifier-pilot-2026-11-04/tinfoil
```

`run_send.sh` runs each case with `env -i`, so no `OPENAI_*` or `TINFOIL_*` value from the shell reaches the SDK. It sets `HOME` to a scratch folder because the router client can write `~/.tinfoil/user_cache_secret`, and sets a dummy `TINFOIL_USER_CACHE_SECRET`. No API key is passed.

## Harness

- `harness/main.go`: `verdict` calls `verify.NewVerifier` and `VerifyV3At` (or `VerifyV3` for the real clock). `send` drives `tinfoil.NewEnclaveHTTPClient` (TLS and EHBP modes) or `tinfoil.NewClient` (the README quick start) against a local TLS mock.
- Send-level hooks, all in the harness process, none in the SDK:
  - `http.DefaultTransport` is replaced. Its `DialContext` connects every address to the mock on 127.0.0.1, and its root pool trusts the mock's throwaway certificate. The SDK reads this transport for the attestation fetch (`internal/fetch/fetch.go:42-56`), the router list (`internal/router/router.go:45`), EHBP traffic (`internal/transport/ehbp.go:39`) and the TLS pin's base settings (`internal/transport/tls.go:75-97`). The pin itself still runs.
  - `crypto/rand.Reader` is wrapped. A read made from `document.RandomNonce` gets the recorded nonce, so a recorded document can match the client's challenge. Every other read goes to the real reader. The replay rows turn this off, so the SDK draws its own nonce.
- `harness/make_cases.py` derives every case by byte-level substring replacement in the genuine JSON.
- `harness/gen_results.py` turns the logs into `results.json`.
