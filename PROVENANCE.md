# Provenance and audit notes

Lugano Labs verifier pilot — public replay pack. Built 2026-12-07 from the
internal 4 November 2026 evidence pack (`output/verifier-pilot-2026-11-04/`,
the record behind https://lugano.ai/research/verifier-pilot/).

## What this pack is

A sanitized, self-contained copy of the five published providers' study
records (Tinfoil, Maple, NEAR AI, Phala, Venice) plus the machinery to replay
every case offline from a clean environment and regenerate the published
outcome matrix from the replay output.

- `INVENTORY.md`, `PILOT-BRIEF.md` — the 4 November 2026 test plan and case
  definitions, as written before the runs.
- `<provider>/` — per-provider records: `SOURCE.md` (pinned vendor revisions,
  package versions, lockfile hashes, toolchains), `evidence/` (genuine public
  captures with SHA-256 fetch logs), `cases/` (derived inputs, one change
  each, with byte-level notes), `results.json` + `RESULTS.md` + `RUN-LOG.txt`
  (the 4 November outcomes, expected and observed, with the deciding source
  line per row), `harness/` (the Lugano-authored replay code).
- `runner.sh`, `bootstrap/`, `tools/` — the replay machinery (below).
- `replay/` — generated output; not part of the audited record.

## Pinned vendor revisions (from each SOURCE.md)

| Provider | Code under test | Pin |
| --- | --- | --- |
| Tinfoil | `tinfoilsh/tinfoil-go` verify package + enclave client | commit `511d10c2a2d8450097f196eece86f524f1c06bf5` (one commit after `v0.17.0-rc.7`) |
| Maple | `MaplePrivacyLabs/Maple` SDK (`sdk/`); OpenSecret-SDK comparison | commit `22163fde9a0d49efc045ffe3a6b97ac5040a7c6e`; comparison `904fcc7917564e1c95e52150fa2da3085e69d746` |
| NEAR AI | `@nearai/inference-sdk` JS 0.2.1 | commit `8c66d8e2fdea4e99b277201a9ea5e05ea8295ff1` (tags `v0.2.1` / `go/v0.2.1`) |
| Phala | `@phala/aci-verifier` 0.11.0 from `Dstack-TEE/private-ai-gateway` | commit `b8808773fc22b6306eae40524549a960b03d3993`; quote lib `@phala/dcap-qvl` 0.7.0 (npm) / `05c200b752ecb824b73e5b1ae63cc047f1702ab2` (repo v0.7.1) |
| Venice | `veniceai-cli` 2.1.0 (npm tarball, sha256 `c69fed1e…6dfb9c`, gitHead `96864a36…`) + docs snippets from `veniceai/api-docs` commit `3f5d0fc83347ae651d19ab11ebfad685a5dd175c` | — |

Disclosure dates: each provider's note went out on 4 November 2026, before
publication (the original disclosure log is internal and not part of this
pack; the article states the same).

## Excluded material (internal, not in this pack)

- `HELD-part-b.md` and the whole `nillion/` run (held results; release per the
  disclosure policy, not before a vendor fix/agreement or the hold expiry).
- `vendor-notes/` (the disclosure letters and follow-ups).
- `REDTEAM.md` (the pre-publication red-team review covers all six runs
  including the held Nillion results; it stays internal).
- `report-draft/`, `site-staging/`, `publish-2026-11-18/` (drafting and
  publication staging).

Retained: the test plan (`INVENTORY.md`, `PILOT-BRIEF.md`) discusses Nillion
and Privatemode as pre-run candidates. Those sections are code reading of
public repositories written before any run, needed to audit why the pilot
covered the five providers it did. The held Nillion *run results* are not in
this pack.

## Path redaction (publication sanitization)

The dated record files named internal absolute paths: a Claude scratchpad
prefix (which embeds a session UUID), the operator home directory, the
internal repo checkout, and a cargo registry cache path — 287 references
across 16 files. `tools/redact-paths.py` applies one reproducible substitution
set everywhere in the record:

- `<redacted-scratchpad>` for the scratchpad prefix, `<redacted-home>` for
  the home directory, `<redacted-internal-dir>` for the internal checkout,
  `<redacted-cargo-cache>` for the cargo cache path.

Exactly these fields/files changed: `command` fields in the NEAR and Phala
`results.json` rows, `responsePath` in `venice/cases/manifest.json`, the
provider `RUN-LOG.txt` files, the `SOURCE.md` build notes, `INVENTORY.md`,
`PILOT-BRIEF.md` and `tinfoil/evidence/capture-stderr.txt`. Nothing else.
`tools/equivalence-check.py` proves the change is exactly the substitution:
each redacted file reconstitutes the original byte-for-byte under the inverse
mapping, outcomes / case IDs / variant names / input SHA-256 hashes /
expected and observed words are identical, and replay and comparison keys
never depended on paths. Two NEAR harness files changed alongside (the
display-only path prefix strip became dynamic instead of a hard-coded
internal path). `tools/redact-paths.py --check` fails the build if any leak
pattern (scratchpad prefix, home directory, session UUID, cargo cache)
remains; carried rows are therefore described as carried from the record
with only these documented path redactions, not as byte-verbatim copies.

## Socket monitor role (publication wording)

The per-provider socket monitor is a sampling backstop, not the offline
guarantee. The guarantee is the audited harness interception (dial rerouting,
fetch replacement, per-fetch guards with logs — see each `harness/`). The
monitor samples the process tree with lsof before, during and after each
replay; when it observes sockets it reports "all loopback", and when a
workload leaves no observable socket trace (fetch-level mocks, or dial
windows shorter than the sampling interval) it marks the trace inconclusive
instead of claiming sampled proof. Tinfoil's real loopback mock does leave
observable sockets (LISTEN/TIME_WAIT/ESTABLISHED on 127.0.0.1).

## Matrix cell provenance

Every published matrix cell except one derives from replayed verdict-level
rows. The exception: Maple "GPU tied to CPU" = "No GPU" derives from a
carried code-reading record assertion (the Maple relay row, observed
`not_applicable`, code_ref `sdk/src/lib/attestation.ts:14-24` — the Nitro
document schema has no GPU field), regenerated from the record rather than
replayed at runtime and independently code-verifiable at the pinned commit.

## Replay machinery

- `bootstrap.sh` / `bootstrap/<provider>.sh` — NETWORK PHASE. Clones the
  vendor source at the pinned commits and installs dependencies (go modules,
  npm with `--ignore-scripts`, bun, cargo). Nothing here is sent anywhere;
  downloads only. NEAR's harness lockfile SHA-256 is verified before install;
  Venice's CLI tarball SHA-256 prefix/suffix is verified after download.
- `runner.sh` — one command. For each provider: fresh copy of the record,
  bootstrap, then the replay runs under `tools/offline-monitor.sh`, which
  samples every socket of the whole process tree and fails the run on any
  non-loopback connection. After all five: `tools/compare.mjs` diffs the
  replay `results.json` files against the 4 November records row by row,
  `tools/matrix.mjs` derives the published matrix from the replay output and
  compares it with the article's table, and `tools/accounting.mjs` classifies
  every row as replayed, carried or live-only (asserting nothing is silently
  omitted). The generated evidence lands in `replay/` (or `verification/` in
  the release snapshot).

## Documented replay substitutions (read this before auditing the diff)

The replays rerun the original harness code. Where the original run depended
on the wall clock and 4 November validity windows that have since closed, the
replay pins time — the same physics the original run itself recorded when it
substituted a stricter freshness option. No substitution changes what the
verifier checks; each is listed here and marked in the affected runner
scripts.

1. **Tinfoil.** The captured document's freshness witnesses expired
   2026-11-10. Verdict rows use `VerifyV3At` with the original fixed instants
   (unchanged), so verdict-level reproduction — which is what the published
   matrix derives from — is durable. `baseline:now_VerifyV3` — `VerifyV3`
   has no clock argument — is verified at 2026-11-04T14:14:42Z, four minutes
   after capture, the instant the original row describes. Send-level enclave
   modes pass `verify.WithFreshnessMaxAge(100000h)` so the expired witnesses
   do not pre-empt the intended check.
   **Send-level time bound (investigated, not safely removable):** the client
   path (`NewEnclaveHTTPClient`) reads the real clock, and the pinned SDK
   exposes no clock or collateral override — the only `NewVerifier` options
   are `WithPinnedRegisters` and `WithFreshnessMaxAge`, and the conformance
   build's `DangerousTestOnlySetRoots` would change trust anchors, which is
   not semantics-preserving. The AMD CRL carried in the document
   (`next_update` 2026-12-09T01:00:00Z) therefore bounds the send-level
   replay. `tinfoil/harness/run_replay.sh` parses that CRL and, before the
   bound, replays the send level (carrying only the quickstart rows, which
   `tinfoil.NewClient` can never replay); after the bound, it carries all
   send-level rows from the pristine record with a printed notice and a
   `runs/replay-mode.txt` marker, and the runner keeps verdict-level
   reproduction and the matrix replay-derived. The runner never silently
   weakens the freshness or CRL checks and never starts failing without an
   explanation after 9 December 2026.
2. **Maple.** The genuine document's leaf certificate was valid for about
   three hours on 4 November. Rows the original ran at the real clock inside
   that window now run with the clock fixed at the fetch instant
   2026-11-04T14:20:57Z; time-refusal rows keep the real clock. The "default
   PCR policy" row is served the signed image history from
   `evidence/pcrProdHistory.json` (the 2026-11-04 recording) instead of a
   live GitHub fetch.
3. **NEAR AI.** The Intel TCB info and NVIDIA tokens in the recordings carry
   4 November validity windows. The replay freezes the process clock at
   2026-11-04T14:25:00Z (`NETGUARD_FROZEN_UTC` in `harness/netguard.mjs`),
   inside every recorded window; `ran_at_utc` fields still report real time.
   The four original `[live run]` rows (genuine NRAS POSTs and one live Intel
   collateral fetch, all byte-identical genuine payloads, allowed by the
   study rules) are not reproducible offline and are absent from the replay;
   their offline twins are present and match.
4. **Phala.** Same clock physics: the genuine key set's `not_after` passed on
   2026-12-01 and the recorded Intel collateral is dated 4 November, so the
   replay freezes the clock at 2026-11-04T14:30:00Z (`PHALA_FROZEN_UTC` in
   `harness/lib.mjs`) and pins the send-level connect instant inside the key
   window (`REPLAY_CONNECT_CLOCK_MS` in `harness/send.mjs`); expiry rows set
   their own clocks explicitly, as in the original. The phase-1
   `baseline:verifyQuote(default PCCS, live)` row verifies against the
   recorded default-PCCS collateral served on 127.0.0.1 instead of one live
   fetch. The `dstack-verifier` row stays `could_not_run` (the verifier did
   not build on macOS on 4 November 2026) and is carried from the record
   (path-redacted only).
5. **Venice.** Paths only: the copied case manifest is repointed at the run
   directory, and the CLI runner uses absolute package/model paths (the child
   process runs with a different working directory). No behavioral change.

Outcome words, `not_covered` / `could_not_run` distinctions and version
limits from the 4 November records are preserved. Original code-reading rows
(for example NEAR's `stale:old_*_own_nonce` design observations) remain
code-reading rows.

## Security properties

- Replay makes zero non-loopback network connections: the harnesses replace
  or guard every network API, serve collateral and attestation responses from
  the included recordings and mocks, and `tools/offline-monitor.sh` fails the
  run on any non-loopback socket opened by any process in the tree. The
  per-provider network traces are in `replay/<provider>/network-trace.raw`.
- Nothing altered is ever sent anywhere: all case inputs are built locally
  from the genuine captures, and every prompt goes to a local stand-in.
  NEAR's SDK is never allowed to post to NVIDIA in replay; the one NRAS POST
  row class is served from the recording or an explicitly injected recorded
  verdict.
- `tools/secret-scan.sh` runs a credential-pattern scan over the pack.

## Reproducing

See `README.md`. Expected result: all five providers `MATCH` in
`replay/comparison.json` and 6/6 matrix rows in `replay/matrix.json`.
