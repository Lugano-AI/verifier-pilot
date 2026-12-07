# Verifier pilot — public replay pack

Public, sanitized replay materials for the Lugano Labs verifier pilot
("Do providers' published verifiers refuse stale, replayed or altered
evidence?", run 4 November 2026, published 18 November 2026 at
https://lugano.ai/research/verifier-pilot/).

This pack lets a reader rerun the offline-runnable cases for the five
published providers — Tinfoil, Maple, NEAR AI, Phala and Venice — on their
own machine, entirely offline, and check the published outcome matrix against
the replay output.

## What reproduces, and what is carried

A rerun regenerates the published matrix from replay output with zero cell
mismatches. Most rows replay; a small, clearly identified set cannot be
rerun offline and is **carried from the dated 4 November 2026 record**
(never reported as replayed). Carried rows keep their original values except
for documented path redactions (see "Path redaction" below):

| Provider | Record rows | Replayed | Carried | Live-only |
| --- | --- | --- | --- | --- |
| Tinfoil | 50 | 40 | 10 | 0 |
| Maple | 45 | 41 | 4 | 0 |
| NEAR AI | 77 | 68 | 5 | 4 |
| Phala | 173 | 172 | 1 | 0 |
| Venice | 62 | 62 | 0 | 0 |
| **Total** | **407** | **383** | **20** | **4** |

- **Carried** rows keep the 4 November values and timestamps except for
  the documented path redactions; the per-row reasons are in
  `verification/accounting.json` (regenerated as `replay/accounting.json` by
  a run) and in `PROVENANCE.md`.
- **Live-only** (NEAR): four rows the original run made live — genuine,
  unaltered requests its SDK sends by default (one NVIDIA attestation POST
  class and one live Intel collateral fetch, documented in the article's
  appendix). They cannot be rerun offline and stay in the dated record only.
- The Tinfoil send level is additionally bounded by the AMD CRL
  `next_update` (2026-12-09T01:00:00Z); after that the runner carries the
  send-level rows with a printed notice while verdict-level reproduction and
  the matrix stay replay-derived (see `PROVENANCE.md`).

## Layout

- `INVENTORY.md`, `PILOT-BRIEF.md` — the original test plan and case
  definitions (4 November 2026).
- `tinfoil/`, `maple/`, `near/`, `phala/`, `venice/` — per-provider records:
  evidence, case inputs, pinned revisions (`SOURCE.md`), the 4 November
  outcomes (`results.json`, `RESULTS.md`, `RUN-LOG.txt`) and the replay
  harness (`harness/`).
- `bootstrap/<provider>.sh` — network-phase setup: clone vendor source at the
  pinned commits, install dependencies.
- `runner.sh` — one command: prepare, bootstrap, replay all five providers
  offline under a socket monitor, then diff against the 4 November matrix and
  derive the published matrix from the replay.
- `tools/` — offline monitor, compare, matrix generator, manifest, secret
  scan.
- `replay/` — generated output (not part of the record).
- `verification/` — generated evidence (comparison, accounting, matrix,
  logs, network traces, scans), refreshed by every run and included in the
  release snapshot.
- `PROVENANCE.md` — what was excluded, and every documented replay
  substitution.

## Requirements

macOS or Linux with: `git`, `go` (1.27.x), `node` (22.x), `npm`, `bun`
(1.3.x), `python3` (3.13), `cargo` (for Phala's Rust cross-check), `openssl`,
`lsof`. The bootstrap phase needs network access; the replay phase needs
none.

## Run it

```sh
./runner.sh            # everything: bootstrap + replay + compare + matrix
./runner.sh near       # one provider
./bootstrap.sh         # bootstrap only (network phase)
```

Expected final output: every provider `MATCH` in `verification/comparison.json` (regenerated as `replay/comparison.json`),
6/6 matrix rows with zero cell mismatches, and an accounting summary
(replayed / carried / live-only per provider) with zero omitted rows. NEAR's
replay has 73 rows against the record's 77 because the four live-only rows
made allowed live requests (documented in the article's appendix); Tinfoil
and Phala carry the rows listed above. See `PROVENANCE.md` for the complete
list and the reasons.

## Path redaction (F1 sanitization)

The dated record's command lines, run logs and build notes named internal
absolute paths (a scratchpad directory, a home directory, a cargo cache
path, and a session UUID). `tools/redact-paths.py` applies one reproducible
substitution set to those records and fails the build if any pattern remains
(`redact-paths.py --check`). Only path strings changed:
`tools/equivalence-check.py` proves the redacted files reconstitute the
originals exactly under the inverse substitution, with outcomes, case IDs,
input hashes and all other semantic fields identical. Replay and comparison
keys never depended on the paths.

## Audit a single claim

Each `results.json` row names its inputs (with SHA-256), the command, the
expected and observed outcome words, and the deciding source location
(`code_ref`, `file:line` in the pinned vendor source). Start from
`verification/matrix.json` (the derived matrix and its per-cell basis) or from any
row in `<provider>/results.json`.

## Integrity

`SHA256SUMS.txt` lists a SHA-256 hash for every file in this pack except
three documented cases: itself (a manifest cannot list its own final hash),
`verification/manifest.txt` and `verification/manifest-check.txt` (logs about
the manifest, written after it). Everything else — including all records, harnesses,
tools and the rest of `verification/` — is hashed. Regenerate with
`tools/manifest.sh`; verify completeness with `tools/manifest-check.sh`.
`tools/secret-scan.sh` runs a credential-pattern scan, and
`tools/redact-paths.py --check` fails on any internal-path leak.

## Offline enforcement

The primary offline guarantee is the audited harness interception: every
provider's harness replaces or guards its runtime's network APIs (dial
rerouting to the local mock, fetch replacement, per-fetch guards with logs),
so nothing altered can leave the machine by construction. The per-provider
socket monitor (`tools/offline-monitor.sh`) is an independent sampling
backstop on top of that: it samples the whole process tree before, during
and after each replay and fails the run on any non-loopback socket. It
reports "all loopback" only when sockets were actually observed; when a
workload leaves no observable socket trace (fetch-level mocks, or dial
windows shorter than the sampling interval) it says the trace is
inconclusive rather than claiming sampled proof — see the per-provider
traces in `verification/network-traces/` and the wording in the run log.
