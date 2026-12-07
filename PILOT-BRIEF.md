# Verifier pilot: shared brief for every runner

## The question

The study is "Do providers' published verifiers refuse stale, replayed or altered evidence?" Its design is the `private-ai-verification` section of
`concepts/labs-2026/refined/pages/reports/proposed-studies.json`. The essay is `.../reports/private-ai-verification.json`.

For each verifier, feed it genuine evidence and evidence we made stale, replayed or altered. Then watch one thing: does it refuse to send?

`INVENTORY.md` in this folder is the plan. It gives the pinned commit, the entry points with file:line, the checks, the hooks for offline runs, and the evidence sources for each verifier. Read your verifier's section and the "Step-by-step build plan" first. Where the inventory and the code disagree, the code wins. Record the disagreement.

## The cases

Run every case that applies. Name it exactly as below.

| Case | What it is | What a pass looks like |
| --- | --- | --- |
| `baseline` | Genuine evidence, the right nonce, the right time. **Mandatory.** | Accepted. If the baseline fails, no refusal below means anything. Fix the harness or report "could not run". |
| `stale` | Genuine evidence presented after its validity: a past `not_after`, an expired certificate or freshness window, an outdated TCB, or an old report against a new request. | Refused. |
| `replayed` | Genuine evidence answered for a different nonce than the one the client sent. | Refused. |
| `altered` | Genuine evidence with one field changed: a measurement, a compose hash, a key, a quote byte, a signature byte. Run several kinds and report each. | Refused. |
| `relay` | Each report genuine, the trick in the pairing: a CPU quote from one machine with a GPU attestation from another, both for the client's nonce (TEE.fail). | Refused. If the verifier checks no GPU evidence, the result is `not_covered`, not run. |

Report each case at two levels where you can:
1. **Verdict.** What the verifier function returned: error, false verdict, or pass.
2. **Send.** Drive the client's own send path with a local mock transport. The mock serves the recorded attestation and counts inference requests. Report how many inference requests left the client. This is the study's real question. If the client path can't be driven offline, say so and cite the code that decides.

Outcome words, one per case and level: `accepted`, `refused`, `sent_anyway`, `not_covered`, `not_applicable`, `could_not_run`.

## Safety rules (hard limits)

- **Public code and public evidence only.** No accounts, no API keys, no credentials of any kind. Never read `~/.config/lugano/` or any `.env` file.
- **Network:**
  - Read-only GETs are allowed to the public attestation endpoints named in `INVENTORY.md`, to the vendors' public collateral services (Intel PCS/PCCS, AMD KDS, Sigstore/Rekor, NVIDIA's public JWKS and RIM service), and to package registries and GitHub for source.
  - Keep it to a handful of requests per endpoint.
  - **Never send altered, spliced or replayed evidence to any live service.** All case inputs are checked locally.
  - A POST to NVIDIA's NRAS is allowed only with GPU evidence byte-identical to what the provider served, and only where the SDK's own default path does that. Otherwise inject the recorded result through the SDK's verifier hook and say so.
  - Never send a chat or inference request to a live provider. Inference calls go to your local mock only.
- **Build third-party code cautiously.**
  - Work in the scratchpad: `<redacted-scratchpad>/verifier-pilot/<verifier>/`.
  - Use `npm ci --ignore-scripts` (or `npm install --ignore-scripts` when there's no lockfile, and record that). Use `cargo build --locked`. Run no `postinstall` hooks and no `go generate`.
  - The clones from the inventory are in `.../scratchpad/verifier-inventory/`. Reuse them at the pinned commit, or clone fresh into your folder.
- **No Docker.** Docker Desktop doesn't work on this machine.
- **No system installs.** No Homebrew, no `sudo`, no global npm.
  - If you need Go, download the official tarball for this machine's architecture from `https://go.dev/dl/`.
  - Check its SHA-256 against `https://go.dev/dl/?mode=json` before you extract it.
  - Extract it into your scratchpad folder and point `GOROOT`, `GOPATH`, `GOMODCACHE` and `GOCACHE` there. Set `GOTOOLCHAIN=local`.
- **Write files only** in your scratchpad folder and in `output/verifier-pilot-2026-11-04/<verifier>/`. Don't edit the essays, the site or anything else in the project.
- If a safety check or classifier denies an action, don't work around it. Record it and move on.

## What to deliver, in `output/verifier-pilot-2026-11-04/<verifier>/`

- **`SOURCE.md`:** repo URL, tag, commit, package versions, toolchain versions, and how you built it. Give the exact commands.
- **`harness/`:** your harness code, small and readable.
- **`evidence/`:**
  - the genuine inputs, as fetched;
  - a `FETCH-LOG.txt` with each URL, the UTC time, the HTTP status and the SHA-256;
  - the nonce you sent.
- **`cases/`:** each derived input, with a one-line note on how it was made from the genuine one (which bytes changed).
- **`results.json`:** a list with one object per case and level:
  ```json
  {"verifier": "", "version": "", "commit": "", "case": "baseline|stale|replayed|altered|relay",
   "variant": "e.g. altered:compose_hash", "level": "verdict|send",
   "inputs": [{"path": "", "sha256": ""}], "expected": "", "observed": "",
   "detail": "error text or verdict summary", "code_ref": "file:line that decided",
   "command": "", "ran_at_utc": "", "network": "none|list of hosts"}
  ```
- **`RUN-LOG.txt`:** the raw output of every run.
- **`RESULTS.md`:**
  - a plain table of the cases;
  - then, in short sentences, what surprised you;
  - what you couldn't run and why;
  - anything in the inventory that turned out wrong.

  Write it in Simplified Technical English: short sentences, active voice, no em dashes.

## Fairness

- Test each verifier with its vendor's own default policy. Where a stricter option exists, run the default first, then the option, and label both.
- Don't call a design choice a bug. "Accepts an old report when the nonce matches" is a fact about the design. Report it as one.
- Record every observed outcome as it happened, even if it contradicts the essay or the inventory. A pilot that finds the essay wrong is a good result.
