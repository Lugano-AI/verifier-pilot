# Results: Phala / RedPill ACI verifier (`@phala/aci-verifier` 0.11.0)

Pilot run on 2026-11-04. Commit `b8808773`. Evidence: one live report from
`inference.phala.com` and one from `tee.redpill.ai`, each for a nonce we made.
`SOURCE.md` has the build. `results.json` has every row (173). `RUN-LOG.txt`
has the raw output.

## How to read the table

- **Verdict** is `reportTranscript(report, nonce)` and its `computeVerdict`, under
  the default policy. The table also names the failed check.
- **Send** drives `connectAci` and counts the model requests that left the
  client. "accepted (1)" means one request left. "refused (0)" means none left.
  - *Simulated pin*: `connectAciWithTransport` with a transport stub. This is the
    hook the vendor's own `test/connection.test.ts` uses. The stub stands in for
    the genuine gateway's TLS endpoint. It reports the attested SPKI as the TLS
    peer. Every attestation check still runs for real.
  - *Node transport*: the package's real `connectAci` with undici. A local
    CONNECT proxy sends each tunnel to a local TLS mock. The mock's certificate
    chains to a local CA that we pass as `ca`. The mock cannot hold the
    attested TLS key.
- The nonce: `connectAci` makes its own random nonce (`connection.ts:577`). The
  harness makes that one call return the nonce we sent to the live endpoint, so
  a recorded report can pass. The replay case leaves the nonce random.
- Rows from Phala's Rust `aci-verify` cross-check, Rust dcap-qvl and the dstack
  verifier carry their own `verifier` name in `results.json`.
- Both hosts gave the same outcome on every row. They serve one keyset (digest
  `sha256:5a0bf911…`), one compose and one platform.

## Case table

| Case | Variant | Verdict | Send: simulated pin | Send: node transport | Deciding code (TS client unless named) |
| --- | --- | --- | --- | --- | --- |
| baseline | genuine report, our nonce, real clock | accepted (VERIFIED, id-1..4 pass, TCB UpToDate) | accepted (1) | refused (0): TLS SPKI pin mismatch | `transcript.ts:126-144`; node: `tls-pin.ts:30-36` via `node/transport.ts:49-58` |
| baseline | `verifyQuote`, live default PCCS | accepted, UpToDate | n/a | n/a | `report.ts:197-241` |
| baseline | `verifyService`, no channel SPKI | refused (id-6 fail) | n/a | n/a | `transcript.ts:396-403` |
| baseline | `verifyService`, attested SPKI given | accepted | n/a | n/a | `transcript.ts:392-394` |
| stale | `options.now = not_after` (and +365 d) | refused (id-3) | refused (0): id-1 and id-3 | refused (0): id-1 and id-3 | `report.ts:90-96`; send: `connection.ts:596-608` |
| stale | connect now, send after `not_after` | n/a | refused (0): `identity_expired` | refused (0): TLS pin at connect | `connection.ts:332-346` |
| stale | TCB `OutOfDate` (status injected) | **accepted** | **accepted (1)** | refused (0): TLS pin | `report.ts:238-241`, `transcript.ts:215-217` |
| stale | TCB `OutOfDateConfigurationNeeded`, `SWHardeningNeeded` (injected) | **accepted** | not run | not run | `report.ts:238-241` |
| stale | TCB `Revoked` (injected) | refused (id-1) | refused (0) | refused (0) | dcap-qvl `verify.js:353-357` -> `report.ts:217-221` |
| stale | `dcap-qvl/sample/tdx_quote_outdated` + shipped collateral | refused in all three dcap-qvl builds | n/a | n/a | see the TCB section |
| replayed | genuine report, another nonce | refused (id-2) | refused (0): id-2 | refused (0): id-2 | `report.ts:78-79`; send: `connection.ts:596-608` |
| altered | keyset: TLS SPKI for the host | refused (id-2) | refused (0) | refused (0) | `report.ts:76-77` |
| altered | keyset: `not_after` +365 d | refused (id-2) | refused (0) | refused (0) | `report.ts:76-77` |
| altered | `app_compose`: one byte | refused (id-4) | refused (0) | refused (0) | `report.ts:140-149` |
| altered | `app_compose` + matching compose-hash `event_payload`, digest kept | **accepted** (VERIFIED, forged compose hash) | **accepted (1)** | refused (0): TLS pin | `report.ts:174-185` replays the served digest; `report.ts:140-149` reads the payload |
| altered | same, `acceptedComposeHashes = [forged hash]` | **accepted** | **accepted (1)** | refused (0): TLS pin | same |
| altered | same, `acceptedComposeHashes = [genuine hash]` | refused (id-4) | refused (0) | refused (0) | `transcript.ts:293-307` |
| altered | event log: RTMR3 entry digest | refused (id-4 rtmr3) | refused (0) | refused (0) | `report.ts:133-135` |
| altered | event log: RTMR0 entry digest | **accepted** | **accepted (1)** | refused (0): TLS pin | `report.ts:174-177` replays `imr == 3` only |
| altered | quote: `mr_td` byte | refused (id-1) | refused (0) | refused (0) | `report.ts:217-221` |
| altered | quote: `rt_mr3` byte | refused (id-1, id-4) | refused (0) | refused (0) | `report.ts:217-221`, `:133-135` |
| altered | quote: signature byte | refused (id-1) | refused (0) | refused (0) | `report.ts:217-221` |
| altered | `report_data` | refused (id-1, id-2) | refused (0) | refused (0) | `report.ts:232-236`, `:78-79` |
| altered | `downstream_tls_binding` SPKI | **accepted** | **accepted (1)** | refused (0): TLS pin | no reader in `src/`; `clients/architecture.md:61-63` |
| altered | `vm_config` `os_image_hash` | **accepted** | **accepted (1)** | refused (0): TLS pin | no reader in `src/`; `transcript.ts:60-65` |
| altered | `source_provenance.repo_commit` | **accepted** | **accepted (1)** | refused (0): TLS pin | `transcript.ts:259-264` |
| relay | CPU quote with a GPU attestation from another machine | not_covered | not_covered | not_covered | `transcript.ts:92-99`; `report.ts:197-207` |

Every refusal at the send level happened before any model request. In the node
transport, every case that failed an attestation check stopped before the TLS
connection. Every case that passed one stopped at the TLS pin.

## What surprised us

**1. A forged compose passes the TS client.** We changed one byte of
`app_compose`. We set the compose-hash event's `event_payload` to the SHA-256 of
the new compose. We left that event's `digest` as served. The TS verifier
returned VERIFIED with the forged hash. `connectAci` connected and sent. It also
passed a compose allowlist pinned to the forged hash.

- The cause: `replayRtmr3` extends RTMR3 with each event's served `digest`
  (`report.ts:174-185`). The compose check reads `event_payload`
  (`report.ts:140-149`). No code checks that the digest is the hash of the
  payload.
- dstack defines that digest as SHA-384 over type, name and payload
  (`dstack/cc-eventlog/src/runtime_events.rs:113-140`). All 10 runtime events in
  both live reports satisfy it.
- Phala's Rust code recomputes the digest from the payload
  (`crates/aci-verify/src/dstack.rs:145-173`). We ran it on the same input. It
  rejected it: "dstack event_log RTMR3 does not match verified quote". By code
  reading, the Rust CLI `pap` uses that function
  (`apps/desktop/cli/aci/verifier/dstack.rs:14-18`). We did not run `pap`.
- The vendor's TS fixture uses digests that do not hash the payload
  (`test/fixtures.ts:125-150`). The TS tests expect it to pass.
- A TS code comment says the quote and compose checks together prove which code
  runs (`report.ts:193-194`). For this input they do not.
- Limits: the quote and keyset stay genuine, so the TLS pin still points at the
  attested key. The forgery changes the claim about which compose runs, not
  where the traffic goes. Only the party that serves the report can make it.
  `connectAci` gets the report over ordinary CA-checked TLS
  (`connection.ts:641-650`). The second fetch over the pinned channel reads only
  `service_capabilities` (`connection.ts:689-696`).

**2. TCB status is not gated.** See the TCB section.

**3. The shipped "outdated" sample is not an OutOfDate fixture.** See the TCB
section.

**4. `verifyService` never says VERIFIED on its own.** Online, id-6 fails
unless the caller passes the TLS SPKI it observed (`transcript.ts:396-403`). A
browser cannot observe it. The package says so. Only `connectAci` in Node or
Bun binds the channel.

**5. `options.now` moves only the expiry check.** `verifyQuote` always uses the
real clock (`@phala/dcap-qvl` `collateral.js:328`). At the send level we faked
`Date.now`. The live TCB Info expires at 2026-12-03T23:51:01Z, one hour before
the keyset's `not_after` (2026-12-04T00:50:32Z). So the stale send case failed
two checks, id-1 ("TCBInfo expired") and id-3.

**6. `connectAci` does not call `computeVerdict`.** It requires id-1 to id-4
to pass (`connection.ts:596-608`), then id-6 after the TLS probe
(`connection.ts:254-261`). Custody (id-5) is always a skip.

**7. The node transport refuses the mock for the right reason.** The chain and
hostname checks passed with our `ca`. The SPKI pin then failed: "TLS SPKI pin
mismatch for inference.phala.com: peer=89095d85… expected=32a28256…". The
mock does not hold the attested key, so this refusal is correct. It also means
an offline run cannot show a node-transport send. The simulated pin shows it.

**8. Some fields are not checked, by design.** `downstream_tls_binding`, the
`vm_config` OS image hash, RTMR0 to RTMR2 and `source_provenance` do not
change the TS verdict. The package documents the first two. It ignores
`requireProductionOs` (`transcript.ts:60-65`). Its architecture note says the TS
runtime pins any attested key for the host and ignores `downstream_tls_binding`
(`clients/architecture.md:61-63`). These are design facts,
not bugs. Phala's Rust compose code also ignores a changed `digest` field on a
runtime event, because it recomputes the digest. That changes no measured
content.

## TCB gating

- **Default policy.** The TS verifier returns the dcap-qvl status and never
  gates on it (`report.ts:238-241`). We rewrote only the status string that
  dcap-qvl returns, on a genuine live quote. `OutOfDate`,
  `OutOfDateConfigurationNeeded` and `SWHardeningNeeded` all gave VERIFIED.
  `connectAci` sent with `OutOfDate`. `Revoked` failed id-1, because dcap-qvl
  throws for it (`verify.js:353-357`). The live gateways are `UpToDate`, so no
  genuine stale TCB was on hand.
- **Stricter options.** The TS API has none. No TCB option exists in
  `TranscriptOptions`, `ConnectAciOptions` or `verifyQuote`. The npm dcap-qvl has
  no policy API either. Rust dcap-qvl 0.7.1 has `QuotePolicy::strict`. The ACI
  client does not use it. Under it, the live gateway quote fails with "Dynamic
  platform is not allowed by policy", and so do the shipped UpToDate TDX samples.
  The spec defines a `tcb_up_to_date` session claim that marks a stale TCB as
  refuted (`spec/aci.md:866`). No client option acts on it. The package's
  architecture note says the TS verifier reports TCB status without enforcing it
  (`clients/architecture.md:60`).
- **The shipped sample.** `sample/tdx_quote_outdated` with its shipped
  collateral does not give `OutOfDate`. Inside its collateral window
  (2026-03-01) npm 0.7.0, dcap-qvl-js 0.7.1 and Rust 0.7.1 all throw "No
  matching TCB level found". At today's clock they throw on expired collateral
  ("TCBInfo expired" in JS, `CrlExpired` in Rust). So every build refuses the
  sample, and the result does not depend on the ACI client. The crate's own
  test inserts a permissive TCB level before it can verify this quote
  (`tests/verify_tcb_override.rs:93-106`).

## Relay

`not_covered`. The ACI client checks one CPU TDX quote for the gateway. It
checks no GPU evidence. `src/` has no GPU, NVIDIA or NRAS code (0 grep hits). The
two live reports carry no GPU evidence, and their `vm_config` says `num_gpus: 0`.
The gateway checks upstream models on the server side; the client cannot see
that check. Phala's providers page says a genuine GPU attestation alone "does not
establish its binding to the serving CPU TEE" (`evidence/phala-docs-providers.html`).

## What we could not run

- **The dstack verifier.** `cargo build --locked -p dstack-verifier` failed on
  macOS. Its dependency `sev-snp-attest` did not compile against `sev` 6.0.0,
  which gates `firmware::host` on Linux. We did not patch it. We built with
  rustup `stable` (1.94), not the repo's pinned 1.92, so that rustup would not
  install components.
- **The dcap-qvl CLI.** The `cli/` crate has no committed `Cargo.lock`, so
  `--locked` cannot build it. Its `verify` command also fetches live collateral.
  We used a small example in the root crate instead (`harness/rust/pilot_tcb.rs`).
- **A genuine OutOfDate TDX quote with valid collateral.** We found none. We
  injected the status instead and labelled those rows "(injected)".
- **A node-transport send that succeeds.** The mock cannot hold the attested
  TLS key. The simulated pin covers this.
- **The Bun transport, `pap` and Private AI Proxy.** Not run. The package wants
  bun 1.4 or later; 1.3.14 is installed.
- **The npm tarball of `@phala/dcap-qvl` 0.7.1.** Not tested. We tested the
  repo source at tag `v0.7.1`. It adds two signer checks that npm 0.7.0 lacks
  ("must be issued directly by the root CA"). TCB results were the same.

## Where the inventory was wrong or loose

- The `npm ci` lockfile is in `clients/`, the workspace root, not in
  `clients/verifier-ts`.
- `@phala/dcap-qvl` is the npm JavaScript port at 0.7.0, not the Rust v0.7.1.
- `b880877` is one commit after tag `desktop-v0.8.0`, not the tag. The dstack
  tag `verifier-v0.6.3` is `dad8326f`, not `d7e15dc` (ten commits later).
- `tdx_quote_outdated` is not "a ready-made stale fixture" that shows an
  out-of-date TCB. Every dcap-qvl build refuses it outright.
- "`connectAci` throws when the verdict is not verified" is loose. It gates on
  id-1 to id-4 and id-6, not on `computeVerdict`. The outcome is the same here.
- "dcap-qvl also verifies fully offline with supplied collateral" holds for
  dcap-qvl. The ACI `verifyQuote` takes only `pccsUrl`, so an offline run needs a
  PCCS replay server. We used one.
- "Altered: tamper the keyset or `app_compose`" is refused for one-field edits.
  A matching edit to `app_compose` and its event payload is accepted.
- The inventory's "TCB status is surfaced for policy, not gated" holds.
- The file:line references we checked all matched the code.

## Against the essay

- The essay counts Phala among providers that "ship or document a check on the
  user's side that their standard path doesn't use". The first half holds.
  `connectAci` checks before it sends. It refused stale, replayed and most
  altered evidence with no model request sent. We did not test the second half,
  the standard path. It rests on Phala's docs.
- The essay says the SDK "doesn't check whether the dstack OS image is a
  production build". That holds. A changed `os_image_hash` and a changed RTMR0
  entry both passed.
- The essay's source 43 sums up RedPill's docs as "the client verifies that the
  measured compose ran in a genuine TDX workload". The TS client's compose
  check does not bind the compose to RTMR3 (surprise 1). Phala's Rust code does.
