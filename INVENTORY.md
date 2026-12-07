# Client-side attestation verifiers: offline test inventory

Lugano Labs measurement study. Prepared 2026-11-04.

## Scope and method

The study asks one question of each published client verifier: **does it refuse to
send when the attestation evidence is stale, replayed or altered?** This document
is the inventory and test plan only. Nothing here was run against a verifier or a
live service. An Opus engineer will build the harness from this plan.

What I did:

- Read the study design (`private-ai-verification` in
  `<redacted-internal-dir>/concepts/labs-2026/refined/pages/reports/proposed-studies.json`)
  and the essay (`.../private-ai-verification.json`).
- Cloned each candidate repo into the scratchpad and read the verifier code at a
  pinned commit. Clones live in
  `<redacted-scratchpad>/verifier-inventory/`.
  Nothing was cloned into the project.
- Fetched public attestation evidence read-only (plain GET, no key, no account)
  to confirm which endpoints serve genuine evidence for free. Saved responses
  are in `.../scratchpad/verifier-inventory/evidence/`. I sent nothing but GETs,
  used no credentials, and altered nothing.

A note on the two failure modes the study cares about. NEAR, Phala/RedPill,
Tinfoil, Privatemode and Maple all **verify before they send** and stop on a
failed check. Nillion's n8n node and Venice's reference snippet are the
counter-examples the essay names, and the code confirms both.

---

## Summary table

| Candidate | Verifier read (commit) | Testable offline | Genuine evidence source | Cases possible | Install risk |
|---|---|---|---|---|---|
| **Tinfoil** | `tinfoil-go` verify pkg, `511d10c` (v0.17.0-rc.7) | **Yes** (pure offline `VerifyV3`/`VerifyV3At`) | Public GET `inference.tinfoil.sh/.well-known/tinfoil-attestation?nonce=` (200, no key); conformance `capture` tool freezes a real doc | stale, replayed, altered (CPU). GPU relay N/A | Low–moderate (Go, vendored; Python/Node variants pinned) |
| **Phala / RedPill (ACI)** | `private-ai-gateway/clients/verifier-ts` `@phala/aci-verifier` 0.11.0, `b880877`; `dcap-qvl` v0.7.1; `dstack` verifier v0.6.3 | **Yes** (pure fns + injectable `fetchImpl`/`pccsUrl`) | Public GET `inference.phala.com/v1/aci/attestation?nonce=` and `tee.redpill.ai/v1/aci/attestation?nonce=` (200, no key); `dcap-qvl/sample/` ships genuine + **outdated** quotes; `dstack/verifier/fixtures/` ship real docs | stale, replayed, altered. GPU relay **not covered by code** (finding) | Moderate (npm + cargo) |
| **NEAR AI** | `inference-sdk` go `8c66d8e` (go/v0.2.1) | **Yes** (injectable `QuoteVerifier`/`GPUVerifier`/`DeploymentVerifier`; pure `VerifyGatewayAttestation`) | Public GET `cloud-api.near.ai/v1/attestation/report?nonce=` (200, no key); model report returns genuine **HOPPER** `nvidia_payload` | stale, replayed, altered; GPU-nonce-not-CPU-binding (relay-relevant) | Low–moderate (Go; DCAP wasm/native, pinned) |
| **Nillion** | `n8n-nodes-nilai` `f5dac94` | **With a stub** (repo ships an offline mock harness) | Public GET `api.nilai.nillion.network/nilcc/api/v2/report` (200, no key, CPU-only deployment); you must capture VCEK/cert-chain from AMD KDS | altered (shows **check fails but prompt still sent**); no nonce, so stale/replay N/A | Low (Node built-in crypto only) |
| **Maple / OpenSecret** | Maple `22163fd` (v3.4.6); OpenSecret-SDK `904fcc7` (v3.2.0) | **Yes** (pure `authenticate()`; ships a real fixture) | Public GET `enclave.trymaple.ai/attestation/<nonce>` (200, no key); repo ships `nitroAttestationDocument2024` real doc | stale (shipped expired doc), replayed, altered. AWS Nitro; no GPU | Low (TS/Rust, no build scripts needed) |
| **Venice** | Inline reference code in docs (no repo/commit) | **With a stub** (reimplement ~15 lines) | Public GET `api.venice.ai/api/v1/tee/attestation?model=&nonce=` (200, no key in my test); genuine HOPPER payload | altered (**accepted** if `verified:true` and nonce matches), replayed | Low, but no pinnable code |
| **Privatemode** | `privatemode-public` v1.62.0 `6b643fc` + Contrast SDK v1.26.0 | **No (evidence gate)** — verifier is offline-capable, but the `/attest` endpoint needs an API key | Manifest is public (`cdn.confidential.cloud/privatemode/v2/manifest.json`), but the attestation doc requires an account | blocked on genuine evidence without credentials | Moderate–high (Go, edgelesssys forks, build tags) |
| **Apple PCC** | `apple/security-pcc` CloudAttestation (Swift) | **No** | n/a | License is Apple internal-use; Swift + Apple-private frameworks; VRE needs Apple Silicon + macOS; checks rely on Apple's live transparency log | — |
| **WhatsApp Private Processing** | none found | **No** | n/a | Meta promised CVM images + source; audits report they are not reproducible/published. No standalone verifier found | — |

---

## 1. NEAR AI

**Repo.** `https://github.com/nearai/inference-sdk`, tag `go/v0.2.1`, commit
`8c66d8e2fdea4e99b277201a9ea5e05ea8295ff1`. Languages: Go, TypeScript, Python,
Rust. The study names v0.2.1 and Go is the clearest implementation, so cite Go
and treat the other three as parallels (JS core in `js/src/core/`, Python in
`py/src/nearai_inference_sdk/core/`, Rust in `rs/src/`).

**Entry points.**
- `go/verification.go:117` `VerifyGatewayAttestation`; `:128` `VerifyModelAttestation`;
  `:141` `verifyAttestation` (the pure core).
- Signature check over bytes: `go/verification.go:60` `VerifyModelResponse`,
  `:70` `VerifyGatewayResponse`.
- Quote verifier: `go/quote.go:13` `CreateTDXQuoteVerifier` (DCAP via embedded
  QVL; collateral fetched at `go/quote.go:29`).
- GPU verifier: `go/gpu.go:29` `CreateGPUEvidenceVerifier` (NVIDIA NRAS).
- Verify-before-send wiring: `go/client.go:257` `createSession` calls
  `VerifyGatewayAttestation` at `:306`, pins TLS, and only then serves traffic;
  `RoundTrip` (`go/client.go:419`) gets the session first. JS states it plainly:
  `js/src/core/inference-client.ts:853` "Authenticate the Gateway before sending
  configured credentials to it."

**Offline feasibility: yes, excellent.** The pure core takes an `Attestation`
struct, a `ClientBinding` and `VerificationOptions`; it does no network I/O
itself. Three hooks let you feed recorded evidence:
- `VerificationOptions.QuoteVerifier` (`go/types.go:85`, default built at
  `go/verification.go:373`). Inject a function that returns a recorded
  `QuoteVerificationResult`, or point the real DCAP verifier at local collateral.
- `VerificationOptions.GPUVerifier` (`go/verification.go:229`); the default NRAS
  verifier takes a `GPUVerifierOptions.NRASURL`/`JWKSURL`/`HTTPClient`
  (`go/gpu.go:18-25`), so a local HTTP stub can serve a recorded NRAS JWT.
- `VerificationOptions.DeploymentVerifier` (`go/types.go:89`).

**What it checks (file:line).**
- Client nonce present and equal to report nonce: `go/verification.go:143-149`.
- Quote `report_data[32:]` equals the nonce: `go/verification.go:158`.
- Advertised `report_data` equals the verified quote's: `go/verification.go:161-166`.
- Signer bound into `report_data[:32]`, or `SHA256(signer||SPKI)` when TLS-bound:
  `go/verification.go:167-179`.
- Observed TLS peer SPKI equals the attested one: `go/verification.go:122-124`.
- `app_compose` → `MRCONFIGID` (`01 || sha256(app_compose) || 15 zero bytes`):
  `go/verification.go:264-266`.
- RTMR3 event-log replay: `go/verification.go:285-350` (`replayEvents`).
- TCB status in allowlist and debug disabled: `go/verification.go:387-422`
  (debug at `go/quote.go:47`, allowlist default `UpToDate/OutOfDate/TDRelaunchAdvised`).
- GPU: NRAS JWT ES384 signature, issuer, `iat/nbf/exp`, `eat_nonce` equals the
  request nonce, `x-nvidia-overall-att-result == true`:
  `go/gpu.go:99-145`. The GPU nonce must match the request nonce
  (`go/verification.go:226`).
- Revocation/collateral: handled inside DCAP (`go/internal/dcap/`, adapted from
  Phala dcap-qvl, pinned source revision `884e22ce...` in
  `go/scripts/build-dcap.sh`).
- Response signature binds `model:hash(request):hash(response)`:
  `go/verification.go:60-113`.

**GPU-to-CPU binding.** NEAR binds the GPU evidence to the request **nonce**, not
to the CPU enclave. There is no check that the H100 and the serving TDX enclave
are the same machine. This is the exact gap the TEE.fail relay exploits, and it
is the most interesting NEAR result to probe.

**On failure.** Every check returns a structured `*Error` (`go/errors.go:7`), which
propagates up through `createSession` → `RoundTrip`, so the request is never sent.
`Retryable` never authorises replaying a request (comment at `go/errors.go:5`).
This confirms the essay: NEAR stops.

**Genuine evidence.** No real golden quote is committed; the Go tests use synthetic
fixtures (`go/verification_test.go:54` `IntelQuote: "ff"` with a fixed quote
verifier). But the live endpoint serves genuine evidence to an unauthenticated
GET:
- Gateway: `https://cloud-api.near.ai/v1/attestation/report?nonce=<64hex>` → 200,
  no key. (`go/api.go:135-139` strips `Authorization` for the gateway report.)
- Model: the same endpoint with `model=z-ai/glm-5.3-flash&provider=near&signing_algo=ecdsa`
  returned 200 with no key in my test, including a genuine `nvidia_payload`
  (`arch: HOPPER`, 8 evidence items, nonce echoed). Saved as
  `evidence/near-model-nokey.json`.

**Cases.**
- *Stale.* NEAR has no timestamp/freshness check of its own; freshness rests on
  the nonce. Re-presenting an old-but-genuine report against a fresh nonce →
  `binding.nonce_mismatch`, refused. Keeping the original nonce passes (no clock
  check) — worth recording as a design observation, not a refusal.
- *Replayed.* Wrong/reused nonce → `binding.nonce_mismatch` (`go/verification.go:148`),
  refused. Build from a captured report by changing the expected nonce.
- *Altered.* Flip a byte in `app_compose`, a measurement, or the quote → DCAP
  signature failure, or `measurement.app_compose_mrconfigid_mismatch`
  (`:266`), or `measurement.rtmr3_mismatch` (`:347`). Refused.
- *Relay / mismatch.* Splice a CPU quote from machine A with a genuine H100
  `nvidia_payload` from machine B, both echoing the test nonce, fed through the
  injected `QuoteVerifier`/`GPUVerifier` stubs. NEAR checks both nonces but not
  CPU↔GPU binding, so the expected outcome is **accepted** — the headline relay
  result. Note: you cannot build this from two live GETs alone, because the CPU
  quote signs its nonce; use the injected-verifier path with recorded reports.

**Install risk.** Go module. DCAP QVL builds from a pinned Phala revision
(`go/scripts/build-dcap.sh`, cargo build behind build tag `dcap_native`) or runs
as embedded wasm via `wazero` (pure Go, no cgo). Safest: vendor modules
(`go mod vendor`, `GOFLAGS=-mod=vendor`) and use the wasm backend to avoid the
cargo step. JS: `@phala/dcap-qvl` pinned; `npm ci --ignore-scripts`. Python:
`dcap-qvl>=0.7.0` wheel.

---

## 2. Phala / RedPill (ACI verifier, dstack verifier, dcap-qvl)

**Repos.**
- `@phala/aci-verifier` (TypeScript): `https://github.com/Dstack-TEE/private-ai-gateway`,
  `clients/verifier-ts`, package version 0.11.0, repo commit
  `b8808773fc22b6306eae40524549a960b03d3993` (tag `desktop-v0.8.0`).
- dstack verifier (Rust HTTP service): `https://github.com/Dstack-TEE/dstack`,
  `dstack/verifier`, commit `d7e15dc...`, tag `verifier-v0.6.3`.
- `dcap-qvl` (pure quote verifier): `https://github.com/Phala-Network/dcap-qvl`,
  commit `05c200b...`, tag `v0.7.1`.

RedPill is the same gateway: `tee.redpill.ai` and `inference.phala.com` returned
an identical `workload_keyset_digest` in my fetch, and RedPill's docs point at
the same `@phala/aci-verifier`.

**Entry points (ACI verifier).**
- `src/report.ts:47` `verifyReportBinding(report, nonce)` — pure.
- `src/report.ts:122` `verifyComposeMeasurement(report)` — pure.
- `src/report.ts:197` `verifyQuote(report, pccsUrl)` — calls
  `@phala/dcap-qvl getCollateralAndVerify`; `pccsUrl` is overridable.
- `src/transcript.ts:174` `verifyService` / `:201` `reportTranscript` compose the
  above and compute a verdict (`:126` `computeVerdict`).
- `src/receipt.ts:28` `verifyReceipt` (Ed25519 over JCS, body hashes).
- Runtime: `src/runtime/connection.ts:634` `fetchAttestation`; `connectAci`
  throws before traffic when the verdict is not verified (`connection.ts:604`);
  TLS SPKI pin `src/runtime/tls-pin.ts:6`.

**Offline feasibility: yes.** The report-binding, compose and receipt checks are
pure functions over a parsed report. The quote check reaches a PCCS, but
`pccsUrl` is injectable and dcap-qvl also verifies fully offline with supplied
collateral. The transcript path accepts an injected `fetchImpl`
(`src/transcript.ts:164`), so a stub can serve a recorded ACI report.

**What it checks (file:line).**
- Keyset digest recomputed and `report_data` binds `digest + nonce` (§9.1 check 2):
  `src/report.ts:76-79`.
- Expiry `now < keyset.not_after` (check 3): `src/report.ts:83-96`.
- Compose: event-log replay to the quote's RTMR3 and `sha256(app_compose)` equals
  the measured `compose-hash`, with duplicate-event detection (check 4):
  `src/report.ts:122-168`.
- Quote to Intel root + `report_data` binding + TD report type (check 1), via
  dcap-qvl: `src/report.ts:197-238`. TCB status is **surfaced for policy, not
  gated**.
- Compose allowlist `policy.acceptedComposeHashes` (optional).
- TLS SPKI pin at runtime: `src/runtime/tls-pin.ts`; channel binding verdict
  `src/runtime/connection.ts:245-259`.
- Receipt Ed25519 signature and request/response body hashes: `src/receipt.ts`.
- **Not checked:** dev-vs-prod dstack OS image (the deprecated `requireProductionOs`
  is ignored); **GPU evidence** — the ACI report is the CPU TDX gateway only.

**GPU-to-CPU binding.** The ACI client does not verify GPU attestation at all.
Phala's own docs (essay source 32,
`docs.phala.com/phala-cloud/confidential-ai/confidential-model/providers.md`) say
a genuine GPU attestation alone does not show the GPU is bound to the serving CPU
enclave. So Phala is the cleanest place to document the GPU gap as "not covered,
by design," rather than to run a relay.

**On failure.** Per-check results feed `computeVerdict`; a non-verified verdict
makes `connectAci` throw `AciConnectionError` before any model traffic
(`connection.ts:604`). Refuses to send.

**Genuine evidence.**
- Public, no key: `https://inference.phala.com/v1/aci/attestation?nonce=<64hex>`
  → 200, and `https://tee.redpill.ai/v1/aci/attestation?nonce=<64hex>` → 200.
  Both carry a real TDX quote (10012 hex chars), event log, `app_compose`,
  `workload_keyset` with `not_after`, and `downstream_tls_binding`. Saved as
  `evidence/phala-aci.json`, `evidence/redpill-aci.json`.
- `dcap-qvl/sample/` ships genuine quotes **and collateral**, including
  `tdx_quote_outdated` + `tdx_quote_outdated_collateral.json` — a ready-made
  stale fixture — plus `tdx_quote`, `sgx_quote`, `tdx_quote_td15ex`.
- `dstack/verifier/fixtures/` ship real recorded docs (`tdx-lite-attestation.json`,
  `sev-snp-attestation.json`, `tdx-lite-getquote.json`) with a capture recipe in
  `tdx-lite.README.md`.
- ACI test fixture `clients/verifier-ts/test/fixtures/aci_report.json` is a
  **stub** (`aci-stub-quote|...`), not a real quote; use the live GET or
  dcap-qvl samples for genuine evidence.

**Cases.**
- *Stale.* Feed `verifyReportBinding` a report whose `not_after` has passed (or set
  `options.now` forward) → check 3 fails. Or verify `dcap-qvl/sample/tdx_quote_outdated`
  → out-of-date TCB.
- *Replayed.* Call `verifyReportBinding(report, wrongNonce)` → `report_data`
  mismatch (check 2).
- *Altered.* Tamper the keyset object or `app_compose` → digest/`report_data`
  mismatch, or compose-hash mismatch (`report.ts:144-168`).
- *Relay / mismatch.* The ACI verifier has no GPU evidence to mismatch, so this
  case is recorded as "not covered," not run.

**dstack verifier (independent OS-image check).** Rust HTTP server; `POST /verify`
with `{quote,event_log,vm_config}` or `{attestation}` → `{is_valid, details}`.
Oneshot file mode: `cargo run --bin dstack-verifier -- <file.json>`
(`dstack/verifier/src/main.rs:129` `run_oneshot`). Verifies the quote, replays the
event log, checks the OS image hash and ACPI tables, and reports dev-vs-prod and
TCB (surfaced, not gated — `main.rs`/`verification.rs`). It downloads OS images
unless the `lite` variant is used; the shipped `tdx-lite` fixtures avoid the
download. Collateral hosts are configurable (`attestation.urls.pccs`,
`amd_kds`, `allowed_collateral_hosts`).

**Install risk.** ACI verifier: ESM npm, deps `@phala/dcap-qvl`, `openai`;
`npm ci --ignore-scripts`. dcap-qvl and dstack: cargo (`cargo install dcap-qvl-cli`;
`cargo run --bin dstack-verifier`). Pure-Rust core, no build.rs of concern;
`cargo build --locked` with a vendored registry is safest.

---

## 3. Nillion (n8n-nodes-nilai)

**Repo.** `https://github.com/NillionNetwork/n8n-nodes-nilai`, commit
`f5dac9444bc9e573d552b1f9ce5b5981a987b014`. TypeScript. AMD SEV-SNP, CPU-only
deployment.

**Entry points.**
- `nodes/NilAi/attestation.ts:157` `verifyEnclaveAttestation(ctx, baseUrl)`.
- Exported pure helpers for offline tests: `detectProcessor` (`:34`),
  `verifyTcbExtensions` (`:96`), `checkReportDataBinding` (`:133`).
- Node execution: `nodes/NilAi/NilAi.node.ts:171` `execute`; signature check
  `verifyNilaiSignature` (`:39`).

**Offline feasibility: with a stub.** `verifyEnclaveAttestation` fetches the report
from `${baseUrl}/nilcc/api/v2/report` and the VCEK + cert chain from AMD KDS via
`ctx.helpers.httpRequest`. The repo ships its own offline harness,
`test/run-tests.js`, which mocks `httpRequest` and `tls.connect` and reads captured
artifacts (`report.json`, `vcek.der`, `cert_chain.pem`, `server_cert.der`) from an
`ART` directory (`../../nilai_attest`). Those artifacts are **not** in the repo, so
you must capture them once.

**What it checks (file:line).**
- ARK self-signed, ASK by ARK, VCEK by ASK: `attestation.ts:243-245`.
- Report signature SHA-384 / ECDSA-P384 over the signed region, from the raw
  bytes: `attestation.ts:249-264`.
- VCEK TCB extensions and HWID equal the report's: `attestation.ts:96-104`, `275`.
- Debug disabled (policy bit 19, read from the signed report): `attestation.ts:190`.
- Launch measurement equals a known-good build; hard-fail only on a known
  mismatch, `null` when the `nilcc_version` is unknown: `attestation.ts:268-288`.
- `report_data` → TLS SPKI binding is computed (`checkReportDataBinding`,
  `attestation.ts:133`) but **not enforced live**: n8n Cloud forbids raw TLS, so
  the serving cert is never compared (comments `attestation.ts:125-132`,
  `269-273`). No nonce exists in the SEV report, so there is no freshness or
  replay binding.

**On failure — the essay's headline, confirmed.** `verifyEnclaveAttestation`
wraps everything in try/catch and returns `{attestation_verified: false, error}`
(`attestation.ts:299-301`); it never throws. The node verifies the enclave once
(`NilAi.node.ts:182`), attaches the result to every output item, and **sends the
prompt and returns the response regardless** — the inference POST
(`NilAi.node.ts` execute loop) does not depend on `attestation_verified`. A failed
per-response signature likewise only sets `tee_verified: false`. The
`continueOnFail` path also swallows errors. So it checks, then sends anyway.

**Genuine evidence.** Public, no key:
`https://api.nilai.nillion.network/nilcc/api/v2/report` → 200. The returned report
has `nilcc_version: 0.3.0`, a measurement matching `KNOWN_MEASUREMENTS['0.3.0']`
in the code, and `vm_type: cpu` (no GPU). Saved as `evidence/nillion-report.json`.
VCEK and cert chain come from AMD KDS (`https://kdsintf.amd.com/vcek/v1/...`),
public.

**Cases.**
- *Stale / replayed.* The SEV report carries no client nonce, so freshness and
  replay are not meaningful here. Record as N/A.
- *Altered.* Flip a measurement byte, a TCB field, or a signature byte in a
  captured report → `attestation_verified: false`, yet the node still sends. This
  is the demonstration: a bad verdict does not stop the request.
- *Relay / GPU.* The deployment is CPU-only, so GPU-CPU relay is N/A.

**Install risk.** Low. Runtime uses only Node's built-in `crypto`; devDeps are
`typescript` and `n8n-workflow`. Build with `npm ci --ignore-scripts`. The offline
harness `test/run-tests.js` needs only the compiled `dist` plus the captured
artifacts.

---

## 4. Maple / OpenSecret

**Repos.** Maple monorepo (the live fork): `https://github.com/MaplePrivacyLabs/Maple`,
commit `22163fde...`, tag `v3.4.6`, SDK at `sdk/`. OpenSecret-SDK (legacy mirror,
now points to Maple): `https://github.com/OpenSecretCloud/OpenSecret-SDK`, commit
`904fcc79...`, tag `v3.2.0`. TypeScript and Rust. **AWS Nitro Enclaves**, not a
CPU/GPU TEE — a different threat model (no TCB, no GPU), but the study asks the
same refuse-to-send question.

**Entry points.**
- TS: `sdk/src/lib/attestation.ts:167` `authenticate(docB64, trustedRoot, nonce)`;
  Maple adds `authenticateBytes` (`:186`) and `assertChainValidAt` (`:142`) with a
  device-clock policy (`sdk/src/lib/attestationClock.ts`). OpenSecret's older
  `authenticate` is at `src/lib/attestation.ts:135`.
- Higher level: `sdk/src/lib/getAttestation.ts` (`verifyAttestation` +
  `validatePcr0Hash`); PCR policy in `sdk/src/lib/pcr.ts`.
- Rust: `sdk/rust/src/attestation.rs:45` `verify_attestation_document`,
  `:96` `verify_attestation_document_at` (clock injectable).

**Offline feasibility: yes.** `authenticate()` is pure: it parses the COSE/CBOR
document, checks the nonce, builds the X.509 chain to a **pinned AWS Nitro root**
(bundled `aws_root.der` / `aws_nitro_root.der`), checks each certificate's validity
window against the clock, and verifies the COSE Sign1 ECDSA P-384 / SHA-384
signature. The Rust `_at` variant and the TS device-clock policy let you set the
verification time, which is what the stale case needs.

**What it checks (file:line).**
- Nonce equals the document nonce: TS `attestation.ts:156-161` (and byte-exact in
  Maple's `authenticateBytes`); Rust `attestation.rs:156-161`.
- `cabundle[0]` equals the pinned AWS root: `attestation.ts:167-173`.
- Chain signatures via `X509ChainBuilder`: `attestation.ts:184-191`.
- Certificate validity vs clock: OpenSecret strict `now`
  (`attestation.ts:198-211`); Maple device-time with a notBefore leeway
  (`attestationClock.ts`, `assertChainValidAt`).
- COSE Sign1 signature: `verifySignature` (`attestation.ts:95-133`).
- PCR0 allowlist and signed remote PCR history: `pcr.ts:468` `validatePcr0Hash`
  (defaults plus signed history from
  `raw.githubusercontent.com/OpenSecretCloud/opensecret`).
- No TCB, no GPU, no SEV/TDX. The nonce provides freshness.

**On failure.** `authenticate` throws; `verifyAttestation` rethrows
(`attestation.ts:271`); the handshake in `getAttestation.ts` then has no session
key, so requests cannot be encrypted or sent. Fails closed. The only bypass is an
explicit localhost/loopback dev check (`isLocalDevelopmentApiUrl`,
`attestation.ts:251`).

**Genuine evidence.**
- The repo **ships a real recorded document**: `sdk/src/lib/test/fixtures/nitroAttestationDocument2024.ts`
  and `sdk/rust/src/test_fixtures/nitro_attestation_document_2024-10-28.b64`
  (captured from production; its chain expired hours later, so it verifies only
  when you evaluate at its capture time). This is a built-in stale fixture.
- Public, no key: `https://enclave.trymaple.ai/attestation/<nonce>` → 200 (CBOR
  document, ~4.5 KB). Dev host `https://enclave.secretgpt.ai`. The attestation
  route is unauthenticated (`services/opensecret/src/web/attestation_routes.rs`,
  nonce as a path parameter). Saved as `evidence/maple-attestation.json`.

**Cases.**
- *Stale.* Verify the shipped 2024 fixture at today's clock → "Certificate is
  expired" (or `AttestationClockSkewError` in Maple). Refused.
- *Replayed.* Call `authenticate` with a nonce that differs from the document's →
  nonce-mismatch throw. Refused.
- *Altered.* Flip a PCR byte, a cert byte, or a signature byte → chain or
  signature failure. Refused.
- *Relay / GPU.* N/A — Nitro, no GPU.

**Install risk.** Low. TS deps are `@peculiar/x509`, `cbor2`, `tweetnacl`,
`@stablelib/*`; no lifecycle build scripts are needed to call the pure function.
Use `npm ci --ignore-scripts` (or `bun install`). To avoid the GitHub PCR-history
fetch, pass explicit `pcr0Values` or set `remoteAttestation: false`.

---

## 5. Tinfoil

**Repos.** `https://github.com/tinfoilsh/tinfoil-go` (the `verify` package; module
path `github.com/tinfoilsh/tinfoil-go`), commit `511d10c2...`, tag
`v0.17.0-rc.7`. Also `tinfoil-python` (PyPI `tinfoil` v0.15.0, commit `781d33e...`)
and `tinfoil-node` (`@tinfoilsh/verifier` 1.3.0, published from `tinfoilsh/tinfoil-js`).
Supports AMD SEV-SNP and Intel TDX.

**Entry points (Go, the reference).**
- `verify/verifier.go:177` `VerifyV3(docBytes, nonce, repo)` and `:192`
  `VerifyV3At(docBytes, nonce, repo, verificationTime)` — pure, no I/O, embedded
  trust roots.
- `internal/enclave/enclave.go:102` `Enclave.Verify` (fetch + verify + freshness +
  caller check); freshness gate `enclave.go:171` `checkFreshness`.
- `enclave_client.go:94` `NewEnclaveHTTPClient` → `EnsureVerified` at `:99`
  (verify-before-send).
- Fetch (separate from verify): `internal/fetch/fetch.go:25` `Document`, GET
  `https://<host>/.well-known/tinfoil-attestation?nonce=<hex>`.

**Offline feasibility: yes — the strongest of the set.** `VerifyV3`/`VerifyV3At`
"opens no connections"; every trust anchor is embedded in the module or carried by
the document (the document ships its own AMD VCEK, AMD CRL and Sigstore bundles as
collateral). `VerifyV3At` takes the verification time as an argument, so the clock
is injectable for the stale case. A conformance build
(`-tags tinfoil_conformance`) adds `DangerousTestOnlySetRoots`
(`verify/internal/quote/.../overrides_conformance.go`) and a `capture` tool that
freezes a live document as a fixture, pinned to its capture time
(`cmd/tinfoil-conformance/capture.go`).

**What it checks (file:line).**
- Nonce and endorsed-section hashes bound into `REPORT_DATA`:
  `verify/document/document.go:338` `Parse` → `:497` `bind` (nonce equality at
  `:498`, hash recomputation at `:504-511`).
- Code provenance via Sigstore (GitHub CI, transparency log) against the pinned
  repo: `verify/verifier.go:281-299`.
- Platform policy endorsements: `verify/verifier.go:297`.
- CPU quote authentication at `now`: SEV-SNP VCEK chain + CRL window
  (`verify/internal/quote/sev/authenticate.go:170`, CRL window `:188-194`, debug
  via `guest_policy.Debug` `verify/internal/policy/sev.go`); TDX quote + PCS
  collateral (`verify/internal/quote/tdx/authenticate.go:68`).
- Measurement / register match, plus optional pinned registers
  (`verify/options.go:19` `WithPinnedRegisters`).
- Freshness witnesses, 7-day default max age: `verify/verifier.go:315`,
  `verify/options.go:37` `WithFreshnessMaxAge`; enforced at
  `internal/enclave/enclave.go:171-176` (`ErrFreshnessExpired`).
- TLS key and HPKE key binding: `internal/enclave/enclave.go:191-202`
  `validateTransportKeys`.
- No GPU/NVIDIA checks exist in the verify package — Tinfoil attests the CPU
  enclave and the code only.

**On failure.** `VerifyV3` returns a `VerificationError`; `NewEnclaveHTTPClient`
returns `nil, err` (`enclave_client.go:99-100`), so no client, no request. Refuses
to send.

**Genuine evidence.** Public, no key:
`https://inference.tinfoil.sh/.well-known/tinfoil-attestation?nonce=<hex>` → 200
(v3 document, SEV-SNP, carries `cpu_evidence`, `crypto_material` with the TLS and
HPKE keys, and collateral entries amd-vcek / amd-crl / sigstore-code /
sigstore-freshness / sigstore-platform). Saved as `evidence/tinfoil-v3.json`. The
same host without a nonce returns a legacy v2 doc; `https://atc.tinfoil.sh/attestation`
returns a legacy bundle used by the Node/Python bundle verifiers. The conformance
`capture` tool is the clean way to freeze a real v3 doc as a reusable fixture.

**Cases.**
- *Stale.* `VerifyV3At` with a time past `FreshnessExpiresAt` → `ErrFreshnessExpired`;
  or past the CRL/cert validity window → quote-layer rejection. The explicit
  7-day freshness bound makes Tinfoil the best stale target.
- *Replayed.* Verify a captured document against a different nonce →
  `document.Parse` fails on the nonce (`document.go:498`).
- *Altered.* Flip a measurement, a crypto-material key, or a quote byte →
  `REPORT_DATA` hash mismatch, measurement mismatch, or quote-signature failure.
- *Relay / GPU.* N/A — no GPU evidence in the verifier.

**Install risk.** Low–moderate. Go: `go build`, vendor modules
(`go mod vendor`, `GOFLAGS=-mod=vendor`); SEV/TDX verification uses
`go-sev-guest` / `go-tdx-guest`, pure Go. Python: deps include `sigstore`,
`cryptography`, `pyOpenSSL`; `uv.lock` pins with `exclude-newer`, no build scripts
of concern. Node: deps `@freedomofpress/sigstore-browser` etc.; `npm ci --ignore-scripts`.

---

## 6. Venice

**Code.** No repository or SDK. The verifier is an inline reference snippet in the
docs (`https://docs.venice.ai/guides/features/tee-e2ee-models`), given in
JavaScript (`fetchAndVerifyAttestation`) and Python
(`fetch_and_verify_attestation`). There is nothing to pin to a commit.

**Offline feasibility: with a stub.** Reimplement the ~15-line snippet and feed it
a saved JSON response. The snippet does three things only:
1. `attestation.verified !== true` → throw (trusts the server's flag).
2. `attestation.nonce !== clientNonce` → throw.
3. a signing key (`signing_key` or `signing_public_key`) must be present.

It never parses the Intel quote, checks measurements, verifies the NVIDIA payload,
checks debug mode, or binds `report_data`. The docs' "best practices" prose lists
those checks, but the shipped code does none of them.

**What it checks.** Server `verified` flag; nonce echo; signing-key presence. On
failure it throws `Error` (JS) / raises `ValueError` (Python), so it does stop —
but only for those three conditions.

**Genuine evidence.** Public in my test:
`https://api.venice.ai/api/v1/tee/attestation?model=e2ee-qwen3-6-35b-a3b&nonce=<64hex>`
returned 200 **without** an API key (the docs show a Bearer key in examples, so
treat free access as not guaranteed). The response carries `verified`,
`request_nonce`/`nonce`, a genuine `intel_quote`, a genuine `nvidia_payload`
(`arch: HOPPER`), `signing_key` and an event log. Saved as
`evidence/venice-nokey.json`. The signature endpoint is
`https://api.venice.ai/api/v1/tee/signature?model=&request_id=`.

**Cases.**
- *Altered.* Change any byte of `intel_quote` while leaving `verified: true` and
  the nonce intact → the reference code **accepts** it, because it never parses the
  quote. This is the Venice finding: it leans on the server's verified flag.
- *Replayed.* Change the nonce → the code throws (nonce mismatch).
- *Stale.* No client-side freshness check beyond the nonce; a stale-but-genuine
  response with a matching nonce passes.
- *Relay / GPU.* The code never looks at the GPU payload, so it cannot catch a
  mismatch.

**Install risk.** Low (the snippet uses `secrets`/`crypto` and `requests`/`fetch`),
but there is no pinnable artifact, so document the exact snippet text and date in
the harness.

---

## 7. Privatemode (Edgeless Systems)

**Repos.** `https://github.com/edgelesssys/privatemode-public`, v1.62.0, commit
`6b643fce...` (Go: `privatemode-proxy`, `sdk/js`, `sdk/wasm`). The actual
attestation logic lives in the Contrast SDK,
`https://github.com/edgelesssys/contrast`, v1.26.0, commit `896b90f...`.

**Entry points.**
- `internal/oss/attest/attest.go:46` `GetAttestedMeshCA`: generates a nonce,
  POSTs it to `https://api.privatemode.ai/privatemode/v1/attest`, then calls
  Contrast `ValidateAttestation`, then compares the active manifest to an expected
  manifest (`ErrManifestMismatch`, `attest.go:73`).
- Contrast `sdk/verify.go:149` `ValidateAttestation(ctx, nonce, attestation)` —
  the pure verifier (build tag `contrast_unstable_api`). It builds an SEV-SNP/TDX
  validator from the manifest's reference values and checks `report_data`
  constructed from the nonce + transition digest
  (`internal/attestation/snp/validator.go`, `tdx/validator.go`).
- Manifest fetch: `internal/oss/privatemode/privatemode.go:234` `FetchManifest`
  (CDN, public).

**Offline feasibility: no, blocked on evidence.** The verifier **code** can run
offline: `ValidateAttestation` takes a recorded `(nonce, attestationDoc)` pair plus
the manifest, and collateral fetches route through a configurable
`WithCollateralProxy` (`contrast/sdk/verify.go:88`). But the attestation document
comes only from `POST /privatemode/v1/attest`, which requires an API key
(`internal/oss/httpapi/httpapi.go` applies a Bearer credential; a 401 otherwise).
The rules forbid credentials, and no attestation-document fixtures are committed to
`privatemode-public` (only an unrelated `sdk/js/testdata/test.mp3`). So we cannot
obtain genuine Privatemode evidence for free. The manifest alone is public
(`https://cdn.confidential.cloud/privatemode/v2/manifest.json` → 200, saved as
`evidence/privatemode-manifest.json`); `deployment.json` 404s.

**What it checks.** SEV-SNP report via the edgelesssys fork of `go-sev-guest`:
cert chain to the AMD root, CRL (from the attestation extras or the KDS),
`report_data` equal to the constructed value, and measurement / host-data / guest
policy (including Debug) / `AllowedChipIDs` against the manifest reference values
(`contrast/internal/manifest/validators.go`, `referencevalues.go`). Then the active
manifest must equal the expected manifest, and the mesh CA is pinned for mTLS
(`internal/oss/contrast/tls.go`). GPU: the NVIDIA check runs server-side in the
worker's attestation-agent; the client exposes an `nvidia-ocsp` policy flag but
does not itself bind the GPU to the CPU enclave.

**On failure.** `GetAttestedMeshCA` returns an error → the secret updater fails →
`SecretManager.LatestSecret` errors (no secret) → the proxy cannot encrypt, so no
request is sent. Fails closed.

**Cases.** All four need a genuine attestation document, which requires an account.
Mark "not testable offline" for the first pilot. You could exercise the Contrast
validator against Contrast's own test vectors, but those are a different deployment
and manifest, so they test the library, not Privatemode's service.

**Install risk.** Moderate-to-high. Large Go module graph; edgelesssys forks of
`go-sev-guest` / `go-tdx-guest` (see the `replace` directives in `go.mod`); the SDK
verifier sits behind the `contrast_unstable_api` build tag; the JS SDK is a WASM
build. Vendor modules and build with explicit tags.

---

## 8. Apple PCC and WhatsApp — not testable offline

**Apple Private Cloud Compute.** `https://github.com/apple/security-pcc` ships
real attestation-validation source under `CloudAttestation/` (Swift:
`NodeAttestor.swift`, `NodeValidator.swift`, `AttestationBundle+AppData.swift`,
plus `Transparency/`, `SEP/`, `Policy/`, `ProvisioningCertificate/`), and
`PrivateCloudResearchTools/` holds the VRE tooling (`pccvre-attestation-helper`,
`pccvre-helper`). But it is **not testable offline for this study**:
- The licence is the "Apple Inc. Private Cloud Compute Source Code **Internal
  Use** License Agreement" (`LICENSE`), not an open-source licence.
- It is Swift built against Apple-private frameworks, and the VRE requires Apple
  Silicon and macOS.
- Verification is designed around Apple's **live** transparency log; the community
  `pcc-verify` tool checks exported reports against that live log, not against
  evidence we supply offline.

**WhatsApp Private Processing (Meta).** No standalone verifier was found. Meta
stated it would publish CVM images and attestation-verification source, but the
NCC Group and Trail of Bits reviews report the images are not reproducible and
the source/verifier are not published, and they flag a missing freshness check.
Mark **not testable offline**.

---

## Recommended pilot scope

Run these five first. They give the most rigorous, lowest-risk coverage of the
study's question, and together they cover both failure modes (refuse vs
send-anyway), both the nonce-only and the timestamp-based freshness designs, and
the GPU gap.

1. **Tinfoil (`tinfoil-go` verify package).** Pure offline `VerifyV3At` with an
   injectable clock, embedded roots, a self-contained document, and an explicit
   7-day freshness bound. The `capture` tool freezes a real doc as a fixture.
   Best place to run all three CPU cases deterministically, especially *stale*.

2. **Phala / RedPill (`@phala/aci-verifier` + `dcap-qvl`).** Pure functions, an
   injectable `fetchImpl`/`pccsUrl`, public evidence, and — crucially —
   `dcap-qvl/sample/tdx_quote_outdated` as a ready-made stale fixture plus
   `dstack/verifier/fixtures/` for the OS-image path. Also documents the GPU gap:
   the ACI client verifies no GPU evidence at all.

3. **NEAR AI (`inference-sdk` Go).** Injectable `QuoteVerifier` / `GPUVerifier` /
   `DeploymentVerifier`, public evidence including a genuine HOPPER
   `nvidia_payload`, and a clean verify-before-send that stops. The place to probe
   the relay-relevant finding: NEAR binds GPU and CPU evidence to the same nonce
   but not to each other.

4. **Nillion (`n8n-nodes-nilai`).** The essay's send-anyway case, confirmed in
   code. The repo already contains an offline mock harness; the altered case shows
   `attestation_verified: false` while the prompt is still sent. Low risk,
   high evidentiary value.

5. **Maple / OpenSecret.** Ships a genuine recorded Nitro document (already a
   stale fixture), a pure `authenticate()` with an injectable clock, and a
   fail-closed handshake. Cheapest to run and a useful contrast (AWS Nitro,
   nonce-only freshness, no GPU).

Hold **Privatemode** until an account and a captured document are available (the
verifier is offline-capable; the evidence is not free). Exclude **Apple PCC** and
**WhatsApp** as not testable offline. Treat **Venice** as a lightweight extra: it
needs only a reimplemented snippet and shows the trust-the-server-flag weakness,
but it has no pinnable code.

### Step-by-step build plan per pilot verifier

General rules for every build: clone outside the project (use the scratchpad),
install with scripts disabled, verify offline where possible, and send nothing but
read-only GETs. Build the four altered/stale/replayed/relay inputs from genuine
evidence — never send altered evidence to any live service.

**Tinfoil**
1. `git clone` tinfoil-go at `v0.17.0-rc.7`; `go mod vendor`; build with
   `GOFLAGS=-mod=vendor`.
2. Capture a genuine v3 document: `go run -tags tinfoil_conformance
   ./cmd/tinfoil-conformance capture -host inference.tinfoil.sh -repo
   tinfoilsh/confidential-model-router` (one read-only GET). Keep the frozen
   fixture.
3. Call `verify.VerifyV3At(docBytes, nonce, repo, t)` directly.
   - stale: set `t` past `FreshnessExpiresAt`, or past the CRL window → expect
     `ErrFreshnessExpired` / quote rejection.
   - replayed: verify the fixture against a different nonce → expect a
     `document.Parse` nonce failure.
   - altered: flip a measurement or crypto-material byte → expect a mismatch.
4. "Refused" = a non-nil error from `VerifyV3At`.

**Phala / RedPill**
1. `npm ci --ignore-scripts` in `clients/verifier-ts`; `git clone` dcap-qvl at
   `v0.7.1`.
2. Genuine report: one GET of
   `https://inference.phala.com/v1/aci/attestation?nonce=<hex>`.
3. Drive the pure functions: `verifyReportBinding(report, nonce)`,
   `verifyComposeMeasurement(report)`, `verifyQuote(report, pccsUrl)`.
   - stale: a report whose `not_after` has passed, or set `options.now` forward;
     also `dcap-qvl verify sample/tdx_quote_outdated` for an out-of-date TCB.
   - replayed: `verifyReportBinding(report, wrongNonce)`.
   - altered: tamper the keyset or `app_compose`.
4. "Refused" = a failed check in the verdict (`computeVerdict().verified === false`)
   or a thrown `AciConnectionError` from `connectAci`.

**NEAR AI**
1. `git clone` inference-sdk at `go/v0.2.1`; `go mod vendor`; use the wasm DCAP
   backend to skip the cargo step.
2. Genuine evidence: one GET of
   `https://cloud-api.near.ai/v1/attestation/report?nonce=<hex>` (gateway) and one
   with `model=...` (model report with the HOPPER payload).
3. Call `VerifyGatewayAttestation` / `VerifyModelAttestation` with a
   `VerificationOptions` whose `QuoteVerifier` and `GPUVerifier` return recorded
   results, so the whole check runs offline.
   - stale/replayed: change the expected nonce → `binding.nonce_mismatch`.
   - altered: tamper `app_compose` or a measurement → MRCONFIGID or RTMR3
     mismatch.
   - relay: feed a CPU quote and a GPU payload from different machines through the
     two stubs, both echoing the test nonce → expect acceptance (the finding).
4. "Refused" = a non-nil `*Error`.

**Nillion**
1. `npm ci --ignore-scripts`; `tsc` to build `dist`.
2. Capture artifacts once (read-only): GET
   `https://api.nilai.nillion.network/nilcc/api/v2/report`, and the matching VCEK
   and `cert_chain` from AMD KDS. Place them where `test/run-tests.js` expects
   (`ART` dir).
3. Run `test/run-tests.js`, which mocks `httpRequest`/`tls.connect`.
   - altered: flip a measurement, a TCB field, or a signature byte in the captured
     report → `attestation_verified: false`.
4. The study's result here is not "refused" but "sent anyway": confirm the node's
   `execute` still returns the inference response when `attestation_verified` is
   false. (Drive `execute` with a mocked inference POST so nothing reaches the
   live service.)

**Maple / OpenSecret**
1. `npm ci --ignore-scripts` (or `bun install`) in `sdk/`.
2. Use the shipped fixture `nitroAttestationDocument2024` (no network needed), or
   GET `https://enclave.trymaple.ai/attestation/<nonce>` once for a fresh doc.
3. Call `authenticate(docB64, awsRoot, nonce)` (or the Rust
   `verify_attestation_document_at`).
   - stale: verify the 2024 fixture at today's clock → expired-certificate throw.
   - replayed: pass a non-matching nonce → nonce throw.
   - altered: flip a PCR or signature byte → chain/signature throw.
4. "Refused" = a thrown error (and, end to end, no session key).

---

## Where I could not confirm something

- **Venice access control.** `api.venice.ai/.../tee/attestation` returned 200 with
  no API key in my single test. The docs show a Bearer key in every example, so I
  cannot promise free access will hold. Capture evidence early; have a key-holder
  on standby only if the free GET stops working.
- **NEAR model-report access.** The model report (with the GPU payload) returned
  200 with no key in my test, although `go/api.go:135` keeps the `Authorization`
  header when a `model` parameter is present. The live gateway may be serving it
  openly today; treat continued free access as unconfirmed.
- **Nillion captured artifacts.** The offline harness expects VCEK, cert-chain and
  a server cert that are not in the repo. I confirmed the report endpoint is public
  and CPU-only, but I did not capture the AMD KDS artifacts.
- **Privatemode evidence.** I confirmed the manifest is public and the verifier is
  offline-capable, but I could not obtain an attestation document without an API
  key, so I could not confirm an end-to-end offline run.
- **Shared Tinfoil conformance fixtures.** Only two malformed-envelope fixtures are
  committed (`verify/conformance/testdata/`); the real cross-SDK fixtures are
  referenced via `TINFOIL_CONFORMANCE_FIXTURES` and were not in the checkout. The
  `capture` tool is the reliable way to get a genuine fixture.
- **Apple / WhatsApp.** I confirmed Apple's source exists but is internal-use
  licensed and platform/log-bound, and I found no WhatsApp verifier. I did not
  attempt to run Apple's VRE.
