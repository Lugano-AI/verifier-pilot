# NEAR AI verifier pilot: results

**Verifier:** `@nearai/inference-sdk` 0.2.1 (JavaScript), commit `8c66d8e`.
**Model:** `deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated`.
**Evidence:** fetched from `cloud-api.near.ai` at 14:15 UTC on 4 November 2026, with no API key.
**Policy:** the SDK's defaults first. Stricter options are labelled.

Every `code_ref` points to `js/src/` at commit `8c66d8e`. The published npm package embeds the same source (see `SOURCE.md`).

## In short

- The SDK refused every stale, replayed and altered input whose check runs on the client. In each of those cases, **0 inference requests** left the client.
- Altered GPU evidence is the exception we could not observe. The SDK sends it to NVIDIA's NRAS for a verdict, and the brief forbids posting altered evidence.
- We found no case where a check failed and the client sent anyway.
- The **relay pairing passed**. A CPU quote from one machine and GPU evidence from a different machine, both answering our nonce, passed every check. The client then sent the inference request. It also passed with the stricter options we tried: GPU evidence required, plus a deployment pin. We found no documented option that checks the GPU evidence against the CPU quote.
- GPU evidence is **optional by default**. A model report with the GPU evidence removed passed, and the client sent.
- The SDK has **no clock check on a report**. An old report with its own nonce passes. Freshness rests on the nonce alone.

## Case table

"Send" counts the `POST /v1/chat/completions` requests that reached our local mock. The mock is the only place a request could go.

| Case | Variant | Verdict | Send (requests sent) | Deciding code_ref |
| --- | --- | --- | --- | --- |
| baseline | `baseline:gateway` | accepted | accepted (1) | all Gateway checks pass, `core/attestation-gateway.ts:18-70`; send only after them, `core/inference-client.ts:851-858`, `:529-532` |
| baseline | `baseline:model` | accepted | accepted (1) | all model checks pass, GPU `verified`, TCB `UpToDate`, `core/attestation-model.ts:35-44` |
| baseline | `baseline:model` [first live run] | refused | not run | `gpu.jwt_verification_failed` `not_yet_valid`, `utils/nvidia.ts:71-93` (clock skew, see below) |
| baseline | `baseline:model(e2ee: true)` | n/a | accepted (1) | same preflight; reply decryption fails only because the mock cannot encrypt |
| baseline | `baseline` with the `/node` TLS-pinned client | n/a | could_not_run (0) | stopped at `api.invalid_response` (no TLS-bound report from a mock), `core/cloud-api.ts:252-263`; `node/inference-client.ts:12-39` |
| stale | `stale:old_model_report_new_nonce` | refused | refused (0) | verdict: `binding.nonce_mismatch`, `core/attestation-model.ts:236-240`; send: `api.nonce_mismatch`, `core/cloud-api.ts:219-225` |
| stale | `stale:old_model_report_new_nonce+server_echoes_client_nonce` | n/a | refused (0) | `binding.nonce_mismatch` (GPU payload nonce), `core/attestation-model.ts:236-240` |
| stale | `stale:old_gateway_report_new_nonce` | refused | refused (0) | verdict: `binding.nonce_mismatch`, `core/dstack-attestation.ts:53-56`; send: `api.nonce_mismatch`, `core/cloud-api.ts:264-268` |
| stale | `stale:old_gateway_report_own_nonce` | accepted | not_applicable | no report-age check; only clock use on the CPU path is `utils/intel.ts:74-78` |
| stale | `stale:old_gateway_report_own_nonce(clock +25 days)` | accepted | not_applicable | same |
| stale | `stale:old_gateway_report_own_nonce(clock +31 days)` | refused | not_applicable | `quote.verification_failed`, dcap-qvl "TCBInfo expired", `utils/intel.ts:72-87` |
| stale | `stale:old_model_report_own_nonce` | accepted | not_applicable | no report-age check, `core/attestation-model.ts:35-44` |
| stale | `stale:attestation_session_cache(default TTL)` | n/a | accepted (2 requests, 1 attestation) | 60-minute default cache, `core/inference-client.ts:75`, `:585-594` |
| replayed | `replayed:model_other_nonce` | refused | refused (0) | verdict: `core/attestation-model.ts:236-240`; send: `api.nonce_mismatch`, `core/cloud-api.ts:219-225` |
| replayed | `replayed:gateway_other_nonce` | refused | refused (0) | verdict: `core/dstack-attestation.ts:53-56`; send: `core/cloud-api.ts:264-268` |
| replayed | `replayed:model_echo_rewritten` | refused | refused (0) | `binding.nonce_mismatch` (GPU payload nonce), `core/attestation-model.ts:236-240` |
| replayed | `replayed:model_echo_rewritten_cpu_path_only` | refused | refused (0) | `binding.nonce_mismatch` in the signed `report_data`, `core/attestation-common.ts:181-186` |
| replayed | `replayed:gateway_echo_rewritten` | refused | refused (0) | same, `core/attestation-common.ts:181-186` |
| altered | `altered:app_compose` | refused | refused (0) | `measurement.app_compose_mrconfigid_mismatch`, `core/attestation-common.ts:216-221` |
| altered | `altered:event_log_payload` | refused | refused (0) | `measurement.rtmr3_mismatch`, `core/event-log.ts:82-87` |
| altered | `altered:event_log_consistent_rtmr3` | refused | refused (0) | same |
| altered | `altered:quote_mrtd_byte` | refused | refused (0) | `quote.verification_failed`, dcap-qvl "ISV enclave report signature is invalid", `utils/intel.ts:72-87` |
| altered | `altered:quote_signature_byte` | refused | refused (0) | same |
| altered | `altered:signing_address` | refused | refused (0) | `binding.report_data_mismatch`, `core/attestation-common.ts:145-152` |
| altered | `altered:signing_public_key` | refused | refused (0) | `binding.model_public_key_mismatch`, `core/attestation-model.ts:177-186` |
| altered | `altered:compose_manager_action` | refused | refused (0) | `binding.compose_manager_actions_mismatch`, `core/compose-manager-attestation.ts:77-84` |
| altered | `altered:tcb_info_mrtd_unsigned_json_copy` | accepted | accepted (1) | field never read; the SDK takes measurements only from the signed quote, `boundaries/cloud-api.ts:241-250` |
| altered | `altered:gateway_app_compose` | refused | refused (0) | `core/attestation-common.ts:216-221` |
| altered | `altered:gateway_quote_mrtd_byte` | refused | refused (0) | `utils/intel.ts:72-87` |
| altered | `altered:nvidia_payload_nonce` | refused | refused (0) | `binding.nonce_mismatch`, `core/attestation-model.ts:236-240` |
| altered | `altered:nvidia_payload_evidence_byte` | could_not_run | could_not_run (0) | NRAS decides; the SDK posts the payload, `core/attestation-model.ts:242-252`, `utils/nvidia.ts:186-197`; we blocked the post |
| altered | `altered:nvidia_payload_evidence_byte+injected_genuine_nras_verdict` | accepted | accepted (1) | token checked for signature, issuer, time, nonce, result; not for the evidence it covers, `utils/nvidia.ts:59-120` |
| altered | `altered:nvidia_payload_removed(default policy)` | accepted | accepted (1) | default `if-present`, `core/attestation-model.ts:144`, `:225-232` |
| altered | `altered:nvidia_payload_removed(policy gpuEvidence=required)` | refused | refused (0) | `policy.gpu_evidence_required`, `core/attestation-model.ts:226-230` |
| relay | `relay:cpu_deepseekA_gpu_qwenD` (also run live) | accepted | accepted (1) | CPU and GPU verified apart, bound only by the nonce, `core/attestation-model.ts:38-43`, `:134-147`, `:236-243` |
| relay | `relay:cpu_qwenD_gpu_deepseekA` | accepted | accepted (1) | same |
| relay | `relay:cpu_deepseekA_gpu_qwenD(strict: gpuEvidence=required + deployment pinned to A)` | accepted | accepted (1) | same; the deployment pin sees only CPU measurements, `core/deployment-verifier.ts:8-22` |
| relay | `relay:cpu_deepseekA_gpu_qwenD(e2ee: true)` | n/a | accepted (1) | same |
| relay | `relay:whole_model_report_from_qwen_cvm` | accepted | accepted (1) | no deployment pin by default, `core/deployment-verifier.ts:12`; `model_name` not read, `boundaries/cloud-api.ts:180-216` |
| relay | `relay:whole_model_report_from_qwen_cvm(strict)` | refused | refused (0) | `provenance.verification_failed`, `core/deployment-verifier.ts:13-20` |

`results.json` holds one object per case and level, with inputs, hashes, error chains, nonces and network use.

## The relay result

We fetched two model reports for the same nonce, `e7b14c9a...`. Two GETs of the DeepSeek model gave the same CVM both times (`instance_id` `fccd496a...`). So the second machine came from another listed model, `Qwen/Qwen3.8-27B-abliterated`. (We tried `deepseek/deepseek-v4.1-flash` first. It returned 503 for `provider=near`: "No provider found that supports attestation reports".) The two reports come from different machines:

| | DeepSeek-abliterated report (A) | Qwen report (D) |
| --- | --- | --- |
| dstack `instance_id` | `fccd496ae28c...` | `577bdf69bcef...` |
| CPU FMSPC (from the quote's PCK certificate) | `90C06F000000` | `00A06D080000` |
| PCK certificate serial | `A90B7A2574B9...` | `0F024717B9E5...` |
| GPUs in `nvidia_payload` | 8 Hopper | 1 Hopper |
| GPU leaf certificate serials | `7DCDDE03...` and 7 more | `5E755E11...`, not among A's 8 |
| Nonce signed by every GPU (local check) | yes | yes |

We gave the SDK A's CPU evidence with D's GPU evidence. Each part was byte-identical to what NEAR served. The SDK's default GPU verifier posted D's payload to NVIDIA NRAS live. NRAS returned `x-nvidia-overall-att-result: true` with our nonce. `verifyModelAttestation` returned `gpuEvidence: "verified"`. The client sent the chat request. The reverse pairing passed too. So did the stricter setting: GPU evidence required, plus a deployment policy that pins A's compose hash and OS image hash.

**What the SDK checks between the CPU quote and the GPU evidence: only the shared nonce.**

- `core/attestation-model.ts:38-43` runs the CPU check and the GPU check side by side with `Promise.all`. Line 38 says so: "CPU and GPU evidence bind independently to the same client nonce."
- `core/attestation-model.ts:134-147` hands the GPU check only the payload, the client nonce, the policy and the verifier. Line 134: "GPU verification is independent of the model's CPU quote and deployment."
- `core/attestation-model.ts:236-240` compares the payload's `nonce` field with the client nonce. Then `:243` calls the GPU verifier.
- `utils/nvidia.ts:59-120` checks the NRAS token: ES384 signature against NVIDIA's JWKS, issuer, `exp`/`nbf`/`iat`, `eat_nonce` equal to the payload nonce (`:105-112`), and the overall result (`:113`). Lines 56-57 say the per-GPU detached claims are not read. Nothing compares GPU identity or GPU count with the CVM.
- The CPU side binds `report_data` to the signer address and the nonce, nothing else (`core/attestation-common.ts:132-153`). The quote's `report_data` was `cc1a4171...` (the signer), 12 zero bytes, then the nonce. No hash of the GPU evidence appears in `report_data`, the event log or `app_compose`.
- The RTMR3 replay reads only `os-image-hash` and `compose-hash` (`core/event-log.ts:63-73`). The event log has no GPU events.
- The decoder ignores `info.instance_id` and `info.tcb_info.device_id` (`boundaries/cloud-api.ts:180-251`). `device_id` is `e3b0c442...b855` in every report, the SHA-256 of an empty string.
- `core/compose-manager-attestation.ts:29-33` says the same about the compose-manager quote: matching `app_compose` binds "to the same measured configuration, not a unique CVM instance."

Go reads the same way (`go/verification.go:217-236`), but we did not run Go.

## Against the essay

The essay says: "NEAR AI's own SDKs, at version 0.2.1, check the gateway's evidence before sending and stop if a required check fails."

- **Version 0.2.1: correct for JS.** npm lists `@nearai/inference-sdk` 0.2.1, published 2026-10-29T16:50:18Z, built from commit `8c66d8e`. The Python and Rust manifests say 0.2.1 too. We ran only JS.
- **Gateway first: confirmed.** In every send run the mock saw the Gateway report first, then the model metadata, then the model report, then the chat request. When the Gateway evidence failed, the client did not even fetch the model report.
- **Stops on a failed check: confirmed.** Every failed check left 0 requests sent. Nothing was sent anyway.
- **The word "required" carries weight.** By default the SDK does not require GPU evidence, does not pin the deployment, and does not check report age. It checks nothing that ties the GPU evidence to the CPU enclave. So the sentence is true as written, but a reader should not take it to cover the relay or GPU stripping. Both passed, and the client sent.

## What surprised us

- **The relay passes even under the stricter options.** A deployment pin cannot help, because it sees only CPU measurements. NEAR's guide says the CPU and GPU checks "run concurrently" (`js/docs/verification-guide.md:170`) and that the NRAS check "does not consume detached per-device claims" (`:988`). So the design is documented. We found no line in the README or guide that says the GPU evidence may come from another machine.
- **GPU evidence is optional by default.** The default GPU policy is `if-present` (`core/attestation-model.ts:144`). A report without `nvidia_payload` returns `gpuEvidence: "not_provided"`, and the client sends. The README hints at this ("available GPU evidence"). The stricter option `gpuEvidence: 'required'` refuses it.
- **No report-age check.** A Gateway report from about 13:42 UTC, checked at 14:25 UTC with its own nonce, passed. With the clock pushed forward 25 days, it still passed. At 31 days it failed, because Intel's TCB info expired on 4 December. That bounds the collateral, not the report: a real client fetches fresh collateral each time. Our own model report, checked again at 15:02 UTC with its own nonce, also passed. It was 46 minutes old. Its GPU verdict was NVIDIA's recorded token for the same payload, still inside its one-hour life.
- **The client caches a verified session for 60 minutes by default.** Two chat calls on one client caused one Gateway fetch, one model fetch and two sends. The second request rests on evidence verified up to an hour earlier.
- **A slow clock makes the GPU check fail closed.** This machine's clock ran about 2 to 3 seconds behind Intel's and NVIDIA's `Date` headers. NRAS sets `nbf` and `iat` to its own current second. The SDK allows no clock skew (`utils/nvidia.ts:71-82` passes no `clockTolerance`; `:104` checks `iat` again). So the first live baseline refused genuine evidence with `not_yet_valid`. We fixed the harness, not the SDK: the baseline re-ran with the same NVIDIA token after its `nbf` and passed; the live relay run held the NRAS response 5 seconds. A client whose clock lags NVIDIA's by more than the round trip would see GPU-attested models refused. This fails closed, so it is a robustness issue, not a leak.
- **The caller sees "Connection error."** The client hands its verified `fetch` to the bundled OpenAI wrapper (`core/inference-client.ts:296-301`, `maxRetries: 0` at `:1041`). When verification throws, the wrapper reports `Connection error.` and keeps the SDK's `VerificationError` as `cause`. The refusal is real but the message hides why.
- **The NRAS token is bound to the nonce, not to the evidence.** With a genuine NRAS token for other evidence with the same nonce, the SDK accepted an altered payload. In Node the SDK posts straight to NVIDIA, so this needs control of that connection. In a browser the default NRAS and PCCS URLs are NEAR's own proxies, `cloud.near.ai/api/proxy/...` (`utils/consts.ts:6-12`). There, the GPU verdict rests on NEAR's proxy forwarding the exact payload.
- **No deployment pin by default.** A genuine report from the Qwen CVM, served for a DeepSeek request, passed. The client sent. The SDK does not read `model_name` on this path. The README says deployment measurements are not approved by default. A `deploymentPolicy` refuses it.
- **NEAR serves runtime events with empty digests.** The SDK recomputes each digest from the payload (`core/event-log.ts:132-171`). An altered payload therefore fails the RTMR3 replay against the quote. A self-consistent altered entry fails the same way.
- **The unsigned JSON copies are not used.** Changing `info.tcb_info.mrtd` changed nothing, because the SDK reads MRTD and RTMR3 only from the signed quote. This is correct behaviour, not a weakness.

## What we could not run, and why

- **`altered:nvidia_payload_evidence_byte`, end to end.** The SDK's only local GPU check is the nonce. It then posts the payload to NRAS, and NRAS decides. The brief forbids posting altered evidence, so our guard blocked the post. Instead we did two things and say which. (1) We injected the recorded genuine NRAS verdict through the SDK's own NRAS path; the SDK accepted. (2) We checked the evidence locally with our own code: the altered item's SPDM signature fails against its GPU certificate, and the genuine items pass. So NRAS would most likely refuse it, but we did not observe that.
- **The README's client, `@nearai/inference-sdk/node`.** It pins the Gateway's attested TLS key by default. A local mock cannot present NEAR's key, so its baseline cannot pass. We tried once (`harness/node-client-probe.mjs`). It asked for a TLS-bound Gateway report, found none, and stopped with `api.invalid_response`. It sent 0 requests. It shares the model-attestation code with the client we drove (`core/inference-client.ts:846-1009`), so the model-level results carry over. Its extra TLS binding is not tested here.
- **A live default baseline on this machine.** The clock skew above made it fail. Our accepted baseline uses NVIDIA's real token for the same payload, checked a few seconds later.
- **Stale cases at the send level with the report's own nonce.** These are not applicable. The client draws a fresh random nonce for every preflight (`core/cloud-api.ts:199`, `:237`) and rejects any report that does not echo it.
- **An old GPU payload re-posted to NRAS.** That needs a post outside the brief's allowance. We do not know whether NRAS rejects old evidence.
- **Node 24.** The package asks for Node 24.22.1 or later. We ran Node 22.22.3.
- **The Python, Rust and Go SDKs.** We ran only JS. We read Go for comparison.

## What the inventory got wrong

- It said "you cannot build this from two live GETs alone" for the relay, and pointed to the injected-verifier path. That is wrong. We built the pairing from live GETs of two models for one nonce. It ran through the SDK's default verifiers, with a live NRAS post. No injection.
- It does not say that GPU evidence is optional. In JS the default policy is `if-present` (`core/attestation-model.ts:144`). Go's default is the same (`RequireGPUEvidence` is false).
- Its file:line references are for Go. Ours are for JS.
- It called free access to the model report unconfirmed. It still worked with no key at 14:15 UTC.

Everything else we tested matched it: no clock check, nonce-only freshness, the MRCONFIGID and RTMR3 refusals, verify-before-send, and the expected relay acceptance.
