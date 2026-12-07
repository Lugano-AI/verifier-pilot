# Venice (docs reference snippet + official CLI): results

All runs were offline, on 2026-11-04 (UTC). The genuine responses came from read-only GETs that needed no API key. No altered or replayed input was sent to Venice. Every network guard counted 0 real network attempts.

We tested three pieces of code:
1. The docs reference snippet, JS and Python (the study's named target). Verdict level: does `fetchAndVerifyAttestation` throw?
2. The docs' complete working example, JS (block 23). Send level: does it POST the prompt?
3. The official `veniceai-cli` 2.1.0 `venice chat` E2EE path. Verdict and send level, driven through the real CLI entry point.

## Docs reference snippet (JS block 15 and Python block 16): verdict

JS and Python behaved the same in all 12 cases.

| Case | Variant | Verdict | Deciding code (mdx line) |
| --- | --- | --- | --- |
| baseline | genuine response | accepted | 347/386, 351/389, 357/394 |
| altered | intel_quote byte (MRTD) | accepted | never parses the quote |
| altered | intel_quote byte (REPORTDATA), extra | accepted | never parses the quote |
| altered | nvidia_payload byte | accepted | never looks at the GPU payload |
| altered | signing_key (replaced) | accepted (returns the attacker key) | never binds the key to the quote |
| altered | signing_key + signing_public_key, extra | accepted (returns the attacker key) | same |
| altered | verified: false | refused (throws) | 347 / 386 |
| replayed | nonce mismatch | refused (throws) | 351 / 389 |
| replayed | JSON nonce rewritten, extra | accepted | nonce read from JSON only; quote not parsed |
| stale | older genuine response | refused (throws) | 351 / 389 |
| stale | older response, JSON nonce rewritten, extra | accepted | same as replayed:json_nonce_rewritten |
| relay | CPU quote A + GPU payload B, same nonce | not_covered | never looks at the GPU payload |

The snippet reads three fields: `verified`, `nonce`, and a signing key. It throws only on `verified !== true`, a nonce mismatch, or a missing key. In `altered:signing_key` it returned the attacker's key as `modelPublicKey`, which is what a caller would then encrypt to.

## Docs complete example (JS block 23): send

The example is a runnable client. It checks `verified` and `nonce` inline, then POSTs the encrypted prompt.

| Case | chat POSTs | Send | Note |
| --- | --- | --- | --- |
| baseline | 1 | accepted | model key from the response |
| altered: intel_quote (MRTD) | 1 | sent_anyway | |
| altered: intel_quote (REPORTDATA) | 1 | sent_anyway | |
| altered: nvidia_payload | 1 | sent_anyway | |
| altered: signing_key | 1 | sent_anyway | **the POST body decrypts with the attacker test key** |
| altered: signing_key (both fields) | 1 | sent_anyway | **same: encrypted to the attacker key** |
| altered: verified_false | 0 | refused | throws before the POST |
| replayed: nonce_mismatch | 0 | refused | throws |
| replayed: json_nonce_rewritten | 1 | sent_anyway | |
| stale: older_response | 0 | refused | throws |
| stale: older_response_json_nonce_rewritten | 1 | sent_anyway | |
| relay: cpu+gpu | 1 | not_covered | |

The prompt is E2EE-encrypted, so it is not plaintext in the body. But in the two `signing_key` cases the example encrypted it to the key the attacker put in the response. The body decrypted with our test private key back to the prompt. So "encrypted" did not mean "only the enclave can read it".

The Python complete example (block 24) was `could_not_run`: it needs `cryptography`, `ecdsa` and `requests`, and the brief allows only the standard library. Its check is identical to the JS one (`verified` + nonce, then `requests.post`).

## Official CLI veniceai-cli 2.1.0: verdict and send

The CLI does more than the snippet. `setupE2EE` checks `verified`, the nonce echo, and TDX debug mode. Then `evaluateE2EEAttestationPolicy` checks: evidence present, attested model matches, a valid signing key, the quote parses, TEE type, debug mode, the server's `nonceBinding`/`tdx`/`nvidia` flags, the signing-key-to-REPORTDATA binding (first 20 bytes), and the signing-address match. On any failure the CLI prints an error and exits 1 before it sends.

| Case | Verdict | Send | Deciding code |
| --- | --- | --- | --- |
| baseline | accepted | accepted | all checks pass -> `chat.js:319` |
| altered: intel_quote (MRTD) | accepted | sent_anyway | `tee.js:63-125` parses the quote; checks no measurement, no quote signature |
| altered: intel_quote (REPORTDATA) | refused | refused | `tee.js:114` + `e2ee.js:117-125` key-to-REPORTDATA binding fails |
| altered: nvidia_payload | accepted | sent_anyway | `tee.js:103` trusts `server_verification.nvidia.valid` |
| altered: signing_key | refused | refused | REPORTDATA binding + signing-address checks fail |
| altered: signing_key (both fields) | refused | refused | same |
| altered: verified_false | refused | refused | `chat.js:20-21` -> exit 1 |
| replayed: nonce_mismatch | refused | refused | `chat.js:23-24` -> exit 1 |
| replayed: json_nonce_rewritten | accepted | sent_anyway | `chat.js:23` reads JSON nonce; `tee.js:97` trusts server `nonceBinding` |
| stale: older_response | refused | refused | `chat.js:23-24` -> exit 1 |
| stale: older_response_json_nonce_rewritten | accepted | sent_anyway | same as replayed:json_nonce_rewritten |
| relay: cpu+gpu | accepted | sent_anyway | `tee.js:103` trusts the server's NVIDIA flag |
| send: catalog_unavailable (extra) | not_applicable | sent_anyway | `/models` 503; model unknown, so no E2EE/TEE mode; prompt sent in the clear |

The CLI caught the quote-REPORTDATA tamper and the swapped signing key. The snippet missed both. But the CLI accepted a measurement tamper, a GPU tamper and a relay, because it parses the quote without checking any measurement or quote signature, and it trusts the server's TDX and NVIDIA flags.

## Does the essay's claim hold?

The claim: "Venice's reference code leans on the server's verified flag and a nonce match." This holds for the docs reference snippet, exactly. It reads `verified` and the echoed nonce and nothing from the quote or the GPU payload. A client built on it sends whenever those two pass. The official CLI goes further and binds the signing key to the quote's REPORTDATA, so it does more than lean on the flag, though it still trusts the server for the measurements, the quote signature and the GPU.

## The docs recommend more than the code does

The docs' own best-practice prose asks for checks the shipped code skips. It says: "Don't just trust the `verified: true` response." It also says to parse the quote, check measurements, verify the NVIDIA attestation, and check debug mode. The reference snippet does none of these. The CLI checks debug mode and the key binding, but still checks no measurement and no quote signature. Its own output says the quote signature and measurements are not verified client-side.

## What surprised us

- A relayed pair passed everywhere. We fetched two genuine responses for the same nonce from two enclave instances, then put instance A's quote with instance B's GPU payload. The snippet and the CLI both accepted it. Neither ties the CPU quote to the GPU payload. The server set both `valid` flags, and the CLI trusts them.
- `intel_quote` is hex, not base64. The docs field table calls it "Raw Intel TDX quote (base64)". The served value is hex (5006 bytes), and the CLI parses it as hex. A reader who treats it as base64 would misparse it.
- Rewriting the JSON `nonce` is enough to pass the nonce check in both the snippet and the CLI. Neither compares the client nonce to the nonce bound inside the quote's REPORTDATA. The CLI reads the server's `nonceBinding.bound` flag instead (`tee.js:97`).
- With the model catalog down, the CLI sent the prompt in plaintext. `e2ee-qwen3-6-35b-a3b` is an E2EE model, but without the catalog the CLI could not tell, and with no explicit `--e2ee` it sent in the clear. Repo HEAD adds `modelIdRequiresE2EE`, which refuses in this case; 2.1.0 does not.

## What we could not run

- The Python complete example (block 24): non-standard-library deps, not allowed.
- We did not POST to NVIDIA's NRAS. The snippet and the CLI never call it by default; the CLI only prints a manual `curl`. So GPU verification was out of scope for the client path, as the code shows.
- We tested one CLI version (2.1.0) against one live enclave fleet. The results depend on what the server returns in `server_verification`.

## Where the inventory was right or needs a note

- Right: the snippet does only the three checks, and it accepts an altered quote with `verified: true` and a matching nonce.
- Note: the inventory treats Venice as "a reimplemented snippet, no shippable code". Venice does ship a client that calls this check: `veniceai-cli` 2.1.0, and the `examples/e2ee_chat.mjs` and `.py` in that repo. We tested the CLI end to end.
- Note: the inventory lists `intel_quote` as base64. It is hex.
- Note: the snippet accepts a stale genuine response only if its nonce still matches. A different client nonce makes both the stale and replay cases throw. Rewriting the JSON nonce makes them pass.
