# Tinfoil (tinfoil-go 511d10c): results

Verifier: `verify.VerifyV3At` / `VerifyV3`, and the client paths `tinfoil.NewEnclaveHTTPClient` and `tinfoil.NewClient`.
Evidence: two genuine SEV-SNP v3 documents from `inference.tinfoil.sh`, fetched 2026-11-04 14:10Z and 14:11Z.
Default policy: 7-day freshness bound, repo pin `tinfoilsh/confidential-model-router`.

## Cases

Send level: "conn" counts the connections the client opened for inference. "req" counts the inference requests the local mock received. Each mode ran separately: EHBP, TLS (the default) and the README quick start (TLS).

| Case | Variant | Verdict | Send (EHBP / TLS / quick start) | Deciding code |
| --- | --- | --- | --- | --- |
| baseline | at capture time; `VerifyV3` at the real clock; second document | accepted (3 of 3) | accepted / accepted / accepted. EHBP: 1 sealed request reached the mock. TLS: 2 and 6 conn, 0 req, because the TLS pin refused the mock's key | `verify/verifier.go:192-275`; `internal/transport/ehbp.go:30-44`; `internal/transport/tls.go:116-130` |
| stale | 1 s past `FreshnessExpiresAt` (2026-11-10T19:38:13Z) | refused, provenance: "freshness witness is stale" | could_not_run with the default policy (needs the real clock past 2026-11-10T19:38:12Z) | `verify/internal/endorsement/freshness.go:115-116` |
| stale | option `WithFreshnessMaxAge(1h)`, real clock | not run | refused / refused / not run. 0 conn, 0 req | same, through `EnclaveOptions.Verifier` |
| stale | 1 s past AMD CRL next_update (2026-12-09T01:00:01Z) | refused. Default: freshness check. With a 10-year freshness option: "amd-crl collateral is outside its validity window" | not run | `freshness.go:115-116`; `verify/internal/quote/sev/authenticate.go:192-194` |
| stale | 1 s past VCEK notAfter (2033-08-24T19:19:37Z) | refused. Default: freshness check. With the option: the CRL window check | not run | same two lines; the VCEK check is never reached |
| replayed | genuine document, other nonce | refused, envelope: "challenge nonce does not match" | refused (3 of 3). SDK drew its own nonce; 0 conn, 0 req | `verify/document/document.go:498-499` |
| replayed | challenge nonce and report_data rewritten for the new nonce | refused, policy: quote REPORT_DATA mismatch | refused (3 of 3). 0 conn, 0 req | go-sev-guest `validate/validate.go:361` via `sev/expectations.go:45,59` |
| altered | SEV-SNP MEASUREMENT byte | refused, quote: ECDSA verification failure | refused (3 of 3). 0 conn, 0 req | go-sev-guest `verify/verify.go:534` via `sev/authenticate.go:277` |
| altered | SEV-SNP REPORT_ID byte (quote byte) | refused, quote: ECDSA verification failure | refused (3 of 3) | same |
| altered | SEV-SNP signature R byte | refused, quote: ECDSA verification failure | refused (3 of 3) | same |
| altered | HPKE key in crypto_material | refused, envelope: crypto_material hash mismatch | refused (3 of 3) | `document.go:504-505` |
| altered | HPKE key, hash and report_data recomputed | refused, policy: REPORT_DATA mismatch | refused (3 of 3) | `validate.go:361` |
| altered | TLS key, hash and report_data recomputed | refused, policy: REPORT_DATA mismatch | refused (3 of 3) | `validate.go:361` |
| relay | GPU pairing | not_covered | not_covered | `verify/verifier.go:215-275`; `document.go:415-425` |

Controls, all accepted as designed: 1 s before CRL next_update with the 10-year option; and exactly at `FreshnessExpiresAt`.

On every refused send row the client returned no client object. It fetched the document twice (one retry), opened no inference connection, and the mock received no inference request. Across all 29 send runs the mock received exactly one inference request: the EHBP baseline. Its body was sealed (139 bytes, plaintext prompt not visible).

## Freshness on this document

- The default bound is 7 days (`verify/internal/endorsement/freshness.go:17`, `MaxFreshnessAge`).
- Freshness witnesses were logged in Rekor at 2026-11-03T19:38:12Z (platform) and 2026-11-03T21:03:01Z (code).
- `FreshnessExpiresAt` was 2026-11-10T19:38:12Z: the older witness plus 7 days. At capture that left about 6 days 5.5 hours.
- Other windows: AMD CRL 2026-10-27T06:22:46Z to 2026-12-09T01:00:00Z. VCEK 2026-08-24 to 2033-08-24. ASK and ARK to 2047.

## What surprised me

- `VerifyV3At` itself refuses stale witnesses. It does not only return `FreshnessExpiresAt` for the caller. The error is a `VerificationError` at the provenance layer, not `ErrFreshnessExpired`. `ErrFreshnessExpired` comes only from the client package.
- At the exact instant `FreshnessExpiresAt`, `VerifyV3At` accepts. It tests age with `>`. The client's own check (`internal/enclave/enclave.go:172`, `!time.Now().Before(...)`) refuses that same instant. This is a one-instant boundary. The client still refuses.
- The freshness check runs before the quote check. With the default 7-day policy, any clock past the CRL or VCEK window is refused for freshness first. Only a looser freshness option lets the CRL window decide. On this document the VCEK validity check cannot be reached, because the CRL window is narrower on both sides and is checked first.
- A changed measurement byte fails on the report signature, not on a measurement compare. The measurement sits inside the signed report.
- The v3 format has a `device_evidence` section and an NVIDIA GPU format name. The verifier binds the section's hash into REPORT_DATA but never appraises it. On this document the section was empty.
- In the default TLS mode a mock cannot show a positive send. The client pins the connection to the attested TLS key, so it refused the mock even with genuine evidence. EHBP mode, and the count of inference connections, separate the two refusals.

## What I could not run

- `stale` at send level with the default policy. The client reads the real clock and has no clock hook. The document stays fresh until 2026-11-10T19:38:12Z. I ran the stricter `WithFreshnessMaxAge(1h)` option instead. Both client modes refused with 0 inference connections.
- A positive send in TLS mode. The mock cannot hold the enclave's TLS key.
- The quick start's router discovery against Tinfoil's real router list. The mock answered `[]`, so the client used its fallback, `inference.tinfoil.sh`. Router candidates go through the same `Enclave.VerifyOnce` and `VerifyV3`.
- `tinfoil-python` and `tinfoil-node`. They were outside this run.

## Where the inventory was wrong or imprecise

- Commit `511d10c` is not the tag `v0.17.0-rc.7`. The tag is `d6ce494`, one commit earlier. The extra commit changes conformance files only.
- The inventory says `VerifyV3At` past `FreshnessExpiresAt` returns `ErrFreshnessExpired`. It returns a provenance `VerificationError` ("freshness witness is stale"). `ErrFreshnessExpired` belongs to `internal/enclave`.
- The inventory says freshness is enforced at `internal/enclave/enclave.go:171-176`. It is enforced there and also inside the verifier (`freshness.go:115-116`).
- "Flip a measurement → measurement mismatch": the observed refusal is the report signature.
- "No GPU/NVIDIA checks exist": true for checks. But the document format has a GPU evidence slot that the verifier hash-binds and does not appraise.
- Line numbers I checked otherwise matched: `verifier.go:177,192`, `enclave.go:102,171`, `enclave_client.go:94,99`, `fetch.go:25`, `document.go:338,497,498`, `options.go:19,37`, `sev/authenticate.go:170,188-194`.
