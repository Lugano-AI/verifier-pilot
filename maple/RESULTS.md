# Maple / OpenSecret (Maple SDK 22163fde): results

Verifier: `authenticate`, `authenticateBytes`, `assertChainValidAt` and `requireTrustedPcr0` in `sdk/src/lib/`. Send level: the legacy V1 handshake `getAttestationWithDependencies`, and the Transport V2 path that every encrypted SDK call takes at this commit.
Evidence: one genuine AWS Nitro document from `enclave.trymaple.ai` (fetched 2026-11-04T14:20:53Z, nonce `74618ffc-b440-4503-b3a0-f360989da6e4`); one genuine dev-enclave document from `enclave.secretgpt.ai`; the SDK's shipped 2024 production document.
Default policy: production PCR0 trust (embedded list, then the signed history on GitHub); certificate validity on the device clock with a 5-minute notBefore leeway.

## Cases

Send level: "after" counts the requests the client sent after it received the attestation document.

| Case | Variant | Verdict | Send | Deciding code |
| --- | --- | --- | --- | --- |
| baseline | fresh document, its nonce, real clock; PCR0 by the default policy | accepted. PCR0 matched the signed remote history, fetched by the SDK's own GET from GitHub | V1: accepted. 1 request after: `POST /key_exchange` (client public key and nonce only). V2: could_not_run | `attestation.ts:198-291`; `pcr.ts:419-502`; `getAttestation.ts:295-325` |
| baseline | `authenticateBytes`; fixed clock at fetch time; `assertChainValidAt` | accepted (3 of 3) | not run | `attestation.ts:186-196, 142-165` |
| baseline | option `remoteAttestation: false` | `authenticate` accepted; PCR0 refused (`PCR0_UNTRUSTED`) | V1: refused, 0 after | `pcr.ts:261-266, 466-471` |
| stale | shipped 2024 fixture, real clock | refused: `AttestationClockSkewError` ("about 737 days ahead") | V1: refused, 0 after | `attestation.ts:284` -> `:142-165` -> `attestationClock.ts:94-99` |
| stale | fresh document, fixed clock at leaf notAfter + 1 s (15:06:22Z) | refused: `AttestationClockSkewError` (also through `assertChainValidAt` directly) | not run with a fixed clock | same |
| stale | fresh document, same nonce, real clock at 15:06:34Z (13 s after leaf notAfter) | refused: `AttestationClockSkewError` ("about 46 minutes ahead") | V1: refused, 0 after | same |
| replayed | genuine document, other UUID | refused: nonce mismatch (`authenticate` and `authenticateBytes`) | V1: refused, 0 after (SDK drew its own UUID). V2: refused, 0 after (the GET document is not bound to the V2 challenge) | `attestation.ts:216-223` |
| altered | PCR0 byte | refused: "Signature verification failed." | V1: refused, 0 after | `attestation.ts:270-276` |
| altered | cabundle[3] certificate byte | refused: "Certificate chain length does not match length of cabundle." | V1: refused, 0 after | `attestation.ts:253-259` |
| altered | COSE signature byte | refused: signature | V1: refused, 0 after | `attestation.ts:270-276` |
| altered | payload byte outside the PCRs: `public_key`; `module_id` | refused: signature (2 of 2) | V1: refused, 0 after (2 of 2) | `attestation.ts:270-276` |
| altered | genuine dev-enclave document (other PCR0, valid signature) | `authenticate` accepted; PCR0 refused (`PCR0_UNTRUSTED`) | V1: refused, 0 after | `pcr.ts:253-266` |
| relay | GPU pairing | not_applicable (Nitro, no GPU) | not_applicable | |

Controls, accepted as designed: the 2024 fixture at its own signed timestamp; the fresh document at exactly the leaf notAfter (15:06:21Z).

OpenSecret-SDK 904fcc7 (`@opensecret/react` 3.5.2), comparison only, `authenticate` at `src/lib/attestation.ts:135`: baseline accepted; 2024 fixture refused ("Certificate is expired."); leaf notAfter + 1 s refused; the real-clock run at 15:06:34Z refused ("Certificate is expired."); replayed refused; all five altered documents refused, with the same messages as Maple.

## PCR0 check

- The fresh document's PCR0 is `db70ca1d96a458cc...29da`.
- It is not in the SDK's embedded list at this commit (`pcr.ts:4-9`, two values approved 2026-10-09 and 2026-10-11).
- It is in the signed history at `raw.githubusercontent.com/MaplePrivacyLabs/Maple/master/services/opensecret/pcrProdHistory.json`, entry timestamp 2026-11-04T08:30:16Z. The SDK checks each entry's signature against a pinned P-384 key (`pcr.ts:24-25`, check at `pcr.ts:383`).
- So I ran the PCR0 check with the default policy and the remote history fetched by GET from GitHub. The SDK made that GET itself. I did not pass explicit `pcr0Values`.

## What surprised me

- At this commit the SDK no longer uses `getAttestation.ts` on its send path. Since `6c8a89ba` (2026-09-14) every encrypted call goes through Transport V2 (`encryptedApi.ts:226` -> `transportV2/runtime.ts` -> `TransportV2Client.establish`, `transportV2/client.ts:238`). The provider's `getAttestation` now maps to `getTransportV2PublicAttestation`. The V1 function still exists and still fails closed, but it is legacy.
- Transport V2 binds more than V1. The document must carry the client's 32-byte challenge as its nonce and the client's ephemeral key in `user_data` (`transportV2/client.ts:116-143`, checked at `:305` before any key is derived). A GET-fetched document cannot pass it, so a V2 baseline needs a POST to the live enclave.
- With `remoteAttestation: false`, the SDK refuses the genuine production document. The embedded PCR0 list is older than the running image. The default policy therefore depends on a live GET to GitHub. If that GET fails, the SDK reports no match and refuses. This is fail-closed, by design.
- Freshness is the nonce plus certificate validity on the device clock. The leaf certificate on this document was valid for about 3 hours (12:06:18Z to 15:06:21Z) and had 45 minutes left at fetch. The document's own signed timestamp is used only to explain clock errors.
- Every altered byte inside the signed payload (PCR0, `public_key`, `module_id`) fails on the COSE signature first. The PCR0 policy only decides for a correctly signed document with an unapproved image.
- Maple's checks run in this order: nonce, pinned root, chain, signature, then the clock. OpenSecret's older code checks the clock before the chain length and the signature.

## What I could not run

- Transport V2 baseline, stale and altered at send level. A genuine V2 document needs a POST to `/v2/session` on the live enclave. The brief allows only GETs. I ran V2 with the GET document instead: the client refused it (nonce mismatch) and sent nothing after `POST /v2/session`.
- A positive end-to-end V1 session. The mock cannot seal a session key to the client, so the handshake stops after `key_exchange` with "Failed to decrypt a valid session key."
- The Rust SDK (`sdk/rust`). Its clock-injectable `verify_attestation_document_at` (`attestation.rs:96`) is private, not public API.
- The 5-minute notBefore leeway was not tested.

## Invalid runs

Two early dev-document runs failed with "Root cert does not match first cert". The cause was my shell: zsh did not split a `$PRE` variable, so Bun did not load the DER loader, and the pinned root arrived as a file path string. A run without preloads reproduced the error. With the loader, the same document passed `authenticate`. The bad output is kept in `RUN-LOG.txt` under "INVALID" and is not in `results.json`.

## Where the inventory was wrong or imprecise

- Commit `22163fde` is not the tag `v3.4.6`. It is 21 commits later. The SDK package version there is 4.3.0. OpenSecret-SDK `904fcc7` is 60 commits after `v3.2.0`, with package version 3.5.2.
- "The handshake in `getAttestation.ts`": outdated. The SDK's send path is Transport V2 (`transportV2/client.ts:238-349`), which calls `authenticateBytes`, then checks the challenge, the key binding in `user_data` and PCR0 before it derives any key.
- Line numbers for nonce (`:156-161`), root (`:167-173`), chain (`:184-191`) and clock (`:198-211`) match OpenSecret-SDK's file. In Maple they are `:216-223`, `:228-235`, `:246-259` and `:284` with `:142-165`. `verifyAttestation` is at `:322`, `isLocalDevelopmentApiUrl` at `:302`, `validatePcr0Hash` at `pcr.ts:462`.
- The remote PCR history is `raw.githubusercontent.com/MaplePrivacyLabs/Maple/master/services/opensecret/pcr*History.json`, not `OpenSecretCloud/opensecret`.
- "Pass explicit `pcr0Values` or set `remoteAttestation: false` to avoid the GitHub fetch": the second refuses the live image at this commit.
- "Use `npm ci --ignore-scripts`": Maple's `sdk/` has no `package-lock.json`. Bun with a frozen lockfile works.
- "Rust `_at` variant lets you set the time": it exists but is private.
