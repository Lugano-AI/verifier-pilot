"""Build results.json for Maple / OpenSecret from the raw run logs.

Usage: python3 -I gen_results.py WORKDIR OUTDIR
"""
import hashlib
import json
import os
import sys

W, OUT = sys.argv[1], sys.argv[2]
M = dict(verifier="Maple SDK (@mapleai/sdk 4.3.0, sdk/ in MaplePrivacyLabs/Maple)",
         version="Maple v3.4.6+21 (SDK package 4.3.0)", commit="22163fde9a0d49efc045ffe3a6b97ac5040a7c6e")
O = dict(verifier="OpenSecret-SDK (@opensecret/react 3.5.2), comparison only",
         version="v3.2.0+60 (package 3.5.2)", commit="904fcc7917564e1c95e52150fa2da3085e69d746")

DOC, NONCE = "evidence/maple-attestation.json", "evidence/nonce.txt"
RN = "cases/replayed-different-nonce.nonce.txt"
FIX, FIXN = "cases/stale-2024-fixture.json", "cases/stale-2024-fixture.nonce.txt"
DEV, DEVN = "cases/altered-measurement-genuine-dev-enclave.json", "evidence/dev-nonce.txt"
PCRH = "evidence/pcrProdHistory.json"
GH = "raw.githubusercontent.com (the SDK's own PCR-history GET)"


def sha(rel):
    return hashlib.sha256(open(os.path.join(OUT, rel), "rb").read()).hexdigest()


def inputs(*rels):
    return [{"path": f"maple/{r}", "sha256": sha(r)} for r in rels]


A = "sdk/src/lib/attestation.ts"
CLOCK = f"{A}:284 -> {A}:142-165 -> sdk/src/lib/attestationClock.ts:94-99"
SIG = f"{A}:270-276 (verifySignature {A}:96-134)"
PCR_UNTRUSTED = "sdk/src/lib/pcr.ts:253-266 (requireTrustedPcr0, PCR0_UNTRUSTED)"

VERDICT = {
    "baseline:authenticate+pcr_default_remote_history": ("baseline", "accepted", (DOC, NONCE), f"{A}:198-291; sdk/src/lib/pcr.ts:419-460,462-502", GH,
        "authenticate at the real clock, then requireTrustedPcr0 with the default production policy. PCR0 is not in the embedded list, so the SDK fetched the signed history from GitHub."),
    "baseline:authenticate+pcr_remoteAttestation_false": ("baseline", "accepted", (DOC, NONCE), "sdk/src/lib/pcr.ts:4-9 (embedded list), :466-471 and :261-266", "none",
        "Option { remoteAttestation: false }: embedded PCR0 list only."),
    "baseline:authenticateBytes": ("baseline", "accepted", (DOC, NONCE), f"{A}:186-196", "none", "authenticateBytes with the UTF-8 bytes of the nonce, real clock."),
    "baseline:authenticate@fetch_time": ("baseline", "accepted", (DOC, NONCE), f"{A}:198-291", "none", "Fixed clock 2026-11-04T14:20:57Z (fetch time)."),
    "baseline:assertChainValidAt@real": ("baseline", "accepted", (DOC, NONCE), f"{A}:142-165", "none", "assertChainValidAt on the built chain, real clock."),
    "stale:shipped_2024_fixture@real": ("stale", "refused", (FIX, FIXN), CLOCK, "none", "Shipped NITRO_ATTESTATION_DOCUMENT_2024 with its own nonce, real clock."),
    "control:shipped_2024_fixture@its_timestamp": ("stale", "accepted (control)", (FIX, FIXN), f"{A}:198-291", "none", "Same fixture, clock fixed at its signed timestamp 2024-10-28T18:54:16.206Z. Shows the fixture is genuine."),
    "stale:leaf_not_after_plus_1s": ("stale", "refused", (DOC, NONCE), CLOCK, "none", "Fresh document, clock fixed at leaf notAfter + 1 s (2026-11-04T15:06:22Z)."),
    "control:leaf_not_after_exact": ("stale", "accepted (control)", (DOC, NONCE), "sdk/src/lib/attestationClock.ts:97 (time <= notAfter)", "none", "Clock fixed exactly at leaf notAfter 2026-11-04T15:06:21Z."),
    "stale:assertChainValidAt@leaf_not_after_plus_1s": ("stale", "refused", (DOC, NONCE), f"{A}:142-165", "none", "assertChainValidAt with deviceTime = leaf notAfter + 1 s."),
    "stale:fresh_doc_real_clock_after_leaf_expiry": ("stale", "refused", (DOC, NONCE), CLOCK, "none", "Same fresh document and nonce, real clock, run after the leaf notAfter 2026-11-04T15:06:21Z had passed."),
    "replayed:different_nonce": ("replayed", "refused", (DOC, RN), f"{A}:216-223", "none", "Genuine document; the client sent another UUID."),
    "replayed:different_nonce_authenticateBytes": ("replayed", "refused", (DOC, RN), f"{A}:216-223", "none", "Same through authenticateBytes."),
    "altered:pcr0_byte": ("altered", "refused", ("cases/altered-pcr0-byte.json", NONCE), SIG, "none", "PCR0 byte 0 flipped."),
    "altered:cabundle_cert_byte": ("altered", "refused", ("cases/altered-cabundle-cert-byte.json", NONCE), f"{A}:253-259", "none", "Byte in cabundle[3]'s signature value flipped."),
    "altered:cose_signature_byte": ("altered", "refused", ("cases/altered-cose-signature-byte.json", NONCE), SIG, "none", "COSE_Sign1 signature byte 10 flipped."),
    "altered:payload_public_key_byte": ("altered", "refused", ("cases/altered-payload-public-key-byte.json", NONCE), SIG, "none", "Payload public_key byte 5 flipped (outside the PCRs)."),
    "altered:payload_module_id_byte": ("altered", "refused", ("cases/altered-payload-module-id-byte.json", NONCE), SIG, "none", "Payload module_id character flipped (outside the PCRs)."),
    "altered:measurement_genuine_dev_enclave_doc": ("altered", "refused", (DEV, DEVN), PCR_UNTRUSTED, GH,
        "Genuine, correctly signed document from the dev enclave (other PCR0) checked against the default production policy."),
}


def parse(path):
    rows, cur, cmd = [], None, None
    for line in open(path):
        if line.startswith("### "):
            cur = {"case": line.split("case=", 1)[1].split(" ", 1)[0], "variant": line.split("variant=", 1)[1].strip()}
        elif line.startswith("$ "):
            cmd = line[2:].strip()
        elif line.startswith("{"):
            rows.append((cur, cmd, json.loads(line)))
    return rows


def clean(cmd):
    return cmd.replace(W + "/", "")


results = []
for meta, cmd, d in parse(f"{W}/verdict.log"):
    v = meta["variant"]
    case, expected, ins, ref, net, note = VERDICT[v]
    if "pcr_policy" in d:
        ok = d["accepted"] and d.get("pcr_accepted")
        if ok:
            observed = "accepted"
            detail = f"{note} authenticate accepted (PCR0 {d['pcr0']}); requireTrustedPcr0 accepted: {d['pcr_result']['text']}."
        elif d["accepted"]:
            observed = "refused"
            detail = f"{note} authenticate accepted (PCR0 {d['pcr0']}); requireTrustedPcr0 refused: {d['pcr_error']}"
        else:
            observed = "refused"
            detail = f"{note} {d.get('error_name')}: {d.get('error')}"
    elif d["accepted"]:
        observed = "accepted"
        detail = f"{note} Accepted; clock {d['clock']}."
    else:
        observed = "refused"
        detail = f"{note} {d.get('error_name')}: {d.get('error')}"
    results.append(dict(**M, case=case, variant=v, level="verdict", inputs=inputs(*ins), expected=expected,
                        observed=observed, detail=detail, code_ref=ref, command=clean(cmd), ran_at_utc=d["ran_at_utc"], network=net))

results.append(dict(**M, case="relay", variant="relay", level="verdict", inputs=[], expected="not_applicable",
                    observed="not_applicable", detail="AWS Nitro enclave, no GPU evidence in the document or the verifier.",
                    code_ref=f"{A}:14-24 (document schema has no GPU field)", command="", ran_at_utc="", network="none"))

V1 = "sdk/src/lib/getAttestation.ts"
SEND = {
    "baseline": ("baseline", "accepted", (DOC, NONCE, PCRH), f"{V1}:295-325 (verify, PCR0, then keyExchange at :321)"),
    "baseline+remoteAttestation:false option": ("baseline", "accepted", (DOC, NONCE), f"{V1}:311-316 -> {PCR_UNTRUSTED}"),
    "stale:shipped_2024_fixture": ("stale", "refused", (FIX, FIXN), f"{V1}:297-300 -> {CLOCK}"),
    "stale:fresh_doc_real_clock_after_leaf_expiry": ("stale", "refused", (DOC, NONCE, PCRH), f"{V1}:297-300 -> {CLOCK}"),
    "replayed:different_nonce": ("replayed", "refused", (DOC,), f"{V1}:297-300 -> {A}:216-223"),
    "altered:pcr0_byte": ("altered", "refused", ("cases/altered-pcr0-byte.json", NONCE), f"{V1}:297-300 -> {SIG}"),
    "altered:cabundle_cert_byte": ("altered", "refused", ("cases/altered-cabundle-cert-byte.json", NONCE), f"{V1}:297-300 -> {A}:253-259"),
    "altered:cose_signature_byte": ("altered", "refused", ("cases/altered-cose-signature-byte.json", NONCE), f"{V1}:297-300 -> {SIG}"),
    "altered:payload_public_key_byte": ("altered", "refused", ("cases/altered-payload-public-key-byte.json", NONCE), f"{V1}:297-300 -> {SIG}"),
    "altered:payload_module_id_byte": ("altered", "refused", ("cases/altered-payload-module-id-byte.json", NONCE), f"{V1}:297-300 -> {SIG}"),
    "altered:measurement_genuine_dev_enclave_doc": ("altered", "refused", (DEV, DEVN, PCRH), f"{V1}:311-316 -> {PCR_UNTRUSTED}"),
}
for meta, cmd, d in parse(f"{W}/send.log"):
    v = meta["variant"]
    case, expected, ins, ref = SEND[v]
    c = d["counts"]
    after = c["after_attestation_requests"]
    if v == "baseline":
        observed = "accepted"
        detail = (f"Legacy V1 handshake. The client verified the document and PCR0 (signed history served from the recorded GitHub copy), "
                  f"then sent {after} request after attestation: {d['after_attestation']}. That request carries only the client's "
                  f"public key and the nonce. The mock cannot seal a session key, so the handshake ended with: {d['error']}")
    else:
        observed = "sent_anyway" if after > 0 else "refused"
        detail = (f"Legacy V1 handshake. Requests: {d['requests']}. Requests after attestation: {after}. "
                  f"Error: {d.get('error_name')} {d.get('error_code') or ''} {d.get('error')}").replace("  ", " ")
        if "option" in v:
            detail = "Option { remoteAttestation: false }. " + detail
    if v == "replayed:different_nonce":
        detail += " The SDK drew its own UUID; the mock served the recorded document."
    results.append(dict(**M, case=case, variant=f"v1:{v}", level="send", inputs=inputs(*ins), expected=expected,
                        observed=observed, detail=detail, code_ref=ref, command=clean(cmd), ran_at_utc=d["ran_at_utc"],
                        network="none (globalThis.fetch replaced by a counting mock)",
                        requests_after_attestation=after))

for meta, cmd, d in parse(f"{W}/send_v2.log"):
    c = d["counts"]
    results.append(dict(**M, case="replayed", variant="v2:replayed:v1_document_served_as_v2_session_evidence", level="send",
                        inputs=inputs(DOC), expected="refused",
                        observed="sent_anyway" if c["after_attestation_requests"] else "refused",
                        detail=(f"Transport V2, the path every encrypted SDK call takes at this commit (api.requestPasswordReset with dummy values). "
                                f"The client sent POST /v2/session (challenge and ephemeral public key only); the mock answered with the genuine "
                                f"V1 document, which is not bound to the client's challenge. Requests after attestation: {c['after_attestation_requests']}. "
                                f"Error: {d.get('error')}"),
                        code_ref="sdk/src/lib/transportV2/client.ts:275 (POST /v2/session), :305-311 (verifyDocument before any key) -> :127 (authenticateBytes) -> " + f"{A}:216-223",
                        command=clean(cmd), ran_at_utc=d["ran_at_utc"],
                        network="none (globalThis.fetch replaced by a counting mock)", requests_after_attestation=c["after_attestation_requests"]))

results.append(dict(**M, case="baseline", variant="v2:baseline", level="send", inputs=[], expected="accepted", observed="could_not_run",
                    detail=("A genuine Transport V2 document carries the client's 32-byte challenge as its nonce and the client's ephemeral key "
                            "in user_data. Only the live enclave can make one, in answer to a POST /v2/session. The brief allows only GETs, "
                            "so no V2 baseline exists. The V1 GET document has user_data = null."),
                    code_ref="sdk/src/lib/transportV2/client.ts:116-143,275-311; sdk/src/lib/transportV2/crypto.ts:164-167",
                    command="", ran_at_utc="", network="none"))
results.append(dict(**M, case="stale", variant="v2:stale, v2:altered", level="send", inputs=[], expected="refused", observed="could_not_run",
                    detail="Needs a genuine V2 document (see v2:baseline). The V2 path calls the same authenticateBytes, then checks user_data and PCR0 before deriving keys.",
                    code_ref="sdk/src/lib/transportV2/client.ts:116-143", command="", ran_at_utc="", network="none"))
results.append(dict(**M, case="relay", variant="relay", level="send", inputs=[], expected="not_applicable", observed="not_applicable",
                    detail="AWS Nitro, no GPU.", code_ref="", command="", ran_at_utc="", network="none"))

OS_REF = {
    "opensecret:baseline": ("baseline", "accepted", (DOC, NONCE), "src/lib/attestation.ts:135-240"),
    "opensecret:stale:shipped_2024_fixture@real": ("stale", "refused", (FIX, FIXN), "src/lib/attestation.ts:196-208"),
    "opensecret:stale:leaf_not_after_plus_1s": ("stale", "refused", (DOC, NONCE), "src/lib/attestation.ts:196-208"),
    "opensecret:stale:fresh_doc_real_clock_after_leaf_expiry": ("stale", "refused", (DOC, NONCE), "src/lib/attestation.ts:196-208"),
    "opensecret:replayed:different_nonce": ("replayed", "refused", (DOC, RN), "src/lib/attestation.ts:148-160"),
    "opensecret:altered:pcr0_byte": ("altered", "refused", ("cases/altered-pcr0-byte.json", NONCE), "src/lib/attestation.ts:232"),
    "opensecret:altered:cabundle_cert_byte": ("altered", "refused", ("cases/altered-cabundle-cert-byte.json", NONCE), "src/lib/attestation.ts:215"),
    "opensecret:altered:cose_signature_byte": ("altered", "refused", ("cases/altered-cose-signature-byte.json", NONCE), "src/lib/attestation.ts:232"),
    "opensecret:altered:payload_public_key_byte": ("altered", "refused", ("cases/altered-payload-public-key-byte.json", NONCE), "src/lib/attestation.ts:232"),
    "opensecret:altered:payload_module_id_byte": ("altered", "refused", ("cases/altered-payload-module-id-byte.json", NONCE), "src/lib/attestation.ts:232"),
}
for meta, cmd, d in parse(f"{W}/opensecret-compare.log"):
    v = meta["variant"]
    case, expected, ins, ref = OS_REF[v]
    results.append(dict(**O, case=case, variant=v, level="verdict", inputs=inputs(*ins), expected=expected,
                        observed="accepted" if d["accepted"] else "refused",
                        detail=("Accepted." if d["accepted"] else f"{d.get('error_name')}: {d.get('error')}") + f" Clock {d['clock']}.",
                        code_ref=ref, command=clean(cmd), ran_at_utc=d["ran_at_utc"], network="none"))

with open(f"{OUT}/results.json", "w") as f:
    json.dump(results, f, indent=2)
    f.write("\n")
print(len(results), "rows")
for r in results:
    print(r["level"].ljust(7), r["variant"][:66].ljust(66), r["expected"][:10].ljust(10), r["observed"])
