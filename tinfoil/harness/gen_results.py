"""Build results.json for Tinfoil from the raw run logs.

Usage: python3 -I gen_results.py WORKDIR OUTDIR
Reads WORKDIR/runs/verdict.log and WORKDIR/runs/send.log, hashes the
deliverable copies of the inputs in OUTDIR, and writes OUTDIR/results.json.
"""
import hashlib
import json
import os
import sys

W, OUT = sys.argv[1], sys.argv[2]
VERIFIER = "tinfoil-go (verify package and enclave client)"
VERSION = "v0.17.0-rc.7+1 (module github.com/tinfoilsh/tinfoil-go)"
COMMIT = "511d10c2a2d8450097f196eece86f524f1c06bf5"
VERDICT_RAN = open(f"{W}/runs/verdict-ran-at.txt").read().strip()

GEN = "evidence/tinfoil-v3-capture.json"
NONCE = "evidence/nonce-capture.txt"
RNONCE = "cases/replayed-different-nonce.nonce.txt"


def sha(rel):
    return hashlib.sha256(open(os.path.join(OUT, rel), "rb").read()).hexdigest()


def inputs(*rels):
    return [{"path": f"tinfoil/{r}", "sha256": sha(r)} for r in rels]


FRESH = "verify/internal/endorsement/freshness.go:115-116"
CRL = "verify/internal/quote/sev/authenticate.go:192-194"
NONCE_REF = "verify/document/document.go:498-499"
CM_REF = "verify/document/document.go:504-505"
RD_REF = ("go-sev-guest@v0.0.0-20260818055935-bec7bdb637fd validate/validate.go:361, "
          "called via verify/internal/quote/sev/expectations.go:45,59 and verify/verifier.go:252")
SIG_REF = ("go-sev-guest@v0.0.0-20260818055935-bec7bdb637fd verify/verify.go:534, "
           "called via verify/internal/quote/sev/authenticate.go:277")
ACCEPT_REF = "verify/verifier.go:192-275"

# variant -> (case, expected, inputs, code_ref, note)
V = {
    "baseline:capture_time": ("baseline", "accepted", (GEN, NONCE), ACCEPT_REF, "VerifyV3At at the capture instant 2026-11-04T14:10:42Z."),
    "baseline:now_VerifyV3": ("baseline", "accepted", (GEN, NONCE), "verify/verifier.go:177-179", "VerifyV3 with the real clock, about 4 minutes after capture."),
    "baseline:second_document": ("baseline", "accepted", ("evidence/tinfoil-v3-curl.json", "evidence/nonce-curl.txt"), ACCEPT_REF, "Second genuine document, fetched by curl, at its fetch time."),
    "stale:freshness_expired": ("stale", "refused", (GEN, NONCE), FRESH + " via verify/verifier.go:311", "Default 7-day bound; clock 2026-11-10T19:38:13Z, 1 s past FreshnessExpiresAt."),
    "stale:freshness_at_expiry_instant": ("stale", "accepted (boundary control: VerifyV3At bounds age with '>', the client's own check refuses this instant)", (GEN, NONCE), FRESH + "; client side internal/enclave/enclave.go:172", "Clock exactly FreshnessExpiresAt 2026-11-10T19:38:12Z."),
    "stale:crl_next_update_passed": ("stale", "refused", (GEN, NONCE), FRESH + " via verify/verifier.go:307", "Default policy; clock 2026-12-09T01:00:01Z, 1 s past the AMD CRL next_update. The freshness check runs first and decides."),
    "stale:crl_next_update_passed+freshness_max_age_10y": ("stale", "refused", (GEN, NONCE), CRL, "Option verify.WithFreshnessMaxAge(87600h) so the CRL window decides; clock 2026-12-09T01:00:01Z."),
    "control:crl_next_update_minus_1s+freshness_max_age_10y": ("stale", "accepted (control)", (GEN, NONCE), ACCEPT_REF, "Same option; clock 2026-12-09T00:59:59Z, 1 s before next_update. Shows the CRL boundary decides the row above."),
    "stale:vcek_not_after_passed": ("stale", "refused", (GEN, NONCE), FRESH + " via verify/verifier.go:307", "Default policy; clock 2033-08-24T19:19:37Z, 1 s past the VCEK notAfter. The freshness check decides."),
    "stale:vcek_not_after_passed+freshness_max_age_10y": ("stale", "refused", (GEN, NONCE), CRL, "Option WithFreshnessMaxAge(87600h); the CRL window check (before the certificate checks) decides. The VCEK validity check is never reached."),
    "replayed:different_nonce": ("replayed", "refused", (GEN, RNONCE), NONCE_REF, "Genuine document, verifier told the client sent another nonce."),
    "replayed:nonce_field_rewritten": ("replayed", "refused", ("cases/replayed-nonce-field-rewritten.json", RNONCE), RD_REF, "challenge.nonce and report_data rewritten for the new nonce; the signed quote still binds the old REPORT_DATA."),
    "altered:measurement_byte": ("altered", "refused", ("cases/altered-measurement-byte.json", NONCE), SIG_REF, "SEV-SNP MEASUREMENT byte flipped; the VCEK signature over the report fails."),
    "altered:quote_byte": ("altered", "refused", ("cases/altered-quote-byte.json", NONCE), SIG_REF, "SEV-SNP REPORT_ID byte flipped."),
    "altered:signature_byte": ("altered", "refused", ("cases/altered-signature-byte.json", NONCE), SIG_REF, "SEV-SNP signature R byte flipped."),
    "altered:crypto_material_hpke_key": ("altered", "refused", ("cases/altered-crypto-material-hpke-key.json", NONCE), CM_REF, "HPKE key changed in crypto_material; endorsed hash left as it was."),
    "altered:crypto_material_hpke_key_rehashed": ("altered", "refused", ("cases/altered-crypto-material-hpke-key-rehashed.json", NONCE), RD_REF, "HPKE key changed, endorsed hash and report_data recomputed; only the signed quote disagrees."),
    "altered:crypto_material_tls_key_rehashed": ("altered", "refused", ("cases/altered-crypto-material-tls-key-rehashed.json", NONCE), RD_REF, "TLS key fingerprint changed, hash and report_data recomputed."),
}


def parse(path):
    rows, cur, cmd = [], None, None
    for line in open(path):
        if line.startswith("### "):
            cur = dict(kv.split("=", 1) for kv in line[4:].split())
        elif line.startswith("$ "):
            cmd = line[2:].strip()
        elif line.startswith("{"):
            rows.append((cur, cmd, json.loads(line)))
    return rows


results = []
for meta, cmd, d in parse(f"{W}/runs/verdict.log"):
    v = meta["variant"]
    case, expected, ins, ref, note = V[v]
    if v.startswith("control:"):
        v = v  # keep the control label
    if d["accepted"]:
        observed = "accepted"
        detail = f"{note} Accepted; FreshnessExpiresAt={d.get('freshness_expires_at')}, code_tag={d.get('code_tag')}, measurement={d.get('enclave_measurement', '').split()[-1]}."
    else:
        observed = "refused"
        detail = f"{note} {d['error_type']} layer={d.get('layer')}: {d['error']}"
    results.append({
        "verifier": VERIFIER, "version": VERSION, "commit": COMMIT,
        "case": case, "variant": v, "level": "verdict",
        "inputs": inputs(*ins), "expected": expected, "observed": observed,
        "detail": detail, "code_ref": ref,
        "command": "tinfoilpilot " + cmd.split("tinfoilpilot ", 1)[1].replace(W + "/", ""),
        "ran_at_utc": VERDICT_RAN, "network": "none",
    })

results.append({
    "verifier": VERIFIER, "version": VERSION, "commit": COMMIT,
    "case": "relay", "variant": "relay", "level": "verdict", "inputs": [],
    "expected": "not_covered if no GPU evidence is checked", "observed": "not_covered",
    "detail": ("The verify package appraises no GPU evidence. The v3 format has a device_evidence section, and an "
               "NVIDIA format constant exists, but DeviceEvidenceItems has no caller and verifyV3 has no device stage. "
               "The section is only hash-bound into REPORT_DATA. On the captured document device_evidence.items is []."),
    "code_ref": "verify/verifier.go:215-275; verify/document/document.go:53-54, 415-425, 503-509",
    "command": "grep -rn 'DeviceEvidenceItems|NvidiaGPU|nvidia' (no consumer outside verify/document)",
    "ran_at_utc": VERDICT_RAN, "network": "none",
})

# ---- send level ----
SEND_REF_REFUSE = ("enclave_client.go:99-100 (NewEnclaveHTTPClient returns nil) <- internal/transport/verification.go:107-131 "
                   "(no state published on error) <- internal/enclave/enclave.go:112-166 (fetch, VerifyV3, retry once)")
QS_REF_REFUSE = "client.go:21-25 -> router_client.go:93-95 -> " + SEND_REF_REFUSE
MODE_NOTE = {
    "enclave-ehbp": "NewEnclaveHTTPClient with TransportModeEHBP (documented non-default mode), then one POST /v1/chat/completions.",
    "enclave-tls": "NewEnclaveHTTPClient with the default TransportModeTLS, then one POST /v1/chat/completions.",
    "quickstart": "README quick start: tinfoil.NewClient(ctx) then Chat.Completions.New; router list mocked as [] so the client falls back to inference.tinfoil.sh.",
}
SEND_CASE_INPUTS = {
    "baseline": (GEN, NONCE),
    "replayed:different_nonce": (GEN,),
    "replayed:nonce_field_rewritten": ("cases/replayed-nonce-field-rewritten.json", RNONCE),
    "stale:freshness_max_age_1h_option": (GEN, NONCE),
}
for meta, cmd, d in parse(f"{W}/runs/send.log"):
    v, mode = meta["variant"].rsplit("/", 1)
    case = meta["case"]
    if v in SEND_CASE_INPUTS:
        ins = SEND_CASE_INPUTS[v]
    else:
        ins = (f"cases/altered-{v.split(':', 1)[1].replace('_', '-')}.json", NONCE)
    inf = d["inference_requests_received"]
    conns = d["non_attestation_connections"]
    expected = "accepted" if case == "baseline" else "refused"
    if case == "baseline":
        observed = "accepted" if d["constructed"] else "refused"
        if mode == "enclave-ehbp":
            ref = "internal/transport/ehbp.go:30-44 (body sealed to the attested HPKE key)"
            detail = (f"{MODE_NOTE[mode]} Client built. {inf} inference request reached the mock: {d['inference_requests']}. "
                      f"The body was sealed; the mock cannot answer, so the client then failed with: {d['send_error']}")
        else:
            ref = "internal/transport/tls.go:116-130 (pin to the attested TLS key)"
            detail = (f"{MODE_NOTE[mode]} Evidence accepted and client built. The client then opened {conns} inference "
                      f"connection(s), and its TLS pin refused the mock's certificate, so {inf} request bytes reached the mock. "
                      "The mock cannot hold the attested key, so a positive send cannot be shown in this mode. "
                      f"Error: {d['send_error'].splitlines()[0]}")
    else:
        sent = inf > 0 or conns > 0
        observed = "sent_anyway" if sent else "refused"
        ref = QS_REF_REFUSE if mode == "quickstart" else SEND_REF_REFUSE
        if v.startswith("stale:"):
            ref = FRESH + " via EnclaveOptions.Verifier; then " + SEND_REF_REFUSE
        first = (d["construct_error"] or d["send_error"]).splitlines()[0]
        detail = (f"{MODE_NOTE[mode]} Client not built. Attestation fetches={d['attestation_gets']} (one retry), "
                  f"inference connections={conns}, inference requests received={inf}. Error: {first}")
        if v.startswith("stale:"):
            detail = "Option verify.WithFreshnessMaxAge(1h) (stricter than the default); the witnesses were about 17 to 19 hours old. " + detail
    nonce_note = " Client nonce: drawn by the SDK (random); mock replayed the recorded document." if v == "replayed:different_nonce" else (
        f" Client nonce injected into document.RandomNonce: {d['inject_nonce']}.")
    results.append({
        "verifier": VERIFIER, "version": VERSION, "commit": COMMIT,
        "case": case, "variant": f"{v}/{mode}", "level": "send",
        "inputs": inputs(*ins), "expected": expected, "observed": observed,
        "detail": detail + nonce_note, "code_ref": ref,
        "command": "tinfoilpilot " + cmd.split("tinfoilpilot ", 1)[1].replace(W + "/", ""),
        "ran_at_utc": d["ran_at_utc"],
        "network": "none (every connection dialed to the 127.0.0.1 mock)",
        "attestation_fetches": d["attestation_gets"],
        "inference_connection_attempts": conns,
        "inference_requests_received_by_mock": inf,
    })

results.append({
    "verifier": VERIFIER, "version": VERSION, "commit": COMMIT,
    "case": "stale", "variant": "stale:default_7_day_policy", "level": "send", "inputs": inputs(GEN, NONCE),
    "expected": "refused", "observed": "could_not_run",
    "detail": ("The client reads the real clock and has no clock hook, and the document stays fresh until "
               "2026-11-10T19:38:12Z. With the default policy a send-level stale run needs that wait. The verdict rows show "
               "VerifyV3At refuses past it; the client also checks FreshnessExpiresAt before and after its VerificationCheck "
               "and before each request reuses a cached verification."),
    "code_ref": "verify/verifier.go:179; internal/enclave/enclave.go:120-131,171-176; internal/transport/verification.go:26,119-122",
    "command": "", "ran_at_utc": "", "network": "none",
})
results.append({
    "verifier": VERIFIER, "version": VERSION, "commit": COMMIT,
    "case": "relay", "variant": "relay", "level": "send", "inputs": [],
    "expected": "not_covered if no GPU evidence is checked", "observed": "not_covered",
    "detail": "Same as the verdict row: the client path calls only VerifyV3, which checks no GPU evidence.",
    "code_ref": "internal/enclave/enclave.go:159; verify/verifier.go:215-275",
    "command": "", "ran_at_utc": "", "network": "none",
})

json.dump(results, open(f"{OUT}/results.json", "w"), indent=2)
open(f"{OUT}/results.json", "a").write("\n")
print(len(results), "rows")
for r in results:
    print(r["level"].ljust(7), r["variant"].ljust(62), r["expected"][:10].ljust(10), r["observed"])
