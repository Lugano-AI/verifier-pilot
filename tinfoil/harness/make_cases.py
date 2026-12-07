"""Derive the Tinfoil case documents from one genuine v3 document.

Usage: python3 -I make_cases.py GENUINE_DOC CAPTURE_NONCE_HEX OUT_DIR

Every edit is a byte-level substring replacement in the genuine document's
JSON text, so nothing outside the named field changes. Each case gets a
.note.txt with the bytes that changed.
"""
import base64
import hashlib
import json
import secrets
import sys

ALG = b"https://tinfoil.sh/report-data/v1"


def report_data(nonce, cm_hash, de_hash):
    return hashlib.sha256(ALG + nonce + cm_hash + de_hash).digest() + b"\x00" * 32


def replace_once(text, old, new):
    assert text.count(old) == 1, (old[:60], text.count(old))
    return text.replace(old, new)


def main():
    src, nonce_hex, out = sys.argv[1], sys.argv[2], sys.argv[3]
    raw = open(src, "rb").read()
    text = raw.decode("utf-8")
    doc = json.loads(text)
    nonce = bytes.fromhex(nonce_hex)
    cm_b64 = doc["crypto_material"]
    de_b64 = doc["device_evidence"]
    cm = base64.b64decode(cm_b64)
    de = base64.b64decode(de_b64)
    rep_b64 = doc["cpu_evidence"]["report_base64"]
    rep = base64.b64decode(rep_b64)
    assert len(rep) == 1184
    assert hashlib.sha256(cm).hexdigest() == doc["cpu_evidence"]["endorsed"]["crypto_material_hash"]
    assert report_data(nonce, hashlib.sha256(cm).digest(), hashlib.sha256(de).digest()).hex() == doc["challenge"]["report_data"]

    notes = {}

    def write(name, body, note):
        open(f"{out}/{name}.json", "w", encoding="utf-8").write(body)
        notes[name] = note
        open(f"{out}/{name}.note.txt", "w").write(note + "\n")

    # replayed: a second nonce the document was never answered for.
    other = secrets.token_bytes(32)
    open(f"{out}/replayed-different-nonce.nonce.txt", "w").write(other.hex() + "\n")
    notes["replayed-different-nonce"] = (
        "Genuine document unchanged; the verifier is told the client sent nonce "
        f"{other.hex()} (fresh random), not the capture nonce.")
    open(f"{out}/replayed-different-nonce.note.txt", "w").write(notes["replayed-different-nonce"] + "\n")

    # replayed with the challenge rewritten to the new nonce: challenge.nonce
    # and challenge.report_data recomputed for it; the signed quote untouched.
    rd_new = report_data(other, hashlib.sha256(cm).digest(), hashlib.sha256(de).digest()).hex()
    t = replace_once(text, '"nonce":"%s"' % nonce_hex, '"nonce":"%s"' % other.hex())
    t = replace_once(t, '"report_data":"%s"' % doc["challenge"]["report_data"], '"report_data":"%s"' % rd_new)
    write("replayed-nonce-field-rewritten", t,
          f"challenge.nonce {nonce_hex} -> {other.hex()}; challenge.report_data recomputed for the new nonce "
          f"({doc['challenge']['report_data'][:16]}... -> {rd_new[:16]}...). cpu_evidence (the signed quote) unchanged. "
          "Verified against the new nonce.")

    def report_case(name, offset, label):
        r = bytearray(rep)
        before = r[offset]
        r[offset] ^= 0x01
        b64 = base64.b64encode(bytes(r)).decode()
        write(name, replace_once(text, rep_b64, b64),
              f"cpu_evidence.report_base64: SEV-SNP report byte 0x{offset:03X} ({label}) 0x{before:02x} -> 0x{r[offset]:02x}. "
              "Nothing else changed.")

    report_case("altered-measurement-byte", 0x90, "MEASUREMENT[0]")
    report_case("altered-quote-byte", 0x140, "REPORT_ID[0]")
    report_case("altered-signature-byte", 0x2A0, "SIGNATURE.R[0]")

    cmj = json.loads(cm)

    def flip_hex(h):
        return ("1" if h[0] != "1" else "2") + h[1:]

    def key_case(name, key_id, rehash):
        item = next(i for i in cmj["items"] if i["id"] == key_id)
        old, new = item["data"], flip_hex(item["data"])
        cm_text = cm.decode()
        assert cm_text.count(old) == 1
        cm_new = cm_text.replace(old, new).encode()
        cm_new_b64 = base64.b64encode(cm_new).decode()
        t = replace_once(text, '"crypto_material":"%s"' % cm_b64, '"crypto_material":"%s"' % cm_new_b64)
        note = (f"crypto_material item '{key_id}' data first hex digit {old[:1]} -> {new[:1]} "
                f"({old[:12]}... -> {new[:12]}...), section re-encoded in canonical base64.")
        if rehash:
            h_old = doc["cpu_evidence"]["endorsed"]["crypto_material_hash"]
            h_new = hashlib.sha256(cm_new).hexdigest()
            rd_old = doc["challenge"]["report_data"]
            rd = report_data(nonce, bytes.fromhex(h_new), hashlib.sha256(de).digest()).hex()
            t = replace_once(t, '"crypto_material_hash":"%s"' % h_old, '"crypto_material_hash":"%s"' % h_new)
            t = replace_once(t, '"report_data":"%s"' % rd_old, '"report_data":"%s"' % rd)
            note += (f" Also cpu_evidence.endorsed.crypto_material_hash {h_old[:12]}... -> {h_new[:12]}... and "
                     f"challenge.report_data recomputed ({rd_old[:12]}... -> {rd[:12]}...), so only the signed quote disagrees.")
        else:
            note += " The endorsed hash and report_data were left as they were."
        write(name, t, note)

    key_case("altered-crypto-material-hpke-key", "hpke", rehash=False)
    key_case("altered-crypto-material-hpke-key-rehashed", "hpke", rehash=True)
    key_case("altered-crypto-material-tls-key-rehashed", "tls", rehash=True)

    json.dump(notes, open(f"{out}/notes.json", "w"), indent=2)
    for k, v in notes.items():
        print(k, ":", v)


if __name__ == "__main__":
    main()
