#!/usr/bin/env python3
"""Semantic-equivalence proof for the F1 path redaction.

Compares the redacted pack against the pre-redaction snapshot (pack.pre-redact,
record files only) and proves that every difference is one of the documented
path redactions and nothing else:

  - text files: redacted_text with placeholders re-substituted == original
  - JSON records: deep-equal except the documented path-bearing fields
    ('command' in results.json rows, 'responsePath' in venice's case
    manifest), and each differing value must round-trip through the
    substitutions; compared/semantic fields (verifier, version, commit,
    case, variant, level, inputs[].sha256, expected, observed, code_ref,
    detail, network, ran_at_utc, ...) must be identical

Files changed for reasons other than redaction must be listed in
CODE_CHANGES with a justification, or the check fails.

Usage: equivalence-check.py PACK_DIR SNAPSHOT_DIR OUT_JSON
"""
import json
import re
import sys
from pathlib import Path

import os

SCRATCH = "<redacted-scratchpad>"
CARGO = "<redacted-cargo-cache>"
INTERNAL = "<redacted-internal-dir>"
HOME = "<redacted-home>"
# Originals come from the environment so this tool ships without them.
# All four originals are required from the environment: the public pack must
# not ship them in any form (not even obfuscated defaults).
ENVS = {
    SCRATCH: "REDACT_ORIG_SCRATCH",
    CARGO: "REDACT_ORIG_CARGO",
    INTERNAL: "REDACT_ORIG_INTERNAL_DIR",
    HOME: "REDACT_ORIG_HOME",
}
INVERSE = None  # built in main() after env validation


def build_inverse():
    inv = []
    for placeholder, env in ENVS.items():
        value = os.environ.get(env)
        if not value:
            raise SystemExit(
                f"equivalence-check: set {env} (and the other REDACT_ORIG_* "
                "variables) to the pre-redaction originals; the public pack "
                "must not ship them")
        inv.append((placeholder, value))
    return inv
ALLOWED_JSON_FIELDS = {"command", "responsePath"}
# Files edited after the redaction for documented non-redaction reasons
# (review hardening F2-F4, wording). Everything ELSE that differs must
# round-trip through the path substitutions exactly.
CODE_CHANGES = {
    "near/harness/run-send.mjs": "path display made dynamic (strip pack root instead of a hard-coded internal prefix); compared fields unchanged",
    "near/harness/run-verdict.mjs": "path display made dynamic (strip pack root instead of a hard-coded internal prefix); compared fields unchanged",
    "tools/accounting.mjs": "comment wording: carried rows are path-redacted, not verbatim",
    "tools/matrix.mjs": "F4: Maple GPU cell provenance note added",
    "tools/manifest.sh": "F2: documented exclusions (self, verification/manifest.txt)",
    "tools/offline-monitor.sh": "F3: sample all socket states, pre/post sampling, inconclusive wording",
    "bootstrap/phala.sh": "comment wording only",
    "tools/phala-dstack-carry.mjs": "comment wording only",
    "tinfoil/harness/run_send_replay.sh": "comment wording only",
    "tinfoil/harness/run_replay.sh": "comment wording only",
    "PROVENANCE.md": "F1/F3/F4 documentation sections added",
    "README.md": "F1/F2/F3/F4 documentation sections added",
    "runner.sh": "leak-scan gates added to the final verification phase",
}


def unredact(s, inverse):
    for placeholder, original in inverse:
        s = s.replace(placeholder, original)
    return s


def diff_json(a, b, path=""):
    """Yield (path, orig, redacted) leaf differences."""
    if isinstance(a, dict) and isinstance(b, dict):
        for k in a:
            if k not in b:
                yield (f"{path}.{k}", a[k], "<missing>")
            else:
                yield from diff_json(a[k], b[k], f"{path}.{k}")
        for k in b:
            if k not in a:
                yield (f"{path}.{k}", "<missing>", b[k])
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            yield (path, f"<list len {len(a)}>", f"<list len {len(b)}>")
            return
        for i, (x, y) in enumerate(zip(a, b)):
            yield from diff_json(x, y, f"{path}[{i}]")
    elif a != b:
        yield (path, a, b)


def main():
    global INVERSE
    INVERSE = build_inverse()
    pack, snap, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
    report = {"checked_pairs": 0, "files": {}, "failures": []}
    failures = 0

    snap_root = Path(snap)
    pack_root = Path(pack)
    snap_files = {f.relative_to(snap_root) for f in snap_root.rglob("*") if f.is_file()}
    pack_files = {f.relative_to(pack_root) for f in pack_root.rglob("*")
                  if f.is_file() and "replay" not in f.parts and f.name != "SHA256SUMS.txt"}
    new_files = pack_files - snap_files
    for rel in sorted(pack_files & snap_files):
        if rel.name in ("redact-paths.py",):
            continue
        orig = (snap_root / rel).read_bytes()
        red = (pack_root / rel).read_bytes()
        report["checked_pairs"] += 1
        if orig == red:
            continue
        name = str(rel)
        entry = {"bytes_differ": True}
        try:
            o_text = orig.decode("utf-8")
            r_text = red.decode("utf-8")
        except UnicodeDecodeError:
            report["failures"].append(f"{name}: binary file differs")
            failures += 1
            report["files"][name] = entry
            continue
        if name.endswith(".json"):
            o, r = json.loads(o_text), json.loads(r_text)
            diffs = list(diff_json(o, r))
            bad = []
            changed_fields = 0
            for ppath, ov, rv in diffs:
                field = ppath.rsplit(".", 1)[-1]
                field = re.sub(r"\[\d+\]$", "", field)
                if field not in ALLOWED_JSON_FIELDS:
                    bad.append(f"{ppath}: unexpected field change")
                    continue
                if not isinstance(ov, str) or unredact(rv, INVERSE) != ov:
                    bad.append(f"{ppath}: value does not round-trip")
                    continue
                changed_fields += 1
            if bad:
                failures += len(bad)
                entry["failures"] = bad
            entry["changed_path_fields"] = changed_fields
        elif name in CODE_CHANGES:
            entry["code_change"] = CODE_CHANGES[name]
        elif unredact(r_text, INVERSE) == o_text:
            n = sum(o_text.count(orig_s) for _, orig_s in INVERSE if orig_s)
            entry["redacted_refs"] = n
        else:
            entry["failures"] = ["text does not round-trip through the documented substitutions"]
            failures += 1
        report["files"][name] = entry

    report["new_files"] = sorted(str(f) for f in new_files)
    report["failures_count"] = failures
    Path(out_path).write_text(json.dumps(report, indent=2) + "\n")
    print(f"compared {report['checked_pairs']} file pairs; "
          f"{len(report['files'])} differ; failures: {failures}")
    for name, e in report["files"].items():
        if "failures" in e:
            print(f"  FAIL {name}: {e['failures'][:2]}")
        else:
            detail = e.get("redacted_refs", e.get("changed_path_fields", e.get("code_change", "")))
            print(f"  ok   {name}: {detail}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
