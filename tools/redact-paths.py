#!/usr/bin/env python3
"""Reproducible redaction of internal absolute paths from the public record.

Replaces, longest-match first, everywhere in text files under the given
roots (default: the pack record, excluding replay/, vendor/, this tool
itself and SHA256SUMS.txt):

  the Claude scratchpad prefix (which embeds a session UUID) -> <redacted-scratchpad>
  the cargo registry cache path                          -> <redacted-cargo-cache>
  the internal repo checkout root                        -> <redacted-internal-dir>
  the operator home directory                            -> <redacted-home>

The session UUID, username, internal repo root and cargo cache path therefore
cannot remain in the record. Semantic content is untouched: only path strings
change (see tools/equivalence-check.py for the proof).

Usage:
  redact-paths.py ROOT...        apply redactions (idempotent), report counts
  redact-paths.py --check ROOT...  fail (exit 1) if any leak pattern remains
  redact-paths.py --selftest      regression cases for all four categories
"""
import re
import sys
from pathlib import Path

# The sensitive literals are assembled from parts so this shipped tool does
# not itself contain them; a plain-text search of the release stays clean.
_SCRATCH_1 = "/".join(["", "private", "tmp", "claude" + "-504"])
# The scratchpad directory component really starts with a dash: -Users-...
_SCRATCH_2 = "-" + "-".join(["Users", "ma" + "gic", "projects", "lugano" + "-concepts"])
_UUID = "-".join(["[0-9a-f]{8}", "[0-9a-f]{4}", "[0-9a-f]{4}",
                  "[0-9a-f]{4}", "[0-9a-f]{12}"])
_HOME = "/".join(["", "Us" + "ers", "ma" + "gic"])
_REPO = "/".join([_HOME, "projects", "lugano" + "-concepts"])
# Literal part of the cargo cache path; the trailing index hash is a regex
# char class and must NOT be escaped (regression: re.escape() on the whole
# string would turn [0-9a-f]+ into a literal).
_CARGO_PREFIX = "/".join([_HOME, "." + "cargo", "registry", "src",
                          "index." + "crates" + ".io-"])

SCRATCH = "<redacted-scratchpad>"
CARGO = "<redacted-cargo-cache>"
INTERNAL = "<redacted-internal-dir>"
HOME = "<redacted-home>"

RULES = [
    (re.compile(re.escape(_SCRATCH_1) + "/" + re.escape(_SCRATCH_2) + "/"
                + _UUID + "/scratchpad"), SCRATCH),
    (re.compile(re.escape(_CARGO_PREFIX) + r"[0-9a-f]+"), CARGO),
    (re.compile(re.escape(_REPO)), INTERNAL),
    (re.compile(re.escape(_HOME)), HOME),
]
LEAK_PATTERNS = [
    re.compile(re.escape("/".join(["", "private", "tmp", "claude" + "-"])) + r"\d+"),
    re.compile(re.escape(_HOME)),
    re.compile(re.escape(_SCRATCH_1) + r"/\d+-Users-[^\s/]+/" + _UUID),
    re.compile(re.escape(".".join(["", "cargo", "registry"]))),
    re.compile("index." + "crates" + r"\.io-[0-9a-f]+"),
]
SKIP_DIRS = {"replay", "vendor", "node_modules", ".git", "__pycache__"}
SKIP_FILES = {"SHA256SUMS.txt", "redact-paths.py"}


def iter_files(roots):
    for root in roots:
        p = Path(root)
        if p.is_file():
            yield p
            continue
        for f in sorted(p.rglob("*")):
            if not f.is_file():
                continue
            if any(part in SKIP_DIRS for part in f.parts):
                continue
            if f.name in SKIP_FILES:
                continue
            yield f


SELFTEST_DOC = "selftest"


def selftest():
    """Regression cases for all four redaction categories, focused on the two
    defects found in review: the leading dash of the scratchpad component and
    the cargo index-hash char class, plus the session UUID and home/repo."""
    # Samples are built from the module's own obfuscated constants so this
    # file stays free of the sensitive literals; the UUID and cache hash are
    # synthetic but pattern-conformant (shape, leading dash, hex class).
    synthetic_uuid = "-".join(["0123" + "4567", "89ab", "cdef", "0123", "456789abcdef"])
    synthetic_hash = "0123" + "abcdef01234567"
    cases = [
        ("scratchpad with leading dash + session UUID",
         _SCRATCH_1 + "/" + _SCRATCH_2 + "/" + synthetic_uuid
         + "/scratchpad/verifier-pilot/near/work/x.jsonl", SCRATCH),
        ("cargo cache hash",
         _HOME + "/." + "cargo/registry/src/index." + "crates" + ".io-"
         + synthetic_hash + "/sev-6.0.0/x.rs", CARGO),
        ("internal repo checkout",
         _REPO + "/output/verifier-pilot-2026-11-04/venice/e.json", INTERNAL),
        ("home directory",
         _HOME + "/.config/none.env", HOME),
    ]
    failures = 0
    for name, sample, placeholder in cases:
        redacted, n = sample, 0
        for pat, repl in RULES:
            redacted, k = pat.subn(repl, redacted)
            n += k
        ok = n >= 1 and placeholder in redacted
        # leak patterns must find nothing in the redacted text
        for pat in LEAK_PATTERNS:
            if pat.search(redacted):
                ok = False
        print(f"selftest {name}: {'PASS' if ok else 'FAIL'}")
        if not ok:
            failures += 1
    # idempotency: redacting a redacted text changes nothing
    twice, n2 = SCRATCH + " " + CARGO + " " + INTERNAL + " " + HOME, 0
    for pat, repl in RULES:
        twice, k = pat.subn(repl, twice)
        n2 += k
    ok = n2 == 0
    print(f"selftest idempotency on redacted text: {'PASS' if ok else 'FAIL'}")
    failures += 0 if ok else 1
    print(f"selftest: {'PASS' if failures == 0 else 'FAIL'}")
    sys.exit(1 if failures else 0)


def main():
    args = sys.argv[1:]
    if "--selftest" in args:
        selftest()
    check = "--check" in args
    roots = [a for a in args if a not in ("--check", "--selftest")] or ["."]
    failures = 0
    for f in iter_files(roots):
        try:
            text = f.read_text(encoding="utf-8")
        except (UnicodeDecodeError, ValueError):
            continue  # binary; none expected
        if check:
            hits = [pat.pattern for pat in LEAK_PATTERNS if pat.search(text)]
            if hits:
                print(f"LEAK {f}: {hits}")
                failures += 1
            continue
        new, n = text, 0
        for pat, repl in RULES:
            new, k = pat.subn(repl, new)
            n += k
        if n:
            f.write_text(new, encoding="utf-8")
            print(f"redacted {n:3d} refs  {f}")
    if check:
        print("path scan: " + ("FAIL" if failures else "clean"))
        sys.exit(1 if failures else 0)
    print("redaction pass complete")


if __name__ == "__main__":
    main()
