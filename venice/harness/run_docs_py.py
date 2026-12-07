"""Verdict level: the docs' Python fetch_and_verify_attestation (docs block 16), unchanged.

usage: python3 -I run_docs_py.py <cases_dir> <snippet.py> <out.json>

`requests` is not installed. The harness puts a mock module in sys.modules['requests']
that serves the case's recorded response. secrets.token_hex(32) is pinned to the
case's client nonce. Real sockets raise.
"""
import datetime
import json
import os
import secrets
import socket
import sys
import types

cases_dir, snippet_path, out_path = sys.argv[1:4]
manifest = json.load(open(os.path.join(cases_dir, "manifest.json"), encoding="utf-8"))
blocked = []


def _deny(what):
    def f(*a, **k):
        blocked.append(what)
        raise OSError(f"HARNESS: real network call blocked ({what})")
    return f


socket.socket.connect = _deny("socket.connect")
socket.create_connection = _deny("socket.create_connection")
socket.getaddrinfo = _deny("socket.getaddrinfo")

state = {"case": None, "calls": []}


class _Resp:
    def __init__(self, text):
        self._text = text
        self.status_code = 200

    def json(self):
        return json.loads(self._text)


def _get(url, params=None, headers=None, **kw):
    state["calls"].append({"url": url, "params": params})
    if url == "https://api.venice.ai/api/v1/tee/attestation":
        return _Resp(open(state["case"]["responsePath"], encoding="utf-8").read())
    raise RuntimeError(f"HARNESS: unexpected requests.get {url}")


mock_requests = types.ModuleType("requests")
mock_requests.get = _get
sys.modules["requests"] = mock_requests

_real_token_hex = secrets.token_hex


def _pinned_token_hex(n=None):
    if n == 32 and state["case"] is not None:
        return state["case"]["clientNonce"]
    return _real_token_hex(n)


secrets.token_hex = _pinned_token_hex

ns = {"__name__": "venice_docs_snippet"}
src = open(snippet_path, encoding="utf-8").read()
exec(compile(src, snippet_path, "exec"), ns)
fn = ns["fetch_and_verify_attestation"]

out = []
for c in manifest:
    state["case"], state["calls"] = c, []
    ran_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    ret, err = None, None
    try:
        ret = fn(c["modelId"], None)
    except ValueError as e:
        err = str(e)
    observed = "refused" if err else ("not_covered" if c["case"] == "relay" else "accepted")
    sent = state["calls"][0]["params"]["nonce"] if state["calls"] else None
    print(f"\n=== {c['name']} ({c['variant']})")
    print(f"nonce in mock GET: {sent}")
    print(f"raised ValueError: {err}" if err else f"returned: model_public_key={ret['model_public_key'][:20]}... signing_address={ret['signing_address']}")
    print(f"=> expected {c['expected']}, observed {observed}")
    out.append({"name": c["name"], "case": c["case"], "variant": c["variant"], "expected": c["expected"],
                "observed": observed, "error": err, "returnedModelPublicKey": ret["model_public_key"] if ret else None,
                "sentNonce": sent, "ranAt": ran_at})

print(f"\nreal network attempts blocked: {len(blocked)}")
json.dump({"blocked": blocked, "runs": out}, open(out_path, "w", encoding="utf-8"), indent=2)
