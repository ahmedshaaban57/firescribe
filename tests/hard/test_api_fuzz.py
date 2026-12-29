"""Broken and hostile requests to the local page's server. Every one must get a JSON answer that is not a crash (500), the
server must still be there afterwards, and nothing may be answered to a request that names another host or lacks the header."""
import http.client
import json
import random
import threading

import pytest
from conftest import ROOT, env_int, write_result
from test_fuzz import HOSTILE_FILES, HOSTILE_TOKENS, mutate

from polc.gui.server import MAX_BODY, make_server

ODD = [None, True, 0, -1, 1e308, [], {}, [[]], {"a": 1}, "", "\x00", "x" * 5000, "٣", "\ud800"]
VENDOR = sorted((ROOT / "examples/other-firewalls").iterdir())
IPTABLES = "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A FORWARD -s 10.0.0.0/8 -p tcp -m tcp --dport 443 -j ACCEPT\n-A INPUT -i lo -j ACCEPT\nCOMMIT\n"


@pytest.fixture(scope="module")
def port():
    s = make_server(0)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s.server_address[1]
    s.shutdown()


def call(port, path, raw, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    try:
        c.request("POST", path, raw, {"X-Polc": "1", **(headers or {})})
        r = c.getresponse()
        return r.status, json.loads(r.read())
    finally:
        c.close()


def bodies(n):
    r = random.Random(20261229)
    policies = [p.read_text() for p in sorted((ROOT / "examples").glob("*.pol"))]
    imports = [p.read_text(encoding="utf-8") for p in VENDOR if p.is_file()] + [IPTABLES]
    for text in HOSTILE_FILES.values():
        if len(text) < 100_000:
            yield "/api/compile", {"text": text}
            yield "/api/import", {"text": text}
    for path, keys in (("/api/compile", ["text", "today", "name"]), ("/api/explain", ["text", "src", "dst", "port", "proto", "in", "out", "at"]),
                       ("/api/diff", ["old", "new"]), ("/api/import", ["text"])):
        good = {"text": policies[0], "old": policies[0], "new": policies[1], "src": "10.20.0.5", "dst": "10.50.1.10", "port": "443", "proto": "tcp"}
        for k in keys:
            for v in ODD:
                yield path, {**{x: good[x] for x in keys if x in good}, k: v}
    for _ in range(n):
        path = r.choice(["/api/compile", "/api/explain", "/api/diff", "/api/import"])
        a, b = mutate(r.choice(policies), r), mutate(r.choice(policies), r)
        odd = lambda good: r.choice(HOSTILE_TOKENS) if r.random() < .4 else good  # noqa: E731
        yield path, {"/api/compile": {"text": a}, "/api/diff": {"old": a, "new": b}, "/api/import": {"text": mutate(r.choice(imports), r)},
                     "/api/explain": {"text": r.choice([a, r.choice(policies)]), "src": odd("10.20.0.5"), "dst": odd("10.50.1.10"), "port": odd("443"),
                                      "proto": odd(r.choice(["tcp", "udp", "icmp", "all", "gre"])), "in": odd("lan"), "out": odd("wan"), "at": odd("mon 10:00")}}[path]


def test_the_server_survives_everything(port):
    bad, count, answers = [], 0, {}
    for path, body in bodies(env_int("POLC_HARD_API_N", 1500)):
        count += 1
        code, data = call(port, path, json.dumps(body))
        answers[code] = answers.get(code, 0) + 1
        if code not in (200, 400) or not isinstance(data, dict):
            bad.append((path, {k: str(v)[:200] for k, v in body.items()}, code, str(data)[:300]))
    raw = [b"", b"{", b"[]", b"null", b"\xff\xfe", b"[" * 200_000, b'{"text":' * 5000, b"\x00" * 1000, b'{"text": 1e999999}', b"9" * 6000]
    for path in ("/api/compile", "/api/explain", "/api/diff", "/api/import"):
        for x in raw:
            count += 1
            code, _ = call(port, path, x)
            answers[code] = answers.get(code, 0) + 1
            if code not in (200, 400):
                bad.append((path, x[:20], code))
    write_result("api_fuzz", {"requests": count, "answers": answers, "failures": bad[:20]})
    assert not bad, f"{len(bad)} bad answers, first: {bad[:3]}"
    assert call(port, "/api/compile", json.dumps({"text": "policy p\ndirection forward\ndefault deny\n"}))[1]["ok"] is True


def test_strangers_get_nothing(port):
    for headers in ({"Host": "evil.example"}, {"X-Polc": "0"}, {"Host": f"127.0.0.1.evil.example:{port}"}, {"Host": ""}):
        assert call(port, "/api/compile", "{}", headers)[0] == 403, headers
    assert call(port, "/api/../../etc/passwd", "{}")[0] == 404
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    c.request("GET", "/../../../etc/passwd")
    assert c.getresponse().status == 404
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    c.putrequest("POST", "/api/compile"); c.putheader("X-Polc", "1"); c.putheader("Content-Length", str(MAX_BODY + 1)); c.endheaders()
    assert c.getresponse().status == 413
