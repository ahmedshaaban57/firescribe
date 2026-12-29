"""polc gui: every endpoint, the plain-words summaries, and the local-only safety checks."""
import http.client
import json
import re
import subprocess
import sys
import threading
from html.parser import HTMLParser
from pathlib import Path

import pytest

from polc.gui.server import make_server
from polc.gui.templates import TEMPLATES

ROOT = Path(__file__).resolve().parent.parent
SHADOW = (ROOT / "tests/fixtures/shadowed.pol").read_text()
OK = "policy t\ndirection forward\ndefault deny\nstateful yes\nport https = 443\n" \
     "rule R1 allow tcp from 10.0.0.0/24 to 10.9.0.1 port https\n"


@pytest.fixture(scope="module")
def srv():
    s = make_server(0)
    t = threading.Thread(target=s.serve_forever, daemon=True)
    t.start()
    yield s.server_address[1]
    s.shutdown(); s.server_close()


def req(port, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    h = {"Host": f"127.0.0.1:{port}", "X-Polc": "1", "Content-Type": "application/json"}
    h.update(headers or {})
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
    r = c.getresponse()
    data = r.read()
    return r.status, (json.loads(data) if r.getheader("Content-Type", "").startswith("application/json") else data)


def test_page_is_served_with_strict_headers(srv):
    c = http.client.HTTPConnection("127.0.0.1", srv); c.request("GET", "/")
    r = c.getresponse(); page = r.read().decode()
    assert r.status == 200 and "Download firewall file" in page and "Check now" in page and "Will this connection be allowed?" in page
    assert "frame-ancestors 'none'" in r.getheader("Content-Security-Policy")


def test_compile_ok_simple_summary_and_mapping(srv):
    st, d = req(srv, "POST", "/api/compile", {"text": OK})
    assert st == 200 and d["ok"] and d["summary"] == "Compiled OK: 1 rule, no warnings"
    assert "table inet polc_t" in d["nft"]
    m = [x for x in d["mapping"] if x["rule_id"] == "R1"][0]
    assert m["line"] == 6 and m["policy"].startswith("rule R1 allow") and "polc:R1" in m["nft"]


def test_compile_warning_in_plain_words(srv):
    st, d = req(srv, "POST", "/api/compile", {"text": SHADOW})
    assert d["ok"] and "2 warnings" in d["summary"]
    assert "rule R110 can never run because R100 already covers it" in d["summary"]


def test_compile_error_no_nft(srv):
    st, d = req(srv, "POST", "/api/compile", {"text": OK.replace("port https\n", "port htps\n")})
    assert not d["ok"] and "nft" not in d and d["summary"].startswith("Not compiled: 1 error")
    assert "did you mean 'https'" in d["errors"][0]["help"]


def test_explain_allowed_and_blocked(srv):
    _, d = req(srv, "POST", "/api/explain", {"text": OK, "src": "10.0.0.5", "dst": "10.9.0.1", "proto": "tcp", "port": "443"})
    assert d["ok"] and d["allowed"] and d["summary"] == "Yes, allowed by rule R1."
    _, d = req(srv, "POST", "/api/explain", {"text": OK, "src": "10.1.0.5", "dst": "10.9.0.1", "proto": "tcp", "port": 443})
    assert d["summary"] == "No, blocked by the default action."
    _, d = req(srv, "POST", "/api/explain", {"text": OK, "src": "nonsense", "dst": "10.9.0.1", "proto": "tcp", "port": 443})
    assert not d["ok"]


@pytest.mark.parametrize("over, says", [
    ({"port": 70000}, "from 1 to 65535"), ({"port": 0}, "from 1 to 65535"), ({"port": ""}, "from 1 to 65535"),
    ({"src": "terminals"}, "'terminals' is not the address of one machine"),
    ({"dst": "10.9.0.0/24"}, "'10.9.0.0/24' is not the address of one machine"),
])
def test_explain_refuses_what_is_not_a_connection(srv, over, says):
    _, d = req(srv, "POST", "/api/explain", {"text": OK, "src": "10.0.0.5", "dst": "10.9.0.1", "proto": "tcp", "port": 443, **over})
    assert not d["ok"] and says in d["summary"]


def test_comments_name_the_file_the_save_button_makes(srv):
    _, d = req(srv, "POST", "/api/compile", {"text": OK.replace("policy t", "policy branch_7")})
    assert 'comment "polc:R1 branch_7.pol:6"' in d["nft"]


def test_diff_in_plain_words(srv):
    new = OK + "rule R0 deny tcp from 10.0.0.7 to any port any\n"
    new = new.replace("rule R0", "rule R0")  # appended after R1: shadowed for 443, new block for other ports
    _, d = req(srv, "POST", "/api/diff", {"old": OK, "new": OK})
    assert d["summary"].startswith("No difference")
    newer = OK.replace("rule R1", "rule R0 deny tcp from 10.0.0.7 to any port any\nrule R1")
    _, d = req(srv, "POST", "/api/diff", {"old": OK, "new": newer})
    assert d["ok"] and any(c["text"].startswith("Now blocked:") and "was allowed by R1, now blocked by R0" in c["text"]
                           for c in d["changes"])


def test_services(srv):
    st, d = req(srv, "GET", "/api/services")
    assert any(s["name"] == "https" and s["definition"] == "port https = 443" for s in d["services"])


def test_rejects_foreign_host_missing_header_and_big_bodies(srv):
    assert req(srv, "GET", "/", headers={"Host": "evil.example"})[0] == 403
    assert req(srv, "POST", "/api/compile", {"text": OK}, headers={"X-Polc": "0"})[0] == 403
    c = http.client.HTTPConnection("127.0.0.1", srv)
    c.putrequest("POST", "/api/compile"); c.putheader("X-Polc", "1"); c.putheader("Content-Length", str(3 * 1024 * 1024))
    c.endheaders()
    assert c.getresponse().status == 413
    assert req(srv, "POST", "/api/compile", None)[0] == 200  # empty body = empty policy, reported as errors


def test_assets_product_name_and_no_inline_code(srv):
    from polc import PRODUCT
    page = req(srv, "GET", "/")[1].decode()
    assert f"<title>{PRODUCT}:" in page and "{{" not in page
    assert "<style" not in page and " style=" not in page and "onclick=" not in page  # the CSP blocks inline code
    for path in ("/app.js", "/app.css", "/logo.svg"):
        st, data = req(srv, "GET", path)
        assert st == 200 and len(data) > 100
    assert req(srv, "GET", "/server.py")[0] == 404 and req(srv, "GET", "/../server.py")[0] == 404


def test_every_starter_policy_compiles(srv):
    _, meta = req(srv, "GET", "/api/meta")
    assert len(meta["templates"]) >= 4 and any(s["name"] == "https" for s in meta["services"])
    for t in meta["templates"]:
        _, d = req(srv, "POST", "/api/compile", {"text": t["text"]})
        assert d["ok"], (t["id"], d["summary"])
        want = {"shop": ["W102"], "blank": ["W104"]}.get(t["id"], [])
        assert [w["code"] for w in d["warnings"]] == want, t["id"]


def test_model_has_line_numbers_and_survives_errors(srv):
    _, d = req(srv, "POST", "/api/compile", {"text": OK.replace("deny\n", "deny\nnonsense here\n", 1)})
    m = d["model"]
    assert not d["ok"] and m["rules"][0]["id"] == "R1" and m["rules"][0]["line"] == 7
    assert m["ports"] == [{"name": "https", "values": ["443"], "line": 6, "from": None}]
    assert m["settings"]["default"] == {"value": "deny", "line": 3, "from": None}


def test_fix_for_a_dead_rule_is_checked_and_changes_the_verdict(srv):
    _, meta = req(srv, "GET", "/api/meta")
    shop = next(t["text"] for t in meta["templates"] if t["id"] == "shop")
    _, d = req(srv, "POST", "/api/compile", {"text": shop})
    move, delete = d["warnings"][0]["fixes"]
    assert move["label"] == "Move R2 above R1" and delete["label"] == "Delete R2"
    q = {"src": "10.20.0.66", "dst": "10.50.1.10", "proto": "tcp", "port": 443}
    assert req(srv, "POST", "/api/explain", {"text": shop, **q})[1]["allowed"]
    assert not req(srv, "POST", "/api/explain", {"text": move["text"], **q})[1]["allowed"]
    # deleting a dead rule must change nothing at all
    assert req(srv, "POST", "/api/diff", {"old": shop, "new": delete["text"]})[1]["changes"] == []


def test_fixes_for_common_typos(srv):
    bad = OK.replace("port https = 443\n", "").replace("10.0.0.0/24", "10.0.0.1/24")
    _, d = req(srv, "POST", "/api/compile", {"text": bad})
    labels = {f["label"] for e in d["errors"] for f in e["fixes"]}
    assert labels == {"Add port https = 443", "Change 10.0.0.1/24 to 10.0.0.0/24"}


def test_access_table_agrees_with_the_evaluator():
    """Every "all" / "some" / missing entry is compared with evaluate() on addresses of that row and column."""
    import ipaddress
    from polc.compiler import compile_text
    from polc.evaluator import Packet, evaluate
    from polc.gui.server import api_compile
    from polc.gui.templates import TEMPLATES
    texts = [t["text"] for t in TEMPLATES] + [p.read_text() for p in sorted((ROOT / "examples").glob("*.pol"))]
    texts.append(OK.replace("default deny", "default allow").replace("allow tcp", "deny tcp"))
    checked = 0
    for text in texts:
        d, pol = api_compile({"text": text}), compile_text(text).policy
        a, nets = d["access"], dict(pol.nets)
        edges = {ipaddress.ip_address(x) for v in nets.values() for n in v for x in (n[0], n[-1])}
        edges |= {ipaddress.ip_address("198.51.100.7")}
        zones, cards = dict(pol.zones), [c for _, cs in pol.zones for c in cs] + [None]

        def inside(label):
            """(address, interface) pairs of one row or column: `any`, a network, a zone, or `network in zone`."""
            name, _, zone = label.partition(" in ")
            but, name = name.startswith("not "), name.removeprefix("not ")
            ifs = [c for z in (zone or name).split(", ") if z in zones for c in zones[z]] or cards
            return [(e, i) for e in edges for i in ifs if name in ("any", "self") or name in zones
                    or but != any(e in n for x in name.split(", ") for n in nets.get(x) or [ipaddress.ip_network(x)])]
        minutes = range(0, 10080, 1009) if pol.uses_time else [None]
        svc = {(r.proto, r.dport.label): r.dport for r in pol.rules}
        for s, row in zip(a["sources"], a["cells"]):
            for t, cell in zip(a["destinations"], row):
                scope = {(x["proto"], x["service"]): x["scope"] for x in cell}
                for (proto, label), pm in svc.items():
                    if pol.default_action != "allow" and not any(
                            r.action == "allow" and (r.proto, r.dport.label) == (proto, label) for r in pol.rules):
                        continue  # services that only appear in block rules have no entry
                    port = pm.intervals()[0][0]
                    got = {evaluate(pol, Packet(str(x), str(y), port, "tcp" if proto == "all" else proto, i, o, m)).action
                           for x, i in inside(s) for y, o in inside(t) if x.version == y.version for m in minutes}
                    want = scope.get((proto, label))
                    if want == "all":
                        assert got <= {"allow"}, (s, t, label)
                    elif want is None:
                        assert got <= {"deny"}, (s, t, label)
                    checked += len(got)
    assert checked > 100


def test_steps_say_why_each_rule_did_not_fit(srv):
    _, d = req(srv, "POST", "/api/explain", {"text": SHADOW, "src": "10.20.0.7", "dst": "10.50.1.10", "proto": "tcp", "port": 443})
    assert [s["result"] for s in d["steps"]][:2] == ["match", "unreached"] and d["steps"][1]["decided_by"] == d["rule"]


# ---- Arabic -----------------------------------------------------------------------------------------------------------
AR = json.loads((ROOT / "polc/gui/ar.json").read_text(encoding="utf-8"))


def has_arabic(s):
    return s.strip() in AR["exact"] or any(re.search(p, s.strip()) for p, _ in AR["patterns"])


def test_arabic_covers_every_word_on_the_page_and_the_starters(srv):
    class Page(HTMLParser):
        stack, found = [], []

        def handle_starttag(self, tag, attrs):
            if tag not in ("meta", "link", "input", "br", "path", "circle", "rect", "img", "line"):
                self.stack.append((tag, dict(attrs)))
            self.found += [v for k, v in attrs if k in ("title", "aria-label", "placeholder")]

        def handle_endtag(self, tag):
            if self.stack and self.stack[-1][0] == tag:
                self.stack.pop()

        def handle_data(self, data):
            if not any(t in ("code", "pre", "textarea", "script", "head", "option") or a.get("id") == "lang" for t, a in self.stack):
                self.found.append(data)

    page = Page(); page.feed((ROOT / "polc/gui/index.html").read_text(encoding="utf-8"))
    names = {"FortiGate", "Palo Alto", "Huawei USG", "Cisco ASA", "Linux iptables", "FireScribe", "{{PRODUCT}}", "nftables", "policy", "10/minute", "utc+2", "mon 09:00"}     # "policy" is the empty document name
    missing = {s.strip() for s in page.found if re.search("[A-Za-z]{2}", s) and s.strip() not in names and not has_arabic(s)}
    assert not missing
    for t in TEMPLATES:
        assert has_arabic(t["title"]) and has_arabic(t["about"]), t["title"]


def test_arabic_covers_every_error_and_warning_code():
    source = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "polc").glob("*.py") if p.name not in ("diff.py", "foreign.py", "live.py"))
    codes = set(re.findall(r'"((?:E\d|W1|W4)\d\d)"'.replace(r"E\d", "E[09]"), source))
    assert len(codes) > 20 and codes <= set(AR["codes"])


def test_arabic_patterns_use_groups_that_exist():
    for p, out in AR["patterns"]:
        assert all(int(a or b) <= re.compile(p).groups for a, b in re.findall(r"\$(\d)|\{(\d)\}", out)), p


def test_arabic_is_served_and_english_stays_the_default(srv):
    st, d = req(srv, "GET", "/ar.json")
    assert st == 200 and set(d) == {"exact", "patterns", "codes"} and "FireScribe" in str(d["exact"]) and "{{PRODUCT}}" not in str(d)
    st, page = req(srv, "GET", "/")
    assert b'<html lang="en"' in page


def test_zones_and_address_translation_reach_the_page(srv):
    from polc.gui.templates import TEMPLATES
    text = next(t["text"] for t in TEMPLATES if "zone " in t["text"])
    _, d = req(srv, "POST", "/api/compile", {"text": text})
    assert not d["errors"] and not d["warnings"]           # a starter must open clean
    assert {z["name"] for z in d["model"]["zones"]} == {"lan", "guest", "dmz", "wan"}
    assert {n["id"] for n in d["model"]["nat"]} == {"SHARE", "SITE"}
    ask = dict(text=text, src="198.51.100.7", dst="203.0.113.5", proto="tcp", port=443)
    _, a = req(srv, "POST", "/api/explain", {**ask, "in": "wan", "out": "dmz"})
    assert a["allowed"] and a["rule"] == "WEB2" and a["forwarded_by"] == "SITE"
    _, b = req(srv, "POST", "/api/explain", {**ask, "in": "guest", "out": "dmz"})
    assert not b["allowed"]
    _, c = req(srv, "POST", "/api/explain", {**ask, "src": "10.20.0.5", "dst": "198.51.100.7", "in": "lan", "out": "wan"})
    assert c["source_nat"]["id"] == "SHARE"
    _, e = req(srv, "POST", "/api/diff", {"old": text, "new": text.replace("in wan -> web_server", "in wan -> 10.30.0.81")})
    assert "SITE" in json.dumps(e)


# ---- starting it twice, and after an update -----------------------------------------------------------------
@pytest.fixture
def quiet_ports(monkeypatch):
    """A free port, no browser, and only two ports tried, so tests never meet a FireScribe the developer has open."""
    from polc.gui import server
    opened = []
    monkeypatch.setattr(server.webbrowser, "open", opened.append)
    monkeypatch.setattr(server, "PORTS_TRIED", 2)
    s = server.make_server(0); port = s.server_address[1]; s.server_close()
    return server, port, opened


def _start(server, port):
    t = threading.Thread(target=server.serve, args=(port, False), daemon=True)
    t.start()
    for _ in range(50):
        if server.running(port):
            return t
        t.join(0.1)
    raise AssertionError("did not start")


def test_second_start_opens_the_running_copy(quiet_ports, capsys):
    server, port, opened = quiet_ports
    first = _start(server, port)
    assert server.serve(port, True) == 0                         # returns at once instead of starting a second copy
    assert opened == [f"http://127.0.0.1:{port}/"] and "already running" in capsys.readouterr().out
    assert first.is_alive()
    server._call(port, "POST", "/api/stop"); first.join(5)
    assert not first.is_alive()


def test_start_after_an_update_replaces_the_old_copy_on_the_same_port(quiet_ports, monkeypatch):
    server, port, _ = quiet_ports
    old = subprocess.Popen([sys.executable, "-m", "polc", "gui", "--no-browser", "--port", str(port)], cwd=ROOT,
                           stdout=subprocess.PIPE, text=True)
    old.stdout.readline()                                         # printed when it is listening
    assert server.running(port) == [(port, server.build())]
    monkeypatch.setattr(server, "build", lambda: "newer")
    new = threading.Thread(target=server.serve, args=(port, False), daemon=True); new.start()
    assert "a newer copy was started" in old.communicate(timeout=10)[0] and old.returncode == 0
    for _ in range(50):
        if server.running(port):
            break
        new.join(0.1)
    assert server.running(port) == [(port, "newer")]             # same address, so the browser still has the policy
    server._call(port, "POST", "/api/stop"); new.join(5)


def test_another_program_on_the_port_is_left_alone(quiet_ports):
    from http.server import BaseHTTPRequestHandler
    server, port, _ = quiet_ports
    other = server.Server(("127.0.0.1", port), BaseHTTPRequestHandler)
    threading.Thread(target=other.serve_forever, daemon=True).start()
    assert server.running(port) == []
    mine = server.make_server(port)
    assert mine.server_address[1] == port + 1
    mine.server_close(); other.shutdown(); other.server_close()


def test_a_web_page_cannot_stop_it(srv):
    assert req(srv, "POST", "/api/stop", {}, headers={"X-Polc": "0"})[0] == 403
    assert req(srv, "POST", "/api/stop", {}, headers={"Host": "evil.example"})[0] == 403
    assert req(srv, "GET", "/api/meta")[0] == 200


def test_desktop_icon_files():
    ico = (ROOT / "desktop/firescribe.ico").read_bytes()
    n = int.from_bytes(ico[4:6], "little")
    assert ico[:4] == b"\0\0\1\0" and {ico[6 + 16 * i] or 256 for i in range(n)} >= {16, 32, 48, 256}
    ps1 = (ROOT / "desktop/add-shortcut.ps1").read_bytes()
    assert all(b < 128 for b in ps1)                             # PowerShell 5.1 misreads UTF-8 without a BOM
    assert "START_POLC.bat" in ps1.decode() and "add-shortcut.ps1" in (ROOT / "ADD_DESKTOP_ICON.bat").read_text()


HOURS = (ROOT / "examples/store_hours.pol").read_text()


def test_new_words_reach_the_page(srv):
    _, d = req(srv, "POST", "/api/compile", {"text": HOURS})
    m, by = d["model"], {r["id"]: r for r in d["model"]["rules"]}
    assert m["times"][0]["values"] == ["sun-thu 09:00-23:00", "fri-sat 13:00-01:00"] and by["STAFF"]["during"] == "open"
    assert by["STAFF"]["dst_not"] and by["NOWEB"]["action"] == "reject"
    assert by["ADMIN"]["limits"] == [{"kind": "limit", "value": "6/minute", "burst": "3", "each": True}]
    assert {x["policy"] for x in d["mapping"] if x["rule_id"] == "builtin"} == {"antispoof yes", "stateful yes", "clamp_mss yes"}
    assert sum(x["rule_id"] == "ADMIN" for x in d["mapping"]) == 3 and d["script"].startswith("#!/bin/sh")   # limit, log, accept


def test_explain_at_a_time_and_a_refusal(srv):
    ask = dict(text=HOURS, src="10.20.0.5", dst="8.8.8.8", proto="tcp", port=443)
    assert req(srv, "POST", "/api/explain", {**ask, "at": "sun 10:00"})[1]["rule"] == "STAFF"
    _, d = req(srv, "POST", "/api/explain", {**ask, "at": "sun 08:00"})
    assert d["rule"] == "NOWEB" and d["told"] and "it is not during open" in d["steps"][1]["reasons"]
    assert "not a day and time" in req(srv, "POST", "/api/explain", {**ask, "at": "later"})[1]["summary"]
    assert req(srv, "POST", "/api/explain", {**ask, "proto": "esp"})[1]["rule"] == "REST"


def test_compare_reports_options_and_iptables_can_be_opened(srv):
    _, d = req(srv, "POST", "/api/diff", {"old": HOURS, "new": HOURS.replace("limit 6/minute", "limit 9/minute")})
    assert [c["kind"] for c in d["changes"]] == ["option"] and "ADMIN" in d["changes"][0]["text"]
    ipt = "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n{}COMMIT\n"
    _, d = req(srv, "POST", "/api/import", {"text": ipt.format("")})
    assert [p["chain"] for p in d["policies"]] == ["INPUT", "FORWARD"]
    assert all(req(srv, "POST", "/api/compile", {"text": p["text"]})[1]["ok"] for p in d["policies"])
    _, d = req(srv, "POST", "/api/import", {"text": ipt.format("-A INPUT -m mac --mac-source 0:1:2:3:4:5 -j ACCEPT\n").replace(":FORWARD DROP", ":FORWARD ACCEPT")})
    assert not d["ok"] and "'mac' match" in d["summary"]
    _, d = req(srv, "POST", "/api/import", {"text": ipt.format("-A FORWARD -m mac --mac-source 0:1:2:3:4:5 -j ACCEPT\n")})
    assert [p["chain"] for p in d["policies"]] == ["INPUT"] and "'mac' match" in d["refused"][0]    # the page says so
    assert has_arabic(f"Left out: {d['refused'][0]}")


def test_files_only_from_the_given_folder(srv, monkeypatch):
    from polc.gui import server
    text = (ROOT / "examples/shared/branch_cairo.pol").read_text()
    assert not req(srv, "POST", "/api/compile", {"text": text})[1]["ok"]
    monkeypatch.setattr(server, "_folder", ROOT / "examples/shared")
    _, d = req(srv, "POST", "/api/compile", {"text": text})
    assert d["ok"] and {n["name"]: n["from"] for n in d["model"]["nets"]} == {"head_office": "names.pol", "blocked": "names.pol", "staff": None}
    _, d = req(srv, "POST", "/api/compile", {"text": text.replace("names.pol", "../store_icmp.pol")})
    assert not d["ok"] and "outside the policy's folder" in d["errors"][0]["message"]


def test_rules_of_another_firewall(srv):
    text = (ROOT / "examples/other-firewalls/fortigate.conf").read_text()
    _, d = req(srv, "POST", "/api/import", {"text": text})
    [p] = d["policies"]
    assert d["ok"] and d["vendor"] == "Fortinet FortiGate" and p["counts"] == {"converted": 3, "unsure": 1, "left out": 1}
    _, c = req(srv, "POST", "/api/compile", {"text": p["text"]})
    assert c["draft"] and not c["ok"] and "nft" not in c and [e["code"] for e in c["errors"]] == ["E024"]
    q = {"text": p["text"], "src": "10.20.0.5", "dst": "9.9.9.9", "port": "443", "in": "lan", "out": "wan1"}
    _, e = req(srv, "POST", "/api/explain", q)
    assert e["ok"] and not e["sure"] and e["maybe"] == ["Updates"] and e["summary"].startswith("Can't be sure")
    _, e = req(srv, "POST", "/api/explain", {**q, "dst": "10.50.1.10"})
    assert e["sure"] and e["allowed"]
    _, d = req(srv, "POST", "/api/import", {"text": "hello"})
    assert not d["ok"] and has_arabic(d["summary"])


def test_page_shows_the_newer_kinds_of_nat(srv):
    text = (ROOT / "examples/office_nat.pol").read_text(encoding="utf-8")
    nat = {n["id"]: n for n in req(srv, "POST", "/api/compile", {"text": text})[1]["model"]["nat"]}
    assert (nat["CAMS"]["kind"], nat["CAMS"]["to"], nat["SITE"]["to"]) == ("netmap", "camera_ips", "web1, web2")
    _, d = req(srv, "POST", "/api/explain", {"text": text, "src": "9.9.9.9", "dst": "203.0.113.5", "proto": "tcp", "port": 443, "in": "wan", "out": "lan"})
    assert d["allowed"] and d["servers"] == ["10.20.0.81", "10.20.0.82"]


def _say(s):
    """t() of app.js, in Python: the Arabic of an English sentence, or None."""
    if s in AR["exact"]:
        return AR["exact"][s]
    for p, out in AR["patterns"]:
        m = re.search(p, s)
        if m:
            return re.sub(r"\$(\d)|\{(\d)\}", lambda g: m[int(g[1] or g[2])] if g[1] else _say(m[int(g[2])]) or m[int(g[2])], out)


def test_every_way_to_fix_a_problem_has_arabic():
    """The help of every diagnostic, read from the source. A piece that is filled in while running stands as `X1`."""
    import ast
    import itertools
    from polc.parser import SHAPES, UNSUPPORTED_DIRECTIVES

    def texts(n):
        if isinstance(n, ast.Constant):
            return [n.value] if isinstance(n.value, str) else []
        if isinstance(n, ast.JoinedStr):
            return ["".join(x) for x in itertools.product(*[[v.value] if isinstance(v, ast.Constant) else texts(v.value) or ["X1"] for v in n.values])]
        if isinstance(n, ast.IfExp):
            return texts(n.body) + texts(n.orelse)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            return [a + b for a in texts(n.left) or ["policy <name>"] for b in texts(n.right) or ["X1"]]
        return []
    found = set(SHAPES.values()) | set(UNSUPPORTED_DIRECTIVES.values())
    for f in ("analysis", "compiler", "files", "parser", "query", "validate"):
        for n in ast.walk(ast.parse((ROOT / f"polc/{f}.py").read_text(encoding="utf-8"))):
            for k in getattr(n, "keywords", []):
                if k.arg == "help":
                    found.update(texts(k.value))
            if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "help":
                found.update(texts(n.value))
    found.discard("")
    assert len(found) > 120
    missing = sorted(s for s in found if _say(s) is None)
    assert not missing, "\n".join(missing)


@pytest.mark.parametrize("raw", [b"[" * 200_000, b'{"text": 5}', b'{"text": null}', b'{"text": "", "today": "soon"}', b"\xff\xfe", b"[]"])
def test_a_broken_request_is_refused_and_not_a_crash(srv, raw):
    c = http.client.HTTPConnection("127.0.0.1", srv, timeout=20)
    c.request("POST", "/api/compile", raw, {"X-Polc": "1"})
    r = c.getresponse()
    assert r.status == 400 and "bad JSON" in json.loads(r.read())["error"]
