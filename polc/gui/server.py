"""`polc gui`: a small local web page for writing, checking and explaining policies.

Standard library only. The server listens on 127.0.0.1, never writes files and never applies rules: it
compiles, explains and diffs in memory and hands the nft text to the browser for download.

Safety: requests must name 127.0.0.1/localhost in the Host header (blocks DNS-rebinding pages), POSTs must
carry the header `X-Polc: 1` (a cross-site form or image cannot set it without a CORS preflight, which this
server never grants), and request bodies are capped at 2 MB.
"""
from __future__ import annotations

import datetime
import json
import re
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources

from .. import PRODUCT, __version__
from ..compiler import compile_text
from ..evaluator import Packet, evaluate, explain, source_nat_of, trace, translate
from ..ir import ICMP_TYPES
from ..services import SERVICES, definition
from .model import access_table, fixes, model
from .templates import TEMPLATES

MAX_BODY = 2 * 1024 * 1024
POLICY_FILE = "policy.pol"
ASSETS = {"/": ("index.html", "text/html; charset=utf-8"), "/index.html": ("index.html", "text/html; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/ar.json": ("ar.json", "application/json; charset=utf-8"),
          "/logo.svg": ("logo.svg", "image/svg+xml")}
COMMENT = re.compile(r'comment "polc:(\S+) [^"]*:(\d+)"')


# ---- plain words ------------------------------------------------------------------------------------------
def plain(d) -> str:
    """One sentence a non-expert understands, for the simple view."""
    ids = re.findall(r"rule\(s\) ([\w.,\- ]+?) (?:already|cover)", d.message)
    others = ids[0].strip() if ids else "an earlier rule"
    if d.code == "W101":
        return f"rule {d.rule_id} can never run because {others} already covers it with the same action"
    if d.code == "W102":
        return f"rule {d.rule_id} can never run because {others} decides all of its traffic first (with the opposite action)"
    if d.code == "W402":
        return "nobody can reach this machine by SSH (port 22), so you could lock yourself out of a remote machine"
    if d.code == "W403":
        return f"address translation {d.message.split()[1]} never runs, because the ones above it already cover everything it would change"
    if d.code == "W401":
        return f"port forward {d.message.split()[2]} leads nowhere: no rule allows anyone to reach the machine behind it"
    if d.code == "W105":
        return d.message.replace("it is left OUT of the generated ruleset", "so it is not included")
    if d.code == "E006":
        return d.message.replace(" has host bits set", " is one machine's address written as a whole network")
    if d.code == "E004":
        return re.sub(r"undefined (net|port) ('[^']+')", lambda m: f"{m[2]} is used here, but no {'network' if m[1] == 'net' else 'service'} has that name", d.message)
    if m := re.match(r"invalid action ('[^']+')", d.message):
        return f"{m[1]} is not an action: use allow or deny"
    return d.message


def _diag(d, fix=()) -> dict:
    out = d.to_dict()
    out["plain"] = plain(d)
    out["fixes"] = list(fix)
    return out


def summary(res) -> str:
    errors, warnings = res.sink.errors, res.sink.warnings
    if not res.ok:
        first = errors[0] if errors else None
        where = f" (line {first.loc.line})" if first and first.loc else ""
        return (f"Not compiled: {len(errors)} error(s). First: {first.message}{where}" if first
                else "Not compiled.")
    n = len(res.policy.rules)
    s = f"Compiled OK: {n} rule{'s' if n != 1 else ''}"
    if warnings:
        s += f", {len(warnings)} warning{'s' if len(warnings) != 1 else ''}: " + "; ".join(plain(w) for w in warnings[:3])
        if len(warnings) > 3:
            s += f"; and {len(warnings) - 3} more"
    else:
        s += ", no warnings"
    return s


def mapping(text: str, nft: str) -> list[dict]:
    """Each nft rule next to the policy line it came from (from the polc:<ID> file:line comment)."""
    src = text.splitlines()
    rows = []
    for line in nft.splitlines():
        m = COMMENT.search(line)
        if not m:
            continue
        rid, ln = m.group(1), int(m.group(2))
        rows.append({"rule_id": rid, "nft": line.strip(), "line": ln,
                     "policy": src[ln - 1].strip() if 0 < ln <= len(src) else ""})
    for line in nft.splitlines():
        if "polc:builtin" in line:
            rows.append({"rule_id": "builtin", "nft": line.strip(), "line": None,
                         "policy": "added by polc (stateful yes / log_default)"})
    return rows


def _today(body):
    t = body.get("today")
    return datetime.date.fromisoformat(t) if t else None


def api_compile(body: dict) -> dict:
    text, today = body.get("text", ""), _today(body)
    res = compile_text(text, POLICY_FILE, today=today)
    fix = fixes(text, res, today)
    diags = [(d.severity, _diag(d, fix.get(i, ()))) for i, d in enumerate(res.sink.items)]
    out = {"ok": res.ok, "summary": summary(res), "errors": [x for s, x in diags if s == "error"],
           "warnings": [x for s, x in diags if s == "warning"],
           "notes": [x for s, x in diags if s not in ("error", "warning")],
           "model": model(text, res.facts, res.policy.expired if res.policy else ())}
    if res.ok:
        out.update(nft=res.nft, rules=len(res.policy.rules), name=res.policy.name, mapping=mapping(text, res.nft),
                   access=access_table(res.policy, out["model"]))
    return out


def api_explain(body: dict) -> dict:
    res = compile_text(body.get("text", ""), POLICY_FILE, today=_today(body))
    if res.policy is None:
        return {"ok": False, "summary": summary(res)}
    proto = body.get("proto", "tcp")
    if proto == "icmp":
        port = ICMP_TYPES.get(str(body.get("port") or "echo-request"))
        if port is None:
            return {"ok": False, "summary": f"ICMP type must be one of: {', '.join(ICMP_TYPES)}"}
    else:
        try:
            port = int(body.get("port"))
        except (TypeError, ValueError):
            return {"ok": False, "summary": "port must be a number from 1 to 65535"}
    pol, ways = res.policy, [str(body.get(k) or "").strip() for k in ("in", "out")]
    needs = [any(r.iif for r in pol.rules), any(r.oif for r in pol.rules)]
    if any(n and not w for n, w in zip(needs, ways)):
        return {"ok": False, "summary": "This policy uses zones: choose where the connection comes in and where it goes out."}
    try:
        pkt, dn = translate(res.policy, Packet(str(body.get("src", "")).strip(), str(body.get("dst", "")).strip(),
                                                port, proto, *(pol.interfaces.resolve(w) if w else None for w in ways)))
        d = evaluate(res.policy, pkt)
        lines = explain(res.policy, pkt)
    except ValueError as e:
        return {"ok": False, "summary": f"not a valid connection: {e}"}
    sn = source_nat_of(pol, pkt) if d.action == "allow" else None
    verdict = "Yes, allowed" if d.action == "allow" else "No, blocked"
    by = "the default action" if d.rule_id == "default" else f"rule {d.rule_id}"
    return {"ok": True, "allowed": d.action == "allow", "rule": d.rule_id,
            "summary": f"{verdict} by {by}.", "explanation": lines, "steps": trace(res.policy, pkt),
            "default": res.policy.default_action,
            "packet": {"src": pkt.src, "dst": pkt.dst, "proto": pkt.proto, "port": pkt.dport},
            "forwarded_by": dn.nat_id if dn else None,
            "source_nat": {"id": sn.nat_id, "to": str(sn.to) if sn.to else None} if sn else None}


def _n(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def api_diff(body: dict) -> dict:
    from ..diff import describe, diff, nat_diff
    old = compile_text(body.get("old", ""), "old.pol", today=_today(body))
    new = compile_text(body.get("new", ""), "new.pol", today=_today(body))
    for label, r in (("old", old), ("new", new)):
        if r.policy is None:
            return {"ok": False, "summary": f"The {label} version has errors: {summary(r)}"}
    if old.policy.direction != new.policy.direction:
        return {"ok": False, "summary": "These two protect different things: one is for traffic through this machine, "
                                        "the other for traffic to the machine itself. Compare two versions of the same policy."}
    changes = diff(old.policy, new.policy)

    def who(dec):
        act, rid = dec
        return f"{'allowed' if act == 'allow' else 'blocked'} " + ("by default" if rid == "default" else f"by {rid}")
    items = []
    for c in changes:
        if c.reachability_changed:
            now = "Now allowed" if c.new[0] == "allow" else "Now blocked"
            items.append({"kind": "reachability", "text": f"{now}: {describe(c.regions, c.ifaces, limit=3)} "
                          f"(was {who(c.old)}, now {who(c.new)}). Example: {c.example}"})
        else:
            items.append({"kind": "rule", "text": f"Same result, different rule: {describe(c.regions, c.ifaces, limit=2)} "
                          f"is still {who(c.new).split(' by ')[0]}, now by {c.new[1]} instead of {c.old[1]}."})
    reach = sum(1 for i in items if i["kind"] == "reachability")
    nat = [{"kind": "nat", "text": {
        "added": f"New address translation {c['id']}: {c['new']}",
        "removed": f"Removed address translation {c['id']}: {c['old']}",
        "changed": f"Changed address translation {c['id']}: was {c['old']}, now {c['new']}",
        "reordered": f"New order of address translation: was {c['old']}, now {c['new']}"}[c["nat"]]}
        for c in nat_diff(old.policy, new.policy)]
    s = ("No difference: both versions allow and block exactly the same traffic." if not items and not nat else
         f"{_n(reach, 'change')} in what is allowed or blocked. "
         f"{_n(len(items) - reach, 'change')} only in which rule decides."
         + (f" {_n(len(nat), 'change')} in address translation." if nat else ""))
    items += nat
    return {"ok": True, "summary": s, "changes": items}


def api_services(_body=None) -> dict:
    return {"services": [{"name": n, "ports": p, "proto": pr, "description": d, "definition": definition(n)}
                         for n, (p, pr, d) in SERVICES.items()]}


def api_meta() -> dict:
    return {"product": PRODUCT, "version": __version__, "templates": TEMPLATES, **api_services()}


ROUTES = {"/api/compile": api_compile, "/api/explain": api_explain, "/api/diff": api_diff}


class Handler(BaseHTTPRequestHandler):
    server_version = "polc-gui"

    def log_message(self, fmt, *args):  # quiet: no request log on the console
        pass

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        return host in ("127.0.0.1", "localhost")

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; img-src 'self' data:; form-action 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, data: dict):
        self._send(code, json.dumps(data).encode(), "application/json")

    def do_GET(self):
        if not self._host_ok():
            return self._json(403, {"error": "forbidden host"})
        if self.path in ASSETS:
            name, ctype = ASSETS[self.path]
            page = resources.files("polc.gui").joinpath(name).read_bytes()
            return self._send(200, page.replace(b"{{PRODUCT}}", PRODUCT.encode()), ctype)
        if self.path == "/api/meta":
            return self._json(200, api_meta())
        if self.path == "/api/services":
            return self._json(200, api_services())
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        if not self._host_ok():
            return self._json(403, {"error": "forbidden host"})
        if self.headers.get("X-Polc") != "1":
            return self._json(403, {"error": "missing X-Polc header"})
        fn = ROUTES.get(self.path)
        if fn is None:
            return self._json(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if n < 0 or n > MAX_BODY:
            return self._json(413, {"error": "request too large (2 MB limit)"})
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("expected a JSON object")
        except ValueError as e:
            return self._json(400, {"error": f"bad JSON: {e}"})
        try:
            return self._json(200, fn(body))
        except Exception as e:  # never leak a traceback page; report the problem plainly
            return self._json(500, {"ok": False, "summary": f"internal error: {type(e).__name__}: {e}"})


def make_server(port: int = 8765) -> ThreadingHTTPServer:
    last = None
    for p in ([port] + list(range(port + 1, port + 20)) if port else [0]):
        try:
            return ThreadingHTTPServer(("127.0.0.1", p), Handler)
        except OSError as e:
            last = e
    raise OSError(f"no free port near {port}: {last}")


def serve(port: int = 8765, open_browser: bool = True) -> int:
    srv = make_server(port)
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    print(f"{PRODUCT} (polc gui): open {url}  (Ctrl+C to stop; this page only compiles and explains, it never applies rules)")
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\npolc gui: stopped")
    finally:
        srv.server_close()
    return 0
