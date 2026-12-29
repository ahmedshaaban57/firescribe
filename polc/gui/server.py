"""`polc gui`: a small local web page for writing, checking and explaining policies.

Standard library only. The server listens on 127.0.0.1, never writes files and never applies rules: it
compiles, explains and diffs in memory and hands the nft text to the browser for download.

Safety: requests must name 127.0.0.1/localhost in the Host header (blocks DNS-rebinding pages), POSTs must
carry the header `X-Polc: 1` (a cross-site form or image cannot set it without a CORS preflight, which this
server never grants), and request bodies are capped at 2 MB.

Starting it twice: the page keeps the policy in the browser's storage, which belongs to one address and port. A
second copy on another port would therefore look empty. So a second start opens the copy that is already running,
or, when that copy is from before an update, stops it and takes over its port.
"""
from __future__ import annotations

import datetime
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path

from .. import PRODUCT, __version__
from ..compiler import compile_text
from ..files import Files
from ..evaluator import Packet, at_time, evaluate, explain, source_nat_of, trace, translate, undecided
from ..ir import ICMP_TYPES, PORT_PROTOCOLS, PROTOCOLS
from ..services import SERVICES, definition
from ..deploy import script
from .model import access_table, fixes, model
from .templates import TEMPLATES

MAX_BODY = 2 * 1024 * 1024
MAX_IMPORT = 32 * 1024 * 1024    # a whole firewall configuration, with all its other settings
ASSETS = {"/": ("index.html", "text/html; charset=utf-8"), "/index.html": ("index.html", "text/html; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/ar.json": ("ar.json", "application/json; charset=utf-8"),
          "/logo.svg": ("logo.svg", "image/svg+xml")}
PORTS_TRIED = 20                # the first port and the 19 after it
NAME = re.compile(r"^[ \t]*policy[ \t]+([\w-]+)", re.M)
COMMENT = re.compile(r'comment "polc:(\S+) ([^"]*):(\d+)(?: [a-z-]+)?"')
BUILTIN = {"loopback": "always there: this machine's own programs talk to each other",
           "ipv6-discovery": "always there: IPv6 needs these messages to work", "antispoof": "antispoof yes",
           "ct-state": "stateful yes", "log-default": "log_default yes", "clamp-mss": "clamp_mss yes"}
_folder: Path | None = None     # --folder: where `include` and `file:` may read


def _files() -> Files | None:
    """Fresh for every request, so an edited list is seen at once."""
    return Files(_folder, fenced=True) if _folder else None


def policy_file(text: str) -> str:
    """The name the Save button gives the policy, so the file:line in the nft comments points to a file that exists."""
    m = NAME.search(text)
    return (m[1] if m else "policy") + ".pol"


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
    if d.code == "E026":
        first = re.sub(r"; also by .*", "", d.message).split(" does not hold: ")[1]
        return f"condition {d.rule_id} is broken: {first}"
    if m := re.match(r"invalid action ('[^']+')", d.message):
        return f"{m[1]} is not an action: use allow, deny or reject"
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
        rid, file, ln = m.group(1), m.group(2), int(m.group(3))
        here = file == policy_file(text)
        rows.append({"rule_id": rid, "nft": line.strip(), "line": ln if here else None,
                     "policy": f"{file}, line {ln}" if not here else src[ln - 1].strip() if 0 < ln <= len(src) else ""})
    for line in nft.splitlines():
        if "polc:builtin" in line:
            rows.append({"rule_id": "builtin", "nft": line.strip(), "line": None,
                         "policy": BUILTIN[re.search(r"polc:builtin ([\w-]+)", line)[1]]})
    return rows


def _today(body):
    t = body.get("today")
    return datetime.date.fromisoformat(t) if t else None


def api_compile(body: dict) -> dict:
    text, today, files = body.get("text", ""), _today(body), _files()
    res = compile_text(text, policy_file(text), today=today, files=files)
    fix = fixes(text, res, today, files)
    diags = [(d.severity, _diag(d, fix.get(i, ()))) for i, d in enumerate(res.sink.items)]
    out = {"ok": res.ok, "draft": res.draft is not None, "summary": summary(res), "errors": [x for s, x in diags if s == "error"],
           "warnings": [x for s, x in diags if s == "warning"],
           "notes": [x for s, x in diags if s not in ("error", "warning")],
           "model": model(text, res.facts, res.policy.expired if res.policy else (), files)}
    broken = {d.rule_id for d in res.sink.errors if d.code == "E026"}
    proved = res.policy is not None and not any(d.code != "E026" for d in res.sink.errors)
    for x in out["model"]["expects"]:
        x["holds"] = x["id"] not in broken if proved else None     # None: there are other errors, so nobody looked yet
    if res.ok:
        out.update(nft=res.nft, script=script(res), rules=len(res.policy.rules), name=res.policy.name, mapping=mapping(text, res.nft),
                   access=access_table(res.policy, out["model"]))
    return out


def api_explain(body: dict) -> dict:
    text = body.get("text", "")
    res = compile_text(text, policy_file(text), today=_today(body), files=_files())
    pol = res.policy or res.draft
    if pol is None:
        return {"ok": False, "summary": summary(res)}
    proto = body.get("proto", "tcp")
    if proto not in PROTOCOLS:
        return {"ok": False, "summary": f"type must be one of: {', '.join(PROTOCOLS)}"}
    if proto not in PORT_PROTOCOLS and proto != "icmp":
        port = 0
    elif proto == "icmp":
        port = ICMP_TYPES.get(str(body.get("port") or "echo-request"))
        if port is None:
            return {"ok": False, "summary": f"ICMP type must be one of: {', '.join(ICMP_TYPES)}"}
    else:
        try:
            port = int(body.get("port"))
        except (TypeError, ValueError):
            port = 0
        if not 1 <= port <= 65535:
            return {"ok": False, "summary": "port must be a number from 1 to 65535"}
    for k in ("src", "dst"):
        try:
            ipaddress.ip_address(str(body.get(k, "")).strip())
        except ValueError:
            return {"ok": False, "summary": f"'{body.get(k, '')}' is not the address of one machine. Write one such as "
                                            "10.20.0.15, not a name or a whole network."}
    ways = [str(body.get(k) or "").strip() for k in ("in", "out")]
    needs = [any(r.iif for r in pol.rules), any(r.oif for r in pol.rules)]
    if any(n and not w for n, w in zip(needs, ways)):
        return {"ok": False, "summary": "This policy uses zones: choose where the connection comes in and where it goes out."}
    try:
        pkt, dn = translate(pol, Packet(str(body.get("src", "")).strip(), str(body.get("dst", "")).strip(),
                                                port, proto, *(pol.interfaces.resolve(w) if w else None for w in ways),
                                                *at_time(pol, str(body.get("at") or "").strip() or None)))
        d = evaluate(pol, pkt)
        lines = explain(pol, pkt)
        doubt = undecided(pol, pkt)
    except ValueError as e:
        return {"ok": False, "summary": f"not a valid connection: {e}"}
    sn = source_nat_of(pol, pkt) if d.action == "allow" else None
    verdict = "Yes, allowed" if d.action == "allow" else "No, blocked"
    by = "the default action" if d.rule_id == "default" else f"rule {d.rule_id}"
    r = next((r for r in pol.rules if r.rule_id == d.rule_id), None)
    if doubt:
        first = " or ".join(f"rule {x.rule_id}" for x in doubt)
        said = f"Can't be sure: {first} could decide it first. Without that: {verdict} by {by}."
    else:
        said = f"{verdict} by {by}."
    return {"ok": True, "sure": not doubt, "maybe": [x.rule_id for x in doubt], "allowed": d.action == "allow", "rule": d.rule_id, "told": bool(r and r.reject), "at": pkt.clock,
            "limits": [{"kind": "limit" if x.per else "connections", "value": str(x).split(" ")[0], "each": x.each_source}
                       for x in (r.limits if r else ())],
            "summary": said, "explanation": lines, "steps": trace(pol, pkt),
            "default": pol.default_action,
            "packet": {"src": pkt.src, "dst": pkt.dst, "proto": pkt.proto, "port": pkt.dport},
            "forwarded_by": dn.nat_id if dn else None, "servers": [str(x) for x in dn.servers] if dn else [],
            "source_nat": {"id": sn.nat_id, "to": str(sn.translated(ipaddress.ip_address(pkt.src))) if sn.to else None} if sn else None}


def _n(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def api_diff(body: dict) -> dict:
    from ..diff import describe, diff, nat_diff, option_diff
    old = compile_text(body.get("old", ""), "old.pol", today=_today(body), files=_files())
    new = compile_text(body.get("new", ""), "new.pol", today=_today(body), files=_files())
    for label, r in (("old", old), ("new", new)):
        if r.policy is None:
            return {"ok": False, "summary": f"The {label} version has errors: {summary(r)}"}
    if old.policy.direction != new.policy.direction:
        return {"ok": False, "summary": "These two have different directions, so they protect different things. Compare two versions of the same policy."}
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
    opts = [{"kind": "option", "text": f"{c['id']}: was {c['old']}, now {c['new']}"} for c in option_diff(old.policy, new.policy)]
    s = ("No difference: both versions allow and block exactly the same traffic." if not items and not nat and not opts else
         f"{_n(reach, 'change')} in what is allowed or blocked. "
         f"{_n(len(items) - reach, 'change')} only in which rule decides."
         + (f" {_n(len(nat), 'change')} in address translation." if nat else "") + (f" {_n(len(opts), 'change')} in rule options or settings." if opts else ""))
    items += nat + opts
    return {"ok": True, "summary": s, "changes": items}


def api_services(_body=None) -> dict:
    return {"services": [{"name": n, "ports": p, "proto": pr, "description": d, "definition": definition(n)}
                         for n, (p, pr, d) in SERVICES.items()]}


def api_meta() -> dict:
    return {"product": PRODUCT, "version": __version__, "build": build(), "folder": str(_folder) if _folder else None, "templates": TEMPLATES, **api_services()}


@lru_cache(maxsize=None)
def asset(name: str) -> bytes:
    """Read once and kept: an update on disk must not mix a new page with the old program that is still running."""
    return resources.files("polc.gui").joinpath(name).read_bytes().replace(b"{{PRODUCT}}", PRODUCT.encode())


@lru_cache(maxsize=None)
def build() -> str:
    """Changes whenever any file of the program changes, so a running copy can tell if it is the same one."""
    root, h = Path(__file__).resolve().parent.parent, hashlib.sha256()
    for f in sorted(root.rglob("*")):
        if f.is_file() and "__pycache__" not in f.parts:
            h.update(f.relative_to(root).as_posix().encode() + b"\0" + f.read_bytes())
    return h.hexdigest()[:16]


def api_import(body: dict) -> dict:
    """Rules of another firewall as policies: iptables-save (one for each chain), or a vendor's configuration (one for each
    rule list). `rules` says for each old rule what became of it."""
    from ..importer import ImportError_
    from ..vendors import convert, detect
    text = body.get("text", "")
    if re.search(r"^\*filter\s*$", text, re.M):
        return _import_iptables(text)
    try:
        made = convert(text, detect(text))
    except ImportError_ as e:
        return {"ok": False, "policies": [], "refused": [str(e)], "summary": str(e)}
    from ..vendors import VENDORS
    vendor = VENDORS[detect(text)].NAME
    return {"ok": True, "vendor": vendor, "refused": [], "summary": "",
            "policies": [{"chain": x.title, "text": x.text, "notes": x.notes, "rules": [r.to_dict() for r in x.rules],
                          "counts": {s: x.count(s) for s in ("converted", "unsure", "left out")}} for x in made]}


def _import_iptables(text: str) -> dict:
    from ..importer import ImportError_
    from ..iptables import DIRECTION, convert
    found, why = [], []
    for chain, direction in DIRECTION.items():
        if not re.search(rf"^(\[\S+\] )?-A {chain} |^:{chain} DROP", text, re.M):
            continue
        try:
            policy, notes = convert(text, chain, f"imported_{direction}")
            found.append({"chain": chain, "text": policy, "notes": notes})
        except (ImportError_, ValueError) as e:
            why.append(f"{chain}: {e}")
    return {"ok": bool(found), "vendor": "iptables", "policies": found, "refused": why,
            "summary": "" if found else "This firewall cannot be turned into a policy. " + " ".join(why or ["No chain of it filters anything."])}


ROUTES = {"/api/compile": api_compile, "/api/explain": api_explain, "/api/diff": api_diff, "/api/import": api_import}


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
            return self._send(200, asset(name), ctype)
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
        if self.path == "/api/stop":          # only another start of this program asks for it (see serve)
            self._json(200, {"ok": True})
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return None
        fn = ROUTES.get(self.path)
        if fn is None:
            return self._json(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if n < 0 or n > (MAX_IMPORT if self.path == "/api/import" else MAX_BODY):
            return self._json(413, {"error": "request too large (2 MB limit)"})
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("expected a JSON object")
            odd = [k for k, v in body.items() if not isinstance(v, str) and not (k == "port" and type(v) is int)]
            if odd:
                raise ValueError(f"{odd[0]!r} must be text")
            _today(body)
        except (ValueError, RecursionError) as e:
            return self._json(400, {"error": f"bad JSON: {e}"})
        try:
            return self._json(200, fn(body))
        except Exception as e:  # never leak a traceback page; report the problem plainly
            return self._json(500, {"ok": False, "summary": f"internal error: {type(e).__name__}: {e}"})


class Server(ThreadingHTTPServer):
    # http.server asks to reuse the address. On Windows that lets two programs listen on one port at the same time.
    allow_reuse_address = not hasattr(socket, "SO_EXCLUSIVEADDRUSE")
    allow_reuse_port = False

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def make_server(port: int = 8765) -> ThreadingHTTPServer:
    last = None
    for p in (range(port, min(port + PORTS_TRIED, 65536)) if port else [0]):
        try:
            return Server(("127.0.0.1", p), Handler)
        except OSError as e:
            last = e
    raise OSError(f"no free port near {port}: {last}")


def _call(port: int, method: str, path: str) -> dict | None:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        c.request(method, path, headers={"X-Polc": "1"})
        r = c.getresponse()
        data = json.loads(r.read(MAX_BODY)) if r.status == 200 else None
        return data if isinstance(data, dict) else None
    except (OSError, http.client.HTTPException, ValueError):
        return None                     # nothing there, or some other program
    finally:
        c.close()


def running(port: int) -> list[tuple[int, str]]:
    """(port, build) of every copy of this program that already answers on one of the ports we would use."""
    ports = range(port, min(port + PORTS_TRIED, 65536))
    with ThreadPoolExecutor(PORTS_TRIED) as pool:   # together: Windows needs a second to refuse each closed port
        found = pool.map(lambda p: _call(p, "GET", "/api/meta"), ports)
        return [(p, str(m.get("build", ""))) for p, m in zip(ports, found) if m and m.get("product") == PRODUCT]


def _replace(port: int) -> ThreadingHTTPServer | None:
    """Stop the older copy on this port and take its place, or None if it does not know how to stop."""
    if not _call(port, "POST", "/api/stop"):
        return None
    for _ in range(50):
        try:
            return Server(("127.0.0.1", port), Handler)
        except OSError:
            time.sleep(0.1)
    return None


def serve(port: int = 8765, open_browser: bool = True, folder: str | None = None) -> int:
    global _folder
    if folder:
        _folder = Path(folder).resolve()
        if not _folder.is_dir():
            raise ValueError(f"--folder: {_folder} is not a folder")
    srv, copies = None, running(port) if port else []
    for p, b in copies:
        if b == build() and not folder:
            url = f"http://127.0.0.1:{p}/"
            print(f"{PRODUCT} is already running: {url}")
            if open_browser:
                webbrowser.open(url)
            return 0
    for p, _ in copies:
        srv = _replace(p)
        if srv:
            print(f"An older {PRODUCT} was still running. It was stopped, and this one took its place.")
            break
        print(f"An older {PRODUCT} is still running on port {p}. Close its window: your policy is on the page it opened.")
    srv = srv or make_server(port)
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    print(f"{PRODUCT} (polc gui): open {url}  (Ctrl+C to stop; this page only compiles and explains, it never applies rules)",
          flush=True)
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
        print(f"{PRODUCT}: stopped, because a newer copy was started")
    except KeyboardInterrupt:
        print("\npolc gui: stopped")
    finally:
        srv.server_close()
    return 0
