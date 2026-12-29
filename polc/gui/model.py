"""What the GUI draws: the policy as data, an access table, and one-click fixes.

The policy text stays the only source of truth. `model` reads it for display (also while it still has
errors), and every fix is a complete new policy text that was recompiled here before it is offered.
"""
from __future__ import annotations

import ipaddress
import re

from ..analysis import _intersects, subtract_all
from ..compiler import compile_text
from ..diagnostics import DiagnosticSink
from ..diff import partition
from ..files import Files
from ..ir import ALL, PROTOCOLS, UNIVERSE_OF, AddrMatch, PortMatch
from ..parser import parse, tokenize_line
from ..services import SERVICES, definition

MAIN = "policy.pol"
MAX_FIXES = 12
MAX_FIX_LINES = 400   # each fix is checked by a full compile; skip them for very large policies
MAX_TABLE_NETS = 16
MAX_TABLE_SERVICES = 24
MAX_TABLE_RULES = 200
SETTINGS = ("name", "direction", "default", "stateful", "family", "log_default", "log_group", "log_limit", "timezone",
            "antispoof", "clamp_mss")


def model(text: str, facts: dict | None = None, expired=(), files: Files | None = None) -> dict:
    """Networks, services, zones, times, rules and NAT with their line numbers. Lines that do not parse are left out.
    `from` names the included file something was written in (None: this text, so the page may edit it)."""
    ast = parse(text, MAIN, DiagnosticSink(), files)
    facts, gone = facts or {}, {r.rule_id for r in expired}
    src = text.splitlines()
    rules = []

    def origin(loc):
        return None if loc.file == MAIN else loc.file
    for r in ast.rules:
        f = facts.get(r.rule_id, {})
        rules.append({"id": r.rule_id, "action": r.action.text, "proto": r.proto.text, "src": [x.text for x in r.src],
                      "dst": [x.text for x in r.dst], "src_in": [x.text for x in r.src_in],
                      "dst_in": [x.text for x in r.dst_in], "ports": [x.text for x in r.ports], "log": r.log, "from": origin(r.loc),
                      "src_not": r.src_not is not None, "dst_not": r.dst_not is not None,
                      "during": r.during.text if r.during else None,
                      "limits": [{"kind": x.kind, "value": x.value.text, "burst": x.burst.text if x.burst else None,
                                  "each": x.each} for x in r.limits],
                      "expires": r.expires.text if r.expires else None, "line": r.loc.line,
                      "status": "expired" if r.rule_id in gone else f.get("status"),
                      "decided_first_by": f.get("overlaps", []), "still_decides": f.get("effective_region")})
    expects = [{"id": r.rule_id, "action": r.action.text, "proto": r.proto.text, "src": [x.text for x in r.src], "dst": [x.text for x in r.dst],
                "src_in": [x.text for x in r.src_in], "dst_in": [x.text for x in r.dst_in], "ports": [x.text for x in r.ports],
                "src_not": r.src_not is not None, "dst_not": r.dst_not is not None, "during": r.during.text if r.during else None,
                "limits": [], "expires": None, "log": False, "line": r.loc.line, "from": origin(r.loc)} for r in ast.expects]
    defs = {"net": [], "port": [], "zone": [], "time": []}
    for d in ast.definitions:
        vals = [v.text for v in d.values]
        if d.kind == "time":
            vals = [f"{a} {b}" for a, b in zip(vals[::2], vals[1::2])]
        defs[d.kind].append({"name": d.name, "values": vals, "line": d.loc.line, "from": origin(d.loc)})
    settings = {}
    for k in SETTINGS:
        s = getattr(ast, k)
        settings[k] = {"value": s.value, "line": s.loc.line, "from": origin(s.loc)} if s else None
    return {"settings": settings, "nets": defs["net"], "ports": defs["port"], "zones": defs["zone"],
            "times": defs["time"], "includes": [x.text for x in ast.includes], "rules": rules, "expects": expects,
            "nat": [_nat(n, src[n.loc.line - 1].split("#", 1)[0].strip()) for n in ast.nat if not origin(n.loc)]}


def _nat(n, text: str) -> dict:
    def names(refs):
        return ", ".join(x.text for x in refs)
    one = {k: getattr(n, k).text if getattr(n, k) else "" for k in ("oif", "proto", "pub", "iif", "to", "to_port")}
    return {"id": n.nat_id, "kind": n.kind, "line": n.loc.line, "text": text, **one, **({"to": names(n.servers)} if n.servers else {}), "ports": names(n.pub_ports),
            "src": names(n.src) + (" in " + names(n.src_in) if n.src_in else "")}


# ---- who can reach what -----------------------------------------------------------------------------------
def access_table(policy, m: dict) -> dict | None:
    """Exact "who reaches what" table: every source name x destination name x service.

    A service is "all" when every address pair is allowed, "some" when only part of them is. Computed by
    box subtraction on the policy's decision partition, not by sampling. None when the policy is too big.
    `m` is model() of the same text: it still has each name separately (`from staff, guests`).
    """
    if len(policy.rules) > MAX_TABLE_RULES:
        return None
    named = dict(policy.nets)
    zones, ifaces = dict(policy.zones), policy.interfaces
    live = {r.rule_id: r for r in policy.rules}
    rows, cols, svcs = {}, {}, {}

    def addr(name):
        return AddrMatch(None, name) if name in ("any", "self") else AddrMatch(
            tuple(net for v in (4, 6) for net in ipaddress.collapse_addresses(
                n for n in named.get(name) or _literal(name) if n.version == v)), name)

    def ends(names, inside, but, rule_side):
        """(label, addresses, interfaces) of each name on one side of a rule. `not a, b` is one entry."""
        if but:
            label = "not " + ", ".join(names)
            yield (f"{label} in {', '.join(inside)}" if inside else label), rule_side, tuple(i for z in inside for i in zones[z]) or None
            return
        for x in names:
            if x in zones:
                yield x, AddrMatch(None, x), zones[x]
            else:
                yield (f"{x} in {', '.join(inside)}" if inside else x), addr(x), \
                    tuple(i for z in inside for i in zones[z]) or None
    for r in m["rules"]:
        if r["id"] in live:
            for side, table in (("src", rows), ("dst", cols)):
                for label, am, ifs in ends(r[side], r[side + "_in"], r[side + "_not"], getattr(live[r["id"]], side)):
                    table.setdefault(label, (am, ifs))
            if r["action"] == "allow" or policy.default_action == "allow":
                svcs.setdefault((r["proto"], live[r["id"]].dport.label), live[r["id"]].dport)
    if policy.default_action == "allow":
        svcs.setdefault(("tcp", "any"), PortMatch(None, "any"))
        svcs.setdefault(("udp", "any"), PortMatch(None, "any"))
    cut = len(rows) > MAX_TABLE_NETS or len(cols) > MAX_TABLE_NETS or len(svcs) > MAX_TABLE_SERVICES
    rows, cols = dict(list(rows.items())[:MAX_TABLE_NETS]), dict(list(cols.items())[:MAX_TABLE_NETS])
    svcs = dict(list(svcs.items())[:MAX_TABLE_SERVICES])
    allowed = [b for b, action, _ in partition(policy) if action == "allow"]
    cells = []
    for sm, iif in rows.values():
        line = []
        for dm, oif in cols.values():
            items = []
            for (proto, label), pm in svcs.items():
                want = [(si, di, pi, (PROTOCOLS[p],) * 2, (fam, fam), i, o, ifaces.week)
                        for fam in policy.families for p in (PROTOCOLS if proto == ALL else (proto,))
                        for si in sm.intervals(fam) for di in dm.intervals(fam)
                        for pi in ([UNIVERSE_OF[p]] if pm.is_any else pm.intervals())
                        for i in ifaces.intervals(iif) for o in ifaces.intervals(oif)]
                left = subtract_all(want, [a for a in allowed if any(_intersects(a, w) for w in want)])
                if not want or sum(map(_size, left)) == sum(map(_size, want)):
                    continue
                items.append({"proto": proto, "service": label, "scope": "some" if left else "all"})
            line.append(items)
        cells.append(line)
    return {"sources": list(rows), "destinations": list(cols), "cells": cells, "truncated": cut}


def _literal(text: str):
    """An address, a network or a range as written in a rule."""
    if "-" in text:
        return ipaddress.summarize_address_range(*map(ipaddress.ip_address, text.split("-")))
    return [ipaddress.ip_network(text)]


def _size(b) -> int:
    n = 1
    for lo, hi in b:
        n *= hi - lo + 1
    return n


# ---- one-click fixes --------------------------------------------------------------------------------------
def _candidates(d, lines: list[str], rule_line: dict):
    """(button text, what it changes, new lines) for one diagnostic. Nothing here is trusted: see fixes()."""
    i = d.loc.line - 1 if d.loc else None
    if i is None or not 0 <= i < len(lines):
        i = None
    drop = (lambda: lines[:i] + lines[i + 1:]) if i is not None else None
    if d.code == "W102" and i is not None:
        first = re.search(r"move \S+ above (\S+) if", d.help or "")
        j = rule_line.get(first.group(1)) if first else None
        if j is not None and j - 1 < i:
            rest = drop()
            yield (f"Move {d.rule_id} above {first.group(1)}",
                   f"{d.rule_id} will then decide its own traffic. This changes what is allowed.",
                   rest[:j - 1] + [lines[i]] + rest[j - 1:])
        yield f"Delete {d.rule_id}", "Nothing changes: this rule never runs.", drop()
    elif d.code == "W101" and i is not None:
        yield f"Delete {d.rule_id}", "Nothing changes: an earlier rule already does the same.", drop()
    elif d.code == "W103" and i is not None:
        yield "Delete this unused line", "Nothing changes: no rule uses this name.", drop()
    elif d.code == "W105" and i is not None:
        yield f"Delete {d.rule_id}", "Nothing changes: the rule has already expired.", drop()
    elif d.code == "E009":
        want = {"`policy <name>`": ("policy    my_policy", "Name it my_policy"),
                "`direction`": ("direction forward", "Add direction forward"),
                "`default`": ("default   deny", "Block everything by default")}
        for key, (new, label) in want.items():
            if key in d.message:
                yield label, f"Adds the line: {new}", [new] + lines
        if "`direction`" in d.message:
            yield "Protect this machine itself", "Adds the line: direction input", ["direction input"] + lines
    elif i is not None and d.code in ("E001", "E002", "E004", "E006", "E007", "E015"):
        name = re.match(r"undefined port '([^']+)'", d.message)
        if name and name.group(1) in SERVICES and "did you mean" not in (d.help or ""):
            new = definition(name.group(1))
            at = next((k for k, x in enumerate(lines) if x.split()[:1] == ["rule"]), i)
            yield f"Add {new}", "Defines the well-known port for you.", lines[:at] + [new] + lines[at:]
            return
        m = re.search(r"did you mean '([^']+)'|use the network address '([^']+)'", d.help or "")
        if m:
            new, c = m.group(1) or m.group(2), d.loc.col - 1
            old = lines[i][c:c + d.loc.length]
            yield (f"Change {old} to {new}", f"Line {d.loc.line}: {old} becomes {new}.",
                   lines[:i] + [lines[i][:c] + new + lines[i][c + d.loc.length:]] + lines[i + 1:])


def fixes(text: str, res, today=None, files: Files | None = None) -> dict[int, list[dict]]:
    """Fixes per diagnostic (by position in res.sink.items). Each one was recompiled, and is offered only if
    this problem is gone and no new error appeared."""
    lines = text.splitlines()
    if len(lines) > MAX_FIX_LINES:
        return {}
    ast = parse(text, MAIN, DiagnosticSink(), files)
    rule_line = {r.rule_id: r.loc.line for r in ast.rules if r.loc.file == MAIN}
    errors, out, n = len(res.sink.errors), {}, 0

    def key(d):
        return d.code, d.rule_id, d.message
    for k, d in enumerate(res.sink.items):
        if d.severity == "note" or (d.loc and d.loc.file != res.file):
            continue  # nothing to fix, or not in this text
        for label, effect, new_lines in _candidates(d, lines, rule_line):
            if n >= MAX_FIXES:
                return out
            n += 1
            new = "\n".join(new_lines) + "\n"
            after = compile_text(new, res.file, today=today, files=files)
            gone = sum(key(x) == key(d) for x in after.sink.items) < sum(key(x) == key(d) for x in res.sink.items)
            if gone and (len(after.sink.errors) < errors or (d.severity != "error" and after.ok)):
                out.setdefault(k, []).append({"label": label, "effect": effect, "text": new})
    return out
