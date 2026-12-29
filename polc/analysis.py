"""Exact shadowing / overlap analysis over (src, dst, dport, proto, family, in, out, time) match spaces.

Each rule's match space is a union of 8-D integer boxes (one IP family per box; `in` and `out` are the
interfaces, numbered by ir.Interfaces, and cover everything in a policy without zones; time is the minute of
the week and covers the whole week for a rule without `during`). A rule is fully
shadowed when the union of all earlier rules covers it; it partially overlaps
when an earlier rule intersects it but some region remains. The remainder is
computed exactly by box subtraction, so the reported "still effective for"
region is precise, not a heuristic.
"""
from __future__ import annotations

import ipaddress
from itertools import product

from .diagnostics import DiagnosticSink
from .ir import ALL, FAMILY_MAX, ICMP_TYPE_NAME, PORT_PROTOCOLS, PROTOCOLS, UNIVERSE_OF, Interfaces, IRPolicy, IRRule

# src, dst, dport, proto, family (4 or 6), in, out, time. Address intervals are within that family's space.
Box = tuple[tuple[int, int], ...]


def boxes(rule: IRRule, ifaces: Interfaces) -> list[Box]:
    out = []
    for fam in rule.families:
        for proto in rule.protos:
            pn, ports = PROTOCOLS[proto], [UNIVERSE_OF[proto]] if rule.dport.is_any else rule.dport.intervals()
            out += [tuple(b) for b in product(rule.src.intervals(fam), rule.dst.intervals(fam),
                                              ports, [(pn, pn)], [(fam, fam)], ifaces.intervals(rule.iif),
                                              ifaces.intervals(rule.oif), ifaces.times(rule.when))]
    return out


def _intersects(a: Box, b: Box) -> bool:
    return all(alo <= bhi and blo <= ahi for (alo, ahi), (blo, bhi) in zip(a, b, strict=True))


def _subtract(a: Box, b: Box) -> list[Box]:
    if not _intersects(a, b):
        return [a]
    out, cur = [], list(a)
    for d in range(len(a)):
        lo, hi = cur[d]
        blo, bhi = b[d]
        if lo < blo:
            piece = list(cur); piece[d] = (lo, blo - 1); out.append(tuple(piece))
        if hi > bhi:
            piece = list(cur); piece[d] = (bhi + 1, hi); out.append(tuple(piece))
        cur[d] = (max(lo, blo), min(hi, bhi))
    return out


def subtract_all(region: list[Box], cut: list[Box]) -> list[Box]:
    """The part of `region` in no box of `cut`. A box only ever shrinks, so a cut that misses it at the start is never
    needed for its pieces; most miss because the protocol or the IP version differs, so the cuts are sorted by those."""
    by_kind: dict = {}
    for c in cut:
        by_kind.setdefault(c[3:5], []).append(c)
    if any(lo != hi for box in (*by_kind, *(r[3:5] for r in region)) for lo, hi in box):    # a box over several: compare all
        by_kind = {}
    out = []
    for r in region:
        left = [r]
        for c in by_kind.get(r[3:5], ()) if by_kind else cut:
            if _intersects(r, c):
                left = [p for x in left for p in _subtract(x, c)]
                if not left:
                    break
        out += left
    return out


def ip_of(v: int, fam: int):
    return ipaddress.IPv4Address(v) if fam == 4 else ipaddress.IPv6Address(v)


def _cidrs(lo: int, hi: int, fam: int = 4) -> str:
    if (lo, hi) == (0, FAMILY_MAX[fam]):
        return "any" if fam == 4 else "any6"
    nets = [str(n) for n in ipaddress.summarize_address_range(ip_of(lo, fam), ip_of(hi, fam))]
    if len(nets) > 6:  # complements of a prefix are long; keep diagnostics readable
        return ", ".join(nets[:6]) + f", ... ({len(nets)} CIDRs, {ip_of(lo, fam)}-{ip_of(hi, fam)})"
    return ", ".join(nets)


def _merge_protocols(region: list[Box]) -> list[tuple[Box, bool]]:
    """(box, does it stand for every protocol). Eleven boxes that differ only in the protocol, each with all of
    its ports, are shown as one."""
    names = {v: k for k, v in PROTOCOLS.items()}
    groups: dict = {}
    for b in region:
        whole = b[2] == UNIVERSE_OF[names[b[3][0]]]
        groups.setdefault((b[0], b[1], *b[4:]) if whole else b, []).append(b)
    out = []
    for bs in groups.values():
        out += [(bs[0], True)] if len({b[3] for b in bs}) == len(PROTOCOLS) else [(b, False) for b in bs]
    return out


def describe(region: list[Box], ifaces: Interfaces, limit: int = 3) -> str:
    parts = []
    names = {v: k for k, v in PROTOCOLS.items()}
    merged = _merge_protocols(region)
    for (s, d, p, pr, fm, i, o, w), every in merged[:limit]:
        proto = "any protocol" if every else names[pr[0]]
        kw = ports = ""
        if every or p == (0, 0) and proto not in PORT_PROTOCOLS + ("icmp",):
            pass
        elif proto == "icmp":
            kw = "type"
            ports = "any" if p == (0, 255) else ", ".join(
                ICMP_TYPE_NAME.get(t, str(t)) for t in range(p[0], min(p[1], p[0] + 3) + 1)) + \
                (f" ... {p[1]}" if p[1] > p[0] + 3 else "")
        else:
            kw = "port"
            ports = "any" if p == UNIVERSE_OF[proto] else (str(p[0]) if p[0] == p[1] else f"{p[0]}-{p[1]}")
        fam = fm[0]
        tag = "" if fam == 4 else "ipv6 "
        where = "".join(f" {k} {ifaces.label(iv)}" for k, iv in (("in", i), ("out", o)) if ifaces.label(iv))
        where += f" {ifaces.time_label(w)}" if ifaces.time_label(w) else ""
        parts.append(f"{tag}{proto} src {_cidrs(*s, fam)} -> dst {_cidrs(*d, fam)}" + (f" {kw} {ports}" if kw else "") + where)
    more = f" (+{len(merged) - limit} more region(s))" if len(merged) > limit else ""
    return "; ".join(parts) + more


def service_label(rule: IRRule) -> str:
    """" port https", " type echo-request", or " esp" for a protocol that has neither."""
    if rule.proto in PORT_PROTOCOLS or rule.proto == "icmp":
        return f" {'type' if rule.proto == 'icmp' else 'port'} {rule.dport.label}"
    return " every protocol" if rule.proto == ALL else f" {rule.proto}"


# Services that attackers look for first: remote control, file sharing and databases. (port, protocol): what it is
PRIVATE_SERVICES = {(22, "tcp"): "SSH", (23, "tcp"): "Telnet", (135, "tcp"): "Windows RPC", (139, "tcp"): "Windows file sharing",
                    (445, "tcp"): "Windows file sharing", (1433, "tcp"): "SQL Server", (1521, "tcp"): "Oracle", (2375, "tcp"): "Docker",
                    (3306, "tcp"): "MySQL", (3389, "tcp"): "Remote Desktop", (5432, "tcp"): "PostgreSQL", (5900, "tcp"): "VNC",
                    (6379, "tcp"): "Redis", (9200, "tcp"): "Elasticsearch", (11211, "tcp"): "Memcached", (27017, "tcp"): "MongoDB",
                    (161, "udp"): "SNMP"}
CLEAR_TEXT = {(21, "tcp"): "FTP", (23, "tcp"): "Telnet"}


def analyze_risk(policy: IRPolicy, facts: dict, sink: DiagnosticSink) -> None:
    """Allow rules that do what they say but open more than most people mean. Notes only: they never stop a file.

    "Everyone" is a rule whose source is `any`, arriving through no named zone or through a zone that NAT treats as
    the outside. Another zone (`from lan`) is a known group of machines, so nothing is said about it."""
    outside = {i for n in policy.nat for i in ((n.oif or ()) if n.kind != "dnat" else (n.iif or ()))}
    for r in policy.rules:
        if r.action != "allow" or facts.get(r.rule_id, {}).get("status", "").startswith("shadowed"):
            continue
        everyone = r.src.is_any and policy.direction != "output" and (r.iif is None or bool(outside & set(r.iif)))
        wide = r.proto == ALL or r.proto in PORT_PROTOCOLS and r.dport.is_any
        if wide and r.src.is_any and r.dst.is_any and r.iif is None and r.oif is None and policy.direction == "forward":
            sink.note("N601", f"rule {r.rule_id} lets everyone reach everything" + (f" over {r.proto}" if r.proto != ALL else ""),
                      r.loc, rule_id=r.rule_id, help="name who and what it is for; a rule this wide makes the rules below it useless")
            continue
        open_ = [name for (port, proto), name in PRIVATE_SERVICES.items() if everyone and r.proto in (proto, ALL) and r.dport.contains(port)]
        if open_:
            what = "every port, also " + ", ".join(open_[:3]) + " and more" if wide else ", ".join(dict.fromkeys(open_))
            sink.note("N602", f"rule {r.rule_id} opens {what} to everyone", r.loc, rule_id=r.rule_id,
                      help="attackers try these services first; name the addresses that need them, or use a VPN")
        clear = [name for (port, proto), name in CLEAR_TEXT.items() if r.proto == proto and not r.dport.is_any and r.dport.contains(port)
                 and any(x.lo == port or x.hi == port or x.hi - x.lo < 100 for x in r.dport.ranges)]
        if clear:
            sink.note("N603", f"rule {r.rule_id} allows {' and '.join(clear)}, which sends passwords unprotected", r.loc, rule_id=r.rule_id,
                      help="anyone on the way can read them; use SSH or SFTP instead")


def _hull(bs: list[Box]):
    """Bounding box of a list of boxes (None for an empty list)."""
    if not bs:
        return None
    return tuple((min(b[d][0] for b in bs), max(b[d][1] for b in bs)) for d in range(len(bs[0])))


def analyze(policy: IRPolicy, sink: DiagnosticSink) -> dict[str, dict]:
    """Report shadowed and partially overlapping rules. Returns per-rule facts.

    Boxes and bounding boxes are computed once per rule. An earlier box that does not touch
    a rule's bounding box cannot intersect any of its boxes, so it is skipped; this is a
    pure filter and leaves the result exact (it makes 1000-rule policies with 1000-prefix
    lists tractable).
    """
    facts: dict[str, dict] = {}
    ifaces = policy.interfaces
    all_boxes = [boxes(r, ifaces) for r in policy.rules]
    hulls = [_hull(bs) for bs in all_boxes]
    for i, rule in enumerate(policy.rules):
        mine, hull = all_boxes[i], hulls[i]
        near = [j for j in range(i) if hull and hulls[j] and _intersects(hull, hulls[j])]
        cut = {j: [b for b in all_boxes[j] if _intersects(hull, b)] for j in near}
        # Walk earlier rules in chain order and keep only those that actually decide some of this
        # rule's traffic (first match). An earlier rule that only overlaps traffic already taken by
        # an even earlier rule never decides anything here, so naming it would mislead (and could
        # turn a redundant rule into a false "opposite action" conflict).
        overlapping, remaining = [], mine
        for j in near:
            if not remaining:
                break
            if not any(_intersects(a, b) for b in cut[j] for a in remaining):
                continue
            overlapping.append(policy.rules[j])
            remaining = subtract_all(remaining, cut[j])
        status = "effective"
        if not remaining:
            opposite = [e for e in overlapping if e.action != rule.action]
            notes = [(e.loc, f"{e.rule_id} ({e.verb} from {e.src.label} to {e.dst.label}"
                             f"{service_label(e)}) matches first")
                     for e in overlapping]
            if opposite:
                status = "shadowed-conflict"
                sink.warning(
                    "W102",
                    f"rule {rule.rule_id} ({rule.verb}) can never match: earlier rule(s) "
                    f"{', '.join(e.rule_id for e in overlapping)} cover all of its traffic, "
                    f"including {', '.join(e.rule_id for e in opposite)} with the opposite action",
                    rule.loc, notes=notes, rule_id=rule.rule_id,
                    help=f"move {rule.rule_id} above {opposite[0].rule_id} if it is meant to win, "
                         f"or delete it",
                )
            else:
                status = "shadowed-redundant"
                sink.warning(
                    "W101",
                    f"rule {rule.rule_id} can never match: earlier rule(s) "
                    f"{', '.join(e.rule_id for e in overlapping)} already {rule.action} all of its traffic",
                    rule.loc, notes=notes, rule_id=rule.rule_id,
                    help=f"delete {rule.rule_id}, or narrow the earlier rule if it is too broad",
                )
        elif overlapping:
            status = "partial-overlap"
            taken = subtract_all(mine, remaining) if len(remaining) < 50 else []
            notes = [(e.loc, f"{e.rule_id} ({e.verb}) matches first where they overlap") for e in overlapping]
            sink.note(
                "N201",
                f"rule {rule.rule_id} partially overlaps earlier rule(s) "
                f"{', '.join(e.rule_id for e in overlapping)}; it is still effective for "
                f"{describe(remaining, ifaces)}",
                rule.loc, notes=notes, rule_id=rule.rule_id,
                help="confirm the earlier rule(s) should win for the overlapping traffic"
                     + (f" ({describe(taken, ifaces)})" if taken else ""),
            )
        facts[rule.rule_id] = {"status": status, "overlaps": [e.rule_id for e in overlapping],  # rules that decide part of it
                               "effective_region": describe(remaining, ifaces) if remaining else None}
    return facts
