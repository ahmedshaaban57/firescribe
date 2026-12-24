"""Exact reachability diff between two compiled policies.

Each policy partitions the (src, dst, dport, proto, family, in, out, time) space into regions decided by
one rule or by the default. Intersecting the two partitions gives every region
whose decision changed, with the responsible rule on each side and a concrete
representative connection that is re-checked with the reference evaluator.

That covers what the forward rules decide. NAT rules decide where a connection really goes, so `nat_diff`
lists every NAT rule that was added, removed, changed or put in another order.
"""
from __future__ import annotations

from dataclasses import dataclass

from .analysis import Box, _intersects, boxes, describe, ip_of, subtract_all
from .evaluator import DEFAULT, Packet, evaluate
from .ir import ALL, FAMILIES, FAMILY_MAX, PROTOCOLS, UNIVERSE_OF, Interfaces, IRPolicy, clock_text

# Always both IP families: an IPv4-only policy still decides IPv6 traffic (by its default).
# Other protocols are part of the universe only for policies that have rules for them, so TCP/UDP-only policies
# keep their reports short (their other traffic gets the default action either way).
def universe(protos, ifaces: Interfaces) -> list[Box]:
    return [((0, FAMILY_MAX[f]), (0, FAMILY_MAX[f]), UNIVERSE_OF[p], (PROTOCOLS[p], PROTOCOLS[p]), (f, f),
             ifaces.all, ifaces.all, ifaces.week)
            for f in FAMILIES for p in sorted(protos, key=PROTOCOLS.get)]


def protos_of(*policies) -> tuple:
    used = {r.proto for p in policies for r in p.rules} | {"tcp", "udp"}
    return tuple(p for p in PROTOCOLS if p in used or ALL in used)


# IPv6 ::/8 holds ::1 (loopback, refused on any interface but lo), :: and IPv4-mapped addresses:
# a poor example for users and unusable for the kernel harnesses. Prefer these when the region allows.
_V6_SPECIAL_END = (1 << 120) - 1
# Documentation prefix: 2001:db8::1 for sources, 2001:db8:1::1 for destinations (distinct, so a
# connection never goes from an address to itself).
_V6_PREFERRED = {"src": (0x20010DB8 << 96) | 1, "dst": (0x20010DB8_0001 << 80) | 1}


def _pick(lo: int, hi: int, fam: int, side: str = "src") -> int:
    if fam == 6 and lo <= _V6_SPECIAL_END:
        for c in (_V6_PREFERRED[side], _V6_SPECIAL_END + 2):  # documentation address, then 100::1
            c = max(lo, c)
            if c <= hi:
                return c
    return min(lo + 1, hi) if lo == 0 else lo


def example(b: Box, ifaces: Interfaces) -> Packet:
    """A concrete connection inside box b (avoiding the all-zeros address where possible)."""
    (s, s_hi), (d, d_hi), (p, _), (pr, _), (fam, _), i, o, w = b
    s, d = _pick(s, s_hi, fam, "src"), _pick(d, d_hi, fam, "dst")
    proto = {v: k for k, v in PROTOCOLS.items()}[pr]
    minute = None if tuple(w) == ifaces.week else w[0]
    return Packet(str(ip_of(s, fam)), str(ip_of(d, fam)), p, proto, ifaces.example(i), ifaces.example(o), minute,
                  None if minute is None else clock_text(minute + ifaces.utc_offset))


def partition(policy: IRPolicy, protos=None, ifaces: Interfaces | None = None):
    """[(box, action, rule ID)], covering every packet once. Two policies are compared with the same `ifaces`."""
    ifaces = ifaces or policy.interfaces
    regions, covered = [], []
    for r in policy.rules:
        mine = boxes(r, ifaces)
        for b in subtract_all(mine, covered):
            regions.append((b, r.action, r.rule_id))
        covered += mine
    for b in subtract_all(universe(protos or protos_of(policy), ifaces), covered):
        regions.append((b, policy.default_action, DEFAULT))
    return regions


def _intersect(a: Box, b: Box) -> Box:
    return tuple((max(alo, blo), min(ahi, bhi)) for (alo, ahi), (blo, bhi) in zip(a, b, strict=True))


@dataclass
class Change:
    old: tuple  # (action, rule_id)
    new: tuple
    regions: list
    example: Packet
    ifaces: Interfaces

    @property
    def reachability_changed(self) -> bool:
        return self.old[0] != self.new[0]

    def to_dict(self):
        return {"old": {"action": self.old[0], "rule": self.old[1]},
                "new": {"action": self.new[0], "rule": self.new[1]},
                "reachability_changed": self.reachability_changed,
                "traffic": describe(self.regions, self.ifaces, limit=10),
                "example": {"proto": self.example.proto, "src": self.example.src, "dst": self.example.dst,
                            "dport": self.example.dport,
                            **{k: v for k, v in (("in", self.example.iif), ("out", self.example.oif)) if v}}}


def _detail(n) -> str:
    src = "" if n.src is None or n.src.is_any else "from " + ", ".join(map(str, n.src.nets_of(n.fam)))
    return ", ".join(x for x in (src, n.iif and "in " + "/".join(n.iif), n.oif and "out " + "/".join(n.oif)) if x)


def nat_diff(old: IRPolicy, new: IRPolicy) -> list[dict]:
    """NAT rules by what they do (line numbers and names do not count): added, removed, changed, or only moved."""
    def rules(p):
        out: dict[str, list] = {}
        for n in p.nat:
            out.setdefault(n.nat_id, []).append(n)
        return out

    def meaning(ns):
        return [(n.kind, n.fam, None if n.src is None else n.src.nets, n.iif and set(n.iif), n.oif and set(n.oif),
                 n.proto, n.pub, n.pub_ports and n.pub_ports.ranges, n.to, n.to_port, n.servers) for n in ns]

    def text(ns):
        return " and ".join(dict.fromkeys(f"{n.name} {n}" for n in ns))

    def changed(x, y):
        s, t = text(x), text(y)
        if s == t:  # same words: a zone or a network name now means something else
            s, t = (f"{s} [{'; '.join(_detail(n) for n in ns)}]" for ns in (x, y))
        return {"old": s, "new": t}
    a, b, out = rules(old), rules(new), []
    for i in [*a, *(i for i in b if i not in a)]:
        if i not in b:
            out.append({"nat": "removed", "id": i, "old": text(a[i]), "new": None})
        elif i not in a:
            out.append({"nat": "added", "id": i, "old": None, "new": text(b[i])})
        elif meaning(a[i]) != meaning(b[i]):
            out.append({"nat": "changed", "id": i, **changed(a[i], b[i])})
    shared = [[i for i in x if i in a and i in b] for x in (a, b)]
    if shared[0] != shared[1]:  # the first NAT rule that fits decides, so order can matter
        out.append({"nat": "reordered", "id": None, "old": ", ".join(shared[0]), "new": ", ".join(shared[1])})
    return out


def option_diff(old: IRPolicy, new: IRPolicy) -> list[dict]:
    """Rules that decide the same traffic the same way, but answer, limit or log it differently, and the settings
    that apply to all traffic. Who can reach what is in diff(); this is the rest."""
    def says(r):
        return ", ".join([r.verb, *(f"limit {x}" if x.per else f"connections {x}" for x in r.limits)] + ["log"] * r.log)
    a, out = {r.rule_id: r for r in old.rules}, []
    for r in new.rules:
        o = a.get(r.rule_id)
        if o and o.action == r.action and says(o) != says(r):
            out.append({"option": "rule", "id": r.rule_id, "old": says(o), "new": says(r)})
    for k in ("stateful", "antispoof", "clamp_mss", "log_default", "log_limit"):
        x, y = getattr(old, k), getattr(new, k)
        if x != y:
            out.append({"option": "setting", "id": k, "old": _yes(x), "new": _yes(y)})
    return out


def _yes(v) -> str:
    return {True: "yes", False: "no"}[v] if isinstance(v, bool) else "none" if v is None else str(v)


def diff(old: IRPolicy, new: IRPolicy) -> list[Change]:
    groups: dict[tuple, list] = {}
    protos = protos_of(old, new)
    ifaces = Interfaces(old, new)
    newp = partition(new, protos, ifaces)
    for ob, oa, oid in partition(old, protos, ifaces):
        for nb, na, nid in newp:
            if (oa, oid) == (na, nid) or not _intersects(ob, nb):
                continue
            groups.setdefault(((oa, oid), (na, nid)), []).append(_intersect(ob, nb))
    out = []
    for (o, n), regs in groups.items():
        ex = example(regs[0], ifaces)
        eo, en = evaluate(old, ex), evaluate(new, ex)
        assert (eo.action, eo.rule_id) == o and (en.action, en.rule_id) == n, "diff/evaluator disagree"
        out.append(Change(o, n, regs, ex, ifaces))
    # reachability changes first, then by rule
    out.sort(key=lambda c: (not c.reachability_changed, c.old[1], c.new[1]))
    return out


def render(changes: list[Change], old: IRPolicy, new: IRPolicy) -> str:
    rule_loc = {**{("old", r.rule_id): r for r in old.rules}, **{("new", r.rule_id): r for r in new.rules}}

    def who(side, dec):
        act, rid = dec
        if rid == DEFAULT:
            return f"{act} by default"
        r = rule_loc[(side, rid)]
        return f"{act} by {rid} ({r.loc.file}:{r.loc.line})"

    lines = []
    reach = [c for c in changes if c.reachability_changed]
    other = [c for c in changes if not c.reachability_changed]
    lines.append(f"reachability changes: {len(reach)}")
    for c in reach:
        e = c.example
        lines.append(f"  CHANGED  {who('old', c.old)}  ->  {who('new', c.new)}")
        lines.append(f"           traffic: {describe(c.regions, c.ifaces, limit=3)}")
        lines.append(f"           example: {e}")
    lines.append(f"same decision, different responsible rule: {len(other)}")
    for c in other:
        e = c.example
        lines.append(f"  RULE     {who('old', c.old)}  ->  {who('new', c.new)}")
        lines.append(f"           traffic: {len(c.regions)} region(s) (full list in --json), "
                     f"e.g. {e}")
    for c in option_diff(old, new):
        lines.append(f"  OPTION   {c['id']}  {c['old']}  ->  {c['new']}")
    nat = nat_diff(old, new)
    if nat or old.nat or new.nat:
        lines.append(f"NAT changes: {len(nat)}")
    for c in nat:
        lines.append(f"  {c['nat'].upper():<9}{c['id'] or 'order'}  " + "  ->  ".join(x for x in (c["old"], c["new"]) if x))
    return "\n".join(lines) + "\n"
