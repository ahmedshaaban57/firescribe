"""Exact reachability diff between two compiled policies.

Each policy partitions the (src, dst, dport, proto, family) space into regions decided by
one rule or by the default. Intersecting the two partitions gives every region
whose decision changed, with the responsible rule on each side and a concrete
representative connection that is re-checked with the reference evaluator.
"""
from __future__ import annotations

from dataclasses import dataclass

from .analysis import Box, _intersects, boxes, describe, ip_of, subtract_all
from .evaluator import DEFAULT, Packet, evaluate
from .ir import FAMILIES, FAMILY_MAX, PROTOCOLS, UNIVERSE_OF, IRPolicy

# Always both IP families: an IPv4-only policy still decides IPv6 traffic (by its default).
# ICMP is part of the universe only for policies that have ICMP rules, so TCP/UDP-only policies keep
# their reports unchanged (their ICMP traffic gets the default action either way).
def universe(protos=("tcp", "udp")) -> list[Box]:
    return [((0, FAMILY_MAX[f]), (0, FAMILY_MAX[f]), UNIVERSE_OF[p], (PROTOCOLS[p], PROTOCOLS[p]), (f, f))
            for f in FAMILIES for p in sorted(protos, key=PROTOCOLS.get)]


def protos_of(*policies) -> tuple:
    return ("tcp", "udp") + (("icmp",) if any(r.proto == "icmp" for p in policies for r in p.rules) else ())


UNIVERSE: list[Box] = universe()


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


def example(b: Box) -> Packet:
    """A concrete connection inside box b (avoiding the all-zeros address where possible)."""
    (s, s_hi), (d, d_hi), (p, _), (pr, _), (fam, _) = b
    s, d = _pick(s, s_hi, fam, "src"), _pick(d, d_hi, fam, "dst")
    proto = {v: k for k, v in PROTOCOLS.items()}[pr]
    return Packet(str(ip_of(s, fam)), str(ip_of(d, fam)), p, proto)


def partition(policy: IRPolicy, protos=None):
    regions, covered = [], []
    for r in policy.rules:
        mine = boxes(r)
        for b in subtract_all(mine, covered):
            regions.append((b, r.action, r.rule_id))
        covered += mine
    for b in subtract_all(universe(protos or protos_of(policy)), covered):
        regions.append((b, policy.default_action, DEFAULT))
    return regions


def _intersect(a: Box, b: Box) -> Box:
    return tuple((max(alo, blo), min(ahi, bhi)) for (alo, ahi), (blo, bhi) in zip(a, b))


@dataclass
class Change:
    old: tuple  # (action, rule_id)
    new: tuple
    regions: list
    example: Packet

    @property
    def reachability_changed(self) -> bool:
        return self.old[0] != self.new[0]

    def to_dict(self):
        return {"old": {"action": self.old[0], "rule": self.old[1]},
                "new": {"action": self.new[0], "rule": self.new[1]},
                "reachability_changed": self.reachability_changed,
                "traffic": describe(self.regions, limit=10),
                "example": {"proto": self.example.proto, "src": self.example.src, "dst": self.example.dst,
                            "dport": self.example.dport}}


def diff(old: IRPolicy, new: IRPolicy) -> list[Change]:
    groups: dict[tuple, list] = {}
    protos = protos_of(old, new)
    newp = partition(new, protos)
    for ob, oa, oid in partition(old, protos):
        for nb, na, nid in newp:
            if (oa, oid) == (na, nid) or not _intersects(ob, nb):
                continue
            groups.setdefault(((oa, oid), (na, nid)), []).append(_intersect(ob, nb))
    out = []
    for (o, n), regs in groups.items():
        ex = example(regs[0])
        eo, en = evaluate(old, ex), evaluate(new, ex)
        assert (eo.action, eo.rule_id) == o and (en.action, en.rule_id) == n, "diff/evaluator disagree"
        out.append(Change(o, n, regs, ex))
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
        lines.append(f"           traffic: {describe(c.regions, limit=3)}")
        lines.append(f"           example: {e}")
    lines.append(f"same decision, different responsible rule: {len(other)}")
    for c in other:
        e = c.example
        lines.append(f"  RULE     {who('old', c.old)}  ->  {who('new', c.new)}")
        lines.append(f"           traffic: {len(c.regions)} region(s) (full list in --json), "
                     f"e.g. {e}")
    return "\n".join(lines) + "\n"
