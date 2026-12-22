"""First-match lookup for many packets at once (used by the self-check and live verification).

A plain first-match scan costs (packets x rules) address lookups: 28 000 probes x 1000 rules was
~13 s of a 1000-rule compile. This index narrows each packet to the rules whose source *or*
destination intervals contain it (whichever list is shorter), in rule order, then applies the
caller's full match predicate to those candidates only. The index is a superset filter: a rule
it leaves out cannot match, so the first candidate that passes the predicate is the first match.
tests/test_fastmatch.py checks it against the plain scan on random policies.
"""
from __future__ import annotations

import bisect
import ipaddress
from heapq import merge


class _Dim:
    """Elementary-interval index over one address dimension, per IP family."""

    def __init__(self, rules: list[tuple[int, dict]]):
        # rules: (rule index, {fam: [(lo, hi), ...]} or None for "any address")
        self.any = [i for i, iv in rules if iv is None]
        self.fam = {}
        for fam in (4, 6):
            ivs = [(i, lo, hi) for i, iv in rules if iv is not None for lo, hi in iv.get(fam, ())]
            bps = sorted({lo for _, lo, _ in ivs} | {hi + 1 for _, _, hi in ivs})
            segs = [[] for _ in bps]
            for i, lo, hi in ivs:
                a, b = bisect.bisect_left(bps, lo), bisect.bisect_left(bps, hi + 1)
                for k in range(a, b):
                    segs[k].append(i)
            self.fam[fam] = (bps, [sorted(set(s)) for s in segs])

    def candidates(self, fam: int, addr: int) -> list[int] | None:
        bps, segs = self.fam[fam]
        k = bisect.bisect_right(bps, addr) - 1
        own = segs[k] if k >= 0 else []
        return own if not self.any else (list(merge(own, self.any)) if own else self.any)


class FirstMatch:
    def __init__(self, n_rules: int, src: list, dst: list, predicate):
        """src/dst: per rule, {fam: [(lo, hi)]} or None (any). predicate(i, pkt, s_ip, d_ip) -> bool
        is the caller's complete match test; first() returns the first rule index passing it."""
        self.src = _Dim(list(enumerate(src)))
        self.dst = _Dim(list(enumerate(dst)))
        self.predicate = predicate
        self.n = n_rules

    def first(self, pkt) -> int | None:
        s, d = ipaddress.ip_address(pkt.src), ipaddress.ip_address(pkt.dst)
        cs = self.src.candidates(s.version, int(s))
        cd = self.dst.candidates(d.version, int(d))
        for i in (cs if len(cs) <= len(cd) else cd):
            if self.predicate(i, pkt, s, d):
                return i
        return None


def intervals_of_nets(nets) -> dict | None:
    if nets is None:
        return None
    out: dict = {}
    for n in nets:
        out.setdefault(n.version, []).append((int(n.network_address), int(n.broadcast_address)))
    return out


def intervals_of_match(m) -> dict | None:
    """AddrMatch -> {fam: [(lo, hi)]} or None for any."""
    if m.is_any:
        return None
    return {fam: m.intervals(fam) for fam in (4, 6)}
