"""Search the policy for connections: "is there any TCP/UDP flow from A to B on P that is allowed?"

Like Batfish's searchFilters, but exact over polc's own semantics: the policy's
decision partition (see diff.partition) is intersected with the query region,
and every matching region is returned with its deciding rule and a concrete
example connection (re-checked with the reference evaluator).
"""
from __future__ import annotations

import ipaddress
from typing import Optional

from .analysis import Box, _intersects, describe
from .diff import _intersect, example, partition
from .evaluator import evaluate
from .ir import FAMILIES, FAMILY_MAX, PORT_MAX, PORT_MIN, PROTOCOLS, UNIVERSE_OF, IRPolicy


def query_box(src: Optional[str], dst: Optional[str], ports: Optional[str], proto: Optional[str],
              protos=("tcp", "udp")) -> list[Box]:
    sn = ipaddress.ip_network(src, strict=False) if src else None
    dn = ipaddress.ip_network(dst, strict=False) if dst else None
    if sn and dn and sn.version != dn.version:
        raise ValueError(f"--src {src} and --dst {dst} are different IP versions")
    fams = [n.version for n in (sn, dn) if n][:1] or list(FAMILIES)

    def net(n, fam):
        return (0, FAMILY_MAX[fam]) if n is None else (int(n.network_address), int(n.broadcast_address))
    names = [proto] if proto else list(protos)

    def rng(p):
        if ports in (None, "any"):
            return UNIVERSE_OF[p]
        if p == "icmp":
            from .ir import ICMP_TYPES
            if ports in ICMP_TYPES:
                return (ICMP_TYPES[ports],) * 2
        lo, _, hi = ports.partition("-")
        return (int(lo), int(hi or lo))
    return [(net(sn, f), net(dn, f), rng(p), (PROTOCOLS[p], PROTOCOLS[p]), (f, f)) for f in fams for p in names]


def search(policy: IRPolicy, action: Optional[str], src=None, dst=None, ports=None, proto=None):
    """Return [(action, rule_id, [boxes], example Packet)] grouped by deciding rule, in policy order."""
    from .diff import protos_of
    q = query_box(src, dst, ports, proto, protos_of(policy))
    groups: dict[tuple, list] = {}
    for b, act, rid in partition(policy):
        if action and act != action:
            continue
        for qb in q:
            if _intersects(b, qb):
                groups.setdefault((act, rid), []).append(_intersect(b, qb))
    order = {r.rule_id: r.index for r in policy.rules}
    out = []
    for (act, rid), regs in sorted(groups.items(), key=lambda kv: order.get(kv[0][1], 10**9)):
        ex = example(regs[0])
        dec = evaluate(policy, ex)
        assert (dec.action, dec.rule_id) == (act, rid), "query/evaluator disagree"
        out.append((act, rid, regs, ex))
    return out


def render(results) -> str:
    if not results:
        return "no matching connections\n"
    lines = []
    for act, rid, regs, ex in results:
        lines.append(f"{act:5} by {rid}: {describe(regs, limit=3)}")
        lines.append(f"      e.g. {ex}")
    return "\n".join(lines) + "\n"


def analyze_nat(policy: IRPolicy, sink) -> None:
    """Port forwards checked against the forward policy (exact, through `search`).

    W401: every source is denied, so the port forward can never carry a connection.
    N401: only some sources get through; names the rules that allow and deny.
    """
    for n in policy.nat:
        if n.kind != "dnat":
            continue
        res = search(policy, None, None, f"{n.to}/32", str(n.to_port), n.proto)
        allow = [(rid, regs, ex) for act, rid, regs, ex in res if act == "allow"]
        deny = [(rid, regs, ex) for act, rid, regs, ex in res if act == "deny"]
        where = f"{n.proto} {n.pub}:{n.pub_port} -> {n.to}:{n.to_port}"
        if not allow:
            sink.warning("W401", f"port forward {n.nat_id} ({where}) is dead: the forward policy denies every "
                                 f"source to {n.to}:{n.to_port} (" + ", ".join(r for r, _, _ in deny) + ")",
                         n.loc, help=f"add an allow rule for {n.proto} to {n.to} port {n.to_port}, "
                                     f"or remove {n.nat_id}")
        elif deny:
            srcs = "; ".join(f"{rid}: {describe([(b[0],) + b[1:] for b in regs], limit=2)}" for rid, regs, _ in allow)
            sink.note("N401", f"port forward {n.nat_id} ({where}) is open only to some sources: allowed by "
                              f"{', '.join(r for r, _, _ in allow)}; everyone else is denied by "
                              f"{', '.join(r for r, _, _ in deny)} ({srcs})", n.loc)


def analyze_input(policy: IRPolicy, sink) -> None:
    """W402: a `direction input` policy that lets nobody open SSH can lock its owner out of a remote machine."""
    if not search(policy, "allow", ports="22", proto="tcp"):
        sink.warning("W402", "no rule lets anyone reach this machine on SSH (tcp port 22)", None,
                     help="if you manage this machine over the network, allow your own address before you load this, "
                          "e.g. `rule SSH allow tcp from admins to self port 22`; at its own keyboard it is safe")
