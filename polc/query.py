"""Search the policy for connections: "is there any TCP/UDP flow from A to B on P that is allowed?"

Like Batfish's searchFilters, but exact over polc's own semantics: the policy's
decision partition (see diff.partition) is intersected with the query region,
and every matching region is returned with its deciding rule and a concrete
example connection (re-checked with the reference evaluator).
"""
from __future__ import annotations

import ipaddress
from typing import Optional

from dataclasses import replace

from .analysis import Box, _intersects, describe, subtract_all
from .diff import _intersect, example, partition, protos_of
from .evaluator import evaluate, translate
from .ir import FAMILIES, FAMILY_MAX, ICMP_TYPES, PORT_PROTOCOLS, PROTOCOLS, UNIVERSE_OF, Interfaces, IRPolicy


def query_box(src: Optional[str], dst: Optional[str], ports: Optional[str], proto: Optional[str],
              protos, ifaces: Interfaces, iif: Optional[str] = None, oif: Optional[str] = None, minute: Optional[int] = None) -> list[Box]:
    sn = ipaddress.ip_network(src, strict=False) if src else None
    dn = ipaddress.ip_network(dst, strict=False) if dst else None
    if sn and dn and sn.version != dn.version:
        raise ValueError(f"--src {src} and --dst {dst} are different IP versions")
    fams = [n.version for n in (sn, dn) if n][:1] or list(FAMILIES)

    def net(n, fam):
        return (0, FAMILY_MAX[fam]) if n is None else (int(n.network_address), int(n.broadcast_address))
    names = [proto] if proto else list(protos)
    if ports not in (None, "any") and not proto:  # a port number is about protocols with ports, a type name about ICMP
        names = [p for p in names if (p == "icmp") == (ports in ICMP_TYPES) and (p == "icmp" or p in PORT_PROTOCOLS)]

    def rng(p):
        if ports in (None, "any"):
            return UNIVERSE_OF[p]
        if p == "icmp":
            if ports in ICMP_TYPES:
                return (ICMP_TYPES[ports],) * 2
        lo, _, hi = ports.partition("-")
        return (int(lo), int(hi or lo))

    def ifs(name):
        """A whole zone, one interface, or any."""
        return ifaces.intervals(None if name is None else ifaces.zones.get(name) or (ifaces.resolve(name),))
    return [(net(sn, f), net(dn, f), rng(p), (PROTOCOLS[p], PROTOCOLS[p]), (f, f), i, o, ifaces.week if minute is None else (minute, minute))
            for f in fams for p in names for i in ifs(iif) for o in ifs(oif)]


def search(policy: IRPolicy, action: Optional[str], src=None, dst=None, ports=None, proto=None, iif=None, oif=None):
    """Return [(action, rule_id, [boxes], example Packet)] grouped by deciding rule, in policy order.

    This is what the forward rules see, so after any port forward; search_nat() starts from the client's side."""
    return search_boxes(policy, action, query_box(src, dst, ports, proto, protos_of(policy), policy.interfaces, iif, oif))


def search_boxes(policy: IRPolicy, action: Optional[str], q: list[Box]):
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
        ex = example(regs[0], policy.interfaces)
        dec = evaluate(policy, ex)
        assert (dec.action, dec.rule_id) == (act, rid), "query/evaluator disagree"
        out.append((act, rid, regs, ex))
    return out


def search_nat(policy: IRPolicy, action: Optional[str], src=None, dst=None, ports=None, proto=None, iif=None, oif=None,
               minute=None):
    """search() for connections as the client opens them: [(port forward or None, search results)].

    The part of the question that a port forward catches is moved to its internal address and port first, exactly
    as prerouting does; the rest is asked directly. Examples show the address the client uses."""
    ifaces = policy.interfaces
    rest = query_box(src, dst, ports, proto, protos_of(policy), ifaces, iif, oif, minute)
    via = []
    for n in policy.nat:
        if n.kind != "dnat":
            continue
        moved, caught, one = [], [], (int(n.pub), int(n.pub))
        for r in n.pub_ports.ranges:
            for i in ifaces.intervals(n.iif):
                pn = PROTOCOLS[n.proto]
                b = ((0, FAMILY_MAX[n.fam]), one, (r.lo, r.hi), (pn, pn), (n.fam, n.fam), i, ifaces.all, ifaces.week)
                caught.append(b)
                for q in rest:
                    if _intersects(q, b):
                        s, _, p, *tail = _intersect(q, b)
                        moved.append((s, (int(n.to), int(n.to)), p if n.to_port is None else (n.to_port, n.to_port), *tail))
        rest = subtract_all(rest, caught)
        found = []
        for act, rid, regs, ex in search_boxes(policy, action, moved) if moved else ():
            port = ex.dport if n.to_port is None else n.pub_ports.ranges[0].lo
            client = replace(ex, dst=str(n.pub), dport=port)
            assert translate(policy, client) == (ex, n), "query/port forward disagree"
            found.append((act, rid, regs, client))
        if found:
            via.append((n, found))
    direct = search_boxes(policy, action, rest)
    return ([(None, direct)] if direct else []) + via


def render(policy: IRPolicy, found) -> str:
    """Text for search_nat() results."""
    if not found:
        return "no matching connections\n"
    out = ""
    for n, results in found:
        out += f"through port forward {n.nat_id} ({n}):\n" if n else ""
        out += _render(policy, results)
    return out


def _render(policy: IRPolicy, results) -> str:
    lines = []
    for act, rid, regs, ex in results:
        lines.append(f"{act:5} by {rid}: {describe(regs, policy.interfaces, limit=3)}")
        lines.append(f"      e.g. {ex}")
    return "\n".join(lines) + "\n"


def analyze_nat(policy: IRPolicy, sink) -> None:
    """NAT rules checked against the forward policy and each other (exact).

    W401: every source is denied, so the port forward can never carry a connection.
    N401: only some sources get through; names the rules that allow and deny.
    W403: earlier masquerade/snat rules already take everything this one could translate.
    """
    ifaces, forwards = policy.interfaces, {}
    for n in policy.nat:
        if n.kind == "dnat":
            forwards.setdefault(n.nat_id, []).append(n)
    for ns in forwards.values():
        n, allow, deny = ns[0], [], []
        where, target = " and ".join(map(str, ns)), " and ".join(dict.fromkeys(str(x.to) for x in ns))
        ports = n.pub_ports.label if n.to_port is None else n.to_port
        for x in ns:
            pn = PROTOCOLS[x.proto]
            q = [((0, FAMILY_MAX[x.fam]), (int(x.to), int(x.to)), p, (pn, pn), (x.fam, x.fam), i, ifaces.all, ifaces.week)
                 for p in (x.pub_ports.intervals() if x.to_port is None else [(x.to_port, x.to_port)])
                 for i in ifaces.intervals(x.iif)]
            res = search_boxes(policy, None, q)
            allow += [(rid, regs) for act, rid, regs, _ in res if act == "allow"]
            # The internal address is reached through one interface. Rules that allow it name that interface, so
            # what is denied towards other interfaces says nothing about who gets through.
            outs = [b[6] for act, _, regs, _ in res if act == "allow" for b in regs]
            deny += [(rid, regs) for act, rid, regs, _ in res if act == "deny" and (
                not outs or any(b[6][0] <= hi and lo <= b[6][1] for b in regs for lo, hi in outs))]
        names = [", ".join(dict.fromkeys(rid for rid, _ in x)) for x in (allow, deny)]
        if not allow:
            sink.warning("W401", f"port forward {n.nat_id} ({where}) is dead: the forward policy denies every "
                                 f"source to {target} port {ports} ({names[1]})",
                         n.loc, help=f"add an allow rule for {n.proto} to {target} port {ports}, "
                                     f"or remove {n.nat_id}")
        elif deny:
            srcs = "; ".join(f"{rid}: {describe(regs, ifaces, limit=2)}" for rid, regs in allow)
            sink.note("N401", f"port forward {n.nat_id} ({where}) is open only to some sources: allowed by "
                              f"{names[0]}; everyone else is denied by {names[1]} ({srcs})", n.loc)
    earlier, left = [], {}
    for n in policy.nat:
        if n.kind != "dnat":
            mine = [(s, (n.fam, n.fam), i, o) for s in n.src.intervals(n.fam)
                    for i in ifaces.intervals(n.iif) for o in ifaces.intervals(n.oif)]
            left.setdefault(n.nat_id, [n, []])[1].extend(subtract_all(mine, earlier))
            earlier += mine
    for n, rest in left.values():
        if not rest:
            sink.warning("W403", f"{n.kind} {n.nat_id} never runs: earlier NAT rules already translate everything it covers",
                         n.loc, help=f"the first NAT rule that fits decides; move {n.nat_id} up, or delete it")


def analyze_input(policy: IRPolicy, sink) -> None:
    """W402: a `direction input` policy that lets nobody open SSH can lock its owner out of a remote machine."""
    if not search(policy, "allow", ports="22", proto="tcp"):
        sink.warning("W402", "no rule lets anyone reach this machine on SSH (tcp port 22)", None,
                     help="if you manage this machine over the network, allow your own address before you load this, "
                          "e.g. `rule SSH allow tcp from admins to self port 22`; at its own keyboard it is safe")
