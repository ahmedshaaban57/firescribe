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

from .analysis import Box, _intersects, boxes, describe, subtract_all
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


def search_boxes(policy: IRPolicy, action: Optional[str], q: list[Box], parts=None):
    """`parts`: partition() of the policy, for callers that ask several questions."""
    groups: dict[tuple, list] = {}
    for b, act, rid in partition(policy) if parts is None else parts:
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
    return search_nat_boxes(policy, action, query_box(src, dst, ports, proto, protos_of(policy), policy.interfaces, iif, oif, minute))


def search_nat_boxes(policy: IRPolicy, action: Optional[str], rest: list[Box], parts=None):
    """search_nat() for a question given as boxes."""
    ifaces, via = policy.interfaces, []
    for n in policy.nat:
        if n.kind != "dnat":
            continue
        moved, caught = [], []
        first = n.pub_range()[0]
        for p in [(0, 65535)] if n.is_map else n.pub_ports.intervals():
            for i in ifaces.intervals(n.iif):
                pn = (0, 255) if n.is_map else (PROTOCOLS[n.proto],) * 2
                b = ((0, FAMILY_MAX[n.fam]), n.pub_range(), p, pn, (n.fam, n.fam), i, ifaces.all, ifaces.week)
                caught.append(b)
                for q in rest:
                    if _intersects(q, b):
                        s, d, p2, *tail = _intersect(q, b)
                        if n.is_map:  # the same machine numbers, in the inside network
                            d = tuple(int(n.to.network_address) + x - first for x in d)
                        elif n.to is not None:
                            d = (int(n.to), int(n.to))
                        moved.append((s, d, p2 if n.to_port is None else (n.to_port, n.to_port), *tail))
        rest = subtract_all(rest, caught)
        found = []
        for act, rid, regs, ex in search_boxes(policy, action, moved, parts) if moved else ():
            port = ex.dport if n.to_port is None else n.pub_ports.ranges[0].lo
            dst = n.pub if not n.is_map else n.pub.network_address + (int(ipaddress.ip_address(ex.dst)) - int(n.to.network_address))
            client = replace(ex, dst=str(dst or ex.dst), dport=port)
            assert translate(policy, client) == (ex, n), "query/port forward disagree"
            found.append((act, rid, regs, client))
        if found:
            via.append((n, found))
    direct = search_boxes(policy, action, rest, parts)
    return ([(None, direct)] if direct else []) + via


def render(policy: IRPolicy, found) -> str:
    """Text for search_nat() results."""
    if not found:
        return "no matching connections\n"
    out = ""
    for n, results in found:
        out += f"through {n.word or 'port forward'} {n.nat_id} ({n}):\n" if n else ""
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
    E025: servers that take turns are not treated alike, so a connection would work or fail by chance.
    N401: only some sources get through; names the rules that allow and deny.
    W403: earlier masquerade/snat rules already take everything this one could translate.
    """
    ifaces, forwards = policy.interfaces, {}
    for n in policy.nat:
        if n.kind == "dnat" and not n.is_map:  # a netmap that lets nobody in still serves the way out
            forwards.setdefault(n.nat_id, []).append(n)
    for ns in forwards.values():
        n, allow, deny = ns[0], [], []
        where, target = " and ".join(map(str, ns)), " and ".join(dict.fromkeys(str(y or "this machine") for x in ns for y in x.servers or (x.to,)))
        ports = n.pub_ports.label if n.to_port is None else n.to_port
        for x in ns:
            q = _arrivals(x, x.to, ifaces)
            mine = _open_to(policy, q) if x.servers else []
            unlike = next((y for y in x.servers[1:] for his in [_open_to(policy, _arrivals(x, y, ifaces))]
                           if subtract_all(mine, his) or subtract_all(his, mine)), None)
            if unlike:
                sink.error("E025", f"dnat {n.nat_id}: the rules do not treat {x.to} and {unlike} alike", n.loc,
                           help="connections take turns between the servers, so some would fail; allow the same sources to every "
                                "one of them, for example with one name that holds all servers")
                return
            res = search_boxes(policy, None, q)
            allow += [(rid, regs) for act, rid, regs, _ in res if act == "allow"]
            # The internal address is reached through one interface. Rules that allow it name that interface, so
            # what is denied towards other interfaces says nothing about who gets through.
            outs = [b[6] for act, _, regs, _ in res if act == "allow" for b in regs]
            deny += [(rid, regs) for act, rid, regs, _ in res if act == "deny" and (
                not outs or any(b[6][0] <= hi and lo <= b[6][1] for b in regs for lo, hi in outs))]
        names = [", ".join(dict.fromkeys(rid for rid, _ in x)) for x in (allow, deny)]
        if not allow:
            sink.warning("W401", f"port forward {n.nat_id} ({where}) is dead: the policy denies every "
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
            sink.warning("W403", f"{n.name} {n.nat_id} never runs: earlier NAT rules already translate everything it covers",
                         n.loc, help=f"the first NAT rule that fits decides; move {n.nat_id} up, or delete it")


def _arrivals(n, to, ifaces) -> list[Box]:
    """What the rules see of the connections that port forward `n` sends to `to`."""
    pn = PROTOCOLS[n.proto]
    dst = n.pub_range() if to is None else (int(to), int(to))
    return [((0, FAMILY_MAX[n.fam]), dst, p, (pn, pn), (n.fam, n.fam), i, ifaces.all, ifaces.week)
            for p in (n.pub_ports.intervals() if n.to_port is None else [(n.to_port, n.to_port)])
            for i in ifaces.intervals(n.iif)]


def _open_to(policy: IRPolicy, q: list[Box]) -> list[Box]:
    """Who gets through, whatever the server's address and the interface towards it."""
    return [(b[0], b[2], *b[3:6], b[7]) for _, _, regs, _ in search_boxes(policy, "allow", q) for b in regs]


def analyze_expects(policy: IRPolicy, sink) -> None:
    """E026: an `expect` line that does not hold. Exact: every connection the line covers is looked at, from the
    client's side of any port forward, and one that gets the other answer is shown."""
    if not policy.expects:
        return
    parts = partition(policy, tuple(PROTOCOLS))    # every protocol: the default action decides those no rule names
    for e in policy.expects:
        found = search_nat_boxes(policy, "deny" if e.action == "allow" else "allow", boxes(e, policy.interfaces), parts)
        if not found:
            continue
        is_ = "blocked" if e.action == "allow" else "allowed"
        notes, by = [], []
        for n, results in found:
            for _, rid, regs, ex in results:
                who = "the default action" if rid == "default" else f"rule {rid}"
                by.append(who)
                notes.append((next((r.loc for r in policy.rules if r.rule_id == rid), None),
                              f"{who} {'allows' if is_ == 'allowed' else 'blocks'} {ex}" + (f", through {n.name} {n.nat_id}" if n else "")
                              + ("" if n else f"; all of it: {describe(regs, policy.interfaces, limit=3)}")))
        sink.error("E026", f"expectation {e.rule_id} does not hold: {found[0][1][0][3]} is {is_} by {by[0]}"
                   + (f"; also by {', '.join(dict.fromkeys(x for x in by if x != by[0]))}" if set(by) != {by[0]} else ""),
                   e.loc, notes=notes, rule_id=e.rule_id,
                   help="change the rules until it holds, or change this line if it is no longer what you want")


def analyze_input(policy: IRPolicy, sink) -> None:
    """W402: a `direction input` policy that lets nobody open SSH can lock its owner out of a remote machine."""
    if not search(policy, "allow", ports="22", proto="tcp"):
        sink.warning("W402", "no rule lets anyone reach this machine on SSH (tcp port 22)", None,
                     help="if you manage this machine over the network, allow your own address before you load this, "
                          "e.g. `rule SSH allow tcp from admins to self port 22`; at its own keyboard it is safe")
