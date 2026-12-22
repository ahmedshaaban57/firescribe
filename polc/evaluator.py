"""Reference evaluator: the executable meaning of a policy.

Models the first packet of a new IPv4/IPv6 TCP connection or UDP flow arriving on the policy's hook
(`forward`: routed through the host, `input`: to the host itself, except its own loopback traffic and
IPv6 neighbour discovery, which polc always accepts there).
Rules are evaluated top to bottom; the first match decides. If nothing
matches, the policy's explicit default action applies. Return traffic of an
allowed connection is handled by conntrack (`stateful yes`) and is not
modelled here.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from .ir import IRPolicy

DEFAULT = "default"


@dataclass(frozen=True)
class Packet:
    src: str
    dst: str
    dport: int
    proto: str = "tcp"

    def __str__(self):
        if self.proto == "icmp":
            from .ir import ICMP_TYPE_NAME
            return f"icmp {self.src} -> {self.dst} type {ICMP_TYPE_NAME.get(self.dport, self.dport)}"
        dst = f"[{self.dst}]" if ":" in self.dst else self.dst
        return f"{self.proto} {self.src} -> {dst}:{self.dport}"


@dataclass(frozen=True)
class Decision:
    action: str      # "allow" | "deny"
    rule_id: str     # matching rule ID, or "default"

    def __str__(self):
        return f"{self.action} (by {self.rule_id})"


def evaluate(policy: IRPolicy, pkt: Packet) -> Decision:
    if pkt.proto not in ("tcp", "udp", "icmp"):
        # policies describe TCP, UDP and ICMP only; everything else gets the default action.
        return Decision(policy.default_action, DEFAULT)
    src = ipaddress.ip_address(pkt.src)
    dst = ipaddress.ip_address(pkt.dst)
    if src.version != dst.version:
        raise ValueError(f"source {pkt.src} and destination {pkt.dst} are different IP versions")
    for r in policy.rules:
        if r.proto == pkt.proto and src.version in r.families and r.src.contains(src) and r.dst.contains(dst) and r.dport.contains(pkt.dport):
            return Decision(r.action, r.rule_id)
    return Decision(policy.default_action, DEFAULT)


def translate(policy: IRPolicy, pkt: Packet):
    """Apply the policy's port forwards (dnat) as the prerouting hook would.

    Returns (packet as the forward hook sees it, the dnat rule or None). `in <ifname>` is not
    modelled: a packet is assumed to arrive on the dnat rule's interface.
    """
    if pkt.proto in ("tcp", "udp") and ":" not in pkt.dst:
        d = ipaddress.ip_address(pkt.dst)
        for n in policy.nat:
            if n.kind == "dnat" and n.proto == pkt.proto and n.pub == d and n.pub_port == pkt.dport:
                return Packet(pkt.src, str(n.to), n.to_port, pkt.proto), n
    return pkt, None


def masquerade_of(policy: IRPolicy, pkt: Packet, oif: str | None = None):
    """The masquerade rule that rewrites this (forwarded, allowed) packet's source, if any.
    With oif=None the outgoing interface is not checked."""
    if ":" in pkt.src:
        return None
    s = ipaddress.ip_address(pkt.src)
    for n in policy.nat:
        if n.kind == "masquerade" and (oif is None or n.oif == oif) and n.src.contains(s):
            return n
    return None


def trace(policy: IRPolicy, pkt: Packet) -> list[dict]:
    """Every rule in order with what it did to this packet.

    result: "match" (this rule decides), "miss" (`reasons` say why) or "unreached" (it would
    match, but an earlier rule already decided).
    """
    src = ipaddress.ip_address(pkt.src)
    dst = ipaddress.ip_address(pkt.dst)
    steps, decided = [], None
    for r in policy.rules:
        misses = []
        if src.version not in r.families:
            misses.append(f"IPv{src.version} is not compiled for this rule "
                          f"({'/'.join('IPv%d' % f for f in r.families)} only)")
        else:
            if not r.src.contains(src):
                misses.append(f"source {pkt.src} not in {r.src.label}")
            if not r.dst.contains(dst):
                misses.append(f"destination {pkt.dst} not in {r.dst.label}")
        if pkt.proto == r.proto and not r.dport.contains(pkt.dport):
            what = "ICMP type" if r.proto == "icmp" else "port"
            misses.append(f"{what} {pkt.dport} not in {r.dport.label}")
        if pkt.proto != r.proto:
            misses = [f"protocol {pkt.proto} is not {r.proto}"] + misses
        result = "miss" if misses else ("unreached" if decided else "match")
        if result == "match":
            decided = r.rule_id
        steps.append({"rule_id": r.rule_id, "action": r.action, "file": r.loc.file, "line": r.loc.line,
                      "result": result, "reasons": misses, "decided_by": decided})
    return steps


def explain(policy: IRPolicy, pkt: Packet) -> list[str]:
    """Human explanation: the deciding rule, later rules that also match, and why others miss."""
    lines, decided = [], False
    for t in trace(policy, pkt):
        where = f"{t['file']}:{t['line']}"
        if t["result"] == "miss":
            lines.append(f"  {t['rule_id']:<8} no match  ({'; '.join(t['reasons'])})  [{where}]")
        elif t["result"] == "match":
            decided = True
            lines.append(f"  {t['rule_id']:<8} MATCH -> {t['action']}  (first match decides)  [{where}]")
        else:
            lines.append(f"  {t['rule_id']:<8} would match ({t['action']}) but is not reached: "
                         f"{t['decided_by']} decided first  [{where}]")
    head = f"{pkt} => {evaluate(policy, pkt)}"
    tail = [] if decided else [f"  (no rule matched: default action '{policy.default_action}' applies)"]
    return [head] + lines + tail


def evaluate_many(policy: IRPolicy, packets) -> list[Decision]:
    """evaluate() for many packets, through a first-match index (same semantics, much faster)."""
    from .fastmatch import FirstMatch, intervals_of_match
    rules = policy.rules

    def pred(i, pkt, s, d):
        r = rules[i]
        return r.proto == pkt.proto and s.version in r.families and r.src.contains(s) and \
            r.dst.contains(d) and r.dport.contains(pkt.dport)
    fm = FirstMatch(len(rules), [intervals_of_match(r.src) for r in rules],
                    [intervals_of_match(r.dst) for r in rules], pred)
    out = []
    for pkt in packets:
        if pkt.proto not in ("tcp", "udp", "icmp"):
            out.append(Decision(policy.default_action, DEFAULT))
            continue
        i = fm.first(pkt)
        out.append(Decision(policy.default_action, DEFAULT) if i is None else Decision(rules[i].action, rules[i].rule_id))
    return out
