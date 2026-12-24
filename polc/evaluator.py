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

import datetime
import ipaddress
import re
from dataclasses import dataclass, field, replace

from .ir import ALL, DAY, DAYS, OTHER_IF, PORT_PROTOCOLS, WEEK, IRPolicy, clock_text

DEFAULT = "default"


@dataclass(frozen=True)
class Packet:
    src: str
    dst: str
    dport: int
    proto: str = "tcp"
    iif: str | None = None  # interface it arrives on; None or "(other)": one no zone names
    oif: str | None = None  # interface it leaves by
    minute: int | None = None  # minute of the week, UTC (ir.WEEK); None: outside every `during` window
    clock: str | None = field(default=None, compare=False)  # the same time as the policy writes it, for people

    def __str__(self):
        return self._flow() + (f" in {self.iif}" if self.iif else "") + (f" out {self.oif}" if self.oif else "") + \
            ("" if self.minute is None else f" at {self.clock or clock_text(self.minute) + ' UTC'}")

    def _flow(self):
        if self.proto == "icmp":
            from .ir import ICMP_TYPE_NAME
            return f"icmp {self.src} -> {self.dst} type {ICMP_TYPE_NAME.get(self.dport, self.dport)}"
        if self.proto not in PORT_PROTOCOLS:
            return f"{self.proto} {self.src} -> {self.dst}"
        dst = f"[{self.dst}]" if ":" in self.dst else self.dst
        return f"{self.proto} {self.src} -> {dst}:{self.dport}"


@dataclass(frozen=True)
class Decision:
    action: str      # "allow" | "deny"
    rule_id: str     # matching rule ID, or "default"

    def __str__(self):
        return f"{self.action} (by {self.rule_id})"


def matches(r, pkt: Packet, src, dst) -> bool:
    """Does one IR rule match? src and dst are pkt's addresses, already parsed."""
    return r.proto in (pkt.proto, ALL) and (r.when is None or r.when.contains(pkt.minute)) and src.version in r.families and (r.iif is None or pkt.iif in r.iif) \
        and (r.oif is None or pkt.oif in r.oif) \
        and r.src.contains(src) and r.dst.contains(dst) and r.dport.contains(pkt.dport)


def evaluate(policy: IRPolicy, pkt: Packet) -> Decision:
    src = ipaddress.ip_address(pkt.src)
    dst = ipaddress.ip_address(pkt.dst)
    if src.version != dst.version:
        raise ValueError(f"source {pkt.src} and destination {pkt.dst} are different IP versions")
    for r in policy.rules:
        if matches(r, pkt, src, dst):
            return Decision(r.action, r.rule_id)
    return Decision(policy.default_action, DEFAULT)


def undecided(policy: IRPolicy, pkt: Packet) -> list:
    """The `maybe-` rules that could change what evaluate() says about this packet. Empty: the answer is certain.

    A maybe-rule covers at least the traffic of the rule it stands for, so one that does not fit, or that stands below
    the rule that decides, cannot matter. Nor do rules that would all say the same as the policy says without them."""
    src, dst = ipaddress.ip_address(pkt.src), ipaddress.ip_address(pkt.dst)
    at = next((i for i, r in enumerate(policy.rules) if matches(r, pkt, src, dst)), len(policy.rules))
    final = policy.rules[at].action if at < len(policy.rules) else policy.default_action
    found = [r for above, r in policy.maybe if above <= at and matches(r, pkt, src, dst)]
    return found if any(r.action != final for r in found) else []


def translate(policy: IRPolicy, pkt: Packet, turn: int = 0):
    """Apply the policy's port forwards (dnat) as the prerouting hook would. Servers that take turns: `turn` picks one;
    polc refuses a policy whose rules would treat them differently, so the decision is the same for all.

    Returns (packet as the forward hook sees it, the dnat rule or None). A packet that does not say where it
    arrives (iif None) is assumed to arrive where the port forward listens.
    """
    d = ipaddress.ip_address(pkt.dst)
    for n in policy.nat:
        if n.kind != "dnat" or n.fam != d.version or not (n.iif is None or pkt.iif is None or pkt.iif in n.iif):
            continue
        lo, hi = n.pub_range()
        if lo <= int(d) <= hi and (n.is_map or n.proto == pkt.proto and n.pub_ports.contains(pkt.dport)):
            port = pkt.dport if n.to_port is None else n.to_port
            return replace(pkt, dst=str(n.translated(d, turn)), dport=port), n
    return pkt, None


def source_nat_of(policy: IRPolicy, pkt: Packet, oif: str | None = None):
    """The masquerade or snat rule that rewrites this (forwarded, allowed) packet's source, if any.
    An interface the packet does not state is not checked."""
    s, oif = ipaddress.ip_address(pkt.src), oif or pkt.oif
    for n in policy.nat:
        if n.kind != "dnat" and n.fam == s.version and (oif is None or oif in n.oif) \
                and (n.iif is None or pkt.iif is None or pkt.iif in n.iif) and n.src.contains(s):
            return n
    return None


def at_time(policy, text) -> tuple:
    """`mon 09:00` as (minute of the week in UTC, the same as text). Without a text: now, if the policy looks at the time."""
    if text is None:
        if not policy.uses_time:
            return None, None
        now = datetime.datetime.now(datetime.timezone.utc)
        minute = now.weekday() * DAY + now.hour * 60 + now.minute
        return minute, clock_text(minute + policy.utc_offset) + " (now)"
    m = re.fullmatch(r"(\w{3})\s+(\d{1,2}):(\d{2})", text.strip().lower())
    if not m or m[1] not in DAYS or int(m[2]) > 23 or int(m[3]) > 59:
        raise ValueError(f"'{text}' is not a day and time; write e.g. 'mon 09:00'")
    here = DAYS.index(m[1]) * DAY + int(m[2]) * 60 + int(m[3])
    return (here - policy.utc_offset) % WEEK, clock_text(here)


def _interface(policy: IRPolicy, name) -> str:
    if name in (None, OTHER_IF):
        return "an interface outside every zone"
    zone = next((z for z, ifs in policy.zones if name in ifs), None)
    return f"{zone} ({name})" if zone else name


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
            for ifs, got, verb, label in ((r.iif, pkt.iif, "arrives through", r.src.label),
                                          (r.oif, pkt.oif, "leaves through", r.dst.label)):
                if ifs is not None and got not in ifs:
                    misses.append(f"it {verb} {_interface(policy, got)}, not {label.split(' in ')[-1]}")
            if not r.src.contains(src):
                misses.append(f"source {pkt.src} not in {r.src.label.split(' in ')[0]}")
            if not r.dst.contains(dst):
                misses.append(f"destination {pkt.dst} not in {r.dst.label.split(' in ')[0]}")
        if r.when is not None and not r.when.contains(pkt.minute):
            misses.append(f"it is not during {r.when.label}")
        if pkt.proto == r.proto and not r.dport.contains(pkt.dport):
            what = "ICMP type" if r.proto == "icmp" else "port"
            misses.append(f"{what} {pkt.dport} not in {r.dport.label}")
        if r.proto not in (pkt.proto, ALL):
            misses = [f"protocol {pkt.proto} is not {r.proto}"] + misses
        result = "miss" if misses else ("unreached" if decided else "match")
        if result == "match":
            decided = r.rule_id
        steps.append({"rule_id": r.rule_id, "action": r.verb, "options": r.options, "file": r.loc.file, "line": r.loc.line,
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
            lines.append(f"  {t['rule_id']:<8} MATCH -> {t['action']}{' (' + t['options'] + ')' if t['options'] else ''}  (first match decides)  [{where}]")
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
        return matches(rules[i], pkt, s, d)
    fm = FirstMatch(len(rules), [intervals_of_match(r.src) for r in rules],
                    [intervals_of_match(r.dst) for r in rules], pred)
    out = []
    for pkt in packets:
        i = fm.first(pkt)
        out.append(Decision(policy.default_action, DEFAULT) if i is None else Decision(rules[i].action, rules[i].rule_id))
    return out
