#!/usr/bin/env python3
"""Independent z3 cross-check of polc: which rule decides each packet, and which rules are shadowed.

polc decides first-match questions with its own code (polc/analysis.py box subtraction for
shadowing, polc/evaluator.py and polc/fastmatch.py for single packets). This tool answers the same
questions a second way and diffs the two:

  * Input to the z3 side is ONLY the nftables text polc generated (the thing the kernel would load).
    It has its own small parser for the nft subset polc emits and its own ICMP name table; it imports
    nothing from polc's matching, analysis or self-check code. So it also checks polc's generator:
    if nftgen.py dropped a match, emitted a rule twice, or skipped an expired rule wrongly, z3 sees
    the ruleset that would really be loaded.
  * The z3 model is the forward chain as nftables runs it: rules top to bottom, a rule without a
    verdict (the `log_default` rule) does not stop evaluation, `ct state vmap` decides established /
    related / invalid packets, the chain policy decides what falls through. A packet is
    (nfproto, saddr, daddr, l4proto, dport, icmp type, ct state) with every field free, so classes
    polc does not model (IPv6 in an ipv4-only policy, other protocols, port 0) are covered too.
  * For every policy rule z3 decides: can it ever be the first match (else it is shadowed)? Which
    earlier rules take some of its traffic? z3 then gives a concrete witness packet for each rule and
    family it can decide, plus one for the default action; polc's evaluate() and evaluate_many() must
    name the same rule. Boundary and random packets are evaluated by both sides as well.

Comparisons (all must agree; any difference is printed as DISAGREE):
  status      polc facts[rule].status vs z3 (effective / partial-overlap / shadowed-redundant /
              shadowed-conflict), and the W101/W102/N201 diagnostic polc printed
  deciders    polc facts[rule].overlaps vs the earlier rules z3 proves decide part of the rule
  witness     z3 witness packet -> polc evaluate() and evaluate_many() decide the same rule
  sample      boundary + random packets -> polc evaluate() vs z3's first match
  emitted     the rule IDs present in the nft text vs polc's non-expired rules (expiry)

  nat         for EVERY new packet, the NAT chains in the nft text send it to the same address and port and give
              it the same new source as the policy's NAT rules; polc's translate() and source_nat_of() agree on
              samples, and W403 (a source rule that never runs) is printed exactly when z3 finds no packet for it

Interfaces (zones) are two more free variables of the packet: the name it arrives through and leaves by, where
any name that the ruleset does not mention is possible too.

Not modelled: the address masquerade picks (it is the interface's own), ct states other than the ones the vmap
names, and how routing chooses the outgoing interface (every combination is checked).

z3 is an optional dependency for this tool only (`pip install z3-solver`); polc itself never imports
it. Usage:

    python tools/z3_crosscheck.py examples/*.pol [--today 2026-12-16] [--samples 400] [--json out.json]

Exit status: 0 all agree, 1 at least one disagreement, 2 usage or parse error.
"""
from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import random
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

import z3

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# --------------------------------------------------------------------------------------------
# Independent knowledge (IANA numbers), deliberately not imported from polc
# --------------------------------------------------------------------------------------------
L4PROTO = {"tcp": 6, "udp": 17, "icmp": 1, "ipv6-icmp": 58, "icmpv6": 58, "sctp": 132, "gre": 47, "esp": 50, "ah": 51,
           "igmp": 2, "ospf": 89, "vrrp": 112}
WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
ICMP4_TYPE = {"echo-reply": 0, "destination-unreachable": 3, "source-quench": 4, "redirect": 5,
              "echo-request": 8, "router-advertisement": 9, "router-solicitation": 10,
              "time-exceeded": 11, "parameter-problem": 12, "timestamp-request": 13,
              "timestamp-reply": 14}
ICMP6_TYPE = {"destination-unreachable": 1, "packet-too-big": 2, "time-exceeded": 3,
              "parameter-problem": 4, "echo-request": 128, "echo-reply": 129,
              "nd-router-solicit": 133, "nd-router-advert": 134, "nd-neighbor-solicit": 135,
              "nd-neighbor-advert": 136}
CT_STATES = ("new", "established", "related", "invalid", "untracked")
CT = {name: i for i, name in enumerate(CT_STATES)}
VERDICTS = ("accept", "drop", "reject")
ACTION = {"accept": "allow", "drop": "deny", "reject": "deny"}
DEFAULT = "default"


class NftParseError(ValueError):
    pass


# --------------------------------------------------------------------------------------------
# nft text -> chain model
# --------------------------------------------------------------------------------------------
@dataclass
class NftRule:
    rule_id: str                 # from comment "polc:<ID> ..."; builtins: "builtin:<name>"
    matches: list                # list of (field, values)
    verdict: str | None          # accept / drop / None (no verdict: evaluation continues)
    vmap: dict | None = None     # ct state -> verdict (ct state vmap rule)
    over: bool = False           # drops only what is above a limit: whether it applies depends on earlier traffic
    nat: tuple | None = None     # (dnat / snat / masquerade / redirect, new address, new port or None); the address is None,
                                 # one address, a network (the machine number stays) or a list (they take turns)
    text: str = ""


@dataclass
class NftChain:
    policy: str                  # chain policy: accept / drop
    rules: list[NftRule]
    sets: dict = field(default_factory=dict)   # name -> (family, [elements])


_TOKEN = re.compile(r'"[^"]*"|\{[^}]*\}|\S+')


def _strip_comment(line: str) -> str:
    out, q = [], False
    for ch in line:
        if ch == '"':
            q = not q
        if ch == "#" and not q:
            break
        out.append(ch)
    return "".join(out).strip()


def _elements(tok: str) -> list[str]:
    if tok.startswith("{"):
        return [x.strip() for x in tok[1:-1].split(",") if x.strip()]
    return [tok]


def parse_nft(text: str, chain_name: str = "forward") -> NftChain:
    """Parse the table polc writes. Raises NftParseError on anything it does not understand."""
    lines = [_strip_comment(ln) for ln in text.splitlines()]
    sets: dict = {}
    # named sets: `set NAME {` ... `type ipv4_addr; flags interval;` ... `elements = { ... }` ... `}`
    i = 0
    while i < len(lines):
        m = re.match(r"^set (\S+) \{$", lines[i])
        if m:
            name, fam, elems, i = m.group(1), None, None, i + 1
            body = []
            while lines[i] != "}":
                body.append(lines[i])
                i += 1
            joined = " ".join(body)
            if "flags dynamic" in joined:  # the counters behind `each`: no addresses to match
                i += 1
                continue
            t = re.search(r"type (ipv4_addr|ipv6_addr)", joined)
            e = re.search(r"elements = \{([^}]*)\}", joined)
            if not t or not e:
                raise NftParseError(f"set {name}: cannot read type/elements")
            fam = 4 if t.group(1) == "ipv4_addr" else 6
            elems = [x.strip() for x in e.group(1).split(",") if x.strip()]
            sets[name] = (fam, elems)
        i += 1
    try:
        start = lines.index(f"chain {chain_name} {{")
    except ValueError:
        raise NftParseError(f"no chain {chain_name}") from None
    policy, rules = None, []
    for ln in lines[start + 1:]:
        if ln == "}":
            break
        if not ln:
            continue
        m = re.match(r"^type (?:filter|nat) hook \w+ priority \S+; policy (accept|drop);$", ln)
        if m:
            policy = m.group(1)
            continue
        rules.append(_parse_rule(ln))
    _check_limits(rules)
    if policy is None:
        raise NftParseError(f"chain {chain_name}: no `policy accept|drop`")
    return NftChain(policy, rules, sets)


def _check_limits(rules: list[NftRule]) -> None:
    """A line that drops above a limit must sit directly in front of its own rule's accept line, with the same
    match. Then everything it can drop is traffic that rule decides, so leaving it out of the model changes no
    answer to "which rule decides this packet"."""
    for k, r in enumerate(rules):
        if r.over:
            after = next((x for x in rules[k + 1:] if not x.over and x.verdict is not None), None)
            if after is None or (after.rule_id, after.matches, after.verdict) != (r.rule_id, r.matches, "accept"):
                raise NftParseError(f"limit line that is not tied to its accept line: {r.text}")


def _parse_rule(line: str) -> NftRule:
    toks = _TOKEN.findall(line)
    matches, verdict, vmap, rid, nat, over = [], None, None, None, None, False
    i = 0

    def need(n):
        if i + n >= len(toks):
            raise NftParseError(f"truncated statement in: {line}")

    while i < len(toks):
        t = toks[i]
        if t == "counter":
            i += 1
        elif t == "comment":
            need(1)
            c = toks[i + 1].strip('"')
            m = re.match(r"polc:(\S+)", c)
            rid = (("builtin:" + c.split()[1]) if c.startswith("polc:builtin") else m.group(1)) if m else c
            i += 2
        elif t == "log":
            i += 1
            while i < len(toks) and toks[i] in ("prefix", "group", "level", "snaplen", "queue-threshold"):
                i += 2
        elif t in VERDICTS:
            verdict = t
            i += 1
            if t == "reject":
                if toks[i:i + 3] not in (["with", "tcp", "reset"], ["with", "icmpx", "port-unreachable"]):
                    raise NftParseError(f"unsupported reject: {line}")
                i += 3
        elif t == "limit":
            need(2)
            if toks[i + 1] != "name":
                raise NftParseError(f"unsupported limit: {line}")
            over = toks[i + 2] != '"LOG"'
            i += 3
        elif t == "add":
            need(2)
            if not re.match(r"^\{ ip6? saddr (limit rate|ct count) over ", toks[i + 2]):
                raise NftParseError(f"unsupported set statement: {line}")
            over = True
            i += 3
        elif t == "meta":
            need(2)
            key, val = toks[i + 1], toks[i + 2]
            if key == "nfproto":
                vals = _elements(val)
                fams = {"ipv4": 4, "ipv6": 6}
                if any(v not in fams for v in vals):
                    raise NftParseError(f"meta nfproto {val}")
                matches.append(("fam", [fams[v] for v in vals]))
            elif key == "l4proto":
                vals = []
                for v in _elements(val):
                    vals.append(int(v) if v.isdigit() else L4PROTO[v])
                matches.append(("proto", vals))
            elif key == "day":
                matches.append(("day", [WEEKDAYS.index(v.strip('"')) for v in _elements(val)]))
            elif key == "hour":
                lo, _, hi = val.partition("-")
                if int(lo) % 60 or int(hi) % 60 != 59:
                    raise NftParseError(f"hours that do not start and end on a minute: {line}")
                matches.append(("hour", (int(lo) // 60, int(hi) // 60)))
            else:
                raise NftParseError(f"meta {key} not supported: {line}")
            i += 3
        elif t in ("iifname", "oifname"):
            need(1)
            names = [x.strip('"') for x in _elements(toks[i + 1])]
            if any("*" in x for x in names):
                raise NftParseError(f"interface wildcard not supported: {line}")
            matches.append((t[:3], names))
            i += 2
        elif t == "masquerade":
            nat, i = (t, None, None), i + 1
        elif t == "redirect":
            need(2)
            if toks[i + 1] != "to" or not re.match(r"^:\d+$", toks[i + 2]):
                raise NftParseError(f"unsupported redirect: {line}")
            nat, i = (t, None, int(toks[i + 2][1:])), i + 3
        elif t in ("dnat", "snat") and toks[i + 2:i + 4] == ["prefix", "to"]:
            need(4)
            net = ipaddress.ip_network(toks[i + 4])
            if net.version != {"ip": 4, "ip6": 6}[toks[i + 1]]:
                raise NftParseError(f"{t} {toks[i + 1]} to a network of the other family: {line}")
            nat, i = (t, net, None), i + 5
        elif t == "dnat" and toks[i + 2:i + 6] == ["to", "numgen", "inc", "mod"]:
            need(8)
            turns = [re.split(r" : | \. ", x) for x in _elements(toks[i + 8])]
            if toks[i + 7] != "map" or [int(x[0]) for x in turns] != list(range(int(toks[i + 6]))) or len({x[2] if x[2:] else "" for x in turns}) != 1:
                raise NftParseError(f"unsupported turns: {line}")
            servers = [ipaddress.ip_address(x[1]) for x in turns]
            if {a.version for a in servers} != {{"ip": 4, "ip6": 6}[toks[i + 1]]}:
                raise NftParseError(f"dnat {toks[i + 1]} to an address of the other family: {line}")
            nat, i = (t, servers, int(turns[0][2]) if turns[0][2:] else None), i + 9
        elif t in ("dnat", "snat"):
            need(3)
            if toks[i + 1] not in ("ip", "ip6") or toks[i + 2] != "to":
                raise NftParseError(f"unsupported {t}: {line}")
            m = re.match(r"^(?:\[([^\]]+)\]:(\d+)|([\d.]+):(\d+)|(\S+))$", toks[i + 3])
            addr = ipaddress.ip_address(m[1] or m[3] or m[5])
            if addr.version != (4 if toks[i + 1] == "ip" else 6):
                raise NftParseError(f"{t} {toks[i + 1]} to an address of the other family: {line}")
            nat = (t, addr, int(m[2] or m[4]) if m[2] or m[4] else None)
            i += 4
        elif toks[i:i + 4] == ["fib", "daddr", "type", "local"]:
            matches.append(("here", None))
            i += 4
        elif t == "fib":
            if toks[i:i + 6] != ["fib", "saddr", ".", "iif", "oif", "missing"]:
                raise NftParseError(f"unsupported fib: {line}")
            matches.append(("spoofed", None))
            i += 6
        elif t in ("iif", "oif"):
            need(1)
            if toks[i + 1] != '"lo"':
                raise NftParseError(f"{t} {toks[i + 1]} not supported: {line}")
            matches.append(("lo", None))
            i += 2
        elif t in ("ip", "ip6"):
            need(2)
            fam = 4 if t == "ip" else 6
            key = toks[i + 1]
            if key not in ("saddr", "daddr"):
                raise NftParseError(f"{t} {key} not supported: {line}")
            matches.append(("fam", [fam]))  # nft adds this dependency implicitly
            fld = ("s" if key == "saddr" else "d") + str(fam)
            if toks[i + 2] == "!=":
                need(3)
                matches.append(("not", (fld, toks[i + 3])))
                i += 1
            else:
                matches.append((fld, toks[i + 2]))
            i += 3
        elif t in ("tcp", "udp", "sctp"):
            need(2)
            if toks[i + 1] != "dport":
                raise NftParseError(f"{t} {toks[i + 1]} not supported: {line}")
            matches.append(("proto", [L4PROTO[t]]))
            matches.append(("dport", toks[i + 2]))
            i += 3
        elif t in ("icmp", "icmpv6"):
            need(2)
            if toks[i + 1] != "type":
                raise NftParseError(f"{t} {toks[i + 1]} not supported: {line}")
            table = ICMP4_TYPE if t == "icmp" else ICMP6_TYPE
            vals = []
            for v in _elements(toks[i + 2]):
                if v.isdigit():
                    vals.append(int(v))
                elif v in table:
                    vals.append(table[v])
                else:
                    raise NftParseError(f"unknown {t} type {v}")
            matches.append(("proto", [L4PROTO[t]]))
            matches.append(("itype", vals))
            i += 3
        elif t == "ct":
            need(2)
            if toks[i + 1:i + 3] == ["count", "over"]:
                need(3)
                over = True
                i += 4
                continue
            if toks[i + 1] != "state":
                raise NftParseError(f"ct {toks[i + 1]} not supported: {line}")
            if toks[i + 2] == "vmap":
                need(3)
                vmap = {}
                for item in _elements(toks[i + 3]):
                    k, _, v = (x.strip() for x in item.partition(":"))
                    if k not in CT or v not in VERDICTS:
                        raise NftParseError(f"ct state vmap item {item}")
                    vmap[k] = v
                i += 4
            else:
                matches.append(("ct", [CT[s] for s in _elements(toks[i + 2])]))
                i += 3
        else:
            raise NftParseError(f"unsupported token {t!r} in: {line}")
    if rid is None:
        raise NftParseError(f"rule without polc comment: {line}")
    if vmap is not None and verdict is not None:
        raise NftParseError(f"vmap rule with a verdict: {line}")
    if over and verdict != "drop":
        raise NftParseError(f"limit line that does not drop: {line}")
    return NftRule(rid, matches, verdict, vmap, over, nat, line)


# --------------------------------------------------------------------------------------------
# z3 encoding
# --------------------------------------------------------------------------------------------
class Model:
    """A symbolic packet and the chain's first-match semantics over it."""

    def __init__(self, chain: NftChain, local: bool = False, names: dict | None = None):
        """local: an input chain. Loopback and IPv6 neighbour discovery are outside what a policy describes, so
        they are left out of the packets compared here and checked on their own (check_input_builtins)."""
        self.chain = chain
        self.names = {} if names is None else names  # interface name -> number; other numbers: any other name
        self.iif, self.oif = z3.Int("iifname"), z3.Int("oifname")
        self.lo = z3.Bool("iif_lo")
        self.spoofed = z3.Bool("source_belongs_elsewhere")  # what `antispoof` drops; policies describe the rest
        self.here = z3.Bool("destination_is_this_machine")
        self.turn = z3.Int("turn")  # how many connections an earlier `numgen` rule has seen
        self.fam = z3.Int("nfproto")
        self.s4, self.d4 = z3.BitVec("saddr4", 32), z3.BitVec("daddr4", 32)
        self.s6, self.d6 = z3.BitVec("saddr6", 128), z3.BitVec("daddr6", 128)
        self.proto = z3.BitVec("l4proto", 8)
        self.dport = z3.BitVec("dport", 16)
        self.itype = z3.BitVec("icmp_type", 8)
        self.ct = z3.Int("ct_state")
        self.minute = z3.Int("minute_of_week")   # UTC, Monday 00:00 = 0
        self.wellformed = z3.And(z3.Or(self.fam == 4, self.fam == 6), self.ct >= 0, self.ct < len(CT_STATES),
                                 self.minute >= 0, self.minute < 7 * 1440, z3.Not(self.spoofed))
        self.discovery = z3.And(self.fam == 6, self.proto == 58, z3.UGE(self.itype, 133), z3.ULE(self.itype, 136))
        self.base = self.wellformed
        if local:
            self.wellformed = z3.And(self.wellformed, z3.Not(self.lo),
                                     z3.Not(z3.And(self.proto == 58, z3.UGE(self.itype, 133), z3.ULE(self.itype, 136))))
        self.conds = [self._cond(r) for r in chain.rules]
        self.protos = sorted({v for r in chain.rules for f, val in r.matches if f == "proto" for v in val} | {200})
        # term[k]: rule k ends evaluation here (it has a verdict and matches)
        self.terms = []
        for r, c in zip(chain.rules, self.conds):
            if r.over:
                self.terms.append(z3.BoolVal(False))  # see _check_limits
            elif r.vmap is not None:
                self.terms.append(z3.And(c, z3.Or([self.ct == CT[s] for s in r.vmap])))
            elif r.verdict is not None or r.nat is not None:
                self.terms.append(c)
            else:
                self.terms.append(z3.BoolVal(False))
        self.first = []
        for k in range(len(chain.rules)):
            self.first.append(z3.And([self.terms[k]] + [z3.Not(self.terms[j]) for j in range(k)]))
        self.none = z3.And([z3.Not(t) for t in self.terms])
        self.ids = []          # policy rule IDs in chain order (one entry per ID)
        self.lines_of: dict[str, list[int]] = {}
        for k, r in enumerate(chain.rules):
            if r.rule_id.startswith("builtin:") or r.over or (r.verdict is None and r.nat is None):
                continue
            if r.rule_id not in self.lines_of:
                self.ids.append(r.rule_id)
                self.lines_of[r.rule_id] = []
            self.lines_of[r.rule_id].append(k)

    # ---- match encoding ----
    def _addr_in(self, var, fam: int, spec: str):
        if spec.startswith("@"):
            name = spec[1:]
            if name not in self.chain.sets:
                raise NftParseError(f"unknown set {spec}")
            sfam, elems = self.chain.sets[name]
            if sfam != fam:
                raise NftParseError(f"set {spec} is IPv{sfam}, used as IPv{fam}")
        else:
            elems = _elements(spec)
        bits = 32 if fam == 4 else 128
        ors = []
        for e in elems:
            if "-" in e and "/" not in e:
                lo, hi = (int(ipaddress.ip_address(x.strip())) for x in e.split("-"))
                ors.append(z3.And(z3.UGE(var, lo), z3.ULE(var, hi)))
                continue
            net = ipaddress.ip_network(e, strict=False)
            if net.version != fam:
                raise NftParseError(f"{e} is not IPv{fam}")
            mask = ((1 << net.prefixlen) - 1) << (bits - net.prefixlen) if net.prefixlen else 0
            ors.append((var & z3.BitVecVal(mask, bits)) == z3.BitVecVal(int(net.network_address), bits))
        return z3.Or(ors) if ors else z3.BoolVal(False)

    def _ports_in(self, spec: str):
        ors = []
        for e in _elements(spec):
            if "-" in e:
                lo, hi = (int(x) for x in e.split("-"))
                ors.append(z3.And(z3.UGE(self.dport, lo), z3.ULE(self.dport, hi)))
            else:
                ors.append(self.dport == int(e))
        return z3.Or(ors)

    def _if_in(self, var, names):
        return z3.Or([var == self.names.setdefault(n, len(self.names) + 1) for n in names])

    def _cond(self, r: NftRule):
        cs = []
        for fld, val in r.matches:
            if fld == "lo":
                cs.append(self.lo)
            elif fld == "here":
                cs.append(self.here)
            elif fld == "spoofed":
                cs.append(self.spoofed)
            elif fld in ("iif", "oif"):
                cs.append(self._if_in(self.iif if fld == "iif" else self.oif, val))
            elif fld == "fam":
                cs.append(z3.Or([self.fam == v for v in val]))
            elif fld == "proto":
                cs.append(z3.Or([self.proto == v for v in val]))
            elif fld == "itype":
                cs.append(z3.Or([self.itype == v for v in val]))
            elif fld == "ct":
                cs.append(z3.Or([self.ct == v for v in val]))
            elif fld == "dport":
                cs.append(self._ports_in(val))
            elif fld == "day":
                cs.append(z3.Or([self.minute / 1440 == v for v in val]))
            elif fld == "hour":
                cs.append(z3.And(self.minute % 1440 >= val[0], self.minute % 1440 <= val[1]))
            elif fld == "not":
                fld, val = val
                var = {"s4": self.s4, "d4": self.d4, "s6": self.s6, "d6": self.d6}[fld]
                cs.append(z3.Not(self._addr_in(var, int(fld[1]), val)))
            elif fld in ("s4", "d4", "s6", "d6"):
                var = {"s4": self.s4, "d4": self.d4, "s6": self.s6, "d6": self.d6}[fld]
                cs.append(self._addr_in(var, int(fld[1]), val))
            else:
                raise AssertionError(fld)
        return z3.And(cs) if cs else z3.BoolVal(True)

    # ---- queries ----
    def solve(self, *constraints):
        s = z3.Solver()
        s.add(self.wellformed, *constraints)
        return s.model() if s.check() == z3.sat else None

    def matches_id(self, rid: str):
        return z3.Or([self.conds[k] for k in self.lines_of[rid]])

    def first_is_id(self, rid: str):
        return z3.Or([self.first[k] for k in self.lines_of[rid]])

    def action_of(self, rid: str) -> str:
        return ACTION[self.chain.rules[self.lines_of[rid][0]].verdict]

    def packet_of(self, m) -> dict:
        """A z3 model as a concrete packet (all fields)."""
        def val(v, default=0):
            x = m.eval(v, model_completion=True)
            return x.as_long() if hasattr(x, "as_long") else default
        fam = val(self.fam)
        src = ipaddress.ip_address(val(self.s4)) if fam == 4 else ipaddress.IPv6Address(val(self.s6))
        dst = ipaddress.ip_address(val(self.d4)) if fam == 4 else ipaddress.IPv6Address(val(self.d6))
        back = {v: k for k, v in self.names.items()}
        return {"iif": back.get(val(self.iif)), "oif": back.get(val(self.oif)), "fam": fam, "src": str(src), "dst": str(dst), "proto": val(self.proto),
                "dport": val(self.dport), "itype": val(self.itype), "ct": CT_STATES[val(self.ct)], "minute": val(self.minute)}

    def fix(self, p: dict):
        """Constraints that pin the symbolic packet to a concrete one."""
        cs = [self.fam == p["fam"], self.proto == p["proto"], self.dport == p["dport"],
              self.itype == p["itype"], self.ct == CT[p["ct"]],
              self.minute == p.get("minute", 0), self.iif == self.names.get(p.get("iif"), 0), self.oif == self.names.get(p.get("oif"), 0)]
        if p["fam"] == 4:
            cs += [self.s4 == int(ipaddress.IPv4Address(p["src"])), self.d4 == int(ipaddress.IPv4Address(p["dst"]))]
        else:
            cs += [self.s6 == int(ipaddress.IPv6Address(p["src"])), self.d6 == int(ipaddress.IPv6Address(p["dst"]))]
        return cs

    def decide(self, p: dict) -> tuple[str, str]:
        """(rule ID or 'default' or 'builtin:...', allow/deny) for one concrete packet, by z3."""
        s = z3.Solver()
        s.add(self.wellformed, *self.fix(p))
        for k, r in enumerate(self.chain.rules):
            s.push()
            s.add(self.terms[k])
            hit = s.check() == z3.sat
            s.pop()
            if hit:
                if r.vmap is not None:
                    v = r.vmap[p["ct"]]
                else:
                    v = r.verdict
                return r.rule_id, ACTION[v]
        return DEFAULT, ACTION[self.chain.policy]


# --------------------------------------------------------------------------------------------
# z3 analysis (independent of polc)
# --------------------------------------------------------------------------------------------
def z3_analyze(model: Model, rids=None, extra=()) -> dict:
    """Per policy rule: status, deciders (earlier rules that take part of its traffic), witnesses.
    `extra`: additional constraints on the packet (e.g. dport >= 1, to classify a disagreement)."""
    new = z3.And(model.ct == CT["new"], *extra)
    out = {}
    for idx, rid in enumerate(model.ids):
        if rids is not None and rid not in rids:
            continue
        mine = model.matches_id(rid)
        if model.solve(new, mine) is None:
            out[rid] = {"status": "empty-match", "deciders": [], "witnesses": []}
            continue
        witnesses = []
        for k in model.lines_of[rid]:
            for fam in (4, 6):
                m = model.solve(new, model.first[k], model.fam == fam)
                if m is not None:
                    witnesses.append(model.packet_of(m))
        deciders = [d for d in model.ids[:idx] if model.solve(new, mine, model.first_is_id(d)) is not None]
        if witnesses:
            status = "partial-overlap" if deciders else "effective"
        else:
            opposite = [d for d in deciders if model.action_of(d) != model.action_of(rid)]
            status = "shadowed-conflict" if opposite else "shadowed-redundant"
        out[rid] = {"status": status, "deciders": deciders, "witnesses": witnesses,
                    "action": model.action_of(rid)}
    return out


def z3_default_witnesses(model: Model) -> list[dict]:
    new = model.ct == CT["new"]
    out = []
    for fam in (4, 6):
        for proto in (6, 17, 1 if fam == 4 else 58, 132):
            m = model.solve(new, model.none, model.fam == fam, model.proto == proto)
            if m is not None:
                out.append(model.packet_of(m))
    return out


# --------------------------------------------------------------------------------------------
# bridge to polc (the side under test)
# --------------------------------------------------------------------------------------------
ICMP6_TO_NAME = {v: k for k, v in ICMP6_TYPE.items()}


def to_polc_packet(p: dict):
    """Translate a full packet to polc's Packet (polc models only TCP/UDP and the family's ICMP;
    it stores ICMP types as ICMPv4 numbers for both families)."""
    from polc.evaluator import Packet
    names = {n: x for x, n in PROTO_OF.items()}
    proto = names.get(p["proto"])
    dport = p["dport"]
    if (p["fam"], p["proto"]) in ((4, 1), (6, 58)):
        proto = "icmp"
        if p["fam"] == 4:
            dport = p["itype"]
        else:
            name = ICMP6_TO_NAME.get(p["itype"])
            dport = ICMP4_TYPE[name] if name in ICMP4_TYPE else 254  # 254: no named ICMPv4 type
    return Packet(p["src"], p["dst"], dport, proto or f"proto{p['proto']}", p.get("iif"), p.get("oif"), p.get("minute", 0))


def ir_decision(model: Model, policy, index: dict):
    """z3 term: first-match decision over polc's IR *data* (rule fields), written here from the
    policy language's meaning, not from polc's evaluator. Value: index[rule_id], or -1 for default."""
    names4 = {v: k for k, v in ICMP4_TYPE.items()}
    dec = z3.IntVal(-1)
    for r in reversed(policy.rules):
        alts = []
        for fam in r.families:
            cs = [model.fam == fam] + [model._if_in(v, ifs) for v, ifs in ((model.iif, r.iif), (model.oif, r.oif))
                                       if ifs is not None]
            for m, var in ((r.src, model.s4 if fam == 4 else model.s6), (r.dst, model.d4 if fam == 4 else model.d6)):
                but = m.excluded is not None  # `not X`: from the networks of X, not from polc's own complement
                if m.nets is not None:
                    inside = model._addr_in(var, fam, "{" + ", ".join(str(n) for n in (m.excluded if but else m.nets)
                                                                      if n.version == fam) + "}")
                    cs.append(z3.Not(inside) if but else inside)
            if r.when is not None:
                cs.append(z3.Or([z3.And(model.minute >= lo, model.minute <= hi) for lo, hi in r.when.windows]))
            if r.proto == "all":
                pass
            elif r.proto == "icmp":
                cs.append(model.proto == (1 if fam == 4 else 58))
                if r.dport.ranges is not None:
                    types = [t for pr in r.dport.ranges for t in range(pr.lo, pr.hi + 1)]
                    if fam == 6:
                        types = [ICMP6_TYPE[names4[t]] for t in types]  # KeyError: no ICMPv6 equivalent
                    cs.append(z3.Or([model.itype == t for t in types]))
            else:
                cs.append(model.proto == PROTO_OF[r.proto])
                if r.dport.ranges is not None:
                    cs.append(z3.Or([z3.And(z3.UGE(model.dport, pr.lo), z3.ULE(model.dport, pr.hi))
                                     for pr in r.dport.ranges]))
            alts.append(z3.And(cs))
        dec = z3.If(z3.Or(alts), z3.IntVal(index[r.rule_id]), dec)
    return dec


NAT_KIND = {"dnat": 1, "redirect": 1, "snat": 2, "masquerade": 3}


def _nat_outcome(model: Model, cases):
    """z3 terms (kind, new address, new port) of the first case that matches; kind 0 and unchanged otherwise.
    cases: [(condition, kind, address, port or None)], with addresses as in NftRule.nat"""
    def wide(v4, v6):
        return z3.If(model.fam == 4, z3.ZeroExt(96, v4), v6)

    def new(k, a):
        if k == "redirect":  # the kernel picks one of the machine's own addresses; policies cannot tell them apart
            return wide(model.d4, model.d6)
        if isinstance(a, (list, tuple)):
            out = z3.BitVecVal(int(a[-1]), 128)
            for i, x in enumerate(a[:-1]):
                out = z3.If(model.turn % len(a) == i, z3.BitVecVal(int(x), 128), out)
            return out
        if hasattr(a, "hostmask"):
            old = wide(model.d4, model.d6) if k == "dnat" else wide(model.s4, model.s6)
            return z3.BitVecVal(int(a.network_address), 128) | (old & z3.BitVecVal(int(a.hostmask), 128))
        return z3.BitVecVal(int(a) if a is not None else 0, 128)
    kind, addr, port = z3.IntVal(0), z3.BitVecVal(0, 128), model.dport
    for cond, k, a, p in reversed(cases):
        kind = z3.If(cond, z3.IntVal(NAT_KIND[k]), kind)
        addr = z3.If(cond, new(k, a), addr)
        port = z3.If(cond, z3.BitVecVal(p, 16) if p is not None else model.dport, port)
    return kind, addr, port


def check_nat(text: str, pol, sink, rep, names: dict, rng: random.Random, samples: int) -> None:
    from polc.evaluator import source_nat_of, translate
    for chain, kinds in (("prerouting", ("dnat",)), ("postrouting", ("masquerade", "snat"))):
        rules = [n for n in pol.nat if n.kind in kinds]
        present = re.search(rf"^\tchain {chain} \{{", text, re.M) is not None
        rep.check(present == bool(rules), f"nat: chain {chain} is {'present' if present else 'missing'}")
        if not present or not rules:
            continue
        model = Model(parse_nft(text, chain), names=names)
        rep.check(model.chain.policy == "accept" and all(r.nat for r in model.chain.rules), f"nat: odd rule in {chain}")
        nft = _nat_outcome(model, [(c, *r.nat) for r, c in zip(model.chain.rules, model.conds)])
        cases = []
        for n in rules:  # the policy language's meaning, written here from the rule's data
            s, d = (model.s4, model.d4) if n.fam == 4 else (model.s6, model.d6)
            cs = [model.fam == n.fam] + [model._if_in(v, ifs) for v, ifs in ((model.iif, n.iif), (model.oif, n.oif)) if ifs]
            if n.kind == "dnat":
                cs.append(model.here if n.pub is None else model._addr_in(d, n.fam, str(n.pub)))
            if n.kind == "dnat" and n.word != "netmap":
                cs += [model.proto == PROTO_OF[n.proto],
                       z3.Or([z3.And(z3.UGE(model.dport, r.lo), z3.ULE(model.dport, r.hi)) for r in n.pub_ports.ranges])]
            elif n.kind != "dnat" and n.src.nets is not None:
                cs.append(model._addr_in(s, n.fam, "{" + ", ".join(str(x) for x in n.src.nets if x.version == n.fam) + "}"))
            to = n.servers or n.to
            if hasattr(to, "hostmask") and to.prefixlen == to.max_prefixlen:
                to = to.network_address
            cases.append((z3.And(cs), "redirect" if n.kind == "dnat" and n.pub is None else n.kind, to, n.to_port))
        want = _nat_outcome(model, cases)
        cex = model.solve(model.ct == CT["new"], model.turn >= 0, z3.Or([a != b for a, b in zip(nft, want)]))
        rep.check(cex is None, f"nat: {chain} differs from the policy for {cex and to_polc_packet(model.packet_of(cex))}")
        if chain == "postrouting":
            dead = {rid for rid in model.ids if model.solve(model.first_is_id(rid)) is None}
            said = {n.nat_id for n in rules for x in sink.items if x.code == "W403" and x.loc == n.loc}
            rep.check(dead == said, f"nat: never used per z3 {sorted(dead)}, W403 printed for {sorted(said)}")
        hits = [p for c, *_ in cases if (m := model.solve(model.ct == CT["new"], c)) is not None
                for p in [model.packet_of(m)]]
        for p in hits + boundary_packets(model, rng, samples):
            pk = to_polc_packet(p)
            turn = rng.randrange(4)
            m = model.solve(*model.fix(p), model.turn == turn, model.here == (pol.direction == "input"))
            kind, addr, port = (m.eval(x, model_completion=True).as_long() for x in nft)
            # polc treats an interface the packet leaves out as "wherever the rule applies"; name it here
            pk = type(pk)(pk.src, pk.dst, pk.dport, pk.proto, p.get("iif") or "(other)",
                          p.get("oif") or "(other)")
            if chain == "prerouting":
                new, n = translate(pol, pk, turn)
                # polc keeps an ICMP type where z3 has a port of its own; both must say "unchanged"
                got = (1, int(ipaddress.ip_address(new.dst)), p["dport"] if new.dport == pk.dport else new.dport) if n else (0, 0, port)
            else:
                n = source_nat_of(pol, pk)
                got = (NAT_KIND[n.kind], int(n.translated(ipaddress.ip_address(pk.src)) or 0), port) if n else (0, 0, port)
            rep.check(got == (kind, addr, port), f"nat sample {chain} {pk}: polc {got}, z3 {(kind, addr, port)}")


def check_input_builtins(model: Model, rep) -> None:
    """Every loopback packet and every new IPv6 neighbour-discovery packet is accepted before any policy rule."""
    accepted = z3.Or([z3.BoolVal(False)] + [model.first[k] for k, r in enumerate(model.chain.rules)
                                            if r.rule_id.startswith("builtin:") and r.verdict == "accept"])
    for what, cond in (("loopback", model.lo), ("neighbour discovery", model.discovery)):
        s = z3.Solver()
        s.add(model.base, cond, z3.Not(accepted))
        rep.check(s.check() == z3.unsat, f"input: some {what} packet is not accepted by a builtin rule")


PROTO_OF = {p: L4PROTO[p] for p in ("tcp", "udp", "sctp", "esp", "ah", "gre", "igmp", "ospf", "vrrp")}


def nft_decision(model: Model, index: dict):
    """z3 term: which policy rule the nft chain's first match is (-1: default, -2: a builtin)."""
    dec = z3.IntVal(-1)
    for k in reversed(range(len(model.chain.rules))):
        rid = model.chain.rules[k].rule_id
        dec = z3.If(model.terms[k], z3.IntVal(index.get(rid, -2)), dec)
    return dec


def _polc_status_from_diagnostics(sink) -> dict:
    code_status = {"W101": "shadowed-redundant", "W102": "shadowed-conflict", "N201": "partial-overlap"}
    out = {}
    for d in sink.items:
        if d.code in code_status and d.rule_id:
            out[d.rule_id] = code_status[d.code]
    return out


def boundary_packets(model: Model, rng: random.Random, n_random: int) -> list[dict]:
    """Packets at the edges of every address/port the nft text mentions, plus random ones."""
    addrs = {4: {0, 2**32 - 1}, 6: {0, 2**128 - 1}}
    ports, hours = {0, 1, 65535}, {0, 1439}
    for r in model.chain.rules:
        for fld, val in r.matches:
            if fld == "not":
                fld, val = val
            if fld == "hour":
                hours |= {(m + d) % 1440 for m in val for d in (-1, 0, 1)}
            if fld in ("s4", "d4", "s6", "d6"):
                fam = int(fld[1])
                elems = model.chain.sets[val[1:]][1] if val.startswith("@") else _elements(val)
                for e in elems:
                    net = ipaddress.ip_network(e, strict=False)
                    lo, hi = int(net.network_address), int(net.broadcast_address)
                    mx = 2**32 - 1 if fam == 4 else 2**128 - 1
                    addrs[fam] |= {x for x in (lo - 1, lo, hi, hi + 1) if 0 <= x <= mx}
            elif fld == "dport":
                for e in _elements(val):
                    lo, _, hi = e.partition("-")
                    lo, hi = int(lo), int(hi or lo)
                    ports |= {x for x in (lo - 1, lo, hi, hi + 1) if 0 <= x <= 65535}
    itypes = sorted(set(ICMP4_TYPE.values()) | set(ICMP6_TYPE.values()) | {255, 200})
    out = []
    for _ in range(n_random):
        fam = rng.choice((4, 4, 6))
        pool = sorted(addrs[fam])
        out.append({"fam": fam,
                    "src": str(ipaddress.ip_address(rng.choice(pool)) if fam == 4 else ipaddress.IPv6Address(rng.choice(pool))),
                    "dst": str(ipaddress.ip_address(rng.choice(pool)) if fam == 4 else ipaddress.IPv6Address(rng.choice(pool))),
                    "proto": rng.choice((6, 6, 17, 17, 1, 58, 132, *model.protos)),
                    "minute": rng.randrange(7) * 1440 + rng.choice(sorted(hours)) if len(hours) > 2 else 0,
                    "dport": rng.choice(sorted(ports)) if rng.random() < 0.8 else rng.randint(0, 65535),
                    "itype": rng.choice(itypes), "ct": "new",
                    **({k: rng.choice([None, *model.names]) for k in ("iif", "oif")} if model.names else {})})
    return out


@dataclass
class Report:
    policy: str
    rules: dict = field(default_factory=dict)        # rid -> {polc..., z3...}
    disagreements: list = field(default_factory=list)
    checks: int = 0
    agreements: int = 0
    classes: list = field(default_factory=list)      # (decider, action, packet) witnesses
    equivalent: bool | None = None                   # nft chain == policy for every new packet
    port0: list = field(default_factory=list)        # rules whose disagreement is only TCP/UDP port 0

    def check(self, ok: bool, what: str):
        self.checks += 1
        if ok:
            self.agreements += 1
        else:
            self.disagreements.append(what)


def crosscheck_text(text: str, file: str = "<policy>", today=None, samples: int = 300,
                    seed: int = 1, nft_text: str | None = None) -> Report:
    """Compile with polc, model the produced nft text in z3, compare. `nft_text` overrides the
    ruleset given to z3 (used by tests to prove the check catches a broken generator)."""
    from polc.compiler import compile_text
    from polc.evaluator import evaluate, evaluate_many

    res = compile_text(text, file, today=today)
    if not res.ok:
        raise ValueError(f"polc did not compile {file}:\n{res.sink.render()}")
    pol = res.policy
    local = pol.direction in ("input", "output")
    model = Model(parse_nft(nft_text if nft_text is not None else res.nft, pol.direction), local)
    rep = Report(pol.name)
    if local:
        check_input_builtins(model, rep)

    # emitted: rule IDs in the nft text vs polc's non-expired rules (in order)
    rep.check(model.ids == [r.rule_id for r in pol.rules],
              f"emitted: nft has rules {model.ids}, polc policy has {[r.rule_id for r in pol.rules]}")
    for r in pol.expired:
        rep.check(r.rule_id not in model.lines_of, f"emitted: expired rule {r.rule_id} is in the nft text")

    # equivalence: for EVERY new packet, the nft chain and the policy (IR) pick the same rule
    index = {r.rule_id: i for i, r in enumerate(pol.rules)}
    index.update({rid: 1000 + i for i, rid in enumerate(model.ids) if rid not in index})
    names = {v: k for k, v in index.items()} | {-1: DEFAULT, -2: "builtin"}
    nd, idd = nft_decision(model, index), ir_decision(model, pol, index)
    cex = model.solve(model.ct == CT["new"], nd != idd)
    rep.equivalent = cex is None
    if cex is not None:
        p = model.packet_of(cex)
        rep.check(False, f"equivalence: {to_polc_packet(p)} ({p}): nft chain picks "
                         f"{names[cex.eval(nd).as_long()]}, the policy picks {names[cex.eval(idd).as_long()]}")
    else:
        rep.check(True, "")

    z = z3_analyze(model)
    diag = _polc_status_from_diagnostics(res.sink)
    # classify analysis disagreements: do they vanish when TCP/UDP port 0 is excluded? (polc's
    # analysis treats `port any` as 1-65535; nft without a dport match also matches port 0)
    off = [rid for rid, zf in z.items()
           if res.facts.get(rid, {}).get("status") != zf["status"]
           or sorted(res.facts.get(rid, {}).get("overlaps", [])) != sorted(zf["deciders"])]
    z1 = z3_analyze(model, set(off), (z3.Or(model.proto == 1, model.proto == 58, model.dport != 0),)) if off else {}
    for rid, zf in z.items():
        pf = res.facts.get(rid, {})
        p_status = pf.get("status")
        rep.rules[rid] = {"z3_status": zf["status"], "polc_status": p_status,
                          "z3_deciders": zf["deciders"], "polc_deciders": pf.get("overlaps"),
                          "witnesses": zf["witnesses"]}
        why = ""
        if rid in z1 and z1[rid]["status"] == p_status and sorted(z1[rid]["deciders"]) == sorted(pf.get("overlaps", [])):
            why = " [port-0: polc agrees once TCP/UDP destination port 0 is excluded]"
            rep.port0.append(rid)
        rep.check(p_status == zf["status"], f"status {rid}: polc {p_status}, z3 {zf['status']}{why}")
        rep.check(diag.get(rid, "effective") == zf["status"],
                  f"diagnostic {rid}: polc printed {diag.get(rid, 'none (effective)')}, z3 {zf['status']}{why}")
        rep.check(sorted(pf.get("overlaps", [])) == sorted(zf["deciders"]),
                  f"deciders {rid}: polc {pf.get('overlaps')}, z3 {zf['deciders']}{why}")

    # witnesses: z3 says this packet's first match is rule X; polc must agree
    wit = [(rid, w) for rid, zf in z.items() for w in zf["witnesses"]]
    wit += [(DEFAULT, w) for w in z3_default_witnesses(model)]
    pkts = [to_polc_packet(w) for _, w in wit]
    many = evaluate_many(pol, pkts)
    for (rid, w), pk, dm in zip(wit, pkts, many):
        d = evaluate(pol, pk)
        zid, zact = model.decide(w)
        rep.classes.append((rid, zact, str(pk) if pk.proto in ("tcp", "udp", "icmp") else f"{pk.proto} {pk.src} -> {pk.dst}"))
        rep.check(zid == rid, f"witness self-check {w}: z3 decide() says {zid}, z3 solve() said {rid}")
        rep.check((d.rule_id, d.action) == (rid, zact), f"witness {pk}: polc evaluate {d}, z3 {zact} by {rid}")
        rep.check((dm.rule_id, dm.action) == (rid, zact), f"witness {pk}: polc evaluate_many {dm}, z3 {zact} by {rid}")

    # sampled packets
    rng = random.Random(seed)
    sample = [p for p in boundary_packets(model, rng, samples)
              if not (local and p["proto"] == 58 and 133 <= p["itype"] <= 136)]
    spk = [to_polc_packet(p) for p in sample]
    smany = evaluate_many(pol, spk)
    for p, pk, dm in zip(sample, spk, smany):
        zid, zact = model.decide(p)
        d = evaluate(pol, pk)
        rep.check((d.rule_id, d.action) == (zid, zact), f"sample {pk}: polc evaluate {d}, z3 {zact} by {zid}")
        rep.check((dm.rule_id, dm.action) == (zid, zact), f"sample {pk}: polc evaluate_many {dm}, z3 {zact} by {zid}")

    if pol.nat:
        check_nat(nft_text if nft_text is not None else res.nft, pol, res.sink, rep, model.names, rng, min(samples, 60))

    # stateful: z3 confirms which ct states the builtin vmap decides (polc models new flows only)
    if pol.stateful:
        vm = [k for k, r in enumerate(model.chain.rules) if r.vmap is not None]
        rep.check(bool(vm), "stateful: policy is stateful but the nft text has no ct state vmap rule")
        for st in ("established", "related", "invalid"):
            undecided = model.solve(model.ct == CT[st], z3.Not(z3.Or([model.first[k] for k in vm]))) if vm else True
            rep.check(undecided is None, f"stateful: some {st} packet is not decided by the ct state vmap")
    return rep


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("policies", nargs="+")
    ap.add_argument("--today", help="date for rule expiry (YYYY-MM-DD); default: today")
    ap.add_argument("--samples", type=int, default=300, help="random boundary packets per policy")
    ap.add_argument("--json", help="write the full report as JSON")
    ap.add_argument("-v", "--verbose", action="store_true", help="print every packet class")
    a = ap.parse_args(argv)
    today = datetime.date.fromisoformat(a.today) if a.today else None
    total_c = total_a = 0
    reports = []
    for path in a.policies:
        text = Path(path).read_text(encoding="utf-8")
        try:
            rep = crosscheck_text(text, path, today, a.samples)
        except (ValueError, NftParseError) as e:
            print(f"{path}: ERROR {e}")
            return 2
        reports.append(rep)
        total_c += rep.checks
        total_a += rep.agreements
        print(f"{path}: policy {rep.policy}: {rep.agreements}/{rep.checks} checks agree; "
              f"nft == policy for every new packet: {'PROVED' if rep.equivalent else 'NO (counterexample below)'}")
        for rid, r in rep.rules.items():
            dec = ", ".join(r["z3_deciders"]) or "-"
            print(f"  {rid:<10} z3 {r['z3_status']:<19} polc {r['polc_status']:<19} decided first by: {dec}")
        if a.verbose:
            for rid, act, pk in rep.classes:
                print(f"    class {rid:<10} {act:<5} e.g. {pk}")
        for d in rep.disagreements:
            print(f"  DISAGREE {d}")
    print(f"total: {total_a}/{total_c} checks agree, {total_c - total_a} disagreement(s)")
    if a.json:
        Path(a.json).write_text(json.dumps([{"policy": r.policy, "checks": r.checks, "agreements": r.agreements,
                                             "rules": r.rules, "equivalent": r.equivalent, "port0_only": r.port0, "disagreements": r.disagreements,
                                             "classes": r.classes} for r in reports], indent=2))
    return 0 if total_c == total_a else 1


if __name__ == "__main__":
    sys.exit(main())
