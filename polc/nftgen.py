"""nftables text generator.

Target:
  family inet, base chain `forward`, `type filter hook forward priority filter`.
  This filters traffic routed *through* the host (e.g. a store gateway between
  the POS VLAN and the payment network).
  With `direction input` the chain is `input` on `hook input`: traffic to the host
  itself, and `direction output` filters what the host itself sends. Two fixed rules come
  first in both (LOCAL_BUILTINS): loopback, which local
  programs need, and IPv6 neighbour discovery, without which IPv6 stops working.

Every policy rule becomes one nftables rule per IP family it covers (exactly one
for `family ipv4` policies, and for dual-stack rules whose addresses are all
`any`), in policy order, each with the comment `polc:<RULE-ID> <file>:<line>`
so operators can trace it back.

Large address lists (at least `set_threshold` prefixes of one family, default
SET_THRESHOLD) are emitted once as a named interval set in the policy's table
(`set <name>_v4 { type ipv4_addr; flags interval; elements = {...} }`) and
referenced as `@<name>_v4`. Rules that use the same list share one set, so a
1000-prefix list is not copied into every rule. `set_threshold=0` disables this.
"""
from __future__ import annotations

import os
import re

from . import __version__
from .ir import ALL, ALLOW, DAY, FAMILY_NAME, ICMP_TYPE_NAME, PORTLESS, PROTOCOLS, AddrMatch, IRPolicy, IRRule, PortMatch

_DISCOVERY = (
    "meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, "
    'nd-neighbor-advert } counter accept comment "polc:builtin ipv6-discovery"'
)
LOCAL_BUILTINS = {"input": ('iif "lo" counter accept comment "polc:builtin loopback"', _DISCOVERY),
                  "output": ('oif "lo" counter accept comment "polc:builtin loopback"', _DISCOVERY)}
# In prerouting, because kernels such as 5.15 (Ubuntu 22.04) refuse `fib ... oif` in forward and input chains. After dnat, so it
# sees the address the main chain sees, and only for the traffic of that chain: routed, or for this machine.
_SPOOFED = 'fib saddr . iif oif missing counter drop comment "polc:builtin antispoof"'
ANTISPOOF = {"forward": ("fib daddr type unicast " + _SPOOFED,),
             "input": ('iif "lo" accept', _DISCOVERY.split(" counter")[0] + " accept", "fib daddr type != unicast " + _SPOOFED)}
CLAMP_MSS = 'tcp flags syn tcp option maxseg size set rt mtu comment "polc:builtin clamp-mss"'
DIRECTION_TEXT = {"forward": "traffic routed through this host", "input": "traffic to this host itself",
                  "output": "traffic this host itself sends"}
VERDICT = {ALLOW: "accept", "deny": "drop"}
ADDR_KW = {4: "ip", 6: "ip6"}
SET_TYPE = {4: "ipv4_addr", 6: "ipv6_addr"}
SET_THRESHOLD = 4  # prefixes of one family before a list becomes a named set


class NamedSets:
    """Assigns stable, unique set names to large address lists (identical lists share a set)."""

    def __init__(self, threshold: int = SET_THRESHOLD):
        self.threshold = threshold
        self.by_key: dict[tuple, str] = {}
        self.sets: list[tuple[str, int, list[str]]] = []  # (name, family, elements) in first-use order

    def ref(self, m: AddrMatch, fam: int):
        nets = m.nets_of(fam)
        if not self.threshold or len(nets) < self.threshold:
            return None
        key = (fam, nets)
        if key not in self.by_key:
            base = re.sub(r"[^A-Za-z0-9_]+", "_", m.label.split(" in ")[0]).strip("_")[:48] or "addr"
            if not base[0].isalpha():
                base = "net_" + base
            name, i = f"{base}_v{fam}", 2
            taken = {n for n, _, _ in self.sets}
            while name in taken:
                name, i = f"{base}_{i}_v{fam}", i + 1
            self.by_key[key] = name
            self.sets.append((name, fam, _elems(nets)))
        return "@" + self.by_key[key]


def _elems(nets) -> list[str]:
    return [str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n) for n in nets]


def _addr(m: AddrMatch, fam: int = 4, sets: "NamedSets | None" = None) -> str:
    named = sets.ref(m, fam) if sets else None
    if named:
        return named
    items = _elems(m.nets_of(fam))
    return items[0] if len(items) == 1 else "{ " + ", ".join(items) + " }"


def _ports(m: PortMatch) -> str:
    items = [str(r) for r in m.ranges]
    return items[0] if len(items) == 1 else "{ " + ", ".join(items) + " }"


def _icmp_types(m: PortMatch, fam: int) -> str:
    """ICMP types by nft name (the same names exist for icmp and icmpv6; numbers differ)."""
    items = [ICMP_TYPE_NAME[r.lo] for r in m.ranges]
    return items[0] if len(items) == 1 else "{ " + ", ".join(items) + " }"


def match_label(rule: IRRule) -> str:
    """"port https", "type echo-request", or nothing for a protocol without either."""
    if rule.proto == ALL or rule.proto in PORTLESS:
        return ""
    return f"{'type' if rule.proto == 'icmp' else 'port'} {rule.dport.label}"


def rule_text(rule: IRRule) -> str:
    """The rule in policy words, for the file's header and comments."""
    return " ".join(x for x in (rule.proto, f"from {rule.src.label} to {rule.dst.label}", match_label(rule)) if x)


class Counters:
    """The named objects behind `limit` and `connections`: one shared counter for a rule, or a table with one
    counter for each source address (`each`). Capital letters keep them apart from address lists."""

    def __init__(self, log_limit=None):
        self.taken: set[str] = set()
        self.decl: list[str] = []
        if log_limit:
            self.decl += [f"\tlimit LOG {{  # shared by every rule that logs", f"\t\trate {log_limit}/second burst {log_limit} packets",
                          "\t}", ""]

    def _name(self, kind: str, rid: str) -> str:
        base = kind + "_" + re.sub(r"[^A-Za-z0-9]", "_", rid)
        name, i = base, 2
        while name in self.taken:
            name, i = f"{base}_{i}", i + 1
        self.taken.add(name)
        return name

    def of(self, rule: IRRule) -> list:
        """For each limit: (IP version -> the nft statement that is true above it, comment word)."""
        out = []
        for lim in rule.limits:
            word = "over-limit" if lim.per else "over-connections"
            what = f"limit rate over {lim.count}/{lim.per} burst {lim.burst} packets" if lim.per else f"ct count over {lim.count}"
            name = self._name("RATE" if lim.per else "OPEN", rule.rule_id)
            if lim.each_source:
                for f in rule.families:
                    keep = f"; timeout {REMEMBER[lim.per]}" if lim.per else ""
                    self.decl += [f"\tset {name}_v{f} {{  # {rule.rule_id}: one counter for each source address",
                                  f"\t\ttype {SET_TYPE[f]}; size 65535; flags dynamic{',timeout' if lim.per else ''}{keep};", "\t}", ""]
                out.append(({f: f"add @{name}_v{f} {{ {ADDR_KW[f]} saddr {what} }}" for f in rule.families}, word))
            elif lim.per:
                self.decl += [f"\tlimit {name} {{  # {rule.rule_id}", f"\t\t{what.removeprefix('limit ')}", "\t}", ""]
                out.append((dict.fromkeys((4, 6, None), f'limit name "{name}"'), word))
            else:
                out.append((dict.fromkeys((4, 6, None), what), word))
        return out


REMEMBER = {"second": "1m", "minute": "10m", "hour": "2h", "day": "2d"}  # how long a quiet source stays in the table
DAY_NAMES = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


def time_parts(when) -> list[tuple]:
    """The windows as (days, first minute, last minute of the day), all in UTC. Days that share the same hours come
    together; days is () when that is every day."""
    by_hours: dict = {}
    for lo, hi in when.windows:
        for day in range(lo // DAY, hi // DAY + 1):
            a, b = max(lo, day * DAY) - day * DAY, min(hi, day * DAY + DAY - 1) - day * DAY
            by_hours.setdefault((a, b), []).append(day)
    return [(() if len(days) == 7 else tuple(sorted(days)), a, b) for (a, b), days in sorted(by_hours.items())]


def _time(part) -> list[str]:
    """Hours as seconds of the day: nft would read "08:00" in the time zone of whoever loads the file."""
    days, a, b = part
    names = [f'"{DAY_NAMES[d]}"' for d in days]
    return ([f"meta day {names[0] if len(names) == 1 else '{ ' + ', '.join(names) + ' }'}"] if days else []) + \
        ([] if (a, b) == (0, DAY - 1) else [f"meta hour {a * 60}-{b * 60 + 59}"])


def rule_lines(rule: IRRule, src_name: str, sets: "NamedSets | None" = None, group=None,
               counters: "Counters | None" = None, log_limit=None) -> list[str]:
    """One nft rule per IP family; a dual-stack rule with no address match needs only one (except ICMP: icmp and
    icmpv6 are different protocols, and a limit per source needs the address). Each time window of `during` is a
    rule of its own. `limit`, `connections` and `log_limit` put lines with the same match in front."""
    over = (counters or Counters()).of(rule)
    each = any(x.each_source for x in rule.limits)
    whole = set(rule.families) == {4, 6} and rule.src.is_any and rule.dst.is_any and rule.proto != "icmp" and not each
    out, where = [], f"{src_name}:{rule.loc.line}"
    for fam in (None,) if whole else rule.families:
        for part in time_parts(rule.when) if rule.when else (None,):
            match = " ".join(_match(rule, fam, sets) + (_time(part) if part else []))
            match += " " if match else ""
            for stmt, word in over:
                out.append(f'{match}{stmt[fam]} counter drop comment "polc:{rule.rule_id} {where} {word}"')
            if rule.log and log_limit:
                out.append(f'{match}limit name "LOG" {log_stmt(rule.rule_id, rule.action, group)} '
                           f'comment "polc:{rule.rule_id} {where} log"')
            log = f"{log_stmt(rule.rule_id, rule.action, group)} " if rule.log and not log_limit else ""
            out.append(f'{match}counter {log}{_verdict(rule)} comment "polc:{rule.rule_id} {where}"')
    return out


def _verdict(rule: IRRule) -> str:
    if rule.reject:
        return "reject with " + ("tcp reset" if rule.proto == "tcp" else "icmpx port-unreachable")
    return VERDICT[rule.action]


def rule_line(rule: IRRule, src_name: str) -> str:
    lines = rule_lines(rule, src_name)
    assert len(lines) == 1, "this rule needs several nft rules; use rule_lines()"
    return lines[0]


def _ifs(key: str, ifs) -> list[str]:
    """iifname/oifname compare the interface name, so the file also loads before the interface exists."""
    if ifs is None:
        return []
    q = [f'"{i}"' for i in ifs]
    return [f"{key} " + (q[0] if len(q) == 1 else "{ " + ", ".join(q) + " }")]


def _side(m: AddrMatch, key: str, fam, sets) -> list[str]:
    if m.is_any:
        return []
    if m.excluded is None:
        return [f"{key} {_addr(m, fam, sets)}"]
    but = AddrMatch(m.excluded, m.label.removeprefix("not "))
    return [f"{key} != {_addr(but, fam, sets)}"] if but.nets_of(fam) else []


def _match(rule: IRRule, fam, sets: "NamedSets | None" = None) -> list[str]:
    parts = _ifs("iifname", rule.iif) + _ifs("oifname", rule.oif) + \
        ([] if fam is None else [f"meta nfproto {FAMILY_NAME[fam]}"])
    kw = ADDR_KW.get(fam)
    parts += _side(rule.src, f"{kw} saddr", fam, sets) + _side(rule.dst, f"{kw} daddr", fam, sets)
    if rule.proto == "icmp":
        v6 = fam == 6 or (fam is None and rule.families == (6,))
        parts.append(f"meta l4proto {'ipv6-icmp' if v6 else 'icmp'}")
        if not rule.dport.is_any:
            parts.append(f"{'icmpv6' if v6 else 'icmp'} type {_icmp_types(rule.dport, 6 if v6 else 4)}")
    elif rule.proto in PORTLESS:
        parts.append(f"meta l4proto {PROTOCOLS[rule.proto]}")  # by number: not every system knows every name
    elif rule.proto != ALL:
        parts.append(f"meta l4proto {rule.proto}")
        if not rule.dport.is_any:
            parts.append(f"{rule.proto} dport {_ports(rule.dport)}")
    return parts


LOG_PREFIX_MAX = 127  # nftables limit on `log prefix`


def log_prefix(rule_id: str, action: str) -> str:
    """Kernel log prefix: `polc:<ID> <accept|drop> ` (rule IDs are at most 32 chars, so this fits)."""
    return f"polc:{rule_id} {VERDICT.get(action, action)} "


def log_stmt(rule_id: str, action: str, group=None) -> str:
    return f'log prefix "{log_prefix(rule_id, action)}"' + ("" if group is None else f" group {group}")


def table_name(policy: IRPolicy) -> str:
    return f"polc_{policy.name}"


def generate(policy: IRPolicy, facts: dict[str, dict] | None = None,
             set_threshold: int = SET_THRESHOLD) -> str:
    facts = facts or {}
    sets, counters = NamedSets(set_threshold), Counters(policy.log_limit)
    body = []
    for r in policy.rules:
        st = facts.get(r.rule_id, {}).get("status", "effective")
        body.append(f"\t\t# {r.rule_id} [{os.path.basename(policy.source_file)}:{r.loc.line}] {r.verb} "
                    f"{rule_text(r)}" + (f" ({r.options})" if r.options else ""))
        if st.startswith("shadowed"):
            body.append(f"\t\t# WARNING: {st}; this rule can never match (see diagnostics)")
        if r.expires:
            body.append(f"\t\t# expires {r.expires}: recompile after that date to remove this rule")
        body += ["\t\t" + ln for ln in rule_lines(r, os.path.basename(policy.source_file), sets,
                                                   policy.log_group, counters, policy.log_limit)]
    src_name = os.path.basename(policy.source_file)
    tbl = table_name(policy)
    w = max([len(r.rule_id) for r in policy.rules] + [len(n.nat_id) for n in policy.nat] + [len(r.rule_id) for r in policy.expects] + [4])
    L = [
        "#!/usr/sbin/nft -f",
        f"# Generated by polc {__version__}. DO NOT EDIT: change the policy and recompile.",
        f"# source:    {src_name}",
        f"# sha256:    {policy.source_sha256}",
        f"# policy:    {policy.name}",
        f"# direction: {policy.direction} (family inet, hook {policy.direction}, priority filter): "
        f"{DIRECTION_TEXT[policy.direction]}",
        f"# default:   {policy.default_action} -> chain policy {VERDICT[policy.default_action]}",
        f"# stateful:  {'yes -> one ct state vmap before policy rules: invalid drop, established/related accept' if policy.stateful else 'no'}",
        _scope(policy),
    ] + ([f"# logging:   {', '.join(r.rule_id for r in policy.rules if r.log) or 'no rules'}"
           f"{' + default action' if policy.log_default else ''} "
           f"({'kernel log' if policy.log_group is None else f'nflog group {policy.log_group}'}, "
           f"prefix polc:<ID> <verdict>)"]
         if policy.log_default or any(r.log for r in policy.rules) else []) + (
        [f"# zones:     {'; '.join(f'{z} = ' + ', '.join(ifs) for z, ifs in policy.zones)}"] if policy.zones else []) + (
        [f"# time:      the policy's clock is UTC{policy.utc_offset / 60:+g}; hours and days below are in UTC"]
        if policy.uses_time else []) + [
        "#",
        "# Rule trace (policy order = evaluation order, first match wins):",
    ]
    for r in policy.rules:
        st = facts.get(r.rule_id, {}).get("status", "effective")
        fam = "" if policy.families == (4,) else "/".join(FAMILY_NAME[f] for f in r.families) + " "
        L.append(f"#   {r.rule_id:<{w}}  {r.verb:<5}  {fam}{rule_text(r)}"
                 f"{f' ({r.options})' if r.options else ''}  [{src_name}:{r.loc.line}] {st}")
    if not policy.rules:
        L.append("#   (no rules)")
    for r in policy.expects:
        L.append(f"#   {r.rule_id:<{w}}  PROVED {r.action} {rule_text(r)}{f' ({r.options})' if r.options else ''}  [{os.path.basename(r.loc.file)}:{r.loc.line}]")
    for n in policy.nat:
        L.append(f"#   {n.nat_id:<{w}}  {n.name:<6} {n}  [{src_name}:{n.loc.line}]")
    for r in policy.expired:
        L.append(f"#   {r.rule_id:<{w}}  EXPIRED {r.expires} (as of {policy.as_of}): NOT emitted  [{src_name}:{r.loc.line}]")
    L += [
        "#",
        "# polc never loads this file. Syntax check without applying: nft -c -f <this file>",
        "",
        "# Replace only this policy's table, atomically, leaving other tables alone.",
        f"table inet {tbl}",
        f"delete table inet {tbl}",
        "",
        f"table inet {tbl} {{",
    ]
    for name, fam, elems in sets.sets:
        L += [f"\tset {name} {{  # {len(elems)} prefixes, shared by every rule that uses this list",
              f"\t\ttype {SET_TYPE[fam]}; flags interval;",
              "\t\telements = { " + ", ".join(elems) + " }",
              "\t}", ""]
    L += counters.decl
    L += [
        f"\tchain {policy.direction} {{",
        f"\t\ttype filter hook {policy.direction} priority filter; policy {VERDICT[policy.default_action]};",
        "",
    ]
    if policy.direction in LOCAL_BUILTINS:
        L += ["\t\t" + x for x in LOCAL_BUILTINS[policy.direction]] + [""]
    if policy.stateful:
        L += [
            # One vmap rule instead of two `ct state ... counter <verdict>` rules: nft 1.0.9's
            # optimizer (`nft -o`) segfaults merging the latter (rea/FINDINGS.md, F8).
            '\t\tcounter ct state vmap { invalid : drop, established : accept, related : accept } '
            'comment "polc:builtin ct-state"',
            "",
        ]
    L += body
    if policy.log_default:
        # no verdict: logs what falls through to the chain policy, then the policy decides
        few = 'limit name "LOG" ' if policy.log_limit else ""
        L += ["", f'\t\t{few}counter {log_stmt("default", policy.default_action, policy.log_group)} '
                  f'comment "polc:builtin log-default"']
    L += ["\t}"]
    if policy.antispoof:
        L += ["", "\tchain antispoof {", "\t\ttype filter hook prerouting priority dstnat + 10; policy accept;", "",
              *("\t\t" + x for x in ANTISPOOF[policy.direction]), "\t}"]
    if policy.clamp_mss:
        L += ["", "\tchain clamp {", "\t\ttype filter hook forward priority mangle; policy accept;", "", "\t\t" + CLAMP_MSS, "\t}"]
    L += nat_chains(policy)
    L += ["}", ""]
    return "\n".join(L)


def _scope(policy: IRPolicy) -> str:
    used = {r.proto for r in policy.rules}
    v = "IPv4" if policy.families == (4,) else "IPv4 and IPv6 (family dual)"
    if ALL in used:
        return f"# scope:     {v}, every protocol" + ("; IPv6 gets the default action" if policy.families == (4,) else "")
    names = "/".join(["TCP", "UDP"] + [p.upper() for p in PROTOCOLS if p in used - {"tcp", "udp"}])
    if policy.families == (4,):
        return f"# scope:     {v} {names}{' only' if names == 'TCP/UDP' else ''}; IPv6 and other protocols get the default action"
    return f"# scope:     {v} {names}{' (icmp + icmpv6)' if 'icmp' in used else ''}; other protocols get the default action"


def nat_line(n, src_name: str) -> str:
    c = f'comment "polc:{n.nat_id} {src_name}:{n.loc.line}"'
    kw = ADDR_KW[n.fam]
    if n.is_map and n.kind == "dnat":
        return " ".join(_ifs("iifname", n.iif) + [f"{kw} daddr {_net(n.pub)}", "counter", f"dnat {kw} {_map_to(n.to)}", c])
    if n.kind == "dnat" and n.pub is None:  # redirect: `type local` keeps it away from traffic that only passes through
        return " ".join(_ifs("iifname", n.iif) + [f"meta nfproto {FAMILY_NAME[n.fam]} fib daddr type local meta l4proto {n.proto}",
                                                  f"{n.proto} dport {_ports(n.pub_ports)}", "counter", f"redirect to :{n.to_port}", c])
    if n.kind == "dnat":
        to = str(n.to) if n.to_port is None else f"[{n.to}]:{n.to_port}" if n.fam == 6 else f"{n.to}:{n.to_port}"
        if n.servers:
            port = "" if n.to_port is None else f" . {n.to_port}"
            to = f"numgen inc mod {len(n.servers)} map {{ " + ", ".join(f"{i} : {a}{port}" for i, a in enumerate(n.servers)) + " }"
        parts = _ifs("iifname", n.iif) + [f"{kw} daddr {n.pub}", f"meta l4proto {n.proto}",
                                          f"{n.proto} dport {_ports(n.pub_ports)}", "counter", f"dnat {kw} to {to}", c]
        return " ".join(parts)
    parts = _ifs("iifname", n.iif) + _ifs("oifname", n.oif) + [f"meta nfproto {FAMILY_NAME[n.fam]}"]
    if not n.src.is_any:
        parts.append(f"{kw} saddr {_addr(n.src, n.fam)}")
    return " ".join(parts + ["counter", "masquerade" if n.kind == "masquerade" else f"snat {kw} {_map_to(n.to)}" if n.is_map else f"snat {kw} to {n.to}", c])


def _net(n) -> str:
    return str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)


def _map_to(n) -> str:
    """`prefix` swaps only the network part: machine .7 stays .7."""
    return ("to " if n.prefixlen == n.max_prefixlen else "prefix to ") + _net(n)


def nat_chains(policy: IRPolicy) -> list[str]:
    """Port forwards (prerouting, priority dstnat); masquerade and snat (postrouting, priority srcnat).
    The forward chain sees the translated destination and the original source."""
    src_name = os.path.basename(policy.source_file)
    out = []
    for chain, prio, kinds in (("prerouting", "dstnat", ("dnat",)), ("postrouting", "srcnat", ("masquerade", "snat"))):
        ns = [n for n in policy.nat if n.kind in kinds]
        if not ns:
            continue
        out += ["", f"\tchain {chain} {{",
                f"\t\ttype nat hook {chain} priority {prio}; policy accept;", ""]
        for n in ns:
            out += [f"\t\t# {n.nat_id} [{src_name}:{n.loc.line}] {n.name} {n}", "\t\t" + nat_line(n, src_name)]
        out.append("\t}")
    return out
