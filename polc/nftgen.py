"""nftables text generator.

Target:
  family inet, base chain `forward`, `type filter hook forward priority filter`.
  This filters traffic routed *through* the host (e.g. a store gateway between
  the POS VLAN and the payment network).
  With `direction input` the chain is `input` on `hook input`: traffic to the host
  itself. Two fixed rules come first there (INPUT_BUILTINS): loopback, which local
  programs need, and IPv6 neighbour discovery, without which IPv6 stops working.
  Traffic the host sends (output hook) is never touched.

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
from .ir import ALLOW, FAMILY_NAME, ICMP_TYPE_NAME, AddrMatch, IRPolicy, IRRule, PortMatch

INPUT_BUILTINS = (
    'iif "lo" counter accept comment "polc:builtin loopback"',
    "meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, "
    'nd-neighbor-advert } counter accept comment "polc:builtin ipv6-discovery"',
)
DIRECTION_TEXT = {"forward": "traffic routed through this host", "input": "traffic to this host itself"}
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
    return f"{'type' if rule.proto == 'icmp' else 'port'} {rule.dport.label}"


def rule_lines(rule: IRRule, src_name: str, sets: "NamedSets | None" = None, group=None) -> list[str]:
    """One nft rule per IP family; a dual-stack rule with no address match needs only one
    (except ICMP: icmp and icmpv6 are different protocols)."""
    if set(rule.families) == {4, 6} and rule.src.is_any and rule.dst.is_any and rule.proto != "icmp":
        return [_line(rule, src_name, None, sets=sets, group=group)]
    return [_line(rule, src_name, fam, sets=sets, group=group) for fam in rule.families]


def rule_line(rule: IRRule, src_name: str) -> str:
    lines = rule_lines(rule, src_name)
    assert len(lines) == 1, "rule spans two families; use rule_lines()"
    return lines[0]


def _ifs(key: str, ifs) -> list[str]:
    """iifname/oifname compare the interface name, so the file also loads before the interface exists."""
    if ifs is None:
        return []
    q = [f'"{i}"' for i in ifs]
    return [f"{key} " + (q[0] if len(q) == 1 else "{ " + ", ".join(q) + " }")]


def _line(rule: IRRule, src_name: str, fam, sets: "NamedSets | None" = None, group=None) -> str:
    parts = _ifs("iifname", rule.iif) + _ifs("oifname", rule.oif) + \
        ([] if fam is None else [f"meta nfproto {FAMILY_NAME[fam]}"])
    kw = ADDR_KW.get(fam)
    if not rule.src.is_any:
        parts.append(f"{kw} saddr {_addr(rule.src, fam, sets)}")
    if not rule.dst.is_any:
        parts.append(f"{kw} daddr {_addr(rule.dst, fam, sets)}")
    if rule.proto == "icmp":
        v6 = fam == 6 or (fam is None and rule.families == (6,))
        parts.append(f"meta l4proto {'ipv6-icmp' if v6 else 'icmp'}")
        if not rule.dport.is_any:
            parts.append(f"{'icmpv6' if v6 else 'icmp'} type {_icmp_types(rule.dport, 6 if v6 else 4)}")
    else:
        parts.append(f"meta l4proto {rule.proto}")
        if not rule.dport.is_any:
            parts.append(f"{rule.proto} dport {_ports(rule.dport)}")
    parts.append("counter")
    if rule.log:
        parts.append(log_stmt(rule.rule_id, rule.action, group))
    parts += [VERDICT[rule.action],
              f'comment "polc:{rule.rule_id} {src_name}:{rule.loc.line}"']
    return " ".join(parts)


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
    sets = NamedSets(set_threshold)
    body = []
    for r in policy.rules:
        st = facts.get(r.rule_id, {}).get("status", "effective")
        body.append(f"\t\t# {r.rule_id} [{os.path.basename(policy.source_file)}:{r.loc.line}] {r.action} "
                    f"{r.proto} from {r.src.label} to {r.dst.label} {match_label(r)}")
        if st.startswith("shadowed"):
            body.append(f"\t\t# WARNING: {st}; this rule can never match (see diagnostics)")
        if r.expires:
            body.append(f"\t\t# expires {r.expires}: recompile after that date to remove this rule")
        body += ["\t\t" + ln for ln in rule_lines(r, os.path.basename(policy.source_file), sets,
                                                   policy.log_group)]
    src_name = os.path.basename(policy.source_file)
    tbl = table_name(policy)
    w = max([len(r.rule_id) for r in policy.rules] + [len(n.nat_id) for n in policy.nat] + [4])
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
        (("# scope:     IPv4 TCP/UDP only; IPv6 and other protocols get the default action"
          if policy.families == (4,) else
          "# scope:     IPv4 and IPv6 (family dual) TCP/UDP; other protocols get the default action")
         if not any(r.proto == "icmp" for r in policy.rules) else
         ("# scope:     IPv4 TCP/UDP/ICMP; IPv6 and other protocols get the default action"
          if policy.families == (4,) else
          "# scope:     IPv4 and IPv6 (family dual) TCP/UDP/ICMP (icmp + icmpv6); other protocols get the default action")),
    ] + ([f"# logging:   {', '.join(r.rule_id for r in policy.rules if r.log) or 'no rules'}"
           f"{' + default action' if policy.log_default else ''} "
           f"({'kernel log' if policy.log_group is None else f'nflog group {policy.log_group}'}, "
           f"prefix polc:<ID> <verdict>)"]
         if policy.log_default or any(r.log for r in policy.rules) else []) + (
        [f"# zones:     {'; '.join(f'{z} = ' + ', '.join(ifs) for z, ifs in policy.zones)}"] if policy.zones else []) + [
        "#",
        "# Rule trace (policy order = evaluation order, first match wins):",
    ]
    for r in policy.rules:
        st = facts.get(r.rule_id, {}).get("status", "effective")
        fam = "" if policy.families == (4,) else "/".join(FAMILY_NAME[f] for f in r.families) + " "
        L.append(f"#   {r.rule_id:<{w}}  {r.action:<5}  {fam}{r.proto} from {r.src.label} to {r.dst.label} "
                 f"{match_label(r)}  [{src_name}:{r.loc.line}] {st}")
    if not policy.rules:
        L.append("#   (no rules)")
    for n in policy.nat:
        L.append(f"#   {n.nat_id:<{w}}  {n.kind:<6} {n}  [{src_name}:{n.loc.line}]")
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
    L += [
        f"\tchain {policy.direction} {{",
        f"\t\ttype filter hook {policy.direction} priority filter; policy {VERDICT[policy.default_action]};",
        "",
    ]
    if policy.direction == "input":
        L += ["\t\t" + x for x in INPUT_BUILTINS] + [""]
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
        L += ["", f'\t\tcounter {log_stmt("default", policy.default_action, policy.log_group)} '
                  f'comment "polc:builtin log-default"']
    L += ["\t}"]
    L += nat_chains(policy)
    L += ["}", ""]
    return "\n".join(L)


def nat_line(n, src_name: str) -> str:
    c = f'comment "polc:{n.nat_id} {src_name}:{n.loc.line}"'
    kw = ADDR_KW[n.fam]
    if n.kind == "dnat":
        to = str(n.to) if n.to_port is None else f"[{n.to}]:{n.to_port}" if n.fam == 6 else f"{n.to}:{n.to_port}"
        parts = _ifs("iifname", n.iif) + [f"{kw} daddr {n.pub}", f"meta l4proto {n.proto}",
                                          f"{n.proto} dport {_ports(n.pub_ports)}", "counter", f"dnat {kw} to {to}", c]
        return " ".join(parts)
    parts = _ifs("iifname", n.iif) + _ifs("oifname", n.oif) + [f"meta nfproto {FAMILY_NAME[n.fam]}"]
    if not n.src.is_any:
        parts.append(f"{kw} saddr {_addr(n.src, n.fam)}")
    return " ".join(parts + ["counter", "masquerade" if n.kind == "masquerade" else f"snat {kw} to {n.to}", c])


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
            out += [f"\t\t# {n.nat_id} [{src_name}:{n.loc.line}] {n.kind} {n}", "\t\t" + nat_line(n, src_name)]
        out.append("\t}")
    return out
