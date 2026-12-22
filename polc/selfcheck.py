"""Self-check: re-read the generated nftables text and compare it with the evaluator.

This exists because syntax validation (`nft -c`) cannot see semantic widening:
upstream Capirca 2.0.9 rendered a destination-port-only term without its port
match, and nft accepted it (see rea/FINDINGS.md, F4). polc therefore parses the
rules it just generated, independently of the IR, and evaluates a boundary
probe set both ways. Any disagreement blocks the output.
"""
from __future__ import annotations

import bisect
import ipaddress
import itertools
import re

from .analysis import ip_of
from .evaluator import Packet, evaluate, evaluate_many
from .ir import FAMILY_MAX, ICMP_TYPES, IRPolicy

_SET = re.compile(r"(\{[^}]*\}|\S+)")


def _items(v: str) -> list[str]:
    return [x.strip() for x in v.strip("{} ").split(",") if x.strip()]


_NAMED_SET = re.compile(r"\bset (\w+) \{[^\n]*\n\s*type (ipv4_addr|ipv6_addr); flags interval;\s*\n"
                        r"\s*elements = \{([^}]*)\}")


def read_sets(nft_text: str) -> dict[str, tuple[int, list[str]]]:
    """Named interval sets declared in the table: name -> (family, element strings)."""
    return {m.group(1): (4 if m.group(2) == "ipv4_addr" else 6, _items(m.group(3)))
            for m in _NAMED_SET.finditer(nft_text)}


def chain_lines(nft_text: str, chain: str) -> list[str]:
    """The lines of one chain of polc's output (`\tchain NAME {` up to the next `\t}`)."""
    out, inside = [], False
    for line in nft_text.splitlines():
        if line.startswith(f"\tchain {chain} {{"):
            inside = True
        elif inside and line == "\t}":
            break
        elif inside:
            out.append(line)
    return out


_NAT_RE = {
    "dnat": re.compile(r'^\s*(?:iifname "(?P<iif>[^"]+)" )?ip daddr (?P<pub>[\d.]+) meta l4proto (?P<proto>tcp|udp) '
                       r'(?P=proto) dport (?P<pport>\d+) counter dnat ip to (?P<to>[\d.]+):(?P<tport>\d+) '
                       r'comment "polc:(?P<id>\S+) '),
    "masquerade": re.compile(r'^\s*oifname "(?P<oif>[^"]+)" meta nfproto ipv4 (?:ip saddr (?P<src>\{[^}]*\}|\S+) )?'
                             r'counter masquerade comment "polc:(?P<id>\S+) '),
}


def read_nat(nft_text: str) -> list[tuple]:
    """NAT rules of polc's output as comparable tuples; a line in a NAT chain that does not parse
    is returned as ('unreadable', line)."""
    out = []
    for kind, chain in (("dnat", "prerouting"), ("masquerade", "postrouting")):
        for line in chain_lines(nft_text, chain):
            if 'comment "polc:' not in line:
                continue
            m = _NAT_RE[kind].match(line)
            if not m:
                out.append(("unreadable", line.strip()))
            elif kind == "dnat":
                out.append(("dnat", m["id"], m["proto"], m["pub"], int(m["pport"]), m["iif"], m["to"], int(m["tport"])))
            else:
                src = None if m["src"] is None else tuple(sorted(str(ipaddress.ip_network(x)) for x in _items(m["src"])))
                out.append(("masquerade", m["id"], m["oif"], src))
    return out


def nat_tuples(policy: IRPolicy) -> list[tuple]:
    out = []
    for n in policy.nat:
        if n.kind == "dnat":
            out.append(("dnat", n.nat_id, n.proto, str(n.pub), n.pub_port, n.iif, str(n.to), n.to_port))
    for n in policy.nat:
        if n.kind == "masquerade":
            out.append(("masquerade", n.nat_id, n.oif,
                        None if n.src.is_any else tuple(sorted(str(x) for x in n.src.nets_of(4)))))
    return out


def read_rules(nft_text: str, chain: str = "forward"):
    """Independent reader for polc's own output format (not a general nft parser)."""
    fwd = chain_lines(nft_text, chain) or nft_text.splitlines()
    default = "allow" if any("policy accept;" in l for l in fwd) else "deny"
    sets = read_sets(nft_text)
    rules = []
    for line in fwd:
        m = re.search(r'comment "polc:(\S+) ', line)
        if not m or m.group(1) == "builtin":
            continue
        def grab(key):
            g = re.search(key + r" (\{[^}]*\}|\S+)", line)
            if not g:
                return None
            if g.group(1).startswith("@"):
                name = g.group(1)[1:]
                if name not in sets:
                    raise ValueError(f"rule {m.group(1)} references undeclared set @{name}")
                fam, elems = sets[name]
                if (fam == 6) != key.startswith("ip6"):
                    raise ValueError(f"rule {m.group(1)}: {key} uses ipv{fam} set @{name}")
                return elems
            return _items(g.group(1))
        pm = re.search(r"meta l4proto ([\w-]+)", line) or re.search(r"\b(tcp|udp) dport ", line)
        proto = pm.group(1) if pm else None
        icmp_fam = {"icmp": 4, "ipv6-icmp": 6}.get(proto)
        if icmp_fam:
            proto = "icmp"
        fm = re.search(r"meta nfproto (ipv4|ipv6)", line)
        sa, da = grab("ip saddr"), grab("ip daddr")
        sa6, da6 = grab("ip6 saddr"), grab("ip6 daddr")
        if fm:
            fams = {4} if fm.group(1) == "ipv4" else {6}
        elif sa or da:
            fams = {4}
        elif sa6 or da6:
            fams = {6}
        else:
            fams = {4, 6}  # inet table, no family constraint: both
        if icmp_fam:
            fams &= {icmp_fam}
        sa, da = sa or sa6, da or da6
        ports = None
        if proto == "icmp":
            tp = grab("icmpv6 type" if icmp_fam == 6 else "icmp type")
            dp = None
            if tp is not None:
                ports = [(ICMP_TYPES[x], ICMP_TYPES[x]) for x in tp]  # KeyError on an unknown name: unreadable
        else:
            dp = grab(f"{proto} dport") if proto else None
        if dp is not None:
            ports = []
            for x in dp:
                lo, _, hi = x.partition("-")
                ports.append((int(lo), int(hi or lo)))
        bare = re.sub(r'"[^"]*"', '""', line)  # a log prefix "polc:R1 accept " must not count as a verdict
        verdict = "allow" if re.search(r"\saccept\s", bare) else "deny"
        rules.append({
            "id": m.group(1), "verdict": verdict, "proto": proto, "fams": fams,
            "log": bool(re.search(r"\slog\s", bare)),
            "src": None if sa is None else [ipaddress.ip_network(x) for x in sa],
            "dst": None if da is None else [ipaddress.ip_network(x) for x in da],
            "ports": ports,
        })
    return default, rules


def _index(nets):
    """Sorted (starts, ends) per family for binary search; nets from the text may overlap."""
    out = {}
    for fam in (4, 6):
        iv = sorted((int(n.network_address), int(n.broadcast_address)) for n in nets if n.version == fam)
        merged = []
        for lo, hi in iv:
            if merged and lo <= merged[-1][1] + 1:
                merged[-1][1] = max(merged[-1][1], hi)
            else:
                merged.append([lo, hi])
        out[fam] = ([lo for lo, _ in merged], [hi for _, hi in merged])
    return out


def _in(idx, ip) -> bool:
    starts, ends = idx[ip.version]
    k = bisect.bisect_right(starts, int(ip)) - 1
    return k >= 0 and int(ip) <= ends[k]


def run_text(default, rules, pkt: Packet):
    s, d = ipaddress.ip_address(pkt.src), ipaddress.ip_address(pkt.dst)
    for r in rules:
        if "_src" not in r:
            r["_src"] = None if r["src"] is None else _index(r["src"])
            r["_dst"] = None if r["dst"] is None else _index(r["dst"])
        if pkt.proto == r["proto"] and s.version in r["fams"] \
                and (r["_src"] is None or _in(r["_src"], s)) \
                and (r["_dst"] is None or _in(r["_dst"], d)) \
                and (r["ports"] is None or any(lo <= pkt.dport <= hi for lo, hi in r["ports"])):
            return r["verdict"], r["id"]
    return default, "default"


def run_text_many(default, rules, packets) -> list[tuple[str, str]]:
    """run_text() for many packets through a first-match index (same semantics)."""
    from .fastmatch import FirstMatch, intervals_of_nets
    for r in rules:
        if "_src" not in r:
            r["_src"] = None if r["src"] is None else _index(r["src"])
            r["_dst"] = None if r["dst"] is None else _index(r["dst"])

    def pred(i, pkt, s, d):
        r = rules[i]
        return pkt.proto == r["proto"] and s.version in r["fams"] \
            and (r["_src"] is None or _in(r["_src"], s)) and (r["_dst"] is None or _in(r["_dst"], d)) \
            and (r["ports"] is None or any(lo <= pkt.dport <= hi for lo, hi in r["ports"]))
    fm = FirstMatch(len(rules), [intervals_of_nets(r["src"]) for r in rules],
                    [intervals_of_nets(r["dst"]) for r in rules], pred)
    out = []
    for pkt in packets:
        i = fm.first(pkt)
        out.append((default, "default") if i is None else (rules[i]["verdict"], rules[i]["id"]))
    return out


def _points(m, fam: int, cap: int | None = None) -> list[str]:
    """First, last and just-outside addresses of each network of one family (optionally sampled)."""
    vals = set()
    for n in (m.nets or ()):
        if n.version != fam:
            continue
        lo, hi = int(n.network_address), int(n.broadcast_address)
        vals.update(v for v in (lo, hi, lo - 1, hi + 1) if 0 <= v <= FAMILY_MAX[fam])
    vals = sorted(vals)
    if cap and len(vals) > cap:  # evenly spaced, always keeping both ends
        vals = [vals[round(i * (len(vals) - 1) / (cap - 1))] for i in range(cap)]
    return [str(ip_of(v, fam)) for v in vals]


def boundary_probes(policy: IRPolicy, limit: int = 8000) -> list[Packet]:
    """First/last/outside addresses of every CIDR and edges of every port range, per IP family.

    IPv6 probes are included even for `family ipv4` policies: they must get the default action.
    Small policies get the full cross product (truncated at `limit`, both families kept). The
    product is generated lazily, so it never materializes more than `limit` packets. When it
    would be truncated, `limit` more probes are aimed at each rule in turn (its own boundary
    addresses x its own port edges, sampled evenly), so large policies keep per-rule coverage.
    """
    srcs = {4: {"192.0.2.1", "0.0.0.0", "255.255.255.255"}, 6: {"2001:db8::1", "::", "ffff:" * 7 + "ffff"}}
    dsts = {4: {"198.51.100.1", "0.0.0.0", "255.255.255.255"}, 6: {"2001:db8:1::1", "::", "ffff:" * 7 + "ffff"}}
    ports = {1, 65535}
    for r in policy.rules:
        for side, bag in ((r.src, srcs), (r.dst, dsts)):
            for f in (4, 6):
                bag[f].update(_points(side, f))
        if r.proto == "icmp":
            continue
        if r.dport.is_any:
            ports.add(0)  # `port any` has no dport match: it also decides TCP/UDP port 0
        for pr in (r.dport.ranges or ()):
            ports.update(p for p in (pr.lo - 1, pr.lo, pr.hi, pr.hi + 1) if 0 <= p <= 65535)
    # ICMP probes only when the policy has ICMP rules: every supported type plus one it cannot name
    values = {"tcp": sorted(ports), "udp": sorted(ports)}
    if any(r.proto == "icmp" for r in policy.rules):
        values["icmp"] = sorted(set(ICMP_TYPES.values()) | {5})
    size = {f: sum(len(srcs[f]) * len(dsts[f]) * len(v) for v in values.values()) for f in (4, 6)}

    def product(f, n):
        it = (Packet(s, d, p, proto) for proto in values
              for s in sorted(srcs[f]) for d in sorted(dsts[f]) for p in values[proto])
        return list(itertools.islice(it, n))

    share = limit // 2
    if size[4] + size[6] <= limit:
        return product(4, size[4]) + product(6, size[6])
    if size[6] < share:
        head = product(4, limit - size[6]) + product(6, size[6])
    elif size[4] < share:
        head = product(4, size[4]) + product(6, limit - size[4])
    else:
        head = product(4, share) + product(6, limit - share)
    return head + targeted_probes(policy, limit)


def _inside(m, fam: int, any4: str, any6: str) -> list[str]:
    ns = m.nets_of(fam) if not m.is_any else ()
    if m.is_any:
        return [any4 if fam == 4 else any6] * 2
    return [str(ns[0].network_address), str(ns[-1].broadcast_address)] if ns else []


def _inside_ports(m) -> list[int]:
    if m.is_any:
        return list(m.universe)
    return sorted({m.ranges[0].lo, m.ranges[-1].hi})


def targeted_probes(policy: IRPolicy, limit: int) -> list[Packet]:
    """About `limit` probes spread over the rules: each rule's boundary points and port edges."""
    per_rule = max(16, limit // max(1, len(policy.rules)))
    out = []
    for r in policy.rules:
        if r.proto == "icmp":
            rports = sorted(set(ICMP_TYPES.values()) | {5})
        else:
            rports = sorted({p for pr in (r.dport.ranges or ()) for p in (pr.lo - 1, pr.lo, pr.hi, pr.hi + 1)
                             if 0 <= p <= 65535} or set(r.dport.universe) | {1})
        for f in r.families:
            s_pts = _points(r.src, f, 6) or (["192.0.2.1"] if f == 4 else ["2001:db8::1"])
            d_pts = _points(r.dst, f, 6) or (["198.51.100.1"] if f == 4 else ["2001:db8:1::1"])
            # inside the rule: first and last address of its first and last networks, edge ports
            out += [Packet(s, d, p, r.proto) for s, d in zip(_inside(r.src, f, "192.0.2.1", "2001:db8::1"),
                                                             _inside(r.dst, f, "198.51.100.1", "2001:db8:1::1"))
                    for p in _inside_ports(r.dport)]
            combos = list(itertools.product(("icmp",) if r.proto == "icmp" else ("tcp", "udp"),
                                            s_pts, d_pts, rports[:6]))
            step = max(1, len(combos) // (per_rule // len(r.families) or 1))
            out += [Packet(s, d, p, proto) for proto, s, d, p in combos[::step]]
    return out


def _fixed_lines(policy: IRPolicy) -> list[str]:
    """The lines that do not come from a rule but decide what the chain sees: the hook, and for `direction
    input` the two rules that keep local programs and IPv6 working. Written out here on purpose, not taken
    from nftgen, so that a change there cannot pass unnoticed."""
    verdict = "accept" if policy.default_action == "allow" else "drop"
    out = [f"type filter hook {policy.direction} priority filter; policy {verdict};"]
    if policy.direction == "input":
        out += ['iif "lo" counter accept comment "polc:builtin loopback"',
                "meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, "
                'nd-neighbor-advert } counter accept comment "polc:builtin ipv6-discovery"']
    return out


def selfcheck(policy: IRPolicy, nft_text: str):
    """Return a list of (packet, expected, got) mismatches; empty means the output is faithful."""
    try:
        default, rules = read_rules(nft_text, policy.direction)
    except ValueError as e:  # e.g. a rule references a set that is not declared
        return [(None, "unreadable", str(e))]
    bad = []
    want_fixed = _fixed_lines(policy)
    got_fixed = [ln.strip() for ln in chain_lines(nft_text, policy.direction)
                 if re.search(r'comment "polc:builtin (loopback|ipv6-discovery)"|\btype filter hook\b', ln)]
    if got_fixed != want_fixed:
        bad.append((None, want_fixed, got_fixed))
    ids = [r.rule_id for r in policy.rules]
    seen = [r["id"] for r in rules]
    seen = [x for i, x in enumerate(seen) if i == 0 or seen[i - 1] != x]  # one rule per family
    if seen != ids:
        bad.append((None, ids, seen))
    want_log = {r.rule_id for r in policy.rules if r.log}
    got_log = {r["id"] for r in rules if r["log"]}
    if want_log != got_log:
        bad.append((None, f"log on {sorted(want_log)}", f"log on {sorted(got_log)}"))
    if policy.log_default != bool(re.search(r'comment "polc:builtin log-default"', nft_text)):
        bad.append((None, f"log_default {policy.log_default}", "log-default rule missing or unexpected"))
    if read_nat(nft_text) != nat_tuples(policy):
        bad.append((None, f"nat {nat_tuples(policy)}", f"nat {read_nat(nft_text)}"))
    probes = boundary_probes(policy)
    for pkt, exp, got in zip(probes, evaluate_many(policy, probes), run_text_many(default, rules, probes)):
        if got != (exp.action, exp.rule_id):
            bad.append((pkt, (exp.action, exp.rule_id), got))
    return bad
