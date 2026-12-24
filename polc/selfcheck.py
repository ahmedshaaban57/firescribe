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
import math
import re

from .analysis import ip_of
from .evaluator import Packet, evaluate, evaluate_many
from .ir import ALL, DAY, FAMILY_MAX, ICMP_TYPES, PROTOCOLS, IRPolicy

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


_NAT_IF = r'(?:iifname (?P<iif>\{[^}]*\}|\S+) )?'
_NAT_RE = {
    "prerouting": re.compile(r'^\s*' + _NAT_IF + r'(?:meta nfproto ipv(?P<fam>[46]) (?P<local>fib daddr type local)|(?P<ip>ip6?) daddr (?P<pub>\S+)) '
                             r'(?:meta l4proto (?P<proto>tcp|udp) (?P=proto) dport (?P<ports>\{[^}]*\}|\S+) )?counter '
                             r'(?:redirect to :(?P<redirect>\d+)|dnat (?P=ip) (?P<prefix>prefix )?to (?P<to>numgen inc mod \d+ map \{[^}]*\}|\S+)) '
                             r'comment "polc:(?P<id>\S+) '),
    "postrouting": re.compile(r'^\s*' + _NAT_IF + r'oifname (?P<oif>\{[^}]*\}|\S+) meta nfproto ipv(?P<fam>[46]) '
                              r'(?:(?P<ip>ip6?) saddr (?P<src>\{[^}]*\}|\S+) )?counter '
                              r'(?:(?P<kind>masquerade)|snat (?P<ip2>ip6?) (?P<prefix>prefix )?to (?P<to>\S+)) comment "polc:(?P<id>\S+) '),
}


def _names(v):
    return None if v is None else tuple(sorted(x.strip('"') for x in _items(v)))


def _port_pairs(items) -> tuple:
    return tuple(sorted((int(lo), int(hi or lo)) for lo, _, hi in (x.partition("-") for x in items)))


def _nat_target(text: str):
    """(address, port): `a`, `a:port`, `[a]:port`, a network, or a tuple of addresses that take turns."""
    m = re.fullmatch(r"numgen inc mod (\d+) map \{(.*)\}", text)
    if m:
        turns = [[x.strip() for x in item.split(" : ")] for item in m[2].split(",")]
        if [k for k, _ in turns] != [str(i) for i in range(int(m[1]))]:
            return "turns out of order", None
        addrs, _, ports = zip(*(v.partition(" . ") for _, v in turns))
        return (addrs, int(ports[0]) if ports[0] else None) if len(set(ports)) == 1 else ("different ports", None)
    m = re.fullmatch(r"\[([^\]]+)\]:(\d+)|([\d.]+):(\d+)", text)
    return (m[1] or m[3], int(m[2] or m[4])) if m else (text, None)


def read_nat(nft_text: str) -> list[tuple]:
    """NAT rules of polc's output as comparable tuples (see nat_tuples); a line in a NAT chain that does not
    parse is returned as ('unreadable', line)."""
    out = []
    for chain, pattern in _NAT_RE.items():
        for line in chain_lines(nft_text, chain):
            if 'comment "polc:' not in line:
                continue
            m = pattern.match(line)
            if not m:
                out.append(("unreadable", line.strip()))
            elif chain == "prerouting":
                to, port = (None, int(m["redirect"])) if m["redirect"] else _nat_target(m["to"])
                if (m["prefix"] is not None) != ("/" in (m["pub"] or "")) or (m["prefix"] and "/" not in to) \
                        or (m["local"] is not None) != (m["redirect"] is not None):
                    out.append(("unreadable", line.strip()))
                    continue
                out.append(("dnat", m["id"], int(m["fam"]) if m["fam"] else 6 if m["ip"] == "ip6" else 4, m["proto"], m["pub"],
                            m["ports"] and _port_pairs(_items(m["ports"])), _names(m["iif"]), to, port))
            elif {m["ip"], m["ip2"]} - {None, "ip" if m["fam"] == "4" else "ip6"}:
                out.append(("unreadable", line.strip()))  # an address of the other IP version
            else:
                src = None if m["src"] is None else tuple(sorted(str(ipaddress.ip_network(x)) for x in _items(m["src"])))
                if (m["prefix"] is not None) != ("/" in (m["to"] or "")):
                    out.append(("unreadable", line.strip()))
                    continue
                out.append((m["kind"] or "snat", m["id"], int(m["fam"]), _names(m["iif"]), _names(m["oif"]), src, m["to"]))
    return out


def nat_tuples(policy: IRPolicy) -> list[tuple]:
    """What the NAT chains must contain: port forwards first (prerouting), then the source rules (postrouting)."""
    def names(ifs):
        return None if ifs is None else tuple(sorted(ifs))
    def text(x):  # one address is written without its /32
        return None if x is None else str(x).removesuffix(f"/{x.max_prefixlen}")
    return [("dnat", n.nat_id, n.fam, n.proto, text(n.pub), n.pub_ports and tuple((r.lo, r.hi) for r in n.pub_ports.ranges),
             names(n.iif), tuple(map(text, n.servers)) or text(n.to if n.pub is not None else None), n.to_port) for n in policy.nat if n.kind == "dnat"] + \
           [(n.kind, n.nat_id, n.fam, names(n.iif), names(n.oif),
             None if n.src.is_any else tuple(sorted(str(x) for x in n.src.nets_of(n.fam))),
             text(n.to)) for n in policy.nat if n.kind != "dnat"]


def _field(line: str, key: str):
    m = re.search(rf"\b{key} (\{{[^}}]*\}}|\S+)", line)
    return m and m.group(1)


_DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
_L4_NAME = {str(n): name for name, n in PROTOCOLS.items()} | {"ipv6-icmp": "icmp", "ipv6-auth": "ah"}
OVER = ("over-limit", "over-connections")


def windows_of(days, hours) -> list | None:
    """`meta day` names and `meta hour` seconds as minutes of the week (UTC); None: any time."""
    if days is None and hours is None:
        return None
    lo, hi = hours or (0, 86399)
    if lo % 60 or hi % 60 != 59 or not 0 <= lo < hi < 86400:
        raise ValueError(f"unreadable hours {lo}-{hi}")
    return [(d * DAY + lo // 60, d * DAY + hi // 60) for d in (range(7) if days is None else map(_DAYS.index, days))]


def expected_options(rule, log_limit) -> list[tuple]:
    """What must stand in front of each of the rule's accept/drop lines: (word, count, per, burst, each source)."""
    out = [("over-limit", x.count, x.per, x.burst, x.each_source) if x.per else
           ("over-connections", x.count, None, None, x.each_source) for x in rule.limits]
    return out + ([("log", log_limit, "second", log_limit, False)] if rule.log and log_limit else [])


def option_problems(policy: IRPolicy, seq: list[tuple]) -> list[str]:
    """`seq` lists the chain's lines as (rule ID, match, what it does): an option tuple, or "accept", "drop" or
    "reject". Every verdict line must follow exactly its own rule's option lines, each with the same match. So a
    limit can never count other traffic than the rule lets through, or be left out."""
    want = {r.rule_id: (expected_options(r, policy.log_limit), "reject" if r.reject else "accept" if r.action == "allow" else "drop")
            for r in policy.rules}
    out, before = [], []
    for rid, match, does in seq:
        if isinstance(does, tuple):
            before.append((rid, match, does))
            continue
        opts, verdict = want.get(rid, ([], does))
        if before != [(rid, match, o) for o in opts]:
            out.append(f"rule {rid}: its limits should be {opts}, found {[b[2] for b in before]}"
                       + ("" if [b[2] for b in before] != opts else " on other traffic"))
        if does != verdict:
            out.append(f"rule {rid} should {verdict}, found {does}")
        before = []
    if before:
        out.append(f"limit line without its rule: {before[0][0]}")
    return out


def _option_of(line: str, word: str, nft_text: str) -> tuple:
    """The limit a generated `over-limit`, `over-connections` or `log` line applies, as in expected_options()."""
    rate = r"limit rate (?:over )?(\d+)/(\w+) burst (\d+) packets"
    if m := re.search(r"\badd @(\S+) \{ (ip6?) saddr ([^}]*)\}", line):
        family = "ipv4_addr" if m[2] == "ip" else "ipv6_addr"
        if not re.search(rf"\tset {re.escape(m[1])} \{{[^\n]*\n\t\ttype {family}; size 65535; flags dynamic", nft_text):
            raise ValueError(f"set @{m[1]} is not declared")
        stmt, each = m[3], True
    elif m := re.search(r'\blimit name "(\S+)"', line):
        d = re.search(rf"\tlimit {re.escape(m[1])} \{{[^\n]*\n\t\t([^\n]*)\n", nft_text)
        if not d:
            raise ValueError(f"limit {m[1]} is not declared")
        stmt, each = "limit " + d[1], False
    else:
        stmt, each = line, False
    if word == "over-connections":
        n = re.search(r"\bct count over (\d+)", stmt)
        if not n:
            raise ValueError(f"unreadable connection limit: {line.strip()}")
        return word, int(n[1]), None, None, each
    n = re.search(rate, stmt)
    if not n or (" over " in stmt) != (word in OVER):
        raise ValueError(f"unreadable limit: {line.strip()}")
    return word, int(n[1]), n[2], int(n[3]), each


def read_options(nft_text: str, chain: str) -> list[tuple]:
    """The chain as option_problems() wants it."""
    seq = []
    for line in chain_lines(nft_text, chain):
        m = re.search(r'comment "polc:(\S+) [^" ]*:\d+(?: (over-limit|over-connections|log))?"$', line)
        if not m or m[1] == "builtin":
            continue
        bare = re.sub(r'"[^"]*"', '""', line)
        cut = min(x for x in (bare.find(w) for w in ("counter", "add @", "limit ", "ct count")) if x >= 0)
        # quotes only hide interface and day names in `bare`; find the same place in the line itself
        head, k = "", 0
        for part in re.split(r'("[^"]*")', line):
            size = 2 if part.startswith('"') else len(part)
            if k + size > cut:
                head += part[:cut - k]
                break
            head, k = head + part, k + size
        if m[2]:
            if m[2] in OVER and not bare.rstrip().endswith('counter drop comment ""'):
                raise ValueError(f"limit line that does not drop: {line.strip()}")
            if m[2] == "log" and re.search(r"\b(accept|drop|reject)\b", bare):
                raise ValueError(f"log line with a verdict: {line.strip()}")
            seq.append((m[1], head.strip(), _option_of(line, m[2], nft_text)))
        else:
            v = re.search(r"\s(accept|drop|reject)\s", bare)
            seq.append((m[1], head.strip(), v[1] if v else "nothing"))
    return seq


def read_rules(nft_text: str, chain: str = "forward"):
    """Independent reader for polc's own output format (not a general nft parser)."""
    fwd = chain_lines(nft_text, chain) or nft_text.splitlines()
    default = "allow" if any("policy accept;" in l for l in fwd) else "deny"
    sets = read_sets(nft_text)
    rules, logged = [], set()
    for line in fwd:
        m = re.search(r'comment "polc:(\S+) ', line)
        if not m or m.group(1) == "builtin":
            continue
        word = re.search(r'\d (over-limit|over-connections|log)"$', line)
        if word:  # read_options() checks these; they never accept anything
            if word[1] == "log":
                logged.add(m.group(1))
            continue
        differs = set()  # keys written with `!=`

        def grab(key):
            g = re.search(key + r" (!= )?(\{[^}]*\}|\S+)", line)
            if not g:
                return None
            if g.group(1):
                differs.add(key[-5:])
            if g.group(2).startswith("@"):
                name = g.group(2)[1:]
                if name not in sets:
                    raise ValueError(f"rule {m.group(1)} references undeclared set @{name}")
                fam, elems = sets[name]
                if (fam == 6) != key.startswith("ip6"):
                    raise ValueError(f"rule {m.group(1)}: {key} uses ipv{fam} set @{name}")
                return elems
            return _items(g.group(2))
        pm = re.search(r"meta l4proto ([\w-]+)", line) or re.search(r"\b(tcp|udp|sctp) dport ", line)
        proto = pm.group(1) if pm else ALL
        icmp_fam = {"icmp": 4, "ipv6-icmp": 6}.get(proto)
        proto = _L4_NAME.get(proto, proto)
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
            dp = grab(f"{proto} dport") if proto != ALL else None
        if dp is not None:
            ports = []
            for x in dp:
                lo, _, hi = x.partition("-")
                ports.append((int(lo), int(hi or lo)))
        bare = re.sub(r'"[^"]*"', '""', line)  # a log prefix "polc:R1 accept " must not count as a verdict
        verdict = "allow" if re.search(r"\saccept\s", bare) else "deny"
        days, hours = _field(line, "meta day"), re.search(r"\bmeta hour (\d+)-(\d+) ", line)
        rules.append({
            "id": m.group(1), "verdict": verdict, "proto": proto, "fams": fams,
            "log": bool(re.search(r"\slog\s", bare)) or m.group(1) in logged,
            "not": differs, "when": windows_of(days and [x.strip('"') for x in _items(days)],
                                               hours and (int(hours[1]), int(hours[2]))),
            "iif": _names(_field(line, "iifname")), "oif": _names(_field(line, "oifname")),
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


def _hits(r, pkt: Packet, s, d) -> bool:
    return r["proto"] in (pkt.proto, ALL) and s.version in r["fams"] \
        and (r["when"] is None or pkt.minute is not None and any(lo <= pkt.minute <= hi for lo, hi in r["when"])) \
        and (r["iif"] is None or pkt.iif in r["iif"]) and (r["oif"] is None or pkt.oif in r["oif"]) \
        and (r["_src"] is None or _in(r["_src"], s) != ("saddr" in r["not"])) \
        and (r["_dst"] is None or _in(r["_dst"], d) != ("daddr" in r["not"])) \
        and (r["ports"] is None or any(lo <= pkt.dport <= hi for lo, hi in r["ports"]))


def run_text(default, rules, pkt: Packet):
    s, d = ipaddress.ip_address(pkt.src), ipaddress.ip_address(pkt.dst)
    for r in rules:
        if "_src" not in r:
            r["_src"] = None if r["src"] is None else _index(r["src"])
            r["_dst"] = None if r["dst"] is None else _index(r["dst"])
        if _hits(r, pkt, s, d):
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
        return _hits(rules[i], pkt, s, d)
    fm = FirstMatch(len(rules), [None if "saddr" in r["not"] else intervals_of_nets(r["src"]) for r in rules],
                    [None if "daddr" in r["not"] else intervals_of_nets(r["dst"]) for r in rules], pred)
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

    A policy with zones multiplies all of this by every pair of interfaces (and "an interface nobody named"), so
    an over-long product is sampled evenly instead of cut off.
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
        if r.dport.is_any and r.proto in ("tcp", "udp", "sctp", ALL):
            ports.add(0)  # `port any` has no dport match: it also decides TCP/UDP port 0
        for pr in (r.dport.ranges or ()):
            ports.update(p for p in (pr.lo - 1, pr.lo, pr.hi, pr.hi + 1) if 0 <= p <= 65535)
    # ICMP probes only when the policy has ICMP rules: every supported type plus one it cannot name
    values = {"tcp": sorted(ports), "udp": sorted(ports)}
    for p in {r.proto for r in policy.rules} - {"tcp", "udp"}:
        for q in PROTOCOLS if p == ALL else (p,):
            values.setdefault(q, _probe_values(q, ports))
    values = {p: values[p] for p in PROTOCOLS if p in values}  # a fixed order: the same policy, the same probes
    ways = ways_of(policy)
    size = {f: len(ways) * sum(len(srcs[f]) * len(dsts[f]) * len(v) for v in values.values()) for f in (4, 6)}

    def product(f, n):
        if ways != [(None, None, None)]:
            dims = [(proto, sorted(srcs[f]), sorted(dsts[f]), values[proto], ways) for proto in values]
            return [Packet(s, d, p, proto, *w) for proto, *axes in dims for s, d, p, w in _spread(axes, n // len(dims))]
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


def _probe_values(proto: str, ports) -> list[int]:
    if proto == "icmp":
        return sorted(set(ICMP_TYPES.values()) | {5})  # every supported type plus one no rule can name
    return sorted(ports) if proto in ("tcp", "udp", "sctp") else [0]


def ways_of(policy: IRPolicy) -> list[tuple]:
    """Every (in, out, minute) the policy can tell apart; [(None, None, None)] when no rule looks at interfaces or
    the time. Minutes are the edges of the time windows."""
    ins = outs = times = [None]
    if policy.uses_interfaces:
        ins = [None] if policy.direction == "output" else [None, *policy.interfaces.names]
        outs = [None] if policy.direction == "input" else [None, *policy.interfaces.names]
    if policy.uses_time:
        edges = sorted({m % (7 * DAY) for r in policy.rules if r.when for lo, hi in r.when.windows for m in (lo - 1, lo, hi, hi + 1)})
        step = max(1, len(edges) // 40)
        times = [None, *edges[::step]]
    return list(itertools.product(ins, outs, times))


def _spread(axes: list[list], n: int):
    """Up to n combinations of the axes, spread evenly over the full product (all of them if they fit)."""
    size = math.prod(map(len, axes))
    step = 1
    if size > n:  # a step near size * 0.618 with no common factor visits distinct, well spread positions
        step = max(1, int(size * 0.6180339887))
        while math.gcd(step, size) != 1:
            step += 1
    for k in range(min(n, size)):
        i, combo = k * step % size, []
        for axis in reversed(axes):
            i, j = divmod(i, len(axis))
            combo.append(axis[j])
        yield tuple(reversed(combo))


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
    out, ways = [], ways_of(policy)
    for r in policy.rules:
        # a way this rule covers
        here = ((r.iif or (None,))[-1], (r.oif or (None,))[-1], r.when.windows[0][0] if r.when else None)
        protos = ("tcp", "udp") if r.proto in ("tcp", "udp") else (r.proto,) if r.proto != ALL else tuple(PROTOCOLS)
        if r.proto not in ("tcp", "udp", "sctp", ALL):
            rports = _probe_values(r.proto, ())
        else:
            rports = sorted({p for pr in (r.dport.ranges or ()) for p in (pr.lo - 1, pr.lo, pr.hi, pr.hi + 1)
                             if 0 <= p <= 65535} or set(r.dport.universe) | {1})
        for f in r.families:
            s_pts = _points(r.src, f, 6) or (["192.0.2.1"] if f == 4 else ["2001:db8::1"])
            d_pts = _points(r.dst, f, 6) or (["198.51.100.1"] if f == 4 else ["2001:db8:1::1"])
            # inside the rule: first and last address of its first and last networks, edge ports
            out += [Packet(s, d, p, "tcp" if r.proto == ALL else r.proto, *here) for s, d in zip(_inside(r.src, f, "192.0.2.1", "2001:db8::1"),
                                                             _inside(r.dst, f, "198.51.100.1", "2001:db8:1::1"))
                    for p in _inside_ports(r.dport)]
            combos = list(itertools.product(protos,
                                            s_pts, d_pts, rports[:6]))
            step = max(1, len(combos) // (per_rule // len(r.families) or 1))
            out += [Packet(s, d, p, proto, *(here if k % 2 else ways[k // 2 % len(ways)]))
                    for k, (proto, s, d, p) in enumerate(combos[::step])]
    return out


def _fixed_lines(policy: IRPolicy) -> list[str]:
    """The lines that do not come from a rule but decide what the chain sees: the hook, and for `direction
    input` the two rules that keep local programs and IPv6 working. Written out here on purpose, not taken
    from nftgen, so that a change there cannot pass unnoticed."""
    verdict = "accept" if policy.default_action == "allow" else "drop"
    out = [f"type filter hook {policy.direction} priority filter; policy {verdict};"]
    if policy.direction in ("input", "output"):
        out += [f'{"iif" if policy.direction == "input" else "oif"} "lo" counter accept comment "polc:builtin loopback"',
                "meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, "
                'nd-neighbor-advert } counter accept comment "polc:builtin ipv6-discovery"']
    return out


def _antispoof_lines(policy: IRPolicy) -> list[str]:
    """The chain of `antispoof yes`, also written out here on purpose."""
    if not policy.antispoof:
        return []
    drop = 'fib saddr . iif oif missing counter drop comment "polc:builtin antispoof"'
    own = ["fib daddr type unicast " + drop] if policy.direction == "forward" else [
        'iif "lo" accept', "meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, "
        "nd-neighbor-advert } accept", "fib daddr type != unicast " + drop]
    return ["type filter hook prerouting priority dstnat + 10; policy accept;", *own]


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
    spoof = [ln.strip() for ln in chain_lines(nft_text, "antispoof") if ln.strip()]
    if spoof != _antispoof_lines(policy):
        bad.append((None, f"antispoof {policy.antispoof}", spoof))
    mss = [ln.strip() for ln in chain_lines(nft_text, "clamp") if ln.strip()]
    if mss != (["type filter hook forward priority mangle; policy accept;",
                'tcp flags syn tcp option maxseg size set rt mtu comment "polc:builtin clamp-mss"'] if policy.clamp_mss else []):
        bad.append((None, f"clamp_mss {policy.clamp_mss}", mss))
    try:
        bad += [(None, "options", x) for x in option_problems(policy, read_options(nft_text, policy.direction))]
    except ValueError as e:
        return [(None, "unreadable", str(e))]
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
