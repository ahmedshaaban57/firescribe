"""Evaluate rules that polc did not write: other tables' base chains on the same hook.

Why: in nftables an `accept` ends only its own base chain. Every base chain on the hook must
accept a packet, so another table (Docker, firewalld, a hand-written table) can drop a flow that
polc allows. Round 3's `audit` could only say "this chain *can* drop" (W301). This module reads
those chains from `nft -j list ruleset` and runs the policy's boundary probes, plus probes aimed
at every overlap between a polc allow rule and a foreign drop rule, through them, so `audit` can
name concrete flows that polc allows and the other chain drops (W302), with the rule handle.

Model: the first packet of a NEW connection (ct state new), as in polc's evaluator. Matches this
module understands: meta l4proto/nfproto, ip/ip6 saddr/daddr (literals, prefixes, ranges,
anonymous and named sets, `!=`), tcp/udp/th dport, ip protocol / ip6 nexthdr, icmp/icmpv6 type,
ct state (and a ct state vmap). Statements counter/log/comment are no-ops. Verdicts accept, drop,
reject, jump, goto, return and the chain policy are followed (jumps up to depth 16).

`iifname`/`oifname` are decided when the probe says where it arrives and leaves (policies with zones).

Anything else (marks, interfaces the probe does not state, limit, fib, iptables-nft `xt` matches, ...) is *unknown*. When a
rule's known matches could all be true and it has an unknown match, both outcomes are explored
(the rule matches / does not match); if both reach the same final verdict, that verdict is
certain. Otherwise the result for that packet is "unknown at handle N" (W303). polc never guesses
whether such a rule matches.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from .ir import ALL, FAMILY_MAX, ICMP_TYPES, OTHER_IF, PORT_PROTOCOLS, PROTOCOLS, UNIVERSE_OF

L4 = {"tcp": "tcp", "udp": "udp", "icmp": "icmp", "ipv6-icmp": "icmp", "icmpv6": "icmp",
      58: "icmp", **{p: p for p in PROTOCOLS}, **{n: p for p, n in PROTOCOLS.items()}}
NOOP = {"counter", "log", "comment"}
TERMINAL = {"accept", "drop", "reject"}


class Unknown(Exception):
    """A match this evaluator cannot decide."""


@dataclass
class Verdict:
    kind: str          # "accept" | "drop" | "unknown"
    where: str         # "family table chain handle N" or "... policy"
    why: str = ""


def _vals(v, sets):
    """JSON right-hand side -> list of scalars / (lo, hi) / network objects. Raises Unknown."""
    if isinstance(v, str) and v.startswith("@"):
        if v[1:] not in sets:
            raise Unknown(f"set {v} not found")
        return sets[v[1:]]
    if isinstance(v, (str, int)):
        return [v]
    if isinstance(v, list):
        return [x for e in v for x in _vals(e, sets)]
    if isinstance(v, dict):
        if "prefix" in v:
            return [ipaddress.ip_network(f"{v['prefix']['addr']}/{v['prefix']['len']}", strict=False)]
        if "range" in v:
            return [tuple(v["range"])]
        if "set" in v:
            return [x for e in v["set"] for x in _vals(e, sets)]
        if "elem" in v:
            return _vals(v["elem"]["val"], sets)
    raise Unknown(f"value {v!r}")


def _addr_hit(vals, ip) -> bool:
    for x in vals:
        if isinstance(x, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            if x.version == ip.version and ip in x:
                return True
        elif isinstance(x, tuple):
            a, b = ipaddress.ip_address(x[0]), ipaddress.ip_address(x[1])
            if a.version == ip.version and a <= ip <= b:
                return True
        else:
            a = ipaddress.ip_address(x)
            if a == ip:
                return True
    return False


def _num_hit(vals, n, names=None) -> bool:
    for x in vals:
        if isinstance(x, tuple):
            if int(x[0]) <= n <= int(x[1]):
                return True
        elif isinstance(x, str) and names is not None:
            if x not in names:
                raise Unknown(f"name {x!r}")
            if names[x] == n:
                return True
        elif int(x) == n:
            return True
    return False


def _rule_texts(text: str) -> dict:
    """Map each rule of `nft -a list ruleset` to its text line. nft -j shows iptables-nft compat
    matches only as {"xt": {"name": "conntrack"}}; the text form carries their translation."""
    import re
    out, table, chain = {}, None, None
    for line in text.splitlines():
        m = re.match(r"^table (\w+) (\S+) \{", line)
        if m:
            table, chain = (m.group(1), m.group(2)), None
            continue
        m = re.match(r"^\s*chain (\S+) \{", line)
        if m:
            chain = m.group(1)
            continue
        m = re.search(r"# handle (\d+)\s*$", line)
        if m and table and chain:
            out[(table[0], table[1], chain, int(m.group(1)))] = line
    return out


def _xt(e, line, pkt, s):
    """An iptables-nft compat match, decided from nft's text translation when it is one polc reads.
    Returns True/False, or raises Unknown."""
    import re
    name = e["xt"].get("name")
    if line and "xt match" not in line:
        if name in ("conntrack", "state"):
            m = re.search(r"\bct state (\{[^}]*\}|[\w,]+)", line)
            if m and line.count("ct state") == 1:
                return "new" in [x.strip() for x in m.group(1).strip("{} ").split(",")]
        if name == "icmp":
            m = re.search(r"\bicmp type (\{[^}]*\}|[\w-]+)", line)
            if m and line.count("icmp type") == 1:
                names = [x.strip() for x in m.group(1).strip("{} ").split(",")]
                if pkt.proto != "icmp" or s.version != 4:
                    return False
                if all(n in ICMP_TYPES for n in names):
                    return pkt.dport in [ICMP_TYPES[n] for n in names]
    raise Unknown(f"statement xt {name} (iptables-nft compat match"
                  + ("" if line else "; run with the text listing to read it") + ")")


class Ruleset:
    """Chains, rules and named sets of `nft -j list ruleset` (or one table)."""

    def __init__(self, objs: list[dict], text: str | None = None):
        self.sets, self.chains, self.rules = {}, {}, {}
        self.text = _rule_texts(text) if text else {}  # (family, table, chain, handle) -> `nft -a list` line
        for o in objs:
            if "set" in o:
                s = o["set"]
                vals = []
                try:
                    vals = _vals({"set": s.get("elem", [])}, {})
                except Unknown:
                    vals = None
                self.sets.setdefault((s["family"], s["table"]), {})[s["name"]] = vals
            elif "chain" in o:
                c = o["chain"]
                self.chains[(c["family"], c["table"], c["name"])] = c
            elif "rule" in o:
                r = o["rule"]
                self.rules.setdefault((r["family"], r["table"], r["chain"]), []).append(r)

    def base_chains(self, hook: str, skip_table: str | None = None):
        return [c for k, c in self.chains.items()
                if c.get("hook") == hook and c["family"] in ("inet", "ip", "ip6")
                and not (skip_table and c["table"] == skip_table and c["family"] == "inet")]


def _match(m, pkt, s, d, sets) -> bool:
    """One `match` expression for a NEW-connection packet. Raises Unknown."""
    op, left, right = m.get("op"), m["left"], m["right"]
    if op not in ("==", "!=", "in"):
        raise Unknown(f"operator {op}")
    named = sets
    if "meta" in left:
        key = left["meta"]["key"]
        if key == "l4proto":
            hit = any(L4.get(x) == pkt.proto for x in _vals(right, named))
        elif key == "nfproto":
            hit = any({"ipv4": 4, "ipv6": 6}.get(x) == s.version for x in _vals(right, named))
        elif key in ("iifname", "oifname"):
            name = pkt.iif if key == "iifname" else pkt.oif
            if name in (None, OTHER_IF):
                raise Unknown(f"meta {key}")
            hit = any(name.startswith(x[:-1]) if x.endswith("*") else name == x for x in _vals(right, named))
        else:
            raise Unknown(f"meta {key}")
    elif "ct" in left:
        if left["ct"].get("key") != "state":
            raise Unknown(f"ct {left['ct'].get('key')}")
        hit = "new" in _vals(right, named)
    elif "payload" in left:
        proto, field = left["payload"].get("protocol"), left["payload"].get("field")
        if proto in ("ip", "ip6") and field in ("saddr", "daddr"):
            if (proto == "ip") != (s.version == 4):
                return False  # an ip header match never matches an IPv6 packet (and vice versa)
            hit = _addr_hit(_vals(right, named), s if field == "saddr" else d)
        elif (proto, field) in (("ip", "protocol"), ("ip6", "nexthdr")):
            if (proto == "ip") != (s.version == 4):
                return False
            hit = any(L4.get(x) == pkt.proto for x in _vals(right, named))
        elif proto in (*PORT_PROTOCOLS, "th") and field == "dport":
            if pkt.proto not in ((proto,) if proto != "th" else PORT_PROTOCOLS):
                return False  # the header match implies the protocol, even with !=
            hit = _num_hit(_vals(right, named), pkt.dport)
        elif proto in ("icmp", "icmpv6") and field == "type":
            if pkt.proto != "icmp" or (proto == "icmp") != (s.version == 4):
                return False
            hit = _num_hit(_vals(right, named), pkt.dport, ICMP_TYPES)
        else:
            raise Unknown(f"{proto} {field}")
    else:
        raise Unknown(next(iter(left), "expression"))
    return (not hit) if op == "!=" else hit


def _rule(r, pkt, s, d, sets, line=None):
    """One rule for one packet: (status, verdict, why). status: True match, False no match,
    None unknown (some match polc cannot evaluate, and no known match failed)."""
    unknown = None
    for e in r["expr"]:
        k = next(iter(e))
        if k == "xt" and e["xt"].get("type") == "match":
            try:
                if not _xt(e, line, pkt, s):
                    return False, None, ""
            except Unknown as u:
                unknown = unknown or str(u)
            continue
        if k == "match":
            try:
                if not _match(e["match"], pkt, s, d, sets):
                    return False, None, ""
            except Unknown as u:
                unknown = unknown or str(u)
        elif k in NOOP:
            continue
        elif k == "vmap":
            vk = e["vmap"]["key"]
            if vk.get("ct", {}).get("key") != "state":
                return None, ("unknown", None), unknown or "verdict map on " + next(iter(vk))
            hit = None
            for item in e["vmap"]["data"].get("set", []):
                if item[0] == "new" or (isinstance(item[0], list) and "new" in item[0]):
                    hit = item[1]
            if hit is None:
                return False, None, ""
            v = next(iter(hit))
            return (None if unknown else True), (v, hit[v]), unknown or ""
        elif k in TERMINAL or k in ("jump", "goto", "return"):
            return (None if unknown else True), (k, e[k]), unknown or ""
        else:
            unknown = unknown or (f"statement {k}" + (" (iptables-nft compat match; nft -j hides its arguments)"
                                                     if k == "xt" else ""))
    return (None if unknown else True), None, unknown or ""  # no verdict: counter/log-only rule


FORK_BUDGET = 10  # unknown rules explored both ways per packet (2**10 paths at most)


def _run(rs, chain, stack, pkt, s, d, budget):
    """Walk the base chain from `stack` ([[chain key, rule index], ...]) to a final verdict.

    An unknown rule with a verdict is explored both ways (matches / does not match). If both
    lead to the same final verdict, that verdict is certain whatever the unknown match does."""
    fam, table = chain["family"], chain["table"]
    sets = rs.sets.get((fam, table), {})
    while stack:
        key, i = stack[-1]
        rules = rs.rules.get(key, [])
        if i >= len(rules):
            stack.pop()  # end of a jumped-to chain: back to the rule after the jump
            if stack:
                stack[-1][1] += 1
            continue
        r = rules[i]
        where = f"{fam} {table} chain {key[2]} handle {r.get('handle')}"
        status, verdict, why = _rule(r, pkt, s, d, sets,
                                     rs.text.get((fam, table, key[2], r.get("handle"))))
        if status is False or verdict is None:
            stack[-1][1] += 1
            continue
        if status is None:
            if budget <= 0 or verdict[0] == "unknown":
                return Verdict("unknown", where, why)
            a = _apply(rs, chain, [list(f) for f in stack], verdict, where, pkt, s, d, budget - 1)
            nxt = [list(f) for f in stack]
            nxt[-1][1] += 1
            b = _run(rs, chain, nxt, pkt, s, d, budget - 1)
            if a.kind == b.kind and a.kind != "unknown":
                return Verdict(a.kind, b.where if b.kind == "drop" else a.where,
                               f"same either way; {where} cannot be evaluated ({why})")
            return Verdict("unknown", where, why)
        return _apply(rs, chain, stack, verdict, where, pkt, s, d, budget)
    pol = chain.get("policy", "accept")
    return Verdict("accept" if pol == "accept" else "drop", f"{fam} {table} chain {chain['name']} policy {pol}")


def _apply(rs, chain, stack, verdict, where, pkt, s, d, budget):
    vk, arg = verdict
    if vk == "accept":
        return Verdict("accept", where)
    if vk in ("drop", "reject"):
        return Verdict("drop", where, vk)
    fam, table = chain["family"], chain["table"]
    if vk == "return":
        stack.pop()
        if stack:
            stack[-1][1] += 1
    elif vk == "jump":
        stack.append([(fam, table, arg["target"]), 0])
    elif vk == "goto":
        stack[-1] = [(fam, table, arg["target"]), 0]  # a return from it ends the calling chain too
    else:
        return Verdict("unknown", where, f"verdict {vk}")
    if len(stack) > 16:
        return Verdict("unknown", where, "jump depth > 16")
    return _run(rs, chain, stack, pkt, s, d, budget)


def eval_base_chain(rs: Ruleset, chain: dict, pkt) -> Verdict:
    s, d = ipaddress.ip_address(pkt.src), ipaddress.ip_address(pkt.dst)
    fam = chain["family"]
    if (fam == "ip" and s.version != 4) or (fam == "ip6" and s.version != 6):
        return Verdict("accept", f"{fam} {chain['table']} chain {chain['name']}", "other family")
    return _run(rs, chain, [[(fam, chain["table"], chain["name"]), 0]], pkt, s, d, FORK_BUDGET)


# ----------------------------------------------------------------------------- targeted probes

def _ivs(vals, fam):
    """Intervals (lo, hi) of one family from evaluated values; None = cannot tell."""
    out = []
    for x in vals:
        if isinstance(x, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            if x.version == fam:
                out.append((int(x.network_address), int(x.broadcast_address)))
        elif isinstance(x, tuple):
            a, b = ipaddress.ip_address(x[0]), ipaddress.ip_address(x[1])
            if a.version == fam:
                out.append((int(a), int(b)))
        else:
            a = ipaddress.ip_address(x)
            if a.version == fam:
                out.append((int(a), int(a)))
    return out


def _meet(a, b):
    """A point in the intersection of two interval lists (None = any), or False if empty."""
    if a is None and b is None:
        return None
    if a is None or b is None:
        lst = a if b is None else b
        return lst[0][0] if lst else False
    for lo1, hi1 in a:
        for lo2, hi2 in b:
            lo, hi = max(lo1, lo2), min(hi1, hi2)
            if lo <= hi:
                return lo
    return False


def _shared_if(mine, theirs):
    """An interface for a probe of a zoned rule: one the other table's rule names too, if there is one."""
    return None if mine is None else next((i for i in mine if i in (theirs or ())), mine[0])


def overlap_probes(rs: Ruleset, chains, policy):
    """For each polc allow rule x each foreign rule that can stop a packet, one probe in both."""
    from .evaluator import Packet
    from .analysis import ip_of
    out = []
    foreign = []
    for c in chains:
        stack, seen = [(c["family"], c["table"], c["name"])], set()
        while stack:
            k = stack.pop()
            if k in seen:
                continue
            seen.add(k)
            for r in rs.rules.get(k, []):
                src = dst = ports = iif = oif = None
                proto = None
                for e in r["expr"]:
                    m = e.get("match")
                    if not m or m.get("op") not in ("==", "in"):
                        if "jump" in e or "goto" in e:
                            stack.append((k[0], k[1], (e.get("jump") or e.get("goto"))["target"]))
                        continue
                    left = m["left"]
                    try:
                        vals = _vals(m["right"], rs.sets.get((k[0], k[1]), {}))
                    except Unknown:
                        continue
                    pl = left.get("payload", {})
                    if pl.get("field") == "saddr":
                        src = vals
                    elif pl.get("field") == "daddr":
                        dst = vals
                    elif pl.get("field") == "dport":
                        ports = vals
                        if pl.get("protocol") in PORT_PROTOCOLS:
                            proto = pl["protocol"]
                    elif left.get("meta", {}).get("key") == "iifname":
                        iif = vals
                    elif left.get("meta", {}).get("key") == "oifname":
                        oif = vals
                    elif left.get("meta", {}).get("key") == "l4proto" or pl.get("field") in ("protocol", "nexthdr"):
                        ps = {L4.get(x) for x in vals}
                        proto = ps.pop() if len(ps) == 1 else proto
                foreign.append((src, dst, ports, proto, iif, oif))
    for r in policy.rules:
        if r.action != "allow":
            continue
        for src, dst, ports, proto, fi, fo in foreign:
            if proto and r.proto not in (proto, ALL):
                continue
            for fam in r.families:
                rs_iv = None if r.src.is_any else r.src.intervals(fam)
                rd_iv = None if r.dst.is_any else r.dst.intervals(fam)
                try:
                    fs = None if src is None else _ivs(src, fam)
                    fd = None if dst is None else _ivs(dst, fam)
                    fp = None if ports is None else [(int(x[0]), int(x[1])) if isinstance(x, tuple)
                                                     else (ICMP_TYPES[x], ICMP_TYPES[x]) if isinstance(x, str)
                                                     else (int(x), int(x)) for x in ports]
                except (ValueError, KeyError):
                    continue
                a = _meet(rs_iv, fs)
                b = _meet(rd_iv, fd)
                kind = r.proto if r.proto != ALL else proto or "tcp"
                p = _meet([UNIVERSE_OF[kind]] if r.dport.is_any else r.dport.intervals(), fp)
                if a is False or b is False or p is False:
                    continue
                a = a if a is not None else int(ipaddress.ip_address("192.0.2.1" if fam == 4 else "2001:db8::1"))
                b = b if b is not None else int(ipaddress.ip_address("198.51.100.1" if fam == 4 else "2001:db8:1::1"))
                if a > FAMILY_MAX[fam] or b > FAMILY_MAX[fam]:
                    continue
                out.append(Packet(str(ip_of(a, fam)), str(ip_of(b, fam)), p, kind,
                                  _shared_if(r.iif, fi), _shared_if(r.oif, fo), r.when.windows[0][0] if r.when else None))
    return out


# ----------------------------------------------------------------------------- audit

def audit_policy(policy, objs: list[dict], own_table: str, hook: str = "forward", max_examples: int = 3,
                 text: str | None = None):
    """Findings for every other base chain on `hook`, evaluated against what `policy` allows.

    W302  the chain drops flows the policy allows (examples with the deciding handle)
    W303  some allowed flows reach rules polc cannot evaluate (handles and why)
    N304  evaluated: the chain accepts every allowed probe
    """
    from .evaluator import evaluate_many
    from .selfcheck import boundary_probes
    rs = Ruleset(objs, text)
    chains = rs.base_chains(hook, own_table)
    if not chains:
        return []
    probes = list(dict.fromkeys(boundary_probes(policy) + overlap_probes(rs, chains, policy)))
    decided = evaluate_many(policy, probes)
    allowed = [(p, dec) for p, dec in zip(probes, decided) if dec.action == "allow"]
    out = []
    for c in chains:
        drops, unknown = [], {}
        for p, dec in allowed:
            v = eval_base_chain(rs, c, p)
            if v.kind == "drop":
                drops.append((p, dec, v))
            elif v.kind == "unknown":
                unknown.setdefault(v.where, [v.why, 0, p])[1] += 1
        name = f"{c['family']} {c['table']} chain {c['name']} (hook {hook}, priority {c.get('prio')})"
        base = {"family": c["family"], "table": c["table"], "chain": c["name"], "priority": c.get("prio"),
                "policy": c.get("policy", "accept"), "probes": len(allowed)}
        if drops:
            ex = [{"flow": str(p), "polc": dec.rule_id, "dropped_by": v.where} for p, dec, v in drops[:max_examples]]
            exs = "; ".join(f"{e['flow']} (polc {e['polc']} allows, {e['dropped_by']} drops)" for e in ex)
            out.append(dict(base, code="W302", count=len(drops), examples=ex,
                            message=f"{name} drops {len(drops)} of {len(allowed)} probed flows that polc allows, "
                                    f"e.g. {exs}"))
        if unknown:
            det = "; ".join(f"{w}: {why} (first reached by {p}, {n} probe(s))" for w, (why, n, p) in unknown.items())
            out.append(dict(base, code="W303", count=sum(n for _, n, _ in unknown.values()),
                            message=f"{name}: cannot evaluate some rules that allowed flows reach, so polc cannot "
                                    f"tell whether they are dropped: {det}"))
        if not drops and not unknown:
            out.append(dict(base, code="N304",
                            message=f"{name} evaluated: it accepts all {len(allowed)} probed flows that polc allows "
                                    f"(boundary probes plus one probe per overlap with its rules)"))
    return out
