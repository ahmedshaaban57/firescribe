"""Turn the filter rules of `iptables-save` (or `ip6tables-save`) into a policy: `polc import-iptables`.

One built-in chain becomes one policy: INPUT is `direction input`, FORWARD is `direction forward`, OUTPUT is
`direction output`. Chains of your own are followed where they are jumped to. A rule that cannot be said exactly in a
policy is an error with its line number, never a guess: a rule that is silently dropped or widened is a hole.
"""
from __future__ import annotations

import ipaddress
import re
import shlex
from dataclasses import dataclass, replace

from .importer import ImportError_
from .ir import ICMP_TYPES, PROTOCOLS

DIRECTION = {"INPUT": "input", "FORWARD": "forward", "OUTPUT": "output"}
VERDICT = {"ACCEPT": "allow", "DROP": "deny", "REJECT": "reject"}
ICMP_NAME = {str(n): t for t, n in ICMP_TYPES.items()}
NUMBER = {str(n): p for p, n in PROTOCOLS.items() if p != "other"}


@dataclass(frozen=True)
class Rule:
    line: int
    target: str = ""
    proto: str = "all"
    src: str = "any"
    dst: str = "any"
    not_src: bool = False
    not_dst: bool = False
    iif: str | None = None
    oif: str | None = None
    ports: str = ""
    established: bool = False      # only for connections that are already open
    invalid: bool = False
    limit: str = ""
    comment: str = ""
    log: bool = False


def _rule(words: list[str], n: int) -> Rule:
    def no(what):
        return ImportError_(f"line {n}: {what}, so this rule cannot be written as a policy rule. Remove it from the copy "
                            "you import and add what you need by hand")
    r, i, neg = Rule(n), 0, False

    def arg():
        nonlocal i
        i += 1
        if i >= len(words):
            raise no(f"'{words[i - 1]}' has no value")
        return words[i]
    while i < len(words):
        w = words[i]
        if w == "!":
            neg = True
            i += 1
            continue
        if neg and w not in ("-s", "-d"):
            raise no(f"it uses '! {w}'")
        if w in ("-s", "-d"):
            side = "src" if w == "-s" else "dst"
            net = str(ipaddress.ip_network(arg(), strict=False))
            r = replace(r, **{side: net.removesuffix("/32").removesuffix("/128"), f"not_{side}": neg})
        elif w == "-p":
            p = arg()
            p = NUMBER.get(p, {"ipv6-icmp": "icmp", "icmpv6": "icmp"}.get(p, p))
            if p != "all" and p not in PROTOCOLS:
                raise no(f"it is about protocol {p}")
            r = replace(r, proto=p)
        elif w in ("-i", "-o"):
            r = replace(r, **{"iif" if w == "-i" else "oif": arg()})
            if words[i].endswith("+"):
                raise no(f"it names every interface that starts with '{words[i][:-1]}'")
        elif w == "-m":
            m = arg()
            if m not in ("tcp", "udp", "sctp", "icmp", "icmp6", "multiport", "state", "conntrack", "comment", "limit"):
                raise no(f"it uses the '{m}' match")
        elif w in ("--dport", "--dports", "--destination-port"):
            r = replace(r, ports=", ".join(x.replace(":", "-") for x in arg().split(",")))
        elif w in ("--icmp-type", "--icmpv6-type"):
            t = arg()
            t = {"128": "8", "129": "0", "1": "3", "3": "11", "4": "12"}.get(t, t) if w == "--icmpv6-type" else t
            r = replace(r, ports=ICMP_NAME.get(t, t))
            if r.ports not in ICMP_TYPES:
                raise no(f"it is about ICMP type {t}")
        elif w in ("--state", "--ctstate"):
            s = set(arg().split(","))
            if s <= {"RELATED", "ESTABLISHED"}:
                r = replace(r, established=True)
            elif s == {"INVALID"}:
                r = replace(r, invalid=True)
            elif "NEW" not in s or s - {"NEW", "RELATED", "ESTABLISHED"}:
                raise no(f"it depends on the connection state {','.join(sorted(s))}")
        elif w == "--limit":
            rate = arg()
            m = re.match(r"(\d+)/(s|m|h|d)", rate)
            if not m:
                raise no(f"its limit is '{rate}'")
            r = replace(r, limit=f"{m[1]}/" + {"s": "second", "m": "minute", "h": "hour", "d": "day"}[m[2]] + r.limit)
        elif w == "--limit-burst":
            r = replace(r, limit=f"{r.limit} burst {arg()}")
        elif w == "--comment":
            r = replace(r, comment=re.sub(r"\s+", " ", arg()))
        elif w == "-j":
            r = replace(r, target=arg())
        elif w == "--reject-with" or (r.target == "LOG" and w in ("--log-prefix", "--log-level")):
            arg()
        elif w == "-g":
            raise no("it uses goto")
        else:
            raise no(f"it uses '{w}'")
        neg = False
        i += 1
    return r


def _read(text: str):
    """(chain -> policy or None, chain -> rules) of the filter table."""
    table, policy, rules = None, {}, {}
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if line.startswith("*"):
            table = line[1:]
        elif table != "filter" or not line or line[0] == "#" or line == "COMMIT":
            continue
        elif line[0] == ":":
            name, pol = line[1:].split()[:2]
            policy[name] = None if pol == "-" else pol
            rules[name] = []
        else:
            words = shlex.split(line)
            if words[0].startswith("["):  # iptables-save -c
                words = words[1:]
            if words[0] != "-A" or len(words) < 2 or words[1] not in rules:
                raise ImportError_(f"line {n}: expected '-A <chain> ...' of a chain declared above")
            rules[words[1]].append((n, words[2:]))
    if not policy:
        raise ImportError_("there is no filter table here; give the output of `iptables-save`")
    return policy, rules


def _flatten(chain: str, rules: dict, seen=()) -> list[Rule]:
    """The chain with jumps to your own chains replaced by their rules."""
    out = []
    for n, words in rules[chain]:
        r = _rule(words, n)
        if r.target not in rules:
            out.append(r)
            continue
        if r.target in seen:
            raise ImportError_(f"line {n}: chain {r.target} jumps back to itself")
        if r.limit:
            raise ImportError_(f"line {n}: a limit on a jump has no counterpart in a policy")
        plain = replace(r, line=0, target="", comment="") == Rule(0)
        for x in _flatten(r.target, rules, (*seen, chain, r.target)):
            if x.target == "RETURN":
                raise ImportError_(f"line {x.line}: RETURN has no counterpart in a policy (rules are read once, top to bottom)")
            out.append(x if plain else _both(r, x))
    return out


def _both(outer: Rule, r: Rule) -> Rule:
    """The rule in a jumped-to chain, with the condition of the jump added."""
    out = r
    for k, empty in (("src", "any"), ("dst", "any"), ("proto", "all"), ("iif", None), ("oif", None), ("ports", "")):
        a, b = getattr(outer, k), getattr(r, k)
        if a != empty and b not in (empty, a):
            raise ImportError_(f"line {r.line}: this rule and the jump to it on line {outer.line} both limit the same thing "
                               f"({a} and {b}); write the combined rule by hand")
        if a != empty:
            out = replace(out, **{k: a}, **({f"not_{k}": getattr(outer, f"not_{k}")} if k in ("src", "dst") else {}))
    return replace(out, established=outer.established or r.established, invalid=outer.invalid or r.invalid)


def other_chains(text: str, chain: str) -> list[str]:
    """The other built-in chains that also filter something, so that nobody takes one chain for the whole firewall."""
    policy, rules = _read(text)
    return [c for c in DIRECTION if c != chain and (rules.get(c) or policy.get(c, "ACCEPT") != "ACCEPT")]


def convert(text: str, chain: str, name: str) -> tuple[str, list[str]]:
    """(policy text, notes). Raises ImportError_ when any rule cannot be said exactly."""
    policy, rules = _read(text)
    if chain not in policy:
        there = [c for c in DIRECTION if c in policy]
        raise ImportError_(f"there is no chain {chain} in the filter table" + (f"; choose {' or '.join(there)} with --chain" if there else ""))
    direction, notes, flat = DIRECTION[chain], [], _flatten(chain, rules)
    default = VERDICT.get(policy[chain])
    if default is None:
        raise ImportError_(f"chain {chain} has the policy {policy[chain]}")
    opens = [i for i, r in enumerate(flat) if r.established]
    first = next((i for i, r in enumerate(flat) if not r.established and not r.invalid and r.target != "LOG"
                  and not _loopback(r, direction)), len(flat))
    for i in opens:
        r = flat[i]
        if r.target != "ACCEPT" or i > first or replace(r, line=0, target="", comment="", established=False) != Rule(0):
            raise ImportError_(f"line {r.line}: a policy accepts all return traffic before its first rule (`stateful yes`); "
                               "this rule handles return traffic differently")
    v6 = any(":" in x for r in flat for x in (r.src, r.dst))
    out, zones, log_next = [], {}, None
    for r in flat:
        if r.established or r.invalid:
            if r.invalid and r.target not in ("DROP", "REJECT"):
                raise ImportError_(f"line {r.line}: it accepts invalid packets; `stateful yes` drops them")
            continue
        if _loopback(r, direction):
            notes.append(f"line {r.line}: left out, because a `direction {direction}` policy always allows this machine to talk to itself")
            continue
        if r.target == "LOG":
            log_next = r
            continue
        if r.target not in VERDICT:
            raise ImportError_(f"line {r.line}: '-j {r.target or '(nothing)'}' has no counterpart in a policy")
        log = ""
        if log_next is not None:
            same = {k: getattr(r, k) for k in ("proto", "src", "dst", "not_src", "not_dst", "iif", "oif", "ports")}
            if any(getattr(log_next, k) != v for k, v in same.items()):
                raise ImportError_(f"line {log_next.line}: it logs traffic that the next rule does not decide; put `log` on "
                                   "the policy rules you want logged")
            log, log_next = " log", None
        if r.limit and r.target != "ACCEPT":
            raise ImportError_(f"line {r.line}: a limit on {r.target} means the rest goes on to later rules; a policy cannot say that")
        if r.limit and default == "allow":
            raise ImportError_(f"line {r.line}: above its limit the chain's policy ACCEPT lets everything through anyway; remove the limit")
        if r.limit:
            notes.append(f"line {r.line}: above the limit, iptables goes on to the rules below; the policy blocks there")

        def side(addr, neg, card, here):
            if card:
                zones.setdefault(card, "if_" + re.sub(r"[^a-z0-9]", "_", card.lower()))
            if addr == "any":
                return here if here else zones[card] if card else "any"
            return ("not " if neg else "") + addr + (f" in {zones[card]}" if card else "")
        src = side(r.src, r.not_src, r.iif, "self" if direction == "output" and r.src == "any" else "")
        dst = side(r.dst, r.not_dst, r.oif, "self" if direction == "input" and r.dst == "any" else "")
        ports = f" {'type' if r.proto == 'icmp' else 'port'} {r.ports or 'any'}" if r.proto in ("tcp", "udp", "icmp", "sctp") else ""
        out.append(f"rule R{(len(out) + 1) * 10} {VERDICT[r.target]} {r.proto} from {src} to {dst}{ports}{log}"
                   f"{' limit ' + r.limit if r.limit else ''}  # line {r.line}{': ' + r.comment if r.comment else ''}")
    if log_next is not None:
        if replace(log_next, line=0, target="", comment="", limit="") != Rule(0):
            raise ImportError_(f"line {log_next.line}: it logs only part of the traffic that reaches the default action")
    if opens and not any(r.invalid for r in flat):
        notes.append("the policy also drops packets that belong to no known connection (`invalid`)")
    if any(r.target == "REJECT" and r.proto == "tcp" for r in flat):
        notes.append("a rejected TCP connection is answered with a reset; iptables may use an ICMP message instead")
    if not opens and out:
        notes.append("the original does not accept return traffic by itself; the policy says `stateful no` to stay the same")
    head = [f"# converted from iptables-save, chain {chain}", f"policy    {name}", f"direction {direction}", f"default   {default}",
            f"stateful  {'yes' if opens else 'no'}"] + (["family    dual"] if v6 else []) + (["log_default yes"] if log_next else [])
    if default == "reject":
        raise ImportError_("a chain policy cannot be REJECT")
    notes.append("only the filter table was read; NAT rules, if any, are not in the policy")
    return "\n".join(head + [""] + [f"zone {z} = {c}" for c, z in zones.items()] + ([""] if zones else []) + out) + "\n", notes


def _loopback(r: Rule, direction: str) -> bool:
    card = r.iif if direction == "input" else r.oif if direction == "output" else None
    return card == "lo" and r.target == "ACCEPT" and replace(r, line=0, target="", comment="", iif=None, oif=None) == Rule(0)
