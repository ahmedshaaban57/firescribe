"""What every vendor importer shares: a rule as the old firewall means it, and how it is written as a policy.

The one promise here: a rule is written as `allow`, `deny` or `reject` only when every part of it was understood. A part
that was not (an application, a user, a domain name, an option nobody here has heard of) turns the rule into
`maybe-allow` or `maybe-deny`, which covers at least all the traffic the original could cover and says why. Such a line
makes the policy refuse to become a firewall file until a person decides it, and a tested connection that it could
decide gets the answer "can't be sure".
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field, replace

from ..importer import ImportError_
from ..ir import ICMP_TYPE_NAME, PORT_PROTOCOLS, PROTOCOLS
from ..validate import IFNAME_RE, NAME_RE, RESERVED, ZONE_RESERVED

TOP = {4: 2 ** 32 - 1, 6: 2 ** 128 - 1}
PROTO_NAME = {n: p for p, n in PROTOCOLS.items() if p != "other"}
MAX_DEPTH = 30            # groups inside groups
CONVERTED, UNSURE, LEFT_OUT = "converted", "unsure", "left out"


# ---- addresses: (IP version, first, last) --------------------------------------------------------------------------
def span(text: str) -> tuple:
    """`10.0.0.1`, `10.0.0.0/24` or `10.0.0.1-10.0.0.9` as numbers. ValueError when it is none of them."""
    if "-" in text:
        a, b = (ipaddress.ip_address(x.strip()) for x in text.split("-", 1))
        if a.version != b.version or a > b:
            raise ValueError(f"'{text}' is not a range")
        return a.version, int(a), int(b)
    n = ipaddress.ip_network(text, strict=False)
    return n.version, int(n.network_address), int(n.broadcast_address)


def masked(addr: str, mask: str, wildcard: bool = False) -> tuple:
    """An address with a mask. `wildcard`: 0 bits are compared, as in 0.0.0.255. ValueError when the mask has holes."""
    if mask.isdigit():
        return span(f"{addr}/{mask}")
    m = int(ipaddress.IPv4Address(mask))
    if wildcard:
        m ^= TOP[4]
    bits = bin(m).count("1")
    if m != (TOP[4] << (32 - bits)) & TOP[4]:
        raise ValueError(f"the mask {mask} is not one block of addresses")
    return span(f"{addr}/{bits}")


def merged(spans) -> tuple:
    out = []
    for v, lo, hi in sorted(spans):
        if out and out[-1][0] == v and lo <= out[-1][2] + 1:
            out[-1] = (v, out[-1][1], max(hi, out[-1][2]))
        else:
            out.append((v, lo, hi))
    return tuple(out)


def outside(spans, versions=(4, 6)) -> tuple:
    """Every address of these IP versions that is in none of the spans."""
    out = []
    for v in versions:
        at = 0
        for _, lo, hi in (s for s in merged(spans) if s[0] == v):
            if lo > at:
                out.append((v, at, lo - 1))
            at = hi + 1
        if at <= TOP[v]:
            out.append((v, at, TOP[v]))
    return tuple(out)


def common_part(a, b) -> tuple:
    return merged((v, max(lo, x), min(hi, y)) for v, lo, hi in a for w, x, y in b if v == w and max(lo, x) <= min(hi, y))


def show(s) -> str:
    v, lo, hi = s
    a, b = ((ipaddress.IPv4Address if v == 4 else ipaddress.IPv6Address)(x) for x in (lo, hi))
    if lo == hi:
        return str(a)
    nets = list(ipaddress.summarize_address_range(a, b))
    return str(nets[0]) if len(nets) == 1 else f"{a}-{b}"


# ---- a rule of the old firewall ------------------------------------------------------------------------------------
@dataclass
class Side:
    """Source or destination. `parts`: (name in the old configuration or "", spans); no parts and no `loose`: any address."""
    parts: list = field(default_factory=list)
    any: bool = False
    loose: list = field(default_factory=list)      # reasons why this side holds more than `parts` says
    negate: bool = False
    zones: list | None = None                      # None: wherever it arrives or leaves

    def add(self, other: "Side"):
        self.parts += other.parts
        self.any |= other.any
        self.loose += other.loose

    @property
    def empty(self) -> bool:
        return not (self.parts or self.any or self.loose)


@dataclass(frozen=True)
class Svc:
    proto: str                                     # a name from ir.PROTOCOLS, or "all"
    ports: tuple = ()                              # (first, last) pairs, ICMP type numbers; empty: any
    version: int | None = None                     # only this IP version (ICMP and ICMPv6 are two protocols)


@dataclass
class Services:
    known: list = field(default_factory=list)      # Svc
    maybe: list = field(default_factory=list)      # Svc: at least everything the parts not understood can cover
    loose: list = field(default_factory=list)      # the reasons

    def add(self, other: "Services"):
        self.known += other.known
        self.maybe += other.maybe
        self.loose += other.loose

    def unknown(self, why: str, *cover: Svc):
        self.loose.append(why)
        self.maybe += cover or (Svc("all"),)

    @property
    def empty(self) -> bool:
        return not (self.known or self.maybe)


@dataclass
class Rule:
    name: str
    line: int
    action: str = "deny"                           # "allow" | "deny" | "reject"
    src: Side = field(default_factory=Side)
    dst: Side = field(default_factory=Side)
    svcs: Services = field(default_factory=Services)
    why: list = field(default_factory=list)        # what the whole rule depends on and a policy cannot say
    notes: list = field(default_factory=list)
    skip: str = ""                                 # why the rule is left out (switched off, about other traffic)
    either: bool = False                           # nobody can tell whether it allows or blocks
    implied: bool = False                          # not written in the file: something the old firewall does by itself


@dataclass
class Report:
    """What happened to one rule."""
    name: str
    line: int
    status: str
    why: list

    def to_dict(self) -> dict:
        return {"name": self.name, "line": self.line, "status": self.status, "why": self.why}


@dataclass
class Imported:
    title: str          # which part of the old firewall, for people
    text: str
    rules: list         # Report
    notes: list

    def count(self, status: str) -> int:
        return sum(r.status == status for r in self.rules)


@dataclass
class Table:
    """One list of rules of the old firewall, in order."""
    title: str
    vendor: str
    rules: list
    default: str = "deny"
    zones: dict = field(default_factory=dict)      # zone -> its interfaces
    notes: list = field(default_factory=list)
    dual: bool = True                              # the rules are about IPv6 too


def port_pair(lo: int, hi: int) -> tuple:
    if not 0 <= lo <= hi <= 65535:
        raise ValueError(f"'{lo}-{hi}' is not a port range")
    return lo, hi


def protocol(number: int, version: int | None = None) -> Svc | None:
    """The service "every packet of this IP protocol", or None when a policy has no name for it."""
    if number == 58:
        return Svc("icmp", (), 6)
    if number == 1:
        return Svc("icmp", (), 4)
    return Svc(PROTO_NAME[number], (), version) if number in PROTO_NAME else None


def icmp(type_: int, version: int = 4) -> Svc | None:
    """One ICMP type. The policy language keeps ICMPv6 types under their IPv4 numbers."""
    n = {128: 8, 129: 0, 1: 3, 3: 11, 4: 12}.get(type_) if version == 6 else type_
    return Svc("icmp", ((n, n),), version) if n in ICMP_TYPE_NAME else None


# ---- writing it down -----------------------------------------------------------------------------------------------
def clean(text: str) -> str:
    """For a comment: one line, and no character that the page or a terminal could take for something else."""
    return re.sub(r"[^\w .,;:/()'\"`&+*=@<>|-]", "?", re.sub(r"\s+", " ", str(text))).strip()[:200]


class Writer:
    def __init__(self, table: Table, name: str):
        self.t, self.name = table, name
        self.names, self.nets, self.zones, self.cards, self.ids = set(), {}, {}, set(), set()
        self.net_lines, self.zone_lines, self.lines, self.reports = [], [], [], []

    def fresh(self, text: str, kind: str) -> str:
        base = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_") or kind
        base = (base if base[0].isalpha() else f"{kind}_{base}")[:34]
        if base in RESERVED | ZONE_RESERVED or not NAME_RE.match(base):
            base = f"{kind}_{base}"[:34]
        name, k = base, 2
        while name in self.names:
            name, k = f"{base}_{k}", k + 1
        self.names.add(name)
        return name

    def zone(self, z: str) -> str:
        if z not in self.zones:
            self.zones[z] = self.fresh(z, "zone")
            cards = [self.card(i) for i in self.t.zones.get(z) or [z]]
            self.zone_lines.append(f"zone {self.zones[z]} = {', '.join(cards)}" + ("" if self.zones[z] == z else f"  # {clean(z)}"))
        return self.zones[z]

    def card(self, text: str) -> str:
        """The old firewall's name for a network card, in the 15 characters that Linux allows."""
        s = re.sub(r"[^A-Za-z0-9_.-]", ".", re.sub(r"(?i)gigabitethernet", "GE", text)).strip(".-") or "card"
        s = s if len(s) <= 15 else s[:7] + "." + s[-7:]
        base, k = s, 2
        while s in self.cards or not IFNAME_RE.match(s):
            tail = f".{k}"
            s, k = base[:15 - len(tail)] + tail, k + 1
        self.cards.add(s)
        return s

    def net(self, name: str, spans: tuple) -> str:
        if not name and len(spans) == 1:
            return show(spans[0])
        if (name, spans) not in self.nets:
            self.nets[name, spans] = n = self.fresh(name or "list", "net")
            self.net_lines.append(f"net {n} = {', '.join(map(show, spans))}" + (f"  # {clean(name)}" if name and name != n else ""))
        return self.nets[name, spans]

    def rule_id(self, name: str) -> str:
        base = re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-.") or "rule"
        base = (base if base[0].isalpha() else "rule-" + base)[:26].rstrip("-.")
        rid, k = base, 2
        while rid in self.ids:
            rid, k = f"{base}.{k}", k + 1
        self.ids.add(rid)
        return rid

    # ---- one rule
    def spans(self, side: Side, version: int | None):
        """The parts of this side for one IP version, or for both. None: any address. []: none."""
        versions = (4, 6) if self.t.dual else (4,)
        want = versions if version is None else (version,)
        everything = tuple((v, 0, TOP[v]) for v in want)
        whole = None if want == versions else [("", everything)]
        if side.loose or side.empty:
            return whole
        if side.negate:
            left = () if side.any else common_part(outside([s for _, p in side.parts for s in p], want), everything)
            return [("", left)] if left else []
        if side.any:
            return whole
        out = [(n, common_part(p, everything)) for n, p in side.parts]
        return [(n, p) for n, p in out if p]

    def ends(self, side: Side, version) -> str | None:
        """This side as a rule writes it. None: no address is left."""
        parts = self.spans(side, version)
        if parts == []:
            return None
        zones = ", ".join(self.zone(z) for z in dict.fromkeys(side.zones)) if side.zones is not None else ""
        if parts is None:
            return zones or "any"
        everything = tuple((v, 0, TOP[v]) for v in ((4, 6) if self.t.dual else (4,)))
        if any(p == everything for _, p in parts):
            return zones or "any"
        names = []
        for n, p in parts:
            names += [self.net(n, p)] if n or len(p) > 3 else [show(s) for s in p]
        return ", ".join(dict.fromkeys(names)) + (f" in {zones}" if zones else "")

    def versions_of(self, side: Side, version) -> set:
        parts = self.spans(side, version)
        return ({4, 6} if self.t.dual else {4}) if parts is None else {s[0] for _, p in parts for s in p}

    def write(self, r: Rule, action: str, svcs, note: str) -> bool:
        groups: dict = {}
        for s in svcs:
            groups.setdefault((s.proto, s.version), []).append(s.ports)
        if ("all", None) in groups:
            groups = {("all", None): [()]}
        icmps = {v: p for (proto, v), p in groups.items() if proto == "icmp"}
        if set(icmps) == {4, 6} and sorted(icmps[4]) == sorted(icmps[6]) and self.t.dual:   # the same for both: one rule
            groups["icmp", None] = icmps[4]
            del groups["icmp", 4], groups["icmp", 6]
        done = False
        for (proto, version), lists in groups.items():
            if version == 6 and not self.t.dual:
                continue
            meet = self.versions_of(r.src, version) & self.versions_of(r.dst, version)
            if not meet:
                continue
            src, dst = self.ends(r.src, version), self.ends(r.dst, version)
            if src is None or dst is None:
                continue
            ports = [] if () in lists else merged((0, lo, hi) for p in lists for lo, hi in p)
            if proto == "icmp":
                tail = " type " + (", ".join(ICMP_TYPE_NAME[n] for _, lo, hi in ports for n in range(lo, hi + 1)) or "any")
            elif proto in PORT_PROTOCOLS:
                if any(lo == 0 and hi < 65535 for _, lo, hi in ports):
                    ports = [(0, max(lo, 1), hi) for _, lo, hi in ports if hi]
                    r.notes.append("port 0 is left out of its port range, because a policy counts ports from 1")
                    if not ports:
                        continue
                full = any((lo, hi) == (0, 65535) for _, lo, hi in ports)
                tail = " port " + ("any" if full or not ports else ", ".join(str(lo) if lo == hi else f"{lo}-{hi}" for _, lo, hi in ports))
            else:
                tail = ""
            rid = self.rule_id(r.name)
            where = f"line {r.line}: {clean(r.name)}" if not r.implied else clean(r.name)
            self.lines.append(f"rule {rid} {action} {proto} from {src} to {dst}{tail}  # {where}{'. ' + clean(note) if note else ''}")
            done = True
        return done

    def rule(self, r: Rule):
        def report(status, why):
            if not r.implied or status == UNSURE:
                self.reports.append(Report(r.name, r.line, status, list(dict.fromkeys([*why, *r.notes]))))
        if r.skip:
            return report(LEFT_OUT, [r.skip])
        why = [*r.why, *r.src.loose, *r.dst.loose, *r.svcs.loose]
        maybe = "maybe-allow" if r.action == "allow" else "maybe-deny"
        # The parts that were understood are certain when nothing doubts the rule as a whole. A list that is negated is
        # different: one unknown member there makes the rule cover less, not more.
        firm = not r.why and not any(s.negate and s.loose for s in (r.src, r.dst)) \
            and (r.src.any or r.src.parts) and (r.dst.any or r.dst.parts) and r.svcs.known
        done = False
        if firm:
            a, b = (replace(s, loose=[]) for s in (r.src, r.dst))
            done = self.write(replace(r, src=a, dst=b, notes=r.notes), r.action, r.svcs.known, "")
        if why:
            unsure = [self.write(r, x, r.svcs.known + r.svcs.maybe or [Svc("all")], "Not sure: " + "; ".join(dict.fromkeys(why)))
                      for x in (("maybe-allow", "maybe-deny") if r.either else (maybe,))]
            if any(unsure):
                return report(UNSURE, why)
        report(CONVERTED if done else LEFT_OUT, [] if done else ["it can never match: no address is left on one side, or one side "
                                                                 "is only IPv4 and the other only IPv6"])

    def finish(self) -> Imported:
        for r in self.t.rules:
            self.rule(r)
        whole: dict = {}                               # an old rule that became several (IPv4 and IPv6, zone by zone) is told once
        for x in self.reports:
            y = whole.setdefault((x.name, x.line), x)
            if y is not x:
                y.status = min(x.status, y.status, key=[UNSURE, CONVERTED, LEFT_OUT].index)
                y.why = [w for w in dict.fromkeys(y.why + x.why) if y.status == LEFT_OUT or not w.startswith("it can never match")]
        head = [f"# imported from {self.t.vendor}: {clean(self.t.title)}",
                "# The names of network cards are the old firewall's. Change them to this machine's before you load anything.",
                f"policy    {self.name}", "direction forward", f"default   {self.t.default}", "stateful  yes"]
        head += ["family    dual"] if self.t.dual else []
        blocks = [head, self.zone_lines, self.net_lines, self.lines]
        return Imported(self.t.title, "\n\n".join("\n".join(b) for b in blocks if b) + "\n", list(whole.values()), self.t.notes)


def write(table: Table, name: str) -> Imported:
    if not any(not r.implied for r in table.rules):
        raise ImportError_(f"{table.title}: there are no rules in it")
    return Writer(table, name).finish()


def words(line: str) -> list[str]:
    """A command split at spaces; "quoted text" is one word. Unlike a shell, a lone ' is an ordinary letter."""
    return [re.sub(r"\\(.)", r"\1", q) if w.startswith('"') else w
            for w, q in re.findall(r'("((?:[^"\\]|\\.)*)"|[^\s"]+)', line)]


def plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"
