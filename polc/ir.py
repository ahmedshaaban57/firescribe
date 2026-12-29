"""Intermediate representation: fully resolved, normalized, order-preserving."""
from __future__ import annotations

import bisect
import ipaddress
import datetime
from functools import cached_property
from dataclasses import dataclass, field
from typing import Optional

from .diagnostics import Loc

ALLOW, DENY = "allow", "deny"
PORT_MIN, PORT_MAX = 1, 65535
FAMILIES = (4, 6)  # IP versions
FAMILY_MAX = {4: 2**32 - 1, 6: 2**128 - 1}
FAMILY_NAME = {4: "ipv4", 6: "ipv6"}
# supported L4 protocols and their IANA numbers. "other" stands for every protocol without a name here: only
# rules for `all` protocols can match it.
PROTOCOLS = {"tcp": 6, "udp": 17, "icmp": 1, "sctp": 132, "esp": 50, "ah": 51, "gre": 47, "igmp": 2, "ospf": 89,
             "vrrp": 112, "other": 255}
PORT_PROTOCOLS = ("tcp", "udp", "sctp")           # these have ports; icmp has types; the rest have neither
PORTLESS = ("esp", "ah", "gre", "igmp", "ospf", "vrrp")
ALL = "all"                                       # a rule for every protocol
# ICMP: one policy keyword for ICMP (IPv4) and ICMPv6 (IPv6). Types are stored as their ICMPv4
# numbers (family-neutral in the IR) and translated per family when generating rules.
ICMP_TYPES = {"echo-reply": 0, "destination-unreachable": 3, "echo-request": 8,
              "time-exceeded": 11, "parameter-problem": 12}
ICMP_TYPE_NAME = {v: k for k, v in ICMP_TYPES.items()}
# value range of the 4th match dimension: TCP/UDP destination port, ICMP type
UNIVERSE_OF = {p: (0, 65535) if p in PORT_PROTOCOLS else (0, 255) if p == "icmp" else (0, 0) for p in PROTOCOLS}

# Time: minutes of the week, Monday 00:00 UTC = 0
DAY = 24 * 60
WEEK = 7 * DAY
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def clock_text(minute: int) -> str:
    return f"{DAYS[minute % WEEK // DAY]} {minute % DAY // 60:02}:{minute % 60:02}"


@dataclass(frozen=True)
class PortRange:
    lo: int
    hi: int

    def __str__(self):
        return str(self.lo) if self.lo == self.hi else f"{self.lo}-{self.hi}"


@dataclass(frozen=True)
class AddrMatch:
    """None means 'any'; otherwise a collapsed, sorted tuple of IPv4 and/or IPv6 networks."""
    nets: Optional[tuple]
    label: str  # human label from the source, e.g. 'pos_devices'
    excluded: Optional[tuple] = None  # `not X`: the networks of X; `nets` then holds everything else

    @property
    def is_any(self) -> bool:
        return self.nets is None

    def families(self) -> set[int]:
        return set(FAMILIES) if self.is_any else {n.version for n in self.nets}

    def nets_of(self, fam: int) -> tuple:
        return tuple(n for n in self.nets if n.version == fam)

    @cached_property
    def _sorted_intervals(self) -> dict:
        """Per family: (starts, ends) of the collapsed, non-overlapping networks, sorted by start."""
        out = {}
        for fam in FAMILIES:
            iv = sorted((int(n.network_address), int(n.broadcast_address)) for n in self.nets_of(fam))
            out[fam] = ([lo for lo, _ in iv], [hi for _, hi in iv])
        return out

    def contains(self, ip) -> bool:
        if self.is_any:
            return True
        starts, ends = self._sorted_intervals[ip.version]  # binary search: lists can be 1000s long
        k = bisect.bisect_right(starts, int(ip)) - 1
        return k >= 0 and int(ip) <= ends[k]

    def intervals(self, fam: int = 4) -> list[tuple[int, int]]:
        if self.is_any:
            return [(0, FAMILY_MAX[fam])]
        out = []
        for n in sorted(self.nets_of(fam)):  # neighbouring networks become one interval: fewer pieces to compare
            lo, hi = int(n.network_address), int(n.broadcast_address)
            if out and lo == out[-1][1] + 1:
                out[-1] = (out[-1][0], hi)
            else:
                out.append((lo, hi))
        return out


@dataclass(frozen=True)
class PortMatch:
    ranges: Optional[tuple[PortRange, ...]]  # None = any TCP/UDP port (or any ICMP type)
    label: str
    universe: tuple[int, int] = (0, PORT_MAX)  # TCP/UDP: 0 included, `port any` has no dport match so it matches port 0 too; (0, 255) for ICMP types

    @property
    def is_any(self) -> bool:
        return self.ranges is None

    def contains(self, port: int) -> bool:
        return self.is_any or any(r.lo <= port <= r.hi for r in self.ranges)

    def intervals(self) -> list[tuple[int, int]]:
        if self.is_any:
            return [self.universe]
        return [(r.lo, r.hi) for r in self.ranges]


@dataclass(frozen=True)
class Limit:
    """What an allow rule still lets through. Above it, the rule drops instead of accepting."""
    count: int
    per: Optional[str] = None   # "second", "minute", "hour", "day"; None: connections open at the same time
    burst: int = 5              # rates only: how many may come at once before the rate counts
    each_source: bool = False   # count every source address on its own

    def __str__(self):
        return (f"{self.count}/{self.per}" + (f" burst {self.burst}" if self.burst != 5 else "") if self.per
                else str(self.count)) + (" each" if self.each_source else "")


@dataclass(frozen=True)
class When:
    windows: tuple[tuple[int, int], ...]  # minutes of the week in UTC, both ends included, sorted
    label: str

    def contains(self, minute) -> bool:
        if minute is None:
            return self.windows == ((0, WEEK - 1),)
        return any(lo <= minute <= hi for lo, hi in self.windows)


@dataclass(frozen=True)
class IRRule:
    rule_id: str
    action: str
    proto: str  # a name from PROTOCOLS, or ALL (dport holds ICMP types for "icmp")
    src: AddrMatch
    dst: AddrMatch
    dport: PortMatch
    loc: Loc
    index: int  # 0-based position; evaluation is first-match in this order
    expires: Optional[datetime.date] = None
    families: tuple[int, ...] = (4,)  # IP versions this rule can match
    log: bool = False  # nft `log` statement on this rule (no effect on the decision)
    iif: Optional[tuple[str, ...]] = None  # zones: interfaces the traffic may arrive on (None: any)
    oif: Optional[tuple[str, ...]] = None  # zones: interfaces it may leave by (None: any)
    reject: bool = False  # deny, and tell the sender (action is "deny")
    when: Optional[When] = None
    limits: tuple[Limit, ...] = ()

    @property
    def verb(self) -> str:
        return "reject" if self.reject else self.action

    @property
    def protos(self) -> tuple[str, ...]:
        return tuple(PROTOCOLS) if self.proto == ALL else (self.proto,)

    @property
    def options(self) -> str:
        """Everything that does not change who the rule is about, as text."""
        return ", ".join([*(f"limit {x}" if x.per else f"connections {x}" for x in self.limits),
                          *([f"during {self.when.label}"] if self.when else [])])


@dataclass(frozen=True)
class IRNat:
    """One NAT rule for one IP version (a rule written for both becomes two, with the same ID).

    masquerade: src [iif], oif. snat: src [iif], oif -> to. dnat: proto, pub, pub_ports [iif] -> to [to_port].
    netmap becomes a dnat (arriving) and a snat (leaving) whose pub and to are networks. redirect becomes a dnat that
    keeps the address: pub and to are the same, or None for "any address of this machine".
    """
    nat_id: str
    kind: str                 # "masquerade" | "snat" | "dnat"
    loc: Loc
    fam: int = 4
    src: Optional[AddrMatch] = None
    oif: Optional[tuple[str, ...]] = None
    oif_label: Optional[str] = None   # as written: a zone or an interface
    proto: Optional[str] = None
    pub: Optional[object] = None      # ipaddress address
    pub_ports: Optional[PortMatch] = None
    iif: Optional[tuple[str, ...]] = None
    iif_label: Optional[str] = None
    to: Optional[object] = None       # ipaddress address
    to_port: Optional[int] = None     # None: every port keeps its number
    word: Optional[str] = None        # "netmap" | "redirect" when the policy says that
    servers: tuple = ()               # dnat to several addresses that take turns; `to` is the first

    @property
    def name(self) -> str:
        return self.word or self.kind

    @property
    def is_map(self) -> bool:
        return self.word == "netmap"

    def pub_range(self) -> tuple[int, int]:
        """dnat: the destination addresses it takes."""
        return (0, FAMILY_MAX[self.fam]) if self.pub is None else _span(self.pub)

    def translated(self, addr, turn: int = 0):
        """The address that replaces `addr`; None when it is the address of the interface (masquerade)."""
        if self.is_map:
            here = self.pub if self.kind == "dnat" else next(n for n in self.src.nets_of(self.fam))
            return self.to.network_address + (int(addr) - int(here.network_address))
        if self.servers:
            return self.servers[turn % len(self.servers)]
        return addr if self.to is None and self.kind == "dnat" else self.to

    def __str__(self):
        def ap(a, p):
            return (f"[{a}]" if self.fam == 6 else str(a)) + (f":{p}" if p is not None else "")
        if self.is_map:
            return f"from {self.src.label} out {self.oif_label or self.iif_label} to {self.pub or self.to}"
        if self.word == "redirect":
            ports = ",".join(str(r) for r in self.pub_ports.ranges)
            return (f"{self.proto} {'self:' + ports if self.pub is None else ap(self.pub, ports)}"
                    f"{' in ' + self.iif_label if self.iif else ''} -> port {self.to_port}")
        if self.kind == "dnat":
            ports = ",".join(str(r) for r in self.pub_ports.ranges)
            return (f"{self.proto} {ap(self.pub, ports)}{' in ' + self.iif_label if self.iif else ''}"
                    f" -> {', '.join(ap(x, self.to_port) for x in self.servers or (self.to,))}")
        return f"from {self.src.label} out {self.oif_label}" + (f" to {self.to}" if self.kind == "snat" else "")


def _span(x) -> tuple[int, int]:
    """First and last address of an address or a network, as numbers."""
    return (int(x.network_address), int(x.broadcast_address)) if hasattr(x, "network_address") else (int(x), int(x))


OTHER_IF = "(other)"  # any interface the policy does not name


class Interfaces:
    """The interfaces one or more policies name, as numbers, so that "where it arrives" and "where it leaves"
    are two more dimensions of the exact analysis. 0 is every interface that no policy names."""

    def __init__(self, *policies):
        self.zones: dict[str, tuple[str, ...]] = {}
        for p in reversed(policies):  # the last policy's zone names win in descriptions
            for name, ifs in p.zones:
                self.zones.setdefault(name, ifs)
        names = [i for ifs in self.zones.values() for i in ifs]  # a zone's interfaces stay next to each other
        for p in policies:
            for x in (*p.rules, *p.nat):
                names += [*(x.iif or ()), *(x.oif or ())]
        self.names = tuple(dict.fromkeys(names))
        self._number = {n: i for i, n in enumerate(self.names, 1)}
        self.all = (0, len(self.names))
        self.week = (0, WEEK - 1)
        self.utc_offset = policies[-1].utc_offset if policies else 0

    def intervals(self, ifs) -> list[tuple[int, int]]:
        if ifs is None:
            return [self.all]
        out = []
        for k in sorted(self._number.get(i, 0) for i in ifs):
            if out and k <= out[-1][1] + 1:
                out[-1] = (out[-1][0], k)
            else:
                out.append((k, k))
        return out

    def example(self, iv) -> Optional[str]:
        return None if tuple(iv) == self.all else OTHER_IF if iv[0] == 0 else self.names[iv[0] - 1]

    def label(self, iv) -> Optional[str]:
        """Zone names where a whole zone is meant, interface names otherwise; None for "any interface"."""
        if tuple(iv) == self.all:
            return None
        left = [self.names[k - 1] for k in range(max(iv[0], 1), iv[1] + 1)]
        out = []
        for z, ifs in self.zones.items():
            if ifs and set(ifs) <= set(left):
                out.append(z)
                left = [i for i in left if i not in ifs]
        return ", ".join(out + left + (["outside every zone"] if iv[0] == 0 else []))

    def times(self, when: Optional[When]) -> list[tuple[int, int]]:
        return [self.week] if when is None else list(when.windows)

    def time_label(self, iv) -> Optional[str]:
        """A time interval in the policy's own time zone; None for "any time"."""
        if tuple(iv) == self.week:
            return None
        return f"{clock_text(iv[0] + self.utc_offset)} to {clock_text(iv[1] + 1 + self.utc_offset)}"

    def resolve(self, text: str) -> str:
        """What a person typed (a zone, an interface of the policy, or `other`) as one interface."""
        if text in self.zones:
            return self.zones[text][0]
        if text in self.names:
            return text
        if text in ("other", OTHER_IF):
            return OTHER_IF
        raise ValueError(f"'{text}' is not a zone or interface of this policy; use one of: "
                         + ", ".join([*self.zones, *self.names, "other"]))


@dataclass(frozen=True)
class IRPolicy:
    name: str
    source_file: str
    source_sha256: str
    direction: str  # "forward" (traffic routed through the host) or "input" (traffic to the host itself)
    default_action: str
    stateful: bool
    rules: tuple[IRRule, ...]
    expired: tuple[IRRule, ...] = ()   # past their `expires` date: reported, NOT emitted or evaluated
    as_of: Optional[datetime.date] = None  # the date expiry was evaluated against
    families: tuple[int, ...] = (4,)  # `family ipv4` (default) or `family dual`
    log_default: bool = False  # log packets that reach the default action
    log_group: Optional[int] = None  # nflog group for log statements (None: kernel log)
    nat: tuple = ()  # IRNat rules, in policy order
    zones: tuple = ()  # (zone name, interfaces) in policy order
    nets: tuple = ()  # (network name, its networks) in policy order
    utc_offset: int = 0  # minutes; `timezone`
    antispoof: bool = False
    clamp_mss: bool = False
    log_limit: Optional[int] = None  # at most this many log lines a second
    expects: tuple = ()  # IRRule: sentences that must hold for the rules above; proved, never in a ruleset
    maybe: tuple = ()  # (how many rules stand above it, IRRule): what an import could not say exactly; never in a ruleset

    @cached_property
    def interfaces(self) -> Interfaces:
        return Interfaces(self)

    @property
    def uses_interfaces(self) -> bool:
        """Does any rule look at where traffic arrives or leaves?"""
        return any(r.iif or r.oif for r in self.rules)

    @property
    def uses_time(self) -> bool:
        return any(r.when for r in self.rules)
