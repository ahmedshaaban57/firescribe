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
PROTOCOLS = {"tcp": 6, "udp": 17, "icmp": 1}  # supported L4 protocols and their IANA numbers
# ICMP: one policy keyword for ICMP (IPv4) and ICMPv6 (IPv6). Types are stored as their ICMPv4
# numbers (family-neutral in the IR) and translated per family when generating rules.
ICMP_TYPES = {"echo-reply": 0, "destination-unreachable": 3, "echo-request": 8,
              "time-exceeded": 11, "parameter-problem": 12}
ICMP_TYPE_NAME = {v: k for k, v in ICMP_TYPES.items()}
ICMP6_NUMBER = {0: 129, 3: 1, 8: 128, 11: 3, 12: 4}  # ICMPv4 number -> ICMPv6 number, same nft name
# value range of the 4th match dimension: TCP/UDP destination port, ICMP type
UNIVERSE_OF = {"tcp": (0, 65535), "udp": (0, 65535), "icmp": (0, 255)}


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
        return [(int(n.network_address), int(n.broadcast_address)) for n in self.nets_of(fam)]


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
class IRRule:
    rule_id: str
    action: str
    proto: str  # "tcp", "udp" or "icmp" (dport then holds ICMP types)
    src: AddrMatch
    dst: AddrMatch
    dport: PortMatch
    loc: Loc
    index: int  # 0-based position; evaluation is first-match in this order
    expires: Optional[datetime.date] = None
    families: tuple[int, ...] = (4,)  # IP versions this rule can match
    log: bool = False  # nft `log` statement on this rule (no effect on the decision)


@dataclass(frozen=True)
class IRNat:
    """One NAT rule (IPv4). masquerade: src/oif. dnat: proto, pub:pub_port [iif] -> to:to_port."""
    nat_id: str
    kind: str                 # "masquerade" | "dnat"
    loc: Loc
    src: Optional[AddrMatch] = None
    oif: Optional[str] = None
    proto: Optional[str] = None
    pub: Optional[object] = None      # ipaddress.IPv4Address
    pub_port: Optional[int] = None
    iif: Optional[str] = None
    to: Optional[object] = None       # ipaddress.IPv4Address
    to_port: Optional[int] = None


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
