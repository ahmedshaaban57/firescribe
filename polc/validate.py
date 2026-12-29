"""Semantic validation and lowering from AST to IR.

Every check reports a located, actionable diagnostic. Lowering continues after
errors so the user sees all problems in one run, but the IR is only returned
when there are no errors.
"""
from __future__ import annotations

import datetime
import difflib
import hashlib
import ipaddress
import re
from typing import Optional

from .diagnostics import DiagnosticSink, Loc
from .ir import (ALL, ALLOW, DAY, DAYS, DENY, FAMILIES, FAMILY_MAX, ICMP_TYPES, PORT_MAX, PORT_MIN, PORT_PROTOCOLS, PORTLESS, PROTOCOLS,
                 UNIVERSE_OF, WEEK, AddrMatch, IRNat, IRPolicy, IRRule, Limit, PortMatch, PortRange, When)
from .parser import UNSUPPORTED_PROTOCOLS, PolicyAst, Ref

NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
RATE_RE = re.compile(r"^(\d{1,6})/(second|minute|hour|day)$")
TIMEZONE_RE = re.compile(r"^utc(?:([+-])(\d{1,2})(?::(\d{2}))?)?$", re.I)
PLACE_RE = re.compile(r"^[A-Za-z_]+(?:/[A-Za-z0-9_+-]+){1,2}$")   # the names of the IANA time zone list
HOURS_RE = re.compile(r"^(\d{2}):(\d{2})-(\d{2}):(\d{2})$")
RULE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,31}$")
PORT_RE = re.compile(r"^(\d+)(?:-(\d+))?$")
IFNAME_RE = re.compile(r"^[A-Za-z0-9_.@:+-]{1,15}$")  # Linux IFNAMSIZ 16 incl. NUL; no quotes or spaces
RESERVED = {"any", "self", "not", "tcp", "udp", "icmp", "from", "to", "port", "type", "rule", "net", "allow", "deny", "in"}
ZONE_RESERVED = {"other", "out"}
DIRECTIONS = ("forward", "input", "output")
MAYBE = {"maybe-allow": ALLOW, "maybe-deny": DENY}  # an imported rule that nobody has decided yet: see polc/vendors
OTHER_HOOKS = {"prerouting", "postrouting", "ingress", "egress"}

from .services import SERVICES as WELL_KNOWN, definition as _service_definition  # noqa: E402


def _suggest(word: str, choices) -> Optional[str]:
    m = difflib.get_close_matches(word, sorted(choices), n=1, cutoff=0.6)
    return m[0] if m else None


EXPIRY_NOTICE_DAYS = 14  # same horizon Capirca/Aerleon use for "expires soon"


class _Lowerer:
    def __init__(self, ast: PolicyAst, sink: DiagnosticSink, today: datetime.date):
        self.ast, self.sink, self.today = ast, sink, today
        self.expired: list[IRRule] = []
        self.maybe: list[tuple[int, IRRule]] = []
        self.families: tuple[int, ...] = (4,)
        self.nets: dict[str, tuple] = {}   # name -> (AddrMatch nets tuple, Loc)
        self.ports: dict[str, tuple] = {}  # name -> (tuple[PortRange], Loc)
        self.zones: dict[str, tuple] = {}  # name -> (tuple of interface names, Loc)
        self.times: dict[str, tuple] = {}  # name -> (windows in minutes of the week, UTC, Loc)
        self.utc_offset = 0
        self.used: set[str] = set()
        self.broken: set[str] = set()  # defined, but with invalid values (already reported)

    # ---- literals -------------------------------------------------------
    def addr_items(self, ref: Ref, name_ok: bool = True) -> Optional[list]:
        """One item of an address list as networks: a literal, a range, a name defined above, or a file."""
        t = ref.text
        if t.startswith("file:"):
            return self.addr_file(ref)
        if name_ok and NAME_RE.match(t) and ":" not in t:
            if t in self.nets:
                self.used.add(t)
                return list(self.nets[t][0])
            if t not in self.broken:
                self.undefined(ref, "net", {k: v for k, v in self.nets.items()}, above=True)
            return None
        if "-" in t and "/" not in t:
            lo, _, hi = t.partition("-")
            try:
                a, b = ipaddress.ip_address(lo), ipaddress.ip_address(hi)
                if a.version != b.version or a > b:
                    raise ValueError("the first address must come before the last, and both must be the same IP version")
            except ValueError as e:
                self.sink.error("E005", f"'{t}' is not a valid address range ({e})", ref.loc,
                                help="write FIRST-LAST, e.g. 10.0.0.20-10.0.0.40")
                return None
            if a.version not in self.families:
                return self.addr_literal(Ref(lo, ref.loc)) and None
            return list(ipaddress.summarize_address_range(a, b))
        n = self.addr_literal(ref)
        return None if n is None else [n]

    def addr_file(self, ref: Ref) -> Optional[list]:
        """`file:blocked.txt`: one address, network or range per line; `#` starts a comment."""
        from .parser import _no_folder
        name = ref.text[len("file:"):]
        text = self.files.read(name, ref.loc, self.sink) if self.files else _no_folder(Ref(name, ref.loc), self.sink)
        if text is None:
            return None
        self.sink.sources.setdefault(name, text)
        out, ok = [], True
        for i, line in enumerate(text.splitlines(), 1):
            for m in re.finditer(r"[^\s,]+", line.split("#", 1)[0]):
                got = self.addr_items(Ref(m.group(), Loc(name, i, m.start() + 1, len(m.group()))), name_ok=False)
                ok &= got is not None
                out += got or []
        if ok and not out:
            self.sink.error("E021", f"'{name}' has no addresses", ref.loc,
                            help="an empty list would silently change what the rule means; add an address or remove the rule")
            return None
        return out if ok else None

    def port_items(self, ref: Ref) -> Optional[list]:
        if NAME_RE.match(ref.text):
            if ref.text in self.ports:
                self.used.add(ref.text)
                return list(self.ports[ref.text][0])
            if ref.text not in self.broken:
                self.undefined(ref, "port", self.ports, above=True)
            return None
        pr = self.port_literal(ref)
        return None if pr is None else [pr]

    def time_windows(self, d) -> Optional[tuple]:
        """`mon-fri 08:00-18:00, sat 10:00-14:00` as minutes of the week in UTC."""
        if self.ast.timezone is None:
            self.sink.error("E022", f"time '{d.name}' needs a time zone", d.name_loc,
                            help="add e.g. `timezone utc+2` above it: Linux compares these hours in UTC, so polc must know "
                                 "how far your clock is from it")
            return None
        mins, ok = set(), True
        for days, hours in zip(d.values[::2], d.values[1::2]):
            picked = self.days(days)
            m = HOURS_RE.match(hours.text)
            h = [int(x) for x in m.groups()] if m else None
            a, b = (h[0] * 60 + h[1], h[2] * 60 + h[3]) if h else (0, 0)
            if not h or h[1] > 59 or h[3] > 59 or a >= DAY or b > DAY or a == b:
                self.sink.error("E022", f"'{hours.text}' is not a time range", hours.loc,
                                help="write HH:MM-HH:MM, e.g. 08:00-18:00; 22:00-06:00 runs into the next morning, "
                                     "and 00:00-24:00 is the whole day")
                ok = False
            elif picked:
                for day in picked:
                    start = day * DAY + a
                    mins.update((m - self.utc_offset) % WEEK for m in range(start, start + (b - a if b > a else b - a + DAY)))
            ok &= picked is not None
        if not ok:
            return None
        out = []
        for m in sorted(mins):
            if out and m == out[-1][1] + 1:
                out[-1][1] = m
            else:
                out.append([m, m])
        return tuple(map(tuple, out))

    def days(self, ref: Ref) -> Optional[list]:
        t = ref.text.lower()
        if t == "daily":
            return list(range(7))
        lo, _, hi = t.partition("-")
        if lo not in DAYS or (hi or lo) not in DAYS:
            self.sink.error("E022", f"'{ref.text}' is not a day", ref.loc,
                            help="write daily, one day (mon tue wed thu fri sat sun), or a range such as sun-thu")
            return None
        a, b = DAYS.index(lo), DAYS.index(hi or lo)
        return [(a + i) % 7 for i in range((b - a) % 7 + 1)]

    def addr_literal(self, ref: Ref):
        t = ref.text
        v6 = ":" in t
        if v6 and 6 not in self.families:
            self.sink.error(
                "E008", f"IPv6 address '{t}' needs `family dual`", ref.loc,
                help="add `family dual` to compile IPv6 rules; with the default `family ipv4`, "
                     "IPv6 traffic gets the default action",
            )
            return None
        cls, full = (ipaddress.IPv6Network, 128) if v6 else (ipaddress.IPv4Network, 32)
        try:
            return cls(t, strict=True)
        except ValueError as e:
            if "host bits set" in str(e):
                fixed = cls(t, strict=False)
                host = t.split("/")[0]
                self.sink.error(
                    "E006", f"'{t}' has host bits set", ref.loc,
                    help=f"use the network address '{fixed}', or '{host}/{full}' for a single host",
                )
            else:
                kind = "IPv6" if v6 else "IPv4"
                example = "2001:db8::/32 or 2001:db8::10" if v6 else "a.b.c.d or a.b.c.d/len with 0 <= len <= 32 and no leading zeros"
                self.sink.error(
                    "E005", f"'{t}' is not a valid {kind} address or CIDR ({e})", ref.loc,
                    help=f"write {example}",
                )
            return None

    def port_literal(self, ref: Ref) -> Optional[PortRange]:
        m = PORT_RE.match(ref.text)
        if not m:
            self.sink.error("E007", f"'{ref.text}' is not a TCP port or range", ref.loc,
                            help="write N or LO-HI, e.g. 443 or 8443-8444")
            return None
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) else lo
        bad = [p for p in (lo, hi) if not PORT_MIN <= p <= PORT_MAX]
        if bad:
            self.sink.error("E007", f"port {bad[0]} is out of range", ref.loc,
                            help=f"TCP ports are {PORT_MIN}-{PORT_MAX}")
            return None
        if lo > hi:
            self.sink.error("E007", f"port range '{ref.text}' is reversed", ref.loc,
                            help=f"did you mean '{hi}-{lo}'?")
            return None
        return PortRange(lo, hi)

    # ---- definitions ----------------------------------------------------
    def definitions(self):
        seen: dict[str, Loc] = {}
        for d in self.ast.definitions:
            if not self.check_name(d.name, d.name_loc, d.kind):
                self.broken.add(d.name)
                continue
            if d.name in seen:
                self.sink.error("E003", f"'{d.name}' is defined more than once", d.name_loc,
                                notes=[(seen[d.name], "first defined here")],
                                help="net, port, zone and time names share one namespace; rename one of them")
                continue
            seen[d.name] = d.name_loc
            if d.kind == "zone":
                ifs = [self.zone_member(v) for v in d.values]
                if None not in ifs:
                    self.zones[d.name] = (tuple(dict.fromkeys(ifs)), d.name_loc)
                else:
                    self.broken.add(d.name)
            elif d.kind == "net":
                nets = [self.addr_items(v) for v in d.values]
                if None not in nets:
                    self.nets[d.name] = (_collapse([n for ns in nets for n in ns]), d.name_loc)
                else:
                    self.broken.add(d.name)
            elif d.kind == "time":
                windows = self.time_windows(d)
                if windows:
                    self.times[d.name] = (windows, d.name_loc)
                else:
                    self.broken.add(d.name)
            else:
                rs = [self.port_items(v) for v in d.values]
                if None not in rs:
                    self.ports[d.name] = (_merge_ports([p for ps in rs for p in ps]), d.name_loc)
                else:
                    self.broken.add(d.name)

    def zone_member(self, r: Ref) -> Optional[str]:
        name = self.ifname(r, "E019")
        for z, (ifs, loc) in self.zones.items():
            if name in ifs:
                self.sink.error("E019", f"interface '{name}' is already in zone '{z}'", r.loc, notes=[(loc, "defined here")],
                                help="traffic arrives through one interface, so an interface belongs to one zone")
                return None
        return name

    def check_name(self, name: str, loc: Loc, what: str) -> bool:
        if name in RESERVED or (what == "zone" and name in ZONE_RESERVED) or not NAME_RE.match(name):
            self.sink.error(
                "E011", f"invalid {what} name '{name}'", loc,
                help="names are lowercase letters, digits and '_', start with a letter, "
                     "and are not keywords (any, tcp, from, to, port, ...)",
            )
            return False
        return True

    # ---- rule references -----------------------------------------------
    def side_match(self, refs: list[Ref], in_refs: list[Ref], side: str, but: Optional[Ref] = None):
        """One side of a rule: (addresses, interfaces). `lan` alone is `any in lan`. `but` is the word `not`."""
        zoned = [r for r in refs if r.text in self.zones]
        if but is not None:
            odd = next((r for r in refs if r.text in ("any", "self") or r.text in self.zones), None)
            if odd is not None:
                self.sink.error("E023", f"`not {odd.text}` is not possible", but.loc,
                                help="`not` works with addresses and network names; for zones, name the zones you do mean")
                return None, None
            m, ifs = self.side_match(refs, in_refs, side)
            if m is None:
                return None, None
            return AddrMatch(_all_but(m.nets), "not " + m.label, m.nets), ifs
        if not zoned and not in_refs:
            return self.addr_match(refs, side), None
        first = (in_refs or zoned)[0]
        here = {"input": "destination", "output": "source"}.get(self.ast.direction.value if self.ast.direction else "")
        if side == here:
            self.sink.error("E018", f"a zone cannot be a {side} in `direction {self.ast.direction.value}`", first.loc,
                            help=f"the {side} is this machine: write `{'to' if side == 'destination' else 'from'} self`")
            return None, None
        if zoned and in_refs:
            self.sink.error("E019", f"'{zoned[0].text}' is a zone, so it cannot be inside another zone", zoned[0].loc,
                            help=f"write a network name before `in`, or just `{zoned[0].text}`")
            return None, None
        if zoned and len(zoned) != len(refs):
            other = next(r for r in refs if r.text not in self.zones)
            self.sink.error("E019", f"'{zoned[0].text}' is a zone and '{other.text}' is not; one list cannot mix them",
                            other.loc, help=f"for addresses that must also arrive or leave through that zone, write "
                                            f"`{other.text} in {zoned[0].text}`; otherwise use two rules")
            return None, None
        ifs = self.zone_list(in_refs or zoned)
        m = self.addr_match(refs, side) if in_refs else AddrMatch(None, "any")
        if ifs is None or m is None:
            return None, None
        names = ", ".join(r.text for r in in_refs or zoned)
        return AddrMatch(m.nets, f"{m.label} in {names}" if in_refs else names), ifs

    def zone_list(self, refs: list[Ref]) -> Optional[tuple]:
        out, ok = [], True
        for r in refs:
            if r.text in self.zones:
                self.used.add(r.text)
                out += self.zones[r.text][0]
            else:
                ok = False
                if r.text not in self.broken:
                    self.undefined(r, "zone", self.zones)
        return tuple(dict.fromkeys(out)) if ok else None

    def addr_match(self, refs: list[Ref], side: str) -> Optional[AddrMatch]:
        if any(r.text == "any" for r in refs):
            if len(refs) > 1:
                self.sink.error("E001", f"'any' cannot be combined with other {side} items",
                                refs[0].loc, help=f"use just `{'from' if side == 'source' else 'to'} any`")
                return None
            return AddrMatch(None, "any")
        if any(r.text == "self" for r in refs):
            return self.this_machine(refs, side)
        nets, ok = [], True
        for r in refs:
            if r.text[0].isdigit() or ":" in r.text:
                n = self.addr_items(r)
                ok &= n is not None
                nets += n or []
            elif r.text in self.nets:
                self.used.add(r.text)
                nets.extend(self.nets[r.text][0])
            elif r.text in self.ports:
                self.sink.error("E004", f"'{r.text}' is a port, not a network", r.loc,
                                notes=[(self.ports[r.text][1], "defined here")],
                                help=f"use a `net` name as the {side}")
                ok = False
            elif r.text in self.broken:
                ok = False  # its definition already reported an error
            else:
                self.undefined(r, "net", {**self.nets, **self.zones})
                ok = False
        if not ok:
            return None
        label = ", ".join(r.text for r in refs)
        return AddrMatch(_collapse(nets), label)

    def this_machine(self, refs: list[Ref], side: str) -> Optional[AddrMatch]:
        """`to self` (direction input) or `from self` (direction output): every address of this machine, so no
        address match is needed."""
        me = next(r for r in refs if r.text == "self")
        direction = self.ast.direction.value if self.ast.direction else None
        if direction not in ("input", "output"):
            self.sink.error("E018", "'self' needs `direction input`" + (" or `direction output`" if side == "source" else ""), me.loc,
                            help="a `direction forward` policy filters traffic between other machines; write a "
                                 "separate policy with `direction input` to protect this machine, or `direction output` "
                                 "for what it sends")
        elif side != {"input": "destination", "output": "source"}[direction]:
            self.sink.error("E018", f"'self' can only be a {'destination' if direction == 'input' else 'source'} here", me.loc,
                            help=f"write `{'to' if direction == 'input' else 'from'} self`: in `direction {direction}`, "
                                 "self is the machine that runs the firewall")
        elif len(refs) > 1:
            self.sink.error("E001", f"'self' cannot be combined with other {side} items", refs[0].loc,
                            help="use just `to self`")
        else:
            return AddrMatch(None, "self")
        return None

    def icmp_match(self, refs: list[Ref]) -> Optional[PortMatch]:
        if any(r.text == "any" for r in refs):
            if len(refs) > 1:
                self.sink.error("E001", "'any' cannot be combined with other ICMP types", refs[0].loc,
                                help="use just `type any`")
                return None
            return PortMatch(None, "any", UNIVERSE_OF["icmp"])
        nums, ok = set(), True
        for r in refs:
            if r.text not in ICMP_TYPES:
                close = [n for n in ICMP_TYPES if n.startswith(r.text.split("-")[0])]
                self.sink.error("E015", f"unknown ICMP type '{r.text}'", r.loc,
                                help=(f"did you mean '{close[0]}'? " if close else "")
                                + "supported: " + ", ".join(ICMP_TYPES) + ", any")
                ok = False
            else:
                nums.add(ICMP_TYPES[r.text])
        if not ok:
            return None
        return PortMatch(tuple(PortRange(n, n) for n in sorted(nums)), ", ".join(r.text for r in refs),
                         UNIVERSE_OF["icmp"])

    def port_match(self, refs: list[Ref]) -> Optional[PortMatch]:
        if any(r.text == "any" for r in refs):
            if len(refs) > 1:
                self.sink.error("E001", "'any' cannot be combined with other ports", refs[0].loc,
                                help="use just `port any`")
                return None
            return PortMatch(None, "any")
        ranges, ok = [], True
        for r in refs:
            if r.text[0].isdigit():
                pr = self.port_literal(r)
                ok &= pr is not None
                if pr:
                    ranges.append(pr)
            elif r.text in self.ports:
                self.used.add(r.text)
                ranges.extend(self.ports[r.text][0])
            elif r.text in self.nets or r.text in self.zones:
                kind, where = ("network", self.nets) if r.text in self.nets else ("zone", self.zones)
                self.sink.error("E004", f"'{r.text}' is a {kind}, not a port", r.loc,
                                notes=[(where[r.text][1], "defined here")],
                                help="use a `port` name or a literal port after `port`")
                ok = False
            elif r.text in self.broken:
                ok = False
            else:
                self.undefined(r, "port", self.ports)
                ok = False
        if not ok:
            return None
        return PortMatch(_merge_ports(ranges), ", ".join(r.text for r in refs))

    def when(self, r: Optional[Ref]) -> Optional[When]:
        if r is None:
            return None
        if r.text not in self.times:
            if r.text not in self.broken:
                self.undefined(r, "time", self.times)
            return None
        self.used.add(r.text)
        return When(self.times[r.text][0], r.text)

    def rate(self, lim, r) -> Optional[Limit]:
        def bad(what, where, help):
            self.sink.error("E020", what, where.loc, help=help)
        if r.action.text != ALLOW:
            return bad(f"`{lim.kind}` needs an allow rule", lim.value,
                       "it says how much an allow rule still lets through; a deny rule lets nothing through")
        if self.ast.stateful is not None and self.ast.stateful.value == "no":
            return bad(f"`{lim.kind}` needs `stateful yes`", lim.value,
                       "without it every packet passes the rules, so packets would be counted instead of connections")
        if lim.kind == "connections":
            if not lim.value.text.isdigit() or not 1 <= int(lim.value.text) <= 65535:
                return bad(f"'{lim.value.text}' is not a number of connections", lim.value, "write e.g. `connections 20 each`")
            return Limit(int(lim.value.text), each_source=lim.each)
        m = RATE_RE.match(lim.value.text)
        if not m or int(m.group(1)) < 1:
            return bad(f"'{lim.value.text}' is not a rate", lim.value,
                       "write a number, a slash and second, minute, hour or day, e.g. `limit 10/minute`")
        burst = 5
        if lim.burst is not None:
            if not lim.burst.text.isdigit() or not 1 <= int(lim.burst.text) <= 65535:
                return bad(f"'{lim.burst.text}' is not a burst size", lim.burst, "write a number, e.g. `burst 20`")
            burst = int(lim.burst.text)
        return Limit(int(m.group(1)), m.group(2), burst, lim.each)

    def undefined(self, r: Ref, kind: str, table: dict, above: bool = False):
        s = _suggest(r.text, set(table) | self.broken)
        if s:
            help = f"did you mean '{s}'?"
        elif kind == "port" and r.text in WELL_KNOWN:
            help = f"define it first: `{_service_definition(r.text)}` (see `polc services`)"
        else:
            example = {"port": "port name = 443", "net": "net name = 10.0.0.0/24", "zone": "zone name = eth1",
                       "time": "time name = mon-fri 08:00-18:00"}[kind]
            help = f"define it with `{example.replace('name', r.text, 1)}` before use"
            if above and any(d.name == r.text for d in self.ast.definitions):
                help = f"move the line that defines '{r.text}' above this one"
        self.sink.error("E004", f"undefined {kind} '{r.text}'", r.loc, help=help)

    # ---- header ---------------------------------------------------------
    def header(self):
        a, s = self.ast, self.sink
        eof = Loc(a.file, 1, 1)
        name = None
        if a.name is None:
            s.error("E009", "missing `policy <name>`", eof, help="add e.g. `policy pos_payments` at the top")
        elif self.check_name(a.name.value, a.name.loc, "policy"):
            name = a.name.value

        direction = None
        if a.direction is None:
            s.error("E009", "missing `direction`", eof,
                    help="add `direction forward` (traffic routed through this machine) or `direction input` "
                         "(traffic to this machine itself); `direction output` is for what this machine sends")
        elif a.direction.value in DIRECTIONS:
            direction = a.direction.value
        elif a.direction.value in OTHER_HOOKS:
            s.error("E008", f"direction '{a.direction.value}' is not supported", a.direction.loc,
                    help="use `direction forward` (traffic routed through this machine, e.g. a store gateway) "
                         "or `direction input` (traffic to this machine itself)")
        else:
            s.error("E001", f"invalid direction '{a.direction.value}'", a.direction.loc,
                    help="use `direction forward`, `direction input` or `direction output`")

        default = None
        if a.default is None:
            s.error("E009", "missing `default` action", eof,
                    help="add `default deny` (recommended) or `default allow`; there is no implicit default")
        elif a.default.value in (ALLOW, DENY):
            default = a.default.value
        else:
            hint = {"accept": "allow", "drop": "deny", "reject": "deny"}.get(a.default.value)
            s.error("E001", f"invalid default action '{a.default.value}'", a.default.loc,
                    help=f"did you mean '{hint}'?" if hint else "use `allow` or `deny`")

        if a.family is not None:
            if a.family.value == "dual":
                self.families = (4, 6)
            elif a.family.value != "ipv4":
                s.error("E001", f"invalid family '{a.family.value}'", a.family.loc,
                        help="use `family ipv4` (default) or `family dual` (IPv4 + IPv6)")

        stateful = True
        if a.stateful is None:
            s.note("N202", "`stateful` not set; defaulting to `stateful yes` "
                           "(return traffic of allowed connections is accepted)", eof)
        elif a.stateful.value in ("yes", "no"):
            stateful = a.stateful.value == "yes"
        else:
            s.error("E001", f"invalid stateful value '{a.stateful.value}'", a.stateful.loc,
                    help="use `stateful yes` or `stateful no`")
        self.flags = {}
        for k in ("antispoof", "clamp_mss"):
            v = getattr(a, k)
            self.flags[k] = v is not None and v.value == "yes"
            if v is not None and v.value not in ("yes", "no"):
                s.error("E001", f"invalid {k} value '{v.value}'", v.loc, help=f"use `{k} yes` or `{k} no`")
        for k, only in (("antispoof", ("forward", "input")), ("clamp_mss", ("forward",))):
            if self.flags[k] and direction not in (None, *only):
                s.error("E018", f"`{k}` does nothing in `direction {direction}`", getattr(a, k).loc,
                        help="it is for traffic that " + ("arrives at this machine" if k == "antispoof" else "passes through this machine"))
        if a.timezone is not None:
            m = TIMEZONE_RE.match(a.timezone.value)
            if not m and PLACE_RE.match(a.timezone.value):
                self.place_clock(a.timezone)
            off = (int(m[2] or 0) * 60 + int(m[3] or 0)) * (-1 if m[1] == "-" else 1) if m else 9999
            if not m and PLACE_RE.match(a.timezone.value):
                pass
            elif abs(off) > 14 * 60:
                s.error("E022", f"'{a.timezone.value}' is not a time zone polc knows", a.timezone.loc,
                        help="write a place, e.g. `timezone Africa/Cairo`, or how far your clock is from UTC, e.g. `timezone utc+2` or "
                             "`timezone utc-3:30`")
            else:
                self.utc_offset = off
        self.log_limit = None
        if a.log_limit is not None:
            if a.log_limit.value.isdigit() and 1 <= int(a.log_limit.value) <= 10000:
                self.log_limit = int(a.log_limit.value)
            else:
                s.error("E001", f"invalid log_limit '{a.log_limit.value}'", a.log_limit.loc,
                        help="write how many log lines a second are allowed, 1 to 10000")
        self.log_default = False
        if a.log_default is not None:
            if a.log_default.value in ("yes", "no"):
                self.log_default = a.log_default.value == "yes"
            else:
                s.error("E001", f"invalid log_default value '{a.log_default.value}'", a.log_default.loc,
                        help="use `log_default yes` or `log_default no`")
        self.log_group = None
        if a.log_group is not None:
            v = a.log_group.value
            if v.isdigit() and 0 <= int(v) <= 65535:
                self.log_group = int(v)
            else:
                s.error("E001", f"invalid log_group '{v}'", a.log_group.loc,
                        help="use a number from 0 to 65535 (the nflog group ulogd2 or `tcpdump -i nflog:N` reads)")
        return name, direction, default, stateful

    def place_clock(self, r):
        """`timezone Africa/Cairo`: the clock of that place on the day of compiling, and when it will be changed."""
        import zoneinfo
        try:
            zone = zoneinfo.ZoneInfo(r.value)
        except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
            known = zoneinfo.available_timezones()
            close = _suggest(r.value, known)
            self.sink.error("E022", f"'{r.value}' is not a time zone this computer knows", r.loc,
                            help=f"did you mean '{close}'?" if close else "write e.g. `timezone Africa/Cairo`" if known else
                            "this computer has no list of time zones (normal on Windows); write how far your clock is from UTC, "
                            "e.g. `timezone utc+2`, or run `pip install tzdata`")
            return

        def offset(day):
            return int(datetime.datetime.combine(day, datetime.time(12), zone).utcoffset().total_seconds() // 60)
        self.utc_offset = offset(self.today)
        if not any(d.kind == "time" for d in self.ast.definitions):
            return
        change = next((d for i in range(1, 367) for d in [self.today + datetime.timedelta(i)] if offset(d) != self.utc_offset), None)
        if change:
            self.sink.note("N503", f"clocks in {r.value} change on {change}: compile and load this policy again that day", r.loc,
                           help=f"Linux compares the hours in UTC. Until then the clock is UTC{self.utc_offset / 60:+g}, and from "
                                f"{change} it is UTC{offset(change) / 60:+g}; the old file would open and close at the wrong hour")

    # ---- rules ----------------------------------------------------------
    def rules(self) -> list[IRRule]:
        out, ids = [], {}
        for r in self.ast.rules:
            ok = True
            if not RULE_ID_RE.match(r.rule_id):
                self.sink.error("E011", f"invalid rule ID '{r.rule_id}'", r.id_loc,
                                help="rule IDs start with a letter and use letters, digits, '_', '.', '-' "
                                     "(max 32 chars), e.g. R100 or pos-pay-1")
                ok = False
            elif r.rule_id in ids:
                self.sink.error("E010", f"duplicate rule ID '{r.rule_id}'", r.id_loc,
                                notes=[(ids[r.rule_id], "first used here")],
                                help="rule IDs must be unique and stable; give this rule a new ID "
                                     "instead of renumbering existing ones")
                ok = False
            else:
                ids[r.rule_id] = r.id_loc

            act = r.action.text
            if act not in (ALLOW, DENY, "reject", *MAYBE):
                hint = {"accept": "allow", "permit": "allow", "drop": "deny", "block": "deny"}.get(act)
                self.sink.error("E001", f"invalid action '{act}'", r.action.loc,
                                help=f"did you mean '{hint}'?" if hint else "use `allow`, `deny` or `reject`")
                ok = False

            proto = r.proto.text
            fits, (src, iif), (dst, oif), dport, when = self.traffic(r)
            ok &= fits
            limits = tuple(self.rate(x, r) for x in r.limits)
            ok &= None not in limits and (r.during is None or when is not None)
            expires = None
            if r.expires is not None:
                try:
                    expires = datetime.date.fromisoformat(r.expires.text)
                    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", r.expires.text):
                        raise ValueError
                except ValueError:
                    self.sink.error("E012", f"invalid expiry date '{r.expires.text}'", r.expires.loc,
                                    help="write the last day the rule applies as YYYY-MM-DD, e.g. 2027-01-31")
                    ok = False
            fams = ()
            if src and dst:
                fams = tuple(f for f in self.families if f in src.families() and f in dst.families())
                if not fams:
                    self.sink.error(
                        "E013", f"rule {r.rule_id} can never match: its source is "
                                f"{'/'.join('IPv%d' % f for f in sorted(src.families()))} only and its destination is "
                                f"{'/'.join('IPv%d' % f for f in sorted(dst.families()))} only", r.id_loc,
                        help="a connection uses one IP version end to end; use addresses of the same family on both sides")
                    ok = False
            if fams and len(fams) < len(self.families):
                lost = [f for f in self.families if f not in fams]
                side = src if not all(f in src.families() for f in lost) else dst
                other = dst if side is src else src
                self.sink.note(
                    "N204", f"rule {r.rule_id} applies to {'/'.join('IPv%d' % f for f in fams)} only: "
                            f"{other.label} has {'/'.join('IPv%d' % f for f in lost)} addresses but "
                            f"{side.label} has none, so that part of {other.label} is not matched by this rule",
                    r.id_loc, rule_id=r.rule_id,
                    help=f"intended if {side.label} is single-stack; otherwise add its "
                         f"{'/'.join('IPv%d' % f for f in lost)} prefix")
            if ok and src and dst and dport:
                if not fams:
                    continue
                rule = IRRule(r.rule_id, DENY if act == "reject" else MAYBE.get(act, act), proto, src, dst, dport, r.id_loc, len(out),
                              expires, fams, r.log, iif, oif, act == "reject", when, limits)
                if act in MAYBE:
                    self.undecided(rule, r, len(out))
                    continue
                self.option_notes(rule, r)
                if expires is not None and expires < self.today:
                    self.expired.append(rule)
                    self.sink.warning(
                        "W105", f"rule {r.rule_id} expired on {expires}; it is left OUT of the generated "
                                f"ruleset (evaluated as of {self.today})", r.id_loc, rule_id=r.rule_id,
                        help="delete the rule, or extend its `expires` date if the exception is still needed")
                    continue
                if expires is not None and (expires - self.today).days <= EXPIRY_NOTICE_DAYS:
                    self.sink.note("N203", f"rule {r.rule_id} expires on {expires} "
                                           f"({(expires - self.today).days} day(s) left)", r.expires.loc,
                                   rule_id=r.rule_id, help="after that date, recompiling drops it")
                out.append(rule)
        return out

    def traffic(self, r) -> tuple:
        """The connections a rule or an expectation is about: (are the words all right, source, destination, ports, hours)."""
        ok = True
        proto = r.proto.text
        if proto not in PROTOCOLS and proto != ALL or proto == "other":
            if proto in UNSUPPORTED_PROTOCOLS:
                self.sink.error("E008", f"protocol '{proto}' is not supported", r.proto.loc,
                                help="use " + ", ".join((*PORT_PROTOCOLS, "icmp", *PORTLESS)) + ", or `all` for every "
                                     "protocol; `icmp` covers ICMPv6 too")
            else:
                self.sink.error("E001", f"expected protocol 'tcp', 'udp' or 'icmp', found '{proto}'", r.proto.loc,
                                help="rules read: rule <ID> <allow|deny> tcp|udp from <src> to <dst> port <ports>")
            ok = False
        elif proto in PORTLESS or proto == ALL:
            if r.ports:
                self.sink.error("E014", f"{'a rule for `all` protocols' if proto == ALL else proto} has no ports", r.ports[0].loc,
                                help="leave out `port`" + ("; to name ports, write one rule for tcp and one for udp"
                                                           if proto == ALL else ""))
                ok = False
        elif (proto == "icmp") != (r.ports_kw == "type"):
            if proto == "icmp":
                self.sink.error("E014", "ICMP has no ports; name ICMP types", r.ports[0].loc,
                                help="write `type echo-request` (or `type any`)")
            else:
                self.sink.error("E014", f"`type` is for ICMP rules; {proto} rules name ports", r.ports[0].loc,
                                help="write `port <ports>`")
            ok = False

        src, iif = self.side_match(r.src, r.src_in, "source", r.src_not)
        dst, oif = self.side_match(r.dst, r.dst_in, "destination", r.dst_not)
        dport = self.icmp_match(r.ports) if proto == "icmp" and r.ports_kw == "type" else \
            PortMatch(None, "any", UNIVERSE_OF.get(proto, (0, PORT_MAX))) if r.ports_kw == "none" else \
            (self.port_match(r.ports) if r.ports_kw == "port" else None)
        when = self.when(r.during)
        return ok, (src, iif), (dst, oif), dport, when

    def expects(self, taken: dict) -> list[IRRule]:
        """`expect` lines, as rules that are never emitted: query.analyze_expects() proves each of them."""
        out = []
        for r in self.ast.expects:
            ok = True
            if not RULE_ID_RE.match(r.rule_id):
                self.sink.error("E011", f"invalid name '{r.rule_id}' for an expectation", r.id_loc,
                                help="start with a letter and use letters, digits, '_', '.', '-' (max 32 chars), e.g. NO-GUESTS")
                ok = False
            elif r.rule_id in taken:
                self.sink.error("E010", f"duplicate ID '{r.rule_id}'", r.id_loc, notes=[(taken[r.rule_id], "first used here")],
                                help="rules, NAT rules and expectations share one ID namespace")
                ok = False
            else:
                taken[r.rule_id] = r.id_loc
            if r.action.text not in (ALLOW, DENY):
                self.sink.error("E001", f"an expectation says allow or deny, found '{r.action.text}'", r.action.loc,
                                help="`deny` also covers traffic that a `reject` rule refuses")
                ok = False
            fits, (src, iif), (dst, oif), dport, when = self.traffic(r)
            if not (ok and fits and src and dst and dport) or (r.during is not None and when is None):
                continue
            # "Nobody gets in" is about IPv6 too, also in a policy that has no IPv6 rules: its default action decides there.
            known = FAMILIES if r.action.text == DENY else self.families
            fams = tuple(f for f in known if f in src.families() and f in dst.families())
            if not fams:
                self.sink.error("E013", f"expectation {r.rule_id} is about no connection at all: its source and destination have no "
                                        "IP version in common", r.id_loc, help="use addresses of the same IP version on both sides")
                continue
            out.append(IRRule(r.rule_id, r.action.text, r.proto.text, src, dst, dport, r.id_loc, len(out), None, fams, iif=iif, oif=oif,
                              when=when))
        return out

    def undecided(self, rule: IRRule, r, above: int):
        self.maybe.append((above, rule))
        line = self.sink.sources[r.loc.file].splitlines()[r.loc.line - 1]
        why = line.partition("#")[2].partition("Not sure: ")[2].strip()
        self.sink.error("E024", f"rule {r.rule_id} is not decided" + (f": {why}" if why else ""), r.action.loc, rule_id=r.rule_id,
                        help=f"change `{r.action.text}` to `{rule.action}` and name exactly what it is about, or delete the line. "
                             "Until then no ruleset is made")

    def option_notes(self, rule: IRRule, r):
        if rule.when is not None and _day_unsure(rule.when, self.utc_offset):
            self.sink.note("N501", f"rule {rule.rule_id}: '{rule.when.label}' is on another day in UTC for part of the time",
                           r.during.loc, rule_id=rule.rule_id,
                           help="Linux compares the day in the kernel's own time zone, which is UTC on a normal server. If "
                                "`timedatectl` says \"RTC in local TZ: yes\", that part moves by a day")
        if len(rule.families) == 2 and any(x.per is None and not x.each_source for x in rule.limits) \
                and not (rule.src.is_any and rule.dst.is_any):
            self.sink.note("N502", f"rule {rule.rule_id}: IPv4 and IPv6 connections are counted separately", r.id_loc,
                           rule_id=rule.rule_id, help="each of the two may reach the number")

    # ---- NAT ------------------------------------------------------------
    def ifname(self, r: Ref, code: str = "E016") -> Optional[str]:
        if not IFNAME_RE.match(r.text):
            self.sink.error(code, f"invalid interface name '{r.text}'", r.loc,
                            help="1-15 characters: letters, digits and _ . @ : + - (e.g. eth0, wan, enp3s0)")
            return None
        return r.text

    def nat_interfaces(self, r: Ref) -> Optional[tuple]:
        """A zone, or an interface name. In a policy with zones the interface must be in one of them, so that a
        mistyped zone name is an error and not an interface that does not exist."""
        if r.text in self.zones:
            self.used.add(r.text)
            return self.zones[r.text][0]
        if r.text in self.broken:
            return None
        if self.zones and not any(r.text in ifs for ifs, _ in self.zones.values()):
            self.undefined(r, "zone", self.zones)
            return None
        name = self.ifname(r)
        return None if name is None else (name,)

    def hosts(self, r: Ref, what: str) -> Optional[dict]:
        """{IP version: address}: one address, or a net name with at most one address per IP version."""
        if r.text == "any" or r.text in self.zones:
            self.sink.error("E016", f"{what} cannot be '{r.text}'", r.loc, help="give one address")
            return None
        m = self.addr_match([r], what)
        if m is None:
            return None
        out = {n.version: n.network_address for n in m.nets if n.prefixlen == n.max_prefixlen}
        if len(out) != len(m.nets):
            self.sink.error("E016", f"{what} '{r.text}' must be one address", r.loc,
                            help="write one address, or a name that holds one IPv4 and/or one IPv6 address")
            return None
        return out

    def nat_families(self, n, a: dict, b_fams, a_what: str, b_what: str) -> tuple:
        """IP versions both sides have; N402 when one side has a version the other lacks."""
        both = tuple(f for f in self.families if f in a and f in b_fams)
        if not both:
            self.sink.error("E016", f"{n.kind} {n.nat_id}: {a_what} and {b_what} have no IP version in common", n.id_loc,
                            help="NAT never turns IPv4 into IPv6; use addresses of the same version")
        elif set(a) ^ set(b_fams):
            self.sink.note("N402", f"{n.kind} {n.nat_id} translates {'/'.join('IPv%d' % f for f in both)} only: "
                                   f"{a_what} and {b_what} do not both have the other version", n.id_loc)
        return both

    def nat_ports(self, n):
        """(public ports, internal port or None for "every port keeps its number")."""
        pm = self.port_match(n.pub_ports)
        if pm is None:
            return None, None
        if pm.is_any:
            self.sink.error("E016", "a port forward cannot take `port any`", n.pub_ports[0].loc,
                            help="list the ports to forward, e.g. `port 80, 443` or `port 8000-8010`")
            return None, None
        single = len(pm.ranges) == 1 and pm.ranges[0].lo == pm.ranges[0].hi
        if n.to_port is None:
            return pm, pm.ranges[0].lo if single else None
        tm = self.port_match([n.to_port])
        if tm is None:
            return None, None
        if tm.is_any or len(tm.ranges) != 1 or tm.ranges[0].lo != tm.ranges[0].hi:
            self.sink.error("E016", f"port '{n.to_port.text}' must be a single port", n.to_port.loc,
                            help="after the arrow, name one internal port, or leave it out to keep the numbers")
            return None, None
        if not single:
            self.sink.error("E016", "several public ports cannot become one internal port", n.to_port.loc,
                            help="leave out the port after the arrow: every port then keeps its number")
            return None, None
        return pm, tm.ranges[0].lo

    def nat(self, taken: dict) -> list[IRNat]:
        out = []
        here = self.ast.direction.value if self.ast.direction is not None else None
        for n in self.ast.nat if here is not None else ():
            need = "input" if n.kind == "redirect" else "forward"
            if here != need:
                self.sink.error("E018", f"{n.kind} needs `direction {need}`", n.id_loc,
                                help="a redirected connection ends at this machine, so it belongs in the policy that protects it"
                                if need == "input" else "address translation belongs in the policy for routed traffic")
                return out
        for n in self.ast.nat:
            ok = True
            if not RULE_ID_RE.match(n.nat_id):
                self.sink.error("E011", f"invalid rule ID '{n.nat_id}'", n.id_loc,
                                help="NAT rule IDs follow the same rules as rule IDs, e.g. NAT1 or web-fwd")
                ok = False
            elif n.nat_id in taken:
                self.sink.error("E010", f"duplicate rule ID '{n.nat_id}'", n.id_loc,
                                notes=[(taken[n.nat_id], "first used here")],
                                help="filter rules and NAT rules share one ID namespace")
                ok = False
            else:
                taken[n.nat_id] = n.id_loc
            new = self.port_forward(n, out) if n.kind in ("dnat", "redirect") else \
                self.network_map(n, out) if n.kind == "netmap" else self.source_nat(n)
            if ok:
                out += new
        return out

    def source_nat(self, n) -> list[IRNat]:
        (src, iif), oif = self.side_match(n.src, n.src_in, "source"), self.nat_interfaces(n.oif)
        to = self.hosts(n.to, "new source address") if n.kind == "snat" else {}
        if src is None or oif is None or to is None:
            return []
        if n.kind == "snat":
            fams = self.nat_families(n, to, self.families if src.is_any else src.families(),
                                     "the new address", "the source")
        elif src.is_any:
            fams = (4,)  # hiding IPv6 behind one address is rarely wanted: only when IPv6 networks are named
            if 6 in self.families:
                self.sink.note("N402", f"masquerade {n.nat_id} translates IPv4 only; IPv6 leaves with its own addresses", n.id_loc,
                               help="IPv6 normally needs no NAT; name the IPv6 networks if you do want it")
        else:
            fams = tuple(f for f in self.families if f in src.families())
        return [IRNat(n.nat_id, n.kind, n.id_loc, f, src=src, iif=iif, oif=oif, oif_label=n.oif.text, to=to.get(f)) for f in fams]

    def port_forward(self, n, before: list[IRNat]) -> list[IRNat]:
        proto = n.proto.text
        if proto not in ("tcp", "udp"):
            self.sink.error("E016", f"{n.kind} protocol must be tcp or udp, found '{proto}'", n.proto.loc,
                            help="a port forward is for TCP or UDP")
        whole = n.kind == "redirect" and n.pub.text == "self"  # every address of this machine
        pub = dict.fromkeys(self.families) if whole else self.hosts(n.pub, "public address")
        servers = self.servers(n) if n.kind == "dnat" else {} if pub is None else {f: (a,) for f, a in pub.items()}
        ports, to_port = self.nat_ports(n)
        iif = self.nat_interfaces(n.iif) if n.iif is not None else None
        if proto not in ("tcp", "udp") or None in (pub, servers, ports) or (n.iif is not None and iif is None):
            return []
        out = [IRNat(n.nat_id, "dnat", n.id_loc, f, proto=proto, pub=pub[f], pub_ports=ports, iif=iif,
                     iif_label=n.iif.text if n.iif else None, to=servers[f][0], to_port=to_port,
                     word="redirect" if n.kind == "redirect" else None, servers=servers[f] if len(servers[f]) > 1 else ())
               for f in self.nat_families(n, pub, servers, "the public address", "the internal address")]
        for x in out:
            o = next((o for o in before if _takes_from(o, x)), None)
            if o is not None:
                self.sink.error("E017", f"{n.kind} {n.nat_id} forwards {x.proto} {x.pub or 'self'} port {ports.label} again", n.id_loc,
                                notes=[(o.loc, "first forwarded here")],
                                help="the first rule that fits wins; put this one first, or change one of them" if o.is_map
                                else "the first dnat rule wins; remove or change one of them")
                return []
        return out

    def servers(self, n) -> Optional[dict]:
        """{IP version: (addresses that take turns)}: only versions that every listed server has."""
        each = [self.hosts(r, "internal address") for r in n.servers]
        if None in each:
            return None
        twice = next((r for i, r in enumerate(n.servers) if each[i] in each[:i]), None)
        if twice is not None:
            self.sink.error("E016", f"'{twice.text}' is listed twice", twice.loc, help="every server gets one turn; list it once")
            return None
        fams = set.intersection(*(set(x) for x in each))
        if any(set(x) != fams for x in each):
            self.sink.error("E016", f"the servers of dnat {n.nat_id} do not all have the same IP versions", n.id_loc,
                            help="give every server an address of each version, or use one port forward for each version")
            return None
        return {f: tuple(x[f] for x in each) for f in fams}

    def network_map(self, n, before: list[IRNat]) -> list[IRNat]:
        """netmap: machine .7 inside is machine .7 of the public network, for connections in both directions."""
        if n.src_in:
            self.sink.error("E016", "netmap takes a network, without `in`", n.src_in[0].loc,
                            help="it already looks at the interface after `out`")
            return []
        for r in (*n.src, n.to):
            if r.text in ("any", "self") or r.text in self.zones:
                self.sink.error("E016", f"netmap needs a network, not '{r.text}'", r.loc, help="write e.g. 10.20.0.0/24")
                return []
        src, to, oif = self.addr_match(n.src, "network"), self.addr_match([n.to], "public network"), self.nat_interfaces(n.oif)
        if None in (src, to, oif):
            return []
        a, b = ({f: m.nets_of(f) for f in self.families if m.nets_of(f)} for m in (src, to))
        for m, r in ((a, n.src[0]), (b, n.to)):
            if any(len(x) != 1 for x in m.values()):
                self.sink.error("E016", f"netmap {n.nat_id}: '{r.text}' must be one network", r.loc,
                                help="write one line for each network; each needs a public network of its own")
                return []
        out = []
        for f in self.nat_families(n, a, b, "the inside network", "the public network"):
            inside, public = a[f][0], b[f][0]
            if inside.prefixlen != public.prefixlen:
                self.sink.error("E016", f"netmap {n.nat_id}: {inside} and {public} are not the same size", n.to.loc,
                                help="every machine inside needs one public address, so both need the same number after the /")
                return []
            if inside.overlaps(public):
                self.sink.error("E016", f"netmap {n.nat_id}: {inside} and {public} overlap", n.to.loc,
                                help="the public network must be a different one")
                return []
            one = dict(nat_id=n.nat_id, loc=n.id_loc, fam=f, word="netmap", src=src)
            out += [IRNat(kind="dnat", pub=public, to=inside, iif=oif, iif_label=n.oif.text, **one),
                    IRNat(kind="snat", to=public, oif=oif, oif_label=n.oif.text, **one)]
        for x in out:
            o = next((o for o in before if x.kind == "dnat" and o.is_map and _takes_from(o, x)), None)
            if o is not None:
                self.sink.error("E017", f"netmap {n.nat_id} uses public addresses that {o.nat_id} already uses", n.id_loc,
                                notes=[(o.loc, "used here")], help="give each inside network its own public network")
                return []
        return out

    def redirect_targets(self, nat, rules):
        """After `redirect ... to self` the kernel picks which address of this machine the connection has, so a rule for
        one address of it could not be predicted."""
        for n in nat:
            if n.word == "redirect" and n.pub is None:
                r = next((r for r in rules if not r.dst.is_any and r.proto in (n.proto, ALL) and r.dport.contains(n.to_port)), None)
                if r is not None:
                    self.sink.error("E016", f"redirect {n.nat_id} is for every address of this machine, but rule {r.rule_id} names one", n.loc,
                                    notes=[(r.loc, "this rule")], help=f"write that address instead of `self` in {n.nat_id}, or `to self` in {r.rule_id}")

    def unused(self):
        for name, (_, loc) in sorted({**self.nets, **self.ports, **self.zones, **self.times}.items()):
            if name not in self.used and loc.file == self.ast.file:  # a shared file serves other policies too
                self.sink.warning("W103", f"'{name}' is defined but never used", loc,
                                  help="remove it, or reference it from a rule")


def _all_but(nets) -> tuple:
    """Every IPv4 and IPv6 address outside these collapsed networks."""
    out = []
    for v, cls in ((4, ipaddress.IPv4Address), (6, ipaddress.IPv6Address)):
        at = 0
        for n in [n for n in nets if n.version == v]:
            lo = int(n.network_address)
            if lo > at:
                out += ipaddress.summarize_address_range(cls(at), cls(lo - 1))
            at = int(n.broadcast_address) + 1
        if at <= FAMILY_MAX[v]:
            out += ipaddress.summarize_address_range(cls(at), cls(FAMILY_MAX[v]))
    return tuple(out)


def _day_unsure(when: When, offset: int) -> bool:
    """Would a kernel that keeps local time pick another day than one that keeps UTC? Only asked where a day is
    compared at all: a window that is the same every day has no day in its rule."""
    from .nftgen import time_parts
    return any(days and any((d * DAY + m + offset) // DAY != d for m in (lo, hi)) for days, lo, hi in time_parts(when)
               for d in days)


def _collapse(nets) -> tuple:
    """collapse_addresses per IP version (it refuses mixed lists); IPv4 first."""
    out = []
    for v in (4, 6):
        same = [n for n in nets if n.version == v]
        if same:
            out.extend(ipaddress.collapse_addresses(same))
    return tuple(out)


def _merge_ports(ranges) -> tuple[PortRange, ...]:
    out: list[PortRange] = []
    for r in sorted(ranges, key=lambda r: (r.lo, r.hi)):
        if out and r.lo <= out[-1].hi + 1:
            out[-1] = PortRange(out[-1].lo, max(out[-1].hi, r.hi))
        else:
            out.append(r)
    return tuple(out)


def _takes_from(o: IRNat, x: IRNat) -> bool:
    """Does the earlier rule `o` take connections that `x`, also a dnat, is written for?"""
    if o.kind != "dnat" or o.fam != x.fam or not (o.iif is None or x.iif is None or set(o.iif) & set(x.iif)):
        return False
    (a, b), (c, d) = o.pub_range(), x.pub_range()
    return a <= d and c <= b and (o.is_map or x.is_map or o.proto == x.proto and _ports_meet(o.pub_ports, x.pub_ports))


def _ports_meet(a: PortMatch, b: PortMatch) -> bool:
    return any(x.lo <= y.hi and y.lo <= x.hi for x in a.ranges for y in b.ranges)


def lower(ast: PolicyAst, text: str, sink: DiagnosticSink,
          today: Optional[datetime.date] = None, files=None) -> Optional[IRPolicy]:
    lw = _Lowerer(ast, sink, today or datetime.date.today())
    lw.files = files
    name, direction, default, stateful = lw.header()
    lw.definitions()
    rules = lw.rules()
    taken = {r.rule_id: r.loc for r in list(rules) + list(lw.expired)}
    nat = lw.nat(taken)
    expects = lw.expects(taken)
    lw.redirect_targets(nat, rules)
    lw.unused()
    if not ast.rules and not ast.nat:
        sink.warning("W104", "policy has no rules; every connection gets the default action",
                     Loc(ast.file, 1, 1))
    if any(d.code != "E024" for d in sink.errors):
        return None
    return IRPolicy(
        name=name, source_file=ast.file,
        source_sha256=hashlib.sha256("\0".join([text, *(files.seen.values() if files else ())]).encode()).hexdigest(),
        direction=direction, default_action=default, stateful=stateful,
        rules=tuple(rules), expired=tuple(lw.expired), families=lw.families, log_default=lw.log_default,
        log_group=lw.log_group, nat=tuple(nat),
        zones=tuple((n, ifs) for n, (ifs, _) in lw.zones.items()),
        nets=tuple((n, nets) for n, (nets, _) in lw.nets.items()),
        utc_offset=lw.utc_offset, log_limit=lw.log_limit, **lw.flags,
        as_of=lw.today if any(r.expires for r in ast.rules) else None, maybe=tuple(lw.maybe), expects=tuple(expects),
    )
