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
from .ir import ALLOW, DENY, ICMP_TYPES, PORT_MAX, PORT_MIN, PROTOCOLS, UNIVERSE_OF, AddrMatch, IRNat, IRPolicy, IRRule, PortMatch, PortRange
from .parser import UNSUPPORTED_PROTOCOLS, PolicyAst, Ref

NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
RULE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,31}$")
PORT_RE = re.compile(r"^(\d+)(?:-(\d+))?$")
IFNAME_RE = re.compile(r"^[A-Za-z0-9_.@:+-]{1,15}$")  # Linux IFNAMSIZ 16 incl. NUL; no quotes or spaces
RESERVED = {"any", "self", "tcp", "udp", "icmp", "from", "to", "port", "type", "rule", "net", "allow", "deny"}
DIRECTIONS = ("forward", "input")
OTHER_HOOKS = {"output", "prerouting", "postrouting", "ingress", "egress"}

from .services import SERVICES as WELL_KNOWN, definition as _service_definition  # noqa: E402


def _suggest(word: str, choices) -> Optional[str]:
    m = difflib.get_close_matches(word, sorted(choices), n=1, cutoff=0.6)
    return m[0] if m else None


EXPIRY_NOTICE_DAYS = 14  # same horizon Capirca/Aerleon use for "expires soon"


class _Lowerer:
    def __init__(self, ast: PolicyAst, sink: DiagnosticSink, today: datetime.date):
        self.ast, self.sink, self.today = ast, sink, today
        self.expired: list[IRRule] = []
        self.families: tuple[int, ...] = (4,)
        self.nets: dict[str, tuple] = {}   # name -> (AddrMatch nets tuple, Loc)
        self.ports: dict[str, tuple] = {}  # name -> (tuple[PortRange], Loc)
        self.used: set[str] = set()
        self.broken: set[str] = set()  # defined, but with invalid values (already reported)

    # ---- literals -------------------------------------------------------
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
                                help="net and port names share one namespace; rename one of them")
                continue
            seen[d.name] = d.name_loc
            if d.kind == "net":
                nets = [self.addr_literal(v) for v in d.values]
                if None not in nets:
                    self.nets[d.name] = (_collapse(nets), d.name_loc)
                else:
                    self.broken.add(d.name)
            else:
                rs = [self.port_literal(v) for v in d.values]
                if None not in rs:
                    self.ports[d.name] = (_merge_ports(rs), d.name_loc)
                else:
                    self.broken.add(d.name)

    def check_name(self, name: str, loc: Loc, what: str) -> bool:
        if name in RESERVED or not NAME_RE.match(name):
            self.sink.error(
                "E011", f"invalid {what} name '{name}'", loc,
                help="names are lowercase letters, digits and '_', start with a letter, "
                     "and are not keywords (any, tcp, from, to, port, ...)",
            )
            return False
        return True

    # ---- rule references -----------------------------------------------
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
                n = self.addr_literal(r)
                ok &= n is not None
                if n is not None:
                    nets.append(n)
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
                self.undefined(r, "net", self.nets)
                ok = False
        if not ok:
            return None
        label = ", ".join(r.text for r in refs)
        return AddrMatch(_collapse(nets), label)

    def this_machine(self, refs: list[Ref], side: str) -> Optional[AddrMatch]:
        """`to self` in a `direction input` policy: every address of this machine, so no address match is needed."""
        me = next(r for r in refs if r.text == "self")
        if side != "destination":
            self.sink.error("E018", "'self' can only be a destination", me.loc,
                            help="write `to self`: in `direction input`, self is the machine that runs the firewall")
        elif self.ast.direction is None or self.ast.direction.value != "input":
            self.sink.error("E018", "'self' needs `direction input`", me.loc,
                            help="a `direction forward` policy filters traffic between other machines; write a "
                                 "separate policy with `direction input` to protect this machine")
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
            elif r.text in self.nets:
                self.sink.error("E004", f"'{r.text}' is a network, not a port", r.loc,
                                notes=[(self.nets[r.text][1], "defined here")],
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

    def undefined(self, r: Ref, kind: str, table: dict):
        s = _suggest(r.text, set(table) | self.broken)
        if s:
            help = f"did you mean '{s}'?"
        elif kind == "port" and r.text in WELL_KNOWN:
            help = f"define it first: `{_service_definition(r.text)}` (see `polc services`)"
        else:
            example = "port name = 443" if kind == "port" else "net name = 10.0.0.0/24"
            help = f"define it with `{example.replace('name', r.text)}` before use"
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
                         "(traffic to this machine itself)")
        elif a.direction.value in DIRECTIONS:
            direction = a.direction.value
        elif a.direction.value in OTHER_HOOKS:
            s.error("E008", f"direction '{a.direction.value}' is not supported", a.direction.loc,
                    help="use `direction forward` (traffic routed through this machine, e.g. a store gateway) "
                         "or `direction input` (traffic to this machine itself)")
        else:
            s.error("E001", f"invalid direction '{a.direction.value}'", a.direction.loc,
                    help="use `direction forward` or `direction input`")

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
            if act not in (ALLOW, DENY):
                if act == "reject":
                    self.sink.error("E008", "'reject' is not supported in v1", r.action.loc,
                                    help="use `deny` (silently drops)")
                else:
                    hint = {"accept": "allow", "permit": "allow", "drop": "deny", "block": "deny"}.get(act)
                    self.sink.error("E001", f"invalid action '{act}'", r.action.loc,
                                    help=f"did you mean '{hint}'?" if hint else "use `allow` or `deny`")
                ok = False

            proto = r.proto.text
            if proto not in PROTOCOLS:
                if proto in UNSUPPORTED_PROTOCOLS:
                    self.sink.error("E008", f"protocol '{proto}' is not supported in v1", r.proto.loc,
                                    help="polc compiles TCP and UDP rules; remove this rule or handle it outside polc")
                else:
                    self.sink.error("E001", f"expected protocol 'tcp', 'udp' or 'icmp', found '{proto}'", r.proto.loc,
                                    help="rules read: rule <ID> <allow|deny> tcp|udp from <src> to <dst> port <ports>")
                ok = False
            elif (proto == "icmp") != (r.ports_kw == "type"):
                if proto == "icmp":
                    self.sink.error("E014", "ICMP has no ports; name ICMP types", r.ports[0].loc,
                                    help="write `type echo-request` (or `type any`)")
                else:
                    self.sink.error("E014", f"`type` is for ICMP rules; {proto} rules name ports", r.ports[0].loc,
                                    help="write `port <ports>`")
                ok = False

            src = self.addr_match(r.src, "source")
            dst = self.addr_match(r.dst, "destination")
            dport = self.icmp_match(r.ports) if proto == "icmp" and r.ports_kw == "type" else \
                (self.port_match(r.ports) if r.ports_kw == "port" else None)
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
                rule = IRRule(r.rule_id, act, proto, src, dst, dport, r.id_loc, len(out), expires, fams, r.log)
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

    # ---- NAT ------------------------------------------------------------
    def ifname(self, r: Ref) -> Optional[str]:
        if not IFNAME_RE.match(r.text):
            self.sink.error("E016", f"invalid interface name '{r.text}'", r.loc,
                            help="1-15 characters: letters, digits and _ . @ : + - (e.g. eth0, wan, enp3s0)")
            return None
        return r.text

    def host4(self, r: Ref, what: str):
        """A single IPv4 host: a literal or a net name holding exactly one /32."""
        if r.text == "any":
            self.sink.error("E016", f"{what} cannot be 'any'", r.loc, help="give one IPv4 address")
            return None
        m = self.addr_match([r], what)
        if m is None:
            return None
        if len(m.nets) != 1 or m.nets[0].version != 4 or m.nets[0].prefixlen != 32:
            self.sink.error("E016", f"{what} '{r.text}' must be one IPv4 address", r.loc,
                            help="NAT in polc is IPv4 only and translates to/from a single address")
            return None
        return m.nets[0].network_address

    def one_port(self, r: Ref) -> Optional[int]:
        pm = self.port_match([r])
        if pm is None:
            return None
        if pm.is_any or len(pm.ranges) != 1 or pm.ranges[0].lo != pm.ranges[0].hi:
            self.sink.error("E016", f"port '{r.text}' must be a single port", r.loc,
                            help="a port forward maps one public port to one internal port")
            return None
        return pm.ranges[0].lo

    def nat(self, taken: dict) -> list[IRNat]:
        out, keys = [], {}
        if self.ast.nat and self.ast.direction is not None and self.ast.direction.value == "input":
            self.sink.error("E018", f"{self.ast.nat[0].kind} needs `direction forward`", self.ast.nat[0].id_loc,
                            help="address translation belongs in the policy for routed traffic")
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
            if n.kind == "masquerade":
                src = self.addr_match(n.src, "source")
                if src is not None and not src.is_any and any(x.version == 6 for x in src.nets):
                    self.sink.error("E016", "masquerade is IPv4 only in polc", n.src[0].loc,
                                    help="list IPv4 networks only (IPv6 normally needs no NAT)")
                    src = None
                oif = self.ifname(n.oif)
                if ok and src is not None and oif is not None:
                    out.append(IRNat(n.nat_id, "masquerade", n.id_loc, src=src, oif=oif))
                continue
            proto = n.proto.text
            if proto not in ("tcp", "udp"):
                self.sink.error("E016", f"dnat protocol must be tcp or udp, found '{proto}'", n.proto.loc,
                                help="a port forward is for TCP or UDP")
                ok = False
            pub, to = self.host4(n.pub, "public address"), self.host4(n.to, "internal address")
            pport = self.one_port(n.pub_port)
            tport = self.one_port(n.to_port) if n.to_port is not None else pport
            iif = self.ifname(n.iif) if n.iif is not None else None
            if n.iif is not None and iif is None:
                ok = False
            if not ok or None in (pub, to, pport, tport):
                continue
            key = (proto, pub, pport)
            if key in keys:
                self.sink.error("E017", f"dnat {n.nat_id} forwards {proto} {pub}:{pport} again", n.id_loc,
                                notes=[(keys[key], "first forwarded here")],
                                help="the first dnat rule wins; remove or change one of them")
                continue
            keys[key] = n.id_loc
            out.append(IRNat(n.nat_id, "dnat", n.id_loc, proto=proto, pub=pub, pub_port=pport, iif=iif,
                             to=to, to_port=tport))
        return out

    def unused(self):
        for name, (_, loc) in sorted({**self.nets, **self.ports}.items()):
            if name not in self.used:
                self.sink.warning("W103", f"'{name}' is defined but never used", loc,
                                  help="remove it, or reference it from a rule")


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


def lower(ast: PolicyAst, text: str, sink: DiagnosticSink,
          today: Optional[datetime.date] = None) -> Optional[IRPolicy]:
    lw = _Lowerer(ast, sink, today or datetime.date.today())
    name, direction, default, stateful = lw.header()
    lw.definitions()
    rules = lw.rules()
    nat = lw.nat({r.rule_id: r.loc for r in list(rules) + list(lw.expired)})
    lw.unused()
    if not ast.rules and not ast.nat:
        sink.warning("W104", "policy has no rules; every connection gets the default action",
                     Loc(ast.file, 1, 1))
    if sink.has_errors():
        return None
    return IRPolicy(
        name=name, source_file=ast.file,
        source_sha256=hashlib.sha256(text.encode()).hexdigest(),
        direction=direction, default_action=default, stateful=stateful,
        rules=tuple(rules), expired=tuple(lw.expired), families=lw.families, log_default=lw.log_default,
        log_group=lw.log_group, nat=tuple(nat),
        as_of=lw.today if any(r.expires for r in ast.rules) else None,
    )
