"""Cisco ASA: the output of `show running-config`, or only its access lists and objects.

Read from Cisco's ASA configuration guides (extended access lists, access rules, objects). Reads: `access-list ...
extended`, `access-group`, `object`, `object-group`, `name`, and the interfaces with their security levels.
"""
from __future__ import annotations

import re

from ..importer import ImportError_
from .common import MAX_DEPTH, TOP, Rule, Services, Side, Svc, Table, icmp, masked, plural, port_pair, protocol, span, words

NAME = "Cisco ASA"
PORTS = {  # Cisco's own names for ports, from its command reference
    "aol": 5190, "bgp": 179, "biff": 512, "bootpc": 68, "bootps": 67, "chargen": 19, "citrix-ica": 1494, "cmd": 514, "ctiqbe": 2748,
    "daytime": 13, "discard": 9, "domain": 53, "dnsix": 195, "echo": 7, "exec": 512, "finger": 79, "ftp": 21, "ftp-data": 20, "gopher": 70,
    "https": 443, "h323": 1720, "hostname": 101, "ident": 113, "imap4": 143, "irc": 194, "isakmp": 500, "klogin": 543, "kshell": 544,
    "ldap": 389, "ldaps": 636, "lpd": 515, "login": 513, "lotusnotes": 1352, "mobile-ip": 434, "nameserver": 42, "netbios-ns": 137,
    "netbios-dgm": 138, "netbios-ssn": 139, "nntp": 119, "ntp": 123, "pcanywhere-status": 5632, "pcanywhere-data": 5631, "pim-auto-rp": 496,
    "pop2": 109, "pop3": 110, "pptp": 1723, "radius": 1645, "radius-acct": 1646, "rip": 520, "rtsp": 554, "sip": 5060, "nfs": 2049, "secureid-udp": 5510, "smtp": 25, "snmp": 161,
    "snmptrap": 162, "sqlnet": 1521, "ssh": 22, "sunrpc": 111, "syslog": 514, "tacacs": 49, "talk": 517, "telnet": 23, "tftp": 69, "time": 37,
    "uucp": 540, "who": 513, "whois": 43, "www": 80, "xdmcp": 177}     # `kerberos` is left out: Cisco's 750 is not today's 88
PROTO = {"ah": 51, "ahp": 51, "esp": 50, "gre": 47, "icmp": 1, "icmp6": 58, "igmp": 2, "ospf": 89, "sctp": 132, "tcp": 6, "udp": 17,
         "eigrp": 88, "igrp": 9, "ipinip": 4, "nos": 94, "pcp": 108, "snp": 109, "pim": 103, "ipsec": 50, "pptp": 47}
ICMP = {"echo-reply": 0, "unreachable": 3, "echo": 8, "time-exceeded": 11, "parameter-problem": 12}
ICMP6 = {"echo-reply": 129, "unreachable": 1, "echo": 128, "echo-request": 128, "time-exceeded": 3, "parameter-problem": 4}
OPS = ("eq", "neq", "lt", "gt", "range")


class Odd(Exception):
    """This part of an access list line is not known here."""


class Reader:
    def __init__(self, text: str):
        self.objects, self.groups, self.acls, self.bound, self.cards, self.names = {}, {}, {}, [], {}, {}
        self.same, self.nat, self.vpn = set(), 0, False
        self.old, self.six = False, set()             # before 9.0: `any` is IPv4, and IPv6 has lists of its own
        here = None                                   # (table, key) that indented lines belong to
        for n, raw in enumerate(text.splitlines(), 1):
            w = words(raw.strip())
            if not w or w[0] in ("!", ":") or raw.lstrip().startswith(("!", ":")):
                continue
            if raw[0].isspace() and here is not None and w[0] not in ("object-group", "access-list", "access-group"):
                here.append((w, n))
                continue
            here = None
            if w[0] == "name" and len(w) > 2:
                self.names[w[2]] = w[1]
            elif w[0] == "object" and len(w) > 2:
                here = self.objects.setdefault((w[1], w[2]), [])
            elif w[0] == "object-group" and len(w) > 2:
                kind = " ".join(w[3:4]) if w[1] == "service" else ""
                here = self.groups.setdefault(w[2], (w[1], kind, []))[2]
            elif w[0] == "interface":
                here = self.cards.setdefault(w[1] if len(w) > 1 else "?", [])
            elif w[0] == "access-list" and len(w) > 2:
                self.acls.setdefault(w[1], []).append((w[2:], n, raw.strip()))
            elif w[:2] == ["ipv6", "access-list"] and len(w) > 3:
                self.six.add(w[2])
            elif w[:2] == ["ASA", "Version"] or w[:2] == ["PIX", "Version"]:
                self.old = bool(re.match(r"[5-8]\.", " ".join(w[2:])))
            elif w[0] == "access-group" and len(w) > 2:
                self.bound.append((w[1:], n))
            elif w[0] == "same-security-traffic":
                self.same.add(w[-1])
            elif w[0] == "nat" and w[1:]:
                self.nat += 1
            elif w[0] in ("crypto", "tunnel-group"):
                self.vpn = True
        self.nat += sum(w[0] == "nat" for body in self.objects.values() for w, _ in body)

    # ---- objects
    def ip(self, text: str) -> str:
        return self.names.get(text, text)

    def address(self, w: list) -> tuple[Side, list]:
        """The address at the start of w, and the words after it."""
        try:
            if w[0] in ("any", "any4", "any6"):
                v = {"any4": 4, "any6": 6}.get(w[0])
                return (Side(any=True) if v is None else Side([("", ((v, 0, TOP[v]),))])), w[1:]
            if w[0] == "host":
                return Side([("", (span(self.ip(w[1])),))]), w[2:]
            if w[0] == "object":
                return self.net_object(w[1]), w[2:]
            if w[0] == "object-group":
                return self.net_group(w[1]), w[2:]
            if w[0] == "interface":
                return Side(loose=[f"it uses the address of the ASA's own interface '{w[1]}'"]), w[2:]
            if "/" in w[0]:
                return Side([("", (span(w[0]),))]), w[1:]
            return Side([("", (masked(self.ip(w[0]), w[1]),))]), w[2:]
        except (ValueError, IndexError):
            raise Odd(f"the address at '{' '.join(w[:3])}' could not be read") from None

    def net_object(self, name: str) -> Side:
        body = self.objects.get(("network", name))
        if body is None:
            return Side(loose=[f"the object '{name}' is not defined in this text"])
        for w, _ in body:
            try:
                if w[0] == "host":
                    return Side([(name, (span(self.ip(w[1])),))])
                if w[0] == "subnet":
                    return Side([(name, (span(w[1]) if "/" in w[1] else masked(self.ip(w[1]), w[2]),))])
                if w[0] == "range":
                    return Side([(name, (span(f"{self.ip(w[1])}-{self.ip(w[2])}"),))])
                if w[0] == "fqdn":
                    return Side(loose=[f"'{name}' is a domain name"])
            except (ValueError, IndexError):
                return Side(loose=[f"the object '{name}' could not be read"])
        return Side(loose=[f"the object '{name}' has no address"])

    def net_group(self, name: str, depth: int = 0) -> Side:
        kind, _, body = self.groups.get(name, ("", "", []))
        if depth > MAX_DEPTH:
            return Side(loose=[f"the group '{name}' contains itself"])
        if kind != "network":
            return Side(loose=[f"the group '{name}' is " + (f"a list of another kind ({kind})" if kind else "not defined in this text")])
        out = Side()
        for w, _ in body:
            if w[0] == "description":
                continue
            if w[0] == "group-object" and len(w) > 1:
                out.add(self.net_group(w[1], depth + 1))
            elif w[0] == "network-object":
                try:
                    out.add(self.address(w[1:])[0])
                except Odd as e:
                    out.loose.append(f"in the group '{name}', {e}")
            else:
                out.loose.append(f"the group '{name}' has a line that is not known here: {' '.join(w[:3])}")
        if out.empty:
            return Side(loose=[f"the group '{name}' is empty"])
        if out.any or out.loose:
            return out
        return Side([(name, tuple(sorted({s for _, p in out.parts for s in p})))])

    def port(self, text: str) -> int:
        if text.isdigit() and int(text) <= 65535:
            return int(text)
        if text not in PORTS:
            raise Odd(f"the port name '{text}' is not known here")
        return PORTS[text]

    def ports(self, w: list) -> tuple[tuple, list]:
        """`eq www` and the like at the start of w: (pairs, the words after)."""
        need = 3 if w[0] == "range" else 2
        if len(w) < need:
            raise Odd(f"'{' '.join(w)}' is cut off")
        a = self.port(w[1])
        try:
            got = {"eq": lambda: [(a, a)], "lt": lambda: [(0, a - 1)], "gt": lambda: [(a + 1, 65535)],
                   "neq": lambda: [p for p in ((0, a - 1), (a + 1, 65535)) if p[0] <= p[1]], "range": lambda: [(a, self.port(w[2]))]}[w[0]]()
            return tuple(port_pair(*p) for p in got), w[need:]
        except ValueError:
            raise Odd(f"the ports '{' '.join(w[:need])}' could not be read") from None

    @staticmethod
    def protocol(text: str) -> Svc:
        if text == "ip":
            return Svc("all")
        n = PROTO.get(text, int(text) if text.isdigit() else -1)
        s = protocol(n)
        if s is None:
            raise Odd(f"it is about the protocol '{text}', which a policy has no name for")
        return s

    def service_words(self, w: list, what: str, out: Services):
        """tcp [source OP P] [destination OP P] | tcp OP P | icmp [type [code]] | 47 | object NAME"""
        if w[:1] == ["object"] and len(w) > 1:
            return self.svc_object(w[1], out)
        for name in ("tcp", "udp") if w[0] == "tcp-udp" else w[:1]:
            rest, source = w[1:], ()
            s = self.protocol(name)
            if s.proto == "icmp" and rest:
                self.icmp_type(rest, s, what, out)
                continue
            if rest[:1] == ["source"]:
                source, rest = self.ports(rest[1:])
            if rest[:1] == ["destination"]:
                rest = rest[1:]
            to, rest = self.ports(rest) if rest else ((), [])
            if rest:
                raise Odd(f"{what} says '{' '.join(rest)}'")
            if source:
                out.unknown(f"{what} also looks at the sender's port", Svc(s.proto, to))
            else:
                out.known.append(Svc(s.proto, to))
        return None

    @staticmethod
    def icmp_type(w: list, base: Svc, what: str, out: Services):
        table = ICMP6 if base.version == 6 else ICMP
        n = table.get(w[0], int(w[0]) if w[0].isdigit() else -1)
        got = icmp(n, base.version)
        if got is None or len(w) > 1:
            out.unknown(f"{what} is one ICMP message ({' '.join(w)}) that a policy has no name for", got or base)
        else:
            out.known.append(got)

    def svc_object(self, name: str, out: Services):
        body = [w for w, _ in self.objects.get(("service", name), []) if w[0] == "service"]
        if not body:
            return out.unknown(f"the service '{name}' is not defined in this text")
        try:
            return self.service_words(body[0][1:], f"the service '{name}'", out)
        except (Odd, IndexError) as e:
            return out.unknown(f"the service '{name}' could not be read: {e}")

    def svc_group(self, name: str, out: Services, depth: int = 0):
        """A group that stands where the protocol stands: `object-group service NAME` or `object-group protocol NAME`."""
        kind, proto, body = self.groups.get(name, ("", "", []))
        if depth > MAX_DEPTH:
            return out.unknown(f"the group '{name}' contains itself")
        if kind not in ("service", "protocol") or proto:
            return out.unknown(f"the group '{name}' is " + ("of another kind" if kind else "not defined in this text"))
        found = False
        for w, _ in body:
            if w[0] == "description":
                continue
            found = True
            try:
                if w[0] == "group-object":
                    self.svc_group(w[1], out, depth + 1)
                elif w[0] == "service-object":
                    self.service_words(w[1:], f"the group '{name}'", out)
                elif w[0] == "protocol-object":
                    out.known.append(self.protocol(w[1]))
                else:
                    out.unknown(f"the group '{name}' has a line that is not known here: {' '.join(w[:3])}")
            except (Odd, IndexError) as e:
                out.unknown(f"in the group '{name}', {e}")
        return None if found else out.unknown(f"the group '{name}' is empty")

    def port_group(self, name: str, depth: int = 0) -> tuple:
        """`object-group service NAME tcp`: only ports."""
        _, _, body = self.groups.get(name, ("", "", []))
        if depth > MAX_DEPTH:
            raise Odd(f"the group '{name}' contains itself")
        out = ()
        for w, _ in body:
            if w[0] == "port-object":
                out += self.ports(w[1:])[0]
            elif w[0] == "group-object" and len(w) > 1:
                out += self.port_group(w[1], depth + 1)
            elif w[0] != "description":
                raise Odd(f"the group '{name}' has a line that is not known here: {' '.join(w[:3])}")
        if not out:
            raise Odd(f"the group '{name}' is empty or not defined in this text")
        return out

    def is_ports(self, w: list) -> bool:
        return w[:1] == ["object-group"] and len(w) > 1 and self.groups.get(w[1], ("", "", 0))[0] == "service" and bool(self.groups[w[1]][1])

    # ---- one line of an access list
    def line(self, w: list, n: int, raw: str, name: str) -> Rule | None:
        w = list(w)
        if w[:1] == ["line"]:
            w = w[2:]
        if not w or w[0] == "remark":
            return None
        r = Rule(name, n, "allow")
        if w[0] == "extended":
            w = w[1:]
        if w[:1] not in (["permit"], ["deny"]):
            r.either = True
            r.why.append(f"it is a kind of access list line that is not known here ('{w[0] if w else raw}')")
            return r
        r.action = "allow" if w[0] == "permit" else "deny"
        if "inactive" in w[-1:]:
            r.skip = "it is switched off on the ASA (`inactive`)"
            return r
        try:
            self.entry(w[1:], r)
        except (Odd, IndexError) as e:
            r.why.append(str(e) if isinstance(e, Odd) else "the line is cut off")
            r.src, r.dst, r.svcs = Side(), Side(), Services()
        return r

    def entry(self, w: list, r: Rule):
        proto = None
        if w[0] == "object-group":
            self.svc_group(w[1], r.svcs)
            w = w[2:]
        elif w[0] == "object":
            self.svc_object(w[1], r.svcs)
            w = w[2:]
        else:
            proto, w = self.protocol(w[0]), w[1:]
        source, to = (), ()

        def who():
            nonlocal w
            while w and re.match(r"(user|user-group|object-group-user|security-group|object-group-security)$", w[0]):
                r.why.append("it is for some users or security groups only")
                w = w[3:] if w[0] == "security-group" else w[2:]

        def where():                                  # an address that cannot be read leaves the rest of the line certain
            try:
                return self.address(w)
            except Odd as e:
                if len(w) > 1 and (w[0] == "host" or re.fullmatch(r"(\d+\.){3}\d+", w[1])):
                    return Side(loose=[str(e)]), w[2:]
                raise
        who()
        r.src, w = where()
        if w and proto and w[0] in OPS:
            source, w = self.ports(w)
        elif proto and self.is_ports(w):
            source, w = self.port_group(w[1]), w[2:]
        who()
        r.dst, w = where()
        if proto and proto.proto in ("tcp", "udp", "sctp"):
            if w and w[0] in OPS:
                to, w = self.ports(w)
            elif self.is_ports(w):
                to, w = self.port_group(w[1]), w[2:]
            s = Svc(proto.proto, to)
            if source:
                r.svcs.unknown("it also looks at the sender's port", s)
            else:
                r.svcs.known.append(s)
        elif proto and proto.proto == "icmp" and w and w[0] not in ("log", "time-range", "inactive"):
            if w[0] == "object-group":
                r.svcs.unknown(f"it uses the list of ICMP messages '{w[1]}'", proto)
                w = w[2:]
            else:
                n = 2 if len(w) > 1 and w[1].isdigit() else 1
                self.icmp_type(w[:n], proto, "it", r.svcs)
                w = w[n:]
        elif proto:
            r.svcs.known.append(proto)
        elif w and (w[0] in OPS or self.is_ports(w)):  # `object-group TCPUDP ... eq domain`: the ports of every protocol in the group
            to, w = self.ports(w) if w[0] in OPS else (self.port_group(w[1]), w[2:])
            if r.svcs.loose or any(s.proto not in ("tcp", "udp", "sctp") or s.ports for s in r.svcs.known):
                raise Odd("it gives ports to a group of services that has more than protocols with ports")
            r.svcs.known = [Svc(s.proto, to) for s in r.svcs.known]
        while w:
            if w[0] == "log":
                w = w[1:]
                while w and (w[0] in ("disable", "default", "interval") or w[0].isdigit() or
                             w[0] in ("emergencies", "alerts", "critical", "errors", "warnings", "notifications", "informational", "debugging")):
                    w = w[1:]
            elif w[0] == "time-range":
                r.why.append("it only works at some hours")
                w = w[2:]
            else:
                raise Odd(f"it says '{' '.join(w[:3])}', which is not known here")

    # ---- lists on interfaces
    def rules_of(self, acl: str, card: str | None) -> list[Rule]:
        out, k = [], 0
        for w, n, raw in self.acls.get(acl, []):
            r = self.line(w, n, raw, "")
            if r is not None:
                k += 1
                r.name = f"{acl} {k}"
                r.src.zones = [card] if card else None
                out.append(r)
        return out

    def interfaces(self) -> tuple[dict, dict]:
        """(nameif -> card, nameif -> security level)"""
        cards, level = {}, {}
        for card, body in self.cards.items():
            opts = {w[0]: w[-1] for w, _ in body}
            name = opts.get("nameif")
            if name and not any(w == ["shutdown"] for w, _ in body):
                cards[name] = [card]
                v = opts.get("security-level", "100" if name == "inside" else "0")
                level[name] = int(v) if v.isdigit() else 0
        return cards, level

    def tables(self) -> list[Table]:
        if not any(self.acls.values()):
            raise ImportError_("there are no `access-list` lines here. On the ASA, run `show running-config` and copy all of it")
        cards, level = self.interfaces()
        ways: dict = {"in": {}, "out": {}}
        world, notes, used = None, [], set()
        for w, n in self.bound:
            if "control-plane" in w:
                notes.append(f"access list {w[0]} is not read: it is about traffic to the ASA itself")
                used.add(w[0])
            elif w[0] in self.six:
                used.add(w[0])
            elif w[0] not in self.acls:
                raise ImportError_(f"line {n}: the access list '{w[0]}' is used here, but its lines are not in this text. Copy all of it again")
            elif w[1] == "global":
                world = w[0]
            elif w[1] in ways and len(w) > 3 and w[2] == "interface":
                ways[w[1]][w[3]] = w[0]
                if len(w) > 4:
                    notes.append(f"on {w[3]}, signing in to the VPN can replace the access list ({' '.join(w[4:])})")
            else:
                raise ImportError_(f"line {n}: '{' '.join(w)}' is not a way to use an access list that is known here")
        if world is None and not any(ways.values()):  # only the lists were copied
            made = [Table(f"access-list {a}", NAME, self.rules_of(a, None)) for a in self.acls if a not in used]
            for t in made:
                t.notes += ["there is no `access-group` line, so nobody can tell which card this list is on. It is read as a list for all traffic"]
            return [self.common(t) for t in made if t.rules]
        t = Table("access rules", NAME, [], zones=cards, notes=notes)
        for card, acl in ways["out"].items():
            t.rules.append(Rule(f"{acl} (out)", 0, "deny", Side(any=True), Side(any=True, zones=[card]), Services([Svc("all")]), implied=True,
                                why=[f"the access list {acl} also filters what leaves by {card}, after the lists below"]))
            t.notes.append(f"access list {acl} is not converted: it filters what leaves by {card}. The first rule here marks everything it could stop")
        for card, acl in ways["in"].items():
            t.rules += self.rules_of(acl, card)
            if world is None:
                t.rules.append(Rule(f"{acl} end", 0, "deny", Side(any=True, zones=[card]), Side(any=True), Services([Svc("all")]), implied=True))
        if world is not None:
            t.rules += self.rules_of(world, None)
        else:
            for a in level:
                ok = [b for b in level if a not in ways["in"] and (level[b] < level[a] or (level[b] == level[a] and a != b and "inter-interface" in self.same)
                                                                   or (a == b and "intra-interface" in self.same))]
                if ok:
                    t.rules.append(Rule(f"{a} by level", 0, "allow", Side(any=True, zones=[a]), Side(any=True, zones=ok), Services([Svc("all")]),
                                        implied=True))
                    t.notes.append(f"{a} has no access list, so the ASA lets it reach less trusted cards by itself. A rule was added for that")
        for card in [*ways["in"], *ways["out"]]:
            if card not in cards:
                t.zones.setdefault(card, [])
                t.notes.append(f"the interface {card} is not described in this text")
        idle = sorted(set(self.acls) - used - {world, *ways["in"].values(), *ways["out"].values()} - {None})
        if idle:
            t.notes.append("access lists that are not on any interface, so not read: " + ", ".join(idle))
        if not any(not r.implied for r in t.rules):
            raise ImportError_("the only access lists in use filter what leaves the ASA, and those are not converted yet")
        return [self.common(t)]

    def common(self, t: Table) -> Table:
        if self.old or self.six:
            t.dual = False
            t.notes.append("only IPv4 is covered: before version 9.0 an ASA has separate lists for IPv6"
                           + (f", and these are not converted: {', '.join(sorted(self.six))}" if self.six else ""))
        if self.nat:
            t.notes.append(f"{plural(self.nat, 'address translation rule')} not converted. Since version 8.3 an access list names the inside "
                           "address; on an older ASA it names the public one")
        if self.vpn:
            t.notes.append("traffic that comes out of a VPN normally skips the access lists on an ASA")
        t.notes.append("an ASA needs its own rule, or ICMP inspection, for ping answers. Here the answer to an allowed ping always comes back")
        return t


def read(text: str) -> list[Table]:
    return Reader(text).tables()
