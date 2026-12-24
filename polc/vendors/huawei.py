"""Huawei USG firewalls: the output of `display current-configuration`.

Read from Huawei's security policy documents (referencing objects in security policies). Reads: `security-policy`,
`ip address-set`, `ip service-set`, `firewall zone`.
"""
from __future__ import annotations

import re

from ..importer import ImportError_
from .common import (MAX_DEPTH, Rule, Services, Side, Svc, Table, common_part, icmp, masked, outside, plural, port_pair, protocol,
                     span, words)

NAME = "Huawei USG"
FACTORY = {
    "any": [Svc("all")], "tcp": [Svc("tcp")], "udp": [Svc("udp")], "icmp": [Svc("icmp", (), 4)],
    "gre": [Svc("gre")], "esp": [Svc("esp")], "ah": [Svc("ah")], "ospf": [Svc("ospf")],
    **{n: [Svc("tcp", ((p, p),))] for n, p in {"http": 80, "https": 443, "ssh": 22, "telnet": 23, "ftp": 21, "smtp": 25, "pop3": 110,
                                                "imap": 143, "ldap": 389, "bgp": 179}.items()},
    **{n: [Svc("udp", ((p, p),))] for n, p in {"ntp": 123, "snmp": 161, "tftp": 69, "syslog": 514}.items()},
}
QUIET = {"description", "action", "policy", "session", "traffic", "tag", "disable", "enable", "long-link"}
DEPENDS = {"user": "it is for some users only", "application": "it recognises the application itself, not only the port",
           "app": "it recognises the application itself, not only the port", "time-range": "it only works at some hours",
           "url": "it looks at the kind of web site", "vlan-id": "it looks at the VLAN number", "terminal": "it looks at the kind of device",
           "access-type": "it looks at how the user is connected", "device-classification": "it looks at the kind of device",
           "dscp": "it looks at the type-of-service bits"}
READ = ("security-policy", "ip address-set", "ip service-set", "firewall zone")      # the blocks that matter here
PROTO = {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58, "sctp": 132}


def blocks(text: str):
    """(heading words, line, [(words, line, depth)]) of every top-level command with the lines indented under it."""
    head, at, body = None, 0, []
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if s.startswith("#"):                         # the end of a block: some commands after it are indented too
            if head:
                yield head, at, body
            head, body = None, []
        if not s or s.startswith(("#", "<", "[", "return")):
            continue
        depth = len(raw) - len(raw.lstrip())
        if raw.count('"') % 2 and " ".join((head if depth and head else words(s))[:2]).startswith(READ):     # a password may hold any character
            raise ImportError_(f"line {n}: a quotation mark is never closed. Copy the text again")
        if depth and head is None and s.startswith("rule name "):
            raise ImportError_(f"line {n}: this rule stands under nothing. Copy the text again, from the line `security-policy`")
        if depth == 0:
            if head:
                yield head, at, body
            head, at, body = words(s), n, []
        elif head:
            body.append((words(s), n, depth))
    if head:
        yield head, at, body


class Reader:
    def __init__(self, text: str):
        self.addr, self.svc, self.zones, self.rules_raw, self.default = {}, {}, {}, [], "deny"
        self.seen_policy, self.inside, self.nat, self.factory = False, True, 0, set()
        for head, at, body in blocks(text):
            two = head[:2]
            if two == ["ip", "address-set"] and len(head) > 2:
                self.addr[head[2]] = [w for w, _, _ in body]
            elif two == ["ip", "service-set"] and len(head) > 2:
                self.svc[head[2]] = [w for w, _, _ in body]
            elif two == ["firewall", "zone"] and len(head) > 2:
                name = head[3] if head[2] == "name" and len(head) > 3 else head[2]
                self.zones[name] = ["".join(w[2:]) for w, _, _ in body if w[:2] == ["add", "interface"]]
            elif head[0] == "security-policy":
                self.policy(body)
            elif head[0] in ("nat-policy", "nat"):
                self.nat += sum(w[:2] == ["rule", "name"] for w, _, _ in body) or 1
            elif " ".join(head[:4]) == "default packet-filter intrazone enable":
                self.inside = False
            elif head[0] == "vsys" and len(head) > 2 and head[1] == "name":
                raise ImportError_(f"line {at}: this text has virtual systems. Copy the rules of one of them at a time")

    def policy(self, body: list):
        self.seen_policy, base = True, None
        for w, n, depth in body:
            if w[:2] == ["rule", "name"] and len(w) > 2:
                self.rules_raw.append((w[2], n, []))
                base = depth
            elif w[:2] == ["default", "action"] and len(w) > 2:
                self.default = "allow" if w[2] == "permit" else "deny"
            elif w[:3] == ["default", "packet-filter", "intrazone"]:
                self.inside = "enable" not in w
            elif base is not None and depth > base:
                self.rules_raw[-1][2].append(w)
            elif w[0] in ("group", "default", "undo"):
                continue
            elif self.rules_raw:                      # indentation lost while copying
                self.rules_raw[-1][2].append(w)

    # ---- objects
    def address(self, w: list, depth: int = 0) -> Side:
        """The words after `source-address`, or after `address <number>`."""
        if w[:1] == ["any"]:
            return Side(any=True)
        if w[:1] == ["address-set"] and len(w) > 1:
            out = Side()
            for name in w[1:]:
                out.add(self.address_set(name, depth))
            return out
        try:
            if w[0] == "range" and len(w) == 3:
                s = span(f"{w[1]}-{w[2]}")
            elif w[0] in ("ipv4", "ipv6"):
                return self.address(w[1:], depth)
            elif len(w) == 1 and w[0][0].isdigit() or len(w) == 1 and ":" in w[0]:
                s = span(w[0])
            elif len(w) == 3 and w[1] == "mask":
                s = masked(w[0], w[2])
            elif len(w) == 2:                         # a length, or a wildcard such as 0.0.0.255
                s = masked(w[0], w[1], wildcard=not w[1].isdigit())
            else:
                return Side(loose=[f"the address '{' '.join(w)}' is of a kind that a policy cannot say"])
        except (ValueError, IndexError):
            return Side(loose=[f"the address '{' '.join(w)}' could not be read"])
        return Side([("", (s,))])

    def address_set(self, name: str, depth: int) -> Side:
        if depth > MAX_DEPTH:
            return Side(loose=[f"the group '{name}' contains itself"])
        if name not in self.addr:
            return Side(loose=[f"the address set '{name}' is not defined in this text"])
        out = Side()
        for w in self.addr[name]:
            if w[0] == "description":
                continue
            if w[0] != "address":
                out.loose.append(f"the address set '{name}' has a line that is not known here: {' '.join(w[:3])}")
                continue
            w = w[1:]
            if len(w) > 1 and w[0].isdigit():
                w = w[1:]
            out.add(self.address(w, depth + 1))
        if out.empty:
            return Side(loose=[f"the address set '{name}' is empty"])
        if out.any or out.loose:
            return out
        return Side([(name, tuple(sorted({s for _, p in out.parts for s in p})))])

    def side(self, lines: list, key: str) -> Side:
        out, minus = Side(), Side()
        for w in lines:
            if w[0] == f"{key}-address":
                out.add(self.address(w[1:]))
            elif w[0] == f"{key}-address-exclude":
                minus.add(self.address(w[1:]))
            elif w[0] == f"{key}-zone":
                out.zones = [*(out.zones or []), *w[1:]]
        if out.zones and "any" in out.zones:
            out.zones = None
        if out.empty:                                 # a rule without the line is about every address
            out.any = True
        if minus.empty:
            return out
        if minus.loose or out.loose:
            return Side(loose=["it leaves out addresses that are not known: " + ", ".join(minus.loose + out.loose)], zones=out.zones)
        have = outside(()) if out.any else [s for _, p in out.parts for s in p]
        return Side([("", () if minus.any else common_part(have, outside([s for _, p in minus.parts for s in p])))], zones=out.zones)

    def service(self, name: str, depth: int = 0) -> Services:
        out = Services()
        if depth > MAX_DEPTH:
            out.unknown(f"the service set '{name}' contains itself")
        elif name in self.svc:
            for w in self.svc[name]:
                if w[0] == "description":
                    continue
                if w[0] != "service":
                    out.unknown(f"the service set '{name}' has a line that is not known here: {' '.join(w[:3])}")
                    continue
                w = w[1:]
                if len(w) > 1 and w[0].isdigit():
                    w = w[1:]
                if w[:1] == ["service-set"]:
                    for m in w[1:]:
                        out.add(self.service(m, depth + 1))
                else:
                    self.one_service(w, f"the service set '{name}'", out)
            if out.empty:
                out.unknown(f"the service set '{name}' is empty")
        elif name == "dns":                           # certain for UDP; Huawei's list of its own services is not at hand
            self.factory.add(name)
            out.known.append(Svc("udp", ((53, 53),)))
            out.unknown("the service 'dns' is not defined in this text, and it may include TCP", Svc("tcp", ((53, 53),)))
        elif name in FACTORY:
            if name != "any":
                self.factory.add(name)
            out.known += FACTORY[name]
        else:
            out.unknown(f"the service '{name}' is not defined in this text")
        return out

    @staticmethod
    def one_service(w: list, what: str, out: Services):
        """protocol tcp [source-port A [to B] ...] [destination-port C [to D] ...] | icmp-type N [N] | protocol 47"""
        if w[:1] != ["protocol"] or len(w) < 2:
            return out.unknown(f"{what} has a service that could not be read: {' '.join(w[:4])}")
        fields: dict = {}
        key = None
        for x in w[2:]:
            if x in ("source-port", "destination-port", "icmp-type", "icmpv6-type"):
                key = x
                fields[key] = []
            elif key is None:
                return out.unknown(f"{what} has a service that could not be read: {' '.join(w[:6])}")
            else:
                fields[key].append(x)

        def pairs(v):
            got, i = [], 0
            while i < len(v):
                hi = v[i + 2] if v[i + 1:i + 2] == ["to"] else v[i]
                got.append(port_pair(int(v[i]), int(hi)))
                i += 3 if hi is not v[i] or v[i + 1:i + 2] == ["to"] else 1
            return tuple(got)
        try:
            number = PROTO[w[1]] if w[1] in PROTO else int(w[1])
            base = protocol(number)
            if base is None:
                return out.unknown(f"{what} is about IP protocol {number}, which a policy has no name for")
            if base.proto in ("tcp", "udp", "sctp"):
                to, source = pairs(fields.get("destination-port", [])), pairs(fields.get("source-port", []))
                s = Svc(base.proto, to)
                if source and not any(lo <= 1 and hi == 65535 for lo, hi in source):
                    return out.unknown(f"{what} also looks at the sender's port", s)
                out.known.append(s)
            elif base.proto == "icmp":
                t = fields.get("icmp-type") or fields.get("icmpv6-type")
                got = icmp(int(t[0]), base.version) if t and t[0].isdigit() and len(t) == 1 else None
                if t and got is None:
                    return out.unknown(f"{what} is one ICMP message (type {' '.join(t)}) that a policy has no name for", base)
                out.known.append(got or base)
            else:
                out.known.append(base)
        except (ValueError, IndexError):
            out.unknown(f"{what} has a service that could not be read: {' '.join(w[:6])}")
        return None

    # ---- rules
    def rule(self, name: str, line: int, lines: list) -> Rule:
        if ["disable"] in lines:
            return Rule(name, line, skip="it is switched off on the Huawei")
        action = next((w[1] for w in reversed(lines) if w[0] == "action" and len(w) > 1), "")
        r = Rule(name, line, "deny" if action == "deny" else "allow", self.side(lines, "source"), self.side(lines, "destination"))
        if action not in ("permit", "deny"):
            r.either = True
            r.why.append("it has no action")
        for w in lines:
            if w[0] == "profile":
                r.notes.append("the Huawei also inspects the content (antivirus, web filter and so on) and may stop the connection later")
            elif w[0] == "service":
                if w[1:2] == ["protocol"]:
                    self.one_service(w[1:], "it", r.svcs)
                else:
                    for s in w[1:]:
                        r.svcs.add(self.service(s))
            elif w[0] in QUIET or re.fullmatch(r"(source|destination)-(zone|address|address-exclude)", w[0]) or w[1:] == ["any"]:
                continue
            else:
                r.why.append(DEPENDS.get(w[0]) or f"it uses the option '{w[0]}', which is not known here")
        if r.svcs.empty:
            r.svcs.known.append(Svc("all"))
        for s in (r.src, r.dst):
            if s.zones and "local" in s.zones:
                s.zones = [z for z in s.zones if z != "local"]
                if not s.zones:
                    r.skip = "it is about traffic to or from the Huawei itself (zone local), and this policy is about traffic that passes through"
                r.notes.append("the zone local (the Huawei itself) is left out of it")
        return r

    def table(self) -> Table:
        if not self.seen_policy or not self.rules_raw:
            raise ImportError_("there are no rules here: `security-policy` with `rule name ...` is missing. On the Huawei, run "
                               "`display current-configuration` and copy all of it")
        rules = [self.rule(*x) for x in self.rules_raw]
        for r in rules:
            for z in [*(r.src.zones or []), *(r.dst.zones or [])]:
                self.zones.setdefault(z, [])
        self.zones.pop("local", None)
        t = Table("security-policy", NAME, rules, self.default, self.zones)
        if self.inside and self.default == "deny":
            t.rules += [Rule(f"inside {z}", 0, "allow", Side(any=True, zones=[z]), Side(any=True, zones=[z]), Services([Svc("all")]), implied=True)
                        for z in self.zones]
            t.notes.append("a Huawei normally lets traffic inside one zone through, so a last rule was added for each zone. Check this on yours: "
                           "`default packet-filter intrazone enable` turns it off")
        if self.nat:
            t.notes.append(f"{plural(self.nat, 'address translation rule')} not converted")
        if self.factory:
            t.notes.append("the text does not define these services, so the usual values were used: " + ", ".join(sorted(self.factory)))
        return t


def read(text: str) -> list[Table]:
    return [Reader(text).table()]
