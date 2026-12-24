"""Fortinet FortiGate: the text of `show` or `show full-configuration`, or a backup file.

Read from the FortiOS CLI reference (config firewall policy, address, addrgrp, service custom, service group; config
system zone). Reads: IPv4 and IPv6 firewall policies, their address and service objects, zones. One table for each VDOM.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..importer import ImportError_
from .common import (MAX_DEPTH, TOP, Rule, Services, Side, Svc, Table, common_part, icmp, masked, outside, plural, port_pair, protocol,
                     span)

NAME = "Fortinet FortiGate"
# Services every FortiGate has from the factory. Used only when the text does not define the name itself.
FACTORY = {
    "ALL": [Svc("all")], "ANY": [Svc("all")], "ALL_TCP": [Svc("tcp", ((1, 65535),))], "ALL_UDP": [Svc("udp", ((1, 65535),))],
    "ALL_ICMP": [Svc("icmp", (), 4)], "ALL_ICMP6": [Svc("icmp", (), 6)], "PING": [Svc("icmp", ((8, 8),), 4)],
    "PING6": [Svc("icmp", ((8, 8),), 6)],
    "GRE": [Svc("gre")], "AH": [Svc("ah")], "ESP": [Svc("esp")], "OSPF": [Svc("ospf")],
    **{n: [Svc("tcp", ((p, p),))] for n, p in {"HTTP": 80, "HTTPS": 443, "SSH": 22, "TELNET": 23, "FTP": 21, "SMTP": 25, "SMTPS": 465,
                                                "POP3": 110, "POP3S": 995, "IMAP": 143, "IMAPS": 993, "RDP": 3389, "SMB": 445,
                                                "LDAP": 389, "MYSQL": 3306, "BGP": 179}.items()},
    **{n: [Svc("udp", ((p, p),))] for n, p in {"SYSLOG": 514, "TFTP": 69, "LDAP_UDP": 389}.items()},
    **{n: [Svc("tcp", ((p, p),)), Svc("udp", ((p, p),))] for n, p in {"DNS": 53, "NTP": 123, "KERBEROS": 88}.items()},
    "SNMP": [Svc("tcp", ((161, 162),)), Svc("udp", ((161, 162),))], "DHCP": [Svc("udp", ((67, 68),))],
}
# Values that mean "this option is not used", as `show full-configuration` prints them.
OFF = {"", "disable", "none", "0", "0x00", "0000-00-00 00:00:00", "::/0", "0.0.0.0", "0.0.0.0 0.0.0.0", "unspecified", "use-global"}
# Options of a policy that do not change which connections it is about.
QUIET = {"name", "uuid", "comments", "label", "global-label", "status", "action", "schedule", "service", "nat", "ippool", "poolname", "poolname6",
         "fixedport", "permit-any-host", "permit-stun-host", "logtraffic", "logtraffic-start", "capture-packet", "auto-asic-offload",
         "np-acceleration", "inspection-mode", "utm-status", "profile-type", "session-ttl", "tcp-mss-sender", "tcp-mss-receiver",
         "timeout-send-rst", "schedule-timeout", "firewall-session-dirty", "send-deny-packet", "anti-replay", "delay-tcp-npu-session",
         "traffic-shaper", "traffic-shaper-reverse", "per-ip-shaper", "diffserv-forward", "diffserv-reverse", "diffservcode-forward",
         "diffservcode-rev", "diffserv-copy", "vlan-cos-fwd", "vlan-cos-rev", "dynamic-shaping", "passive-wan-health-measurement",
         "wccp", "replacemsg-override-group", "http-policy-redirect", "ssh-policy-redirect", "webproxy-profile", "geoip-match",
         "geoip-anycast", "match-vip", "tcp-session-without-syn", "tcp-timeout-pid", "udp-timeout-pid", "port-preserve", "cgn-eif",
         "cgn-eim", "cgn-session-quota", "cgn-resource-quota", "cgn-log-server-grp", "pcp-outbound", "pcp-inbound", "nat46", "nat64",
         "natip", "natinbound", "natoutbound", "inbound", "outbound", "srcintf", "dstintf", "srcaddr", "dstaddr", "srcaddr6", "dstaddr6",
         "srcaddr-negate", "dstaddr-negate", "srcaddr6-negate", "dstaddr6-negate", "service-negate", "reputation-direction",
         "reputation-direction6", "ztna-tags-match-logic", "ztna-policy-redirect", "tos-mask", "tos-negate", "email-collect",
         "ssl-ssh-profile", "profile-protocol-options", "port-random", "radius-ip-auth-bypass", "dsri", "block-notification",
         "app-monitor", "log-http-transaction", "sctp-filter-profile"}
PROFILES = {"av-profile", "webfilter-profile", "dnsfilter-profile", "emailfilter-profile", "dlp-profile", "dlp-sensor", "file-filter-profile",
            "ips-sensor", "application-list", "voip-profile", "ips-voip-filter", "waf-profile", "ssh-filter-profile", "icap-profile",
            "cifs-profile", "videofilter-profile", "virtual-patch-profile", "casb-profile", "diameter-filter-profile", "profile-group",
            "mms-profile", "gtp-profile", "spamfilter-profile", "casi-profile"}
ABOUT = {"groups": "it is for some user groups only", "users": "it is for some users only", "fsso-groups": "it is for some user groups only",
         "internet-service": "it uses Fortinet's own list of internet services",
         "internet-service-src": "it uses Fortinet's own list of internet services",
         "policy-expiry": "it has an end date", "tos": "it looks at the type-of-service bits",
         "vlan-filter": "it looks at the VLAN number", "match-vip-only": "it is only for traffic changed by a virtual IP",
         "ztna-status": "it uses zero-trust checks", "reputation-minimum": "it uses Fortinet's reputation scores"}
TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|\n|[^\s"]+|(")', re.S)


@dataclass
class Node:
    """One `edit` entry, or one `config` block without entries."""
    line: int = 0
    sets: dict = field(default_factory=dict)          # option -> (values, line)
    tables: dict = field(default_factory=dict)        # config path -> {entry name: Node}

    def get(self, key: str, default=()) -> list:
        return self.sets.get(key, (list(default), 0))[0]

    def one(self, key: str, default: str = "") -> str:
        v = self.get(key)
        return v[0] if v else default

    def on(self, key: str) -> bool:
        return self.one(key) == "enable"

    def table(self, path: str) -> dict:
        return self.tables.get(path, {})


def tree(text: str) -> Node:
    """config / edit / set / next / end as nested nodes."""
    root, n, line = Node(), 1, []
    stack = [("top", root, "")]                       # (kind, node, config path)

    def command(w, at):
        kind, node, path = stack[-1]
        if w[0] == "config":
            if kind == "config":                      # `config members` right under `config system sdwan`
                node = node.tables[path].setdefault("", Node(at))
            stack.append(("config", node, " ".join(w[1:])))
            node.tables.setdefault(stack[-1][2], {})
        elif w[0] == "edit" and kind == "config" and len(w) > 1:
            new = node.tables[path].setdefault(w[1], Node(at))
            stack.append(("edit", new, path))
        elif w[0] == "next" and kind == "edit":
            stack.pop()
        elif w[0] == "end" and kind != "top":
            if kind == "edit":                        # `end` also closes an entry
                stack.pop()
            stack.pop()
        elif w[0] in ("set", "unset", "append") and len(w) > 1:
            if kind == "config":                      # options right under `config`
                node = node.tables[path].setdefault("", Node(at))
            if w[0] == "append":
                w = [*w[:2], *node.get(w[1]), *w[2:]]
            if w[0] == "unset":
                node.sets.pop(w[1], None)
            else:
                node.sets[w[1]] = (w[2:], at)
        elif w[0] in ("edit", "next", "end", "set", "unset", "append"):
            raise ImportError_(f"line {at}: '{' '.join(w[:3])}' is not inside a `config` block. Copy the text again, from the `config` line")
        elif kind != "top":                           # not a command of a FortiGate, so it would not have taken effect there either
            node.sets.setdefault(f"{w[0]} (without set)", (w[1:] or ["?"], at))
    at = 1
    for m in TOKEN.finditer(text):
        tok = m[0]
        if m[1]:
            raise ImportError_(f"line {n}: a quotation mark is never closed, so the rest cannot be read. Copy the text again")
        if tok == "\n":
            if line and not line[0].startswith("#"):
                command(line, at)
            line = []
            n += 1
            at = n
            continue
        if not line:
            at = n
        line.append(re.sub(r"\\(.)", r"\1", tok[1:-1], flags=re.S) if tok[0] == '"' and len(tok) > 1 else tok)
        n += tok.count("\n")
    if line and not line[0].startswith("#"):
        command(line, at)
    if len(stack) > 1:
        raise ImportError_(f"the text stops in the middle of `config {stack[-1][2]}`: its `end` is missing. Copy it again, to the last `end`")
    return root


class Reader:
    def __init__(self, scope: Node, shared: Node | None, title: str):
        self.scope, self.shared, self.title, self.factory = scope, shared, title, set()

    def objects(self, path: str) -> dict:
        both = {**(self.shared.table(path) if self.shared else {}), **self.scope.table(path)}
        return {n: x for n, x in both.items() if n}

    def tables(self) -> Table | None:
        policies = self.scope.table("firewall policy")
        old6 = self.scope.table("firewall policy6")
        if not policies and not old6:
            return None
        self.addr = {4: self.objects("firewall address"), 6: self.objects("firewall address6")}
        self.group = {4: self.objects("firewall addrgrp"), 6: self.objects("firewall addrgrp6")}
        self.vips = {n for v in ("vip", "vipgrp", "vip6", "vipgrp6", "vip46", "vip64") for n in self.objects(f"firewall {v}")}
        self.custom, self.sgroup = self.objects("firewall service custom"), self.objects("firewall service group")
        zones = {n: z.get("interface") for n, z in self.objects("system zone").items() if n}
        for path in ("system sdwan", "system virtual-wan-link"):
            for n, z in self.scope.table(path).items():
                members = [m.one("interface") for m in z.table("members").values()]
                if n == "" and any(members):
                    zones.setdefault("virtual-wan-link", [m for m in members if m])
        rules = [r for pid, p in policies.items() for r in self.policy(pid, p)]
        rules += [r for pid, p in old6.items() for r in self.policy(pid, p, only6=True)]
        t = Table(self.title, NAME, rules, zones=zones)
        t.dual = bool(old6) or any(p.get("srcaddr6") or p.get("dstaddr6") for p in policies.values())
        for z, node in self.objects("system zone").items():
            if node.one("intrazone") == "allow" and z:
                t.rules.insert(0, Rule(f"inside {z}", node.line, "allow", Side(any=True, zones=[z]), Side(any=True, zones=[z]), Services([Svc("all")]),
                                       why=[f"the zone {z} lets its own networks reach each other (`set intrazone allow`)"], implied=True))
        self.notes(t, policies)
        return t

    def notes(self, t: Table, policies: dict):
        nat = sum(p.on("nat") for p in policies.values())
        if nat:
            t.notes.append(f"not converted: `set nat enable` on {plural(nat, 'rule')}. It hides the sender's address and does not change what is allowed")
        if self.vips:
            t.notes.append(f"{plural(len(self.vips), 'virtual IP')} (port forwarding) not converted. On some FortiOS versions a blocking rule "
                           "does not stop traffic that came through one")
        for path, what in (("firewall local-in-policy", "rules for traffic to the FortiGate itself"), ("firewall multicast-policy", "multicast rules"),
                           ("firewall DoS-policy", "flood protection rules"), ("firewall proxy-policy", "proxy rules"),
                           ("firewall interface-policy", "interface rules"), ("firewall central-snat-map", "address translation rules"),
                           ("router policy", "routing rules")):
            n = len([x for x in self.scope.table(path) if x])
            if n:
                t.notes.append(f"not read: {n} {what}")
        if self.scope.table("firewall security-policy"):
            t.notes.append("not read: this FortiGate also has `config firewall security-policy` (policy-based mode), which can block more")
        if self.factory:
            t.notes.append("the text does not define these services, so the factory values were used: " + ", ".join(sorted(self.factory)))
        if not t.dual:
            t.notes.append("only IPv4 is covered: the rules name no IPv6 addresses")

    # ---- objects
    def address(self, name: str, v: int, depth: int = 0) -> Side:
        """One name of an address list, for IP version v."""
        if name in self.vips:
            return Side(loose=[f"'{name}' is a virtual IP (port forwarding)"])
        a, g = self.addr[v].get(name), self.group[v].get(name)
        if depth > MAX_DEPTH:
            return Side(loose=[f"the group '{name}' contains itself"])
        if g is not None:
            return self.members(name, g, v, depth)
        if a is None:
            if name in ("all", "any"):
                return Side(any=True)
            return Side(loose=[f"the address '{name}' is not defined in this text"])
        kind = a.one("type", "ipmask" if v == 4 else "ipprefix")
        try:
            if kind == "ipmask" and v == 4:
                s = a.get("subnet") or ["0.0.0.0", "0.0.0.0"]
                spans = (masked(*s) if len(s) == 2 else span(s[0]),)
            elif kind == "iprange":
                spans = (span(f"{a.one('start-ip')}-{a.one('end-ip')}"),)
            elif kind == "ipprefix" and v == 6:
                spans = (span(a.one("ip6", "::/0")),)
            else:
                what = {"fqdn": "a domain name", "geography": "a country", "mac": "a list of hardware (MAC) addresses"}.get(kind)
                return Side(loose=[f"'{name}' is {what}" if what else f"'{name}' is not a list of addresses (its type is {kind})"])
        except (ValueError, TypeError):
            return Side(loose=[f"the address '{name}' could not be read"])
        return Side(any=True) if spans == ((v, 0, TOP[v]),) else Side([(name, spans)])

    def members(self, name: str, g: Node, v: int, depth: int) -> Side:
        def together(key):
            out = Side()
            for m in g.get(key):
                out.add(self.address(m, v, depth + 1))
            return out
        got = together("member")
        if got.empty:
            return Side(loose=[f"the group '{name}' is empty"])
        if g.on("exclude"):
            minus = together("exclude-member")
            if minus.loose or got.loose:
                return Side(loose=[f"the group '{name}' leaves out addresses that are not known: {', '.join(minus.loose + got.loose)}"])
            have = ((v, 0, TOP[v]),) if got.any else [s for _, p in got.parts for s in p]
            left = () if minus.any else common_part(have, outside([s for _, p in minus.parts for s in p], (v,)))
            return Side([(name, left)])
        if got.any or got.loose:
            return got
        return Side([(name, tuple(sorted({s for _, p in got.parts for s in p})))])

    def service(self, name: str, depth: int = 0) -> Services:
        out = Services()
        if depth > MAX_DEPTH:
            out.unknown(f"the service group '{name}' contains itself")
        elif name in self.sgroup:
            for m in self.sgroup[name].get("member"):
                out.add(self.service(m, depth + 1))
            if out.empty:
                out.unknown(f"the service group '{name}' is empty")
        elif name in self.custom:
            self.one_service(name, self.custom[name], out)
        elif name in FACTORY:
            self.factory.add(name)
            out.known += FACTORY[name]
        else:
            out.unknown(f"the service '{name}' is not defined in this text")
        return out

    def one_service(self, name: str, s: Node, out: Services):
        for key, what in (("iprange", "its own addresses"), ("fqdn", "a domain name"), ("app-service-type", "applications"),
                          ("application", "applications"), ("app-category", "applications")):
            v = " ".join(s.get(key))
            if v not in OFF:
                return out.unknown(f"the service '{name}' also looks at {what}")
        proto = s.one("protocol", "TCP/UDP/SCTP")
        if s.one("proxy") == "enable":
            return out.unknown(f"the service '{name}' is for the proxy")
        if proto in ("ICMP", "ICMP6"):
            v = 6 if proto == "ICMP6" else 4
            t, code = s.one("icmptype"), s.one("icmpcode")
            if not t:
                out.known.append(Svc("icmp", (), v))
                return None
            got = icmp(int(t), v) if t.isdigit() else None
            if got is None or code:
                return out.unknown(f"the service '{name}' is one ICMP message (type {t}{', code ' + code if code else ''}) that a policy has no name for",
                                   got or Svc("icmp", (), v))
            out.known.append(got)
        elif proto == "IP":
            n = s.one("protocol-number", "0")
            got = Svc("all") if n == "0" else protocol(int(n)) if n.isdigit() else None
            if got is None:
                return out.unknown(f"the service '{name}' is IP protocol {n}, which a policy has no name for")
            out.known.append(got)
        elif proto in ("TCP/UDP/SCTP", "TCP/UDP/UDP-Lite/SCTP"):
            before = len(out.known) + len(out.maybe)
            for p in ("tcp", "udp", "sctp"):
                for item in s.get(f"{p}-portrange"):
                    to, _, source = item.partition(":")
                    try:
                        pair = port_pair(*(int(x) for x in (to.split("-") * 2)[:2]))
                    except ValueError:
                        out.unknown(f"the ports '{item}' of the service '{name}' could not be read", Svc(p))
                        continue
                    if source and source not in ("0-65535", "1-65535"):
                        out.unknown(f"the service '{name}' also looks at the sender's port", Svc(p, (pair,)))
                    else:
                        out.known.append(Svc(p, (pair,)))
            if s.get("udplite-portrange") or len(out.known) + len(out.maybe) == before:
                out.unknown(f"the service '{name}' has no ports that could be read")
        else:
            out.unknown(f"the service '{name}' is of the type {proto}")
        return None

    # ---- policies
    def policy(self, pid: str, p: Node, only6: bool = False) -> list[Rule]:
        name = p.one("name") or f"policy-{pid}"
        if p.one("status") == "disable":
            return [Rule(name, p.line, skip="it is switched off on the FortiGate")]
        act = p.one("action", "deny")
        base = Rule(name, p.line, {"accept": "allow", "deny": "deny"}.get(act, "allow"))
        if act not in ("accept", "deny"):
            base.why.append(f"its action is '{act}'")
        if act == "deny" and p.on("send-deny-packet"):
            base.action = "reject"
        for key, (values, _) in p.sets.items():
            v = " ".join(values)
            if key in QUIET or v in OFF:
                continue
            if key in PROFILES:
                base.notes.append("the FortiGate also inspects the content (antivirus, web filter and so on) and may stop the connection later")
            elif key == "policy-expiry-date" or key == "policy-expiry-date-utc":
                continue
            else:
                base.why.append(ABOUT.get(key) or ABOUT.get(re.sub(r"-(name|id|group|custom|custom-group|fortiguard|negate|status)$", "", key))
                                or f"it uses the option '{key}', which is not known here")
        if p.one("schedule", "always") != "always":
            base.why.append(f"it only works at some hours (schedule '{p.one('schedule')}')")
        if p.one("tos-mask") not in OFF and "tos" not in p.sets:
            base.why.append(ABOUT["tos"])
        listed = [any(p.on(k) or p.one("reputation-minimum", "0") not in OFF for k in ks)   # then these are not used
                  for ks in (("internet-service-src", "internet-service6-src"), ("internet-service", "internet-service6"))]
        for s in () if listed[1] else p.get("service"):
            base.svcs.add(self.service(s))
        if base.svcs.empty and not listed[1]:
            base.why.append("it names no service")
        if p.on("service-negate"):
            base.why.append("it is about every service except the named ones")
            base.svcs = Services(maybe=[Svc("all")])
        zones = [None if "any" in (z := p.get(k)) else z for k in ("srcintf", "dstintf")]
        for z, k in zip(zones, ("srcintf", "dstintf")):
            if z == []:
                base.why.append(f"it does not say where the traffic {'arrives' if k == 'srcintf' else 'leaves'}")
        zones = [z or None for z in zones]
        out = []
        versions = [6] if only6 else [4, 6] if p.get("srcaddr6") or p.get("dstaddr6") else [4]
        if versions == [4, 6] and not (p.get("srcaddr") or p.get("dstaddr")):
            versions = [6]
        for v in versions:
            six = "6" if v == 6 and not only6 else ""
            sides = []
            for key, zone, by_list in zip(("srcaddr", "dstaddr"), zones, listed):
                side = Side(zones=zone, negate=p.on(f"{key}{six}-negate"))
                for a in () if by_list else p.get(key + six):
                    side.add(self.address(a, v))
                if side.empty and not by_list:
                    side.loose.append(f"it does not say the {'source' if key == 'srcaddr' else 'destination'} address")
                sides.append(self.only(side, v))
            out.append(Rule(name, p.line, base.action, *sides, base.svcs, list(base.why), base.notes))
        return out

    @staticmethod
    def only(side: Side, v: int) -> Side:
        """`all` in an IPv4 list means every IPv4 address, not every address."""
        if side.negate and not side.loose:
            left = () if side.any else outside([s for _, p in side.parts for s in p], (v,))
            return Side([("", left)], zones=side.zones)
        if side.any:
            side.any, side.parts = False, [("", ((v, 0, TOP[v]),))]
        return side


def read(text: str) -> list[Table]:
    root = tree(text)
    if root.table("vdom"):
        shared = next(iter(root.table("global").values()), None) if "global" in root.tables else None
        scopes = [(f"VDOM {n}", node, shared) for n, node in root.table("vdom").items() if n]
    else:
        scopes = [("firewall policy", root, None)]
    tables = [t for title, node, shared in scopes if (t := Reader(node, shared, title).tables())]
    if not tables:
        raise ImportError_("there are no rules here: `config firewall policy` is missing or empty. On the FortiGate, run `show` and copy all of it")
    return tables
