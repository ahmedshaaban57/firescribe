"""Palo Alto Networks (PAN-OS): a saved configuration (XML), or the output of `show` in configure mode, as `set` commands
(`set cli config-output-format set`) or with braces.

Read from the PAN-OS administrator's guide and web interface help (security policy rules, rule types, default rules,
services). Reads: security rules with their address and service objects, zones and the two default rules; one table for
each virtual system, or for each device group of a Panorama.
"""
from __future__ import annotations

import re
import xml.parsers.expat

from ..importer import ImportError_
from .common import MAX_DEPTH, Rule, Services, Side, Svc, Table, plural, port_pair, span

NAME = "Palo Alto Networks"
ACTION = {"allow": "allow", "deny": "deny", "drop": "deny", "reset-client": "reject", "reset-server": "reject", "reset-both": "reject"}
PREDEFINED = {"service-http": "80,8080", "service-https": "443"}
QUIET = {"description", "tag", "log-start", "log-end", "log-setting", "uuid", "group-tag", "icmp-unreachable", "qos", "loc"}
READ = {"from", "to", "source", "destination", "service", "application", "action", "disabled", "rule-type", "negate-source",
        "negate-destination"}
DEPENDS = {"source-user": "it is for some users only", "category": "it looks at the kind of web site", "schedule": "it only works at some hours",
           "source-hip": "it checks the state of the user's device", "destination-hip": "it checks the state of the user's device",
           "hip-profiles": "it checks the state of the user's device", "target": "Panorama sends it to some firewalls only",
           "source-imsi": "it looks at mobile network identities", "source-imei": "it looks at mobile network identities",
           "source-nw-slice": "it looks at mobile network identities"}
RULE_KEYS = QUIET | READ | set(DEPENDS) | {"profile-setting", "option"}
BASES = ("pre-rulebase", "rulebase", "post-rulebase")


class Node(dict):
    """A place in the configuration: children by name. A value is a child without children."""
    line = 0

    def at(self, *path) -> "Node":
        n = self
        for p in path:
            n = n.get(p) or Node()
        return n

    def child(self, name: str, line: int) -> "Node":
        if name not in self:
            self[name] = Node()
            self[name].line = line
        return self[name]

    def one(self, key: str, default: str = "") -> str:
        return next(iter(self.at(key)), default)


# ---- the three ways the same configuration is written --------------------------------------------------------------
def from_xml(text: str) -> Node:
    root = Node()
    stack, data = [root], []
    p = xml.parsers.expat.ParserCreate()

    def start(tag, attrs):
        data.clear()
        if tag == "member":
            stack.append(stack[-1])
        else:
            stack.append(stack[-1].child(attrs.get("name", "?") if tag == "entry" else tag, p.CurrentLineNumber))

    def end(tag):
        value, node = "".join(data).strip(), stack.pop()
        if value:
            node.child(value, p.CurrentLineNumber)
        data.clear()

    def refuse(*_):
        raise ImportError_("this XML defines its own entities, which a saved configuration never does")
    p.StartElementHandler, p.EndElementHandler, p.CharacterDataHandler, p.EntityDeclHandler = start, end, data.append, refuse
    try:
        p.Parse(text.encode("utf-8", "replace") if not text.lstrip().startswith("<?xml") else re.sub(r"^\s*<\?xml.*?\?>", "", text, flags=re.S).encode(), True)
    except xml.parsers.expat.ExpatError as e:
        raise ImportError_(f"line {e.lineno}: the XML is not complete ({xml.parsers.expat.errors.messages[e.code]}). Save the configuration "
                           "again and open the whole file") from None
    return root


TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|([\[\]{};])|([^\s\[\]{};"]+)|(")')


def _tokens(text: str):
    """(kind, text, line): kind "w" for a word, else the bracket itself."""
    line, at = 1, 0
    for m in TOKEN.finditer(text):
        line += text.count("\n", at, m.start())
        at = m.start()
        if m[4]:
            raise ImportError_(f"line {line}: a quotation mark is never closed, so the rest cannot be read. Copy the text again")
        yield (m[2], m[2], line) if m[2] else ("w", re.sub(r"\\(.)", r"\1", m[1]) if m[1] is not None else m[3], line)


def from_braces(text: str) -> Node:
    root = Node()
    stack, path, listing = [root], [], None

    def store(line, values):
        n = stack[-1]
        for w in path:
            n = n.child(w, line)
        for v in values:
            n.child(v, line)
        return n
    for kind, w, line in _tokens(text):
        if listing is not None and kind in "w]":
            if kind == "]":
                store(line, listing)
                listing, path = None, []
            else:
                listing.append(w)
        elif kind == "w":
            path.append(w)
        elif kind == "[":
            listing = []
        elif kind == "{":
            stack.append(store(line, ()))
            path = []
        elif kind == ";":
            if path:
                store(line, ())
            path = []
        elif kind == "}" and len(stack) > 1:
            stack.pop()
        else:
            raise ImportError_(f"line {line}: '{w}' is out of place. Copy the text again")
    if len(stack) > 1 or listing is not None:
        raise ImportError_("the text stops in the middle of a block: a closing brace is missing. Copy all of it again")
    return root


COMMAND = re.compile(r"\s*((set|delete|commit|exit|quit|top|up|move|rename|copy|override|edit|show|run|request|configure|save|load)\b|#|\[edit|\S+@\S+[>#])")


def from_set(text: str) -> Node:
    root, before = Node(), ""
    for i, raw in enumerate(text.splitlines(), 1):
        if raw.strip() and len(before) >= 79 and not COMMAND.match(raw):
            raise ImportError_(f"line {i}: the terminal cut a long command in two. Run `set cli terminal width 500` on the Palo Alto and copy "
                               "the answer again")
        before = raw if re.match(r"\s*set\s", raw) else ""
        verb = (raw.split() or [""])[0]
        if verb in ("move", "rename", "copy", "override", "delete") and re.search(r"\b(rulebase|address|address-group|service|service-group|zone)\b", raw):
            if verb != "delete":                      # a script of changes, not a configuration
                raise ImportError_(f"line {i}: `{verb}` changes a configuration that is not in this text. Run `show` on the Palo Alto afterwards, "
                                   "and copy its answer")
            n, path = root, [w for k, w, _ in _tokens(raw) if k == "w"][1:]
            for w in path[:-1]:
                n = n.at(w)
            n.pop(path[-1], None)
            continue
        toks = [(k, w) for k, w, _ in _tokens(raw)] if verb == "set" else []
        if any(k in "{}" for k, _ in toks):
            raise ImportError_(f"line {i}: a brace in a `set` command")
        # group "[ a b ]" into one item
        items, listing = [], None
        for k, w in toks[1:]:
            if k == "[":
                listing = []
            elif k == "]":
                if listing is None:
                    raise ImportError_(f"line {i}: ']' without '['")
                items.append(listing)
                listing = None
            elif listing is not None:
                listing.append(w)
            else:
                items.append(w)
        if listing is not None:
            raise ImportError_(f"line {i}: the list is cut off, its ']' is missing. Copy the text again")
        at = next((j + 3 for j in range(len(items) - 2) if items[j] == "security" and items[j + 1] == "rules" and j and items[j - 1] in BASES), None)
        for path in _pairs(items, at) if at is not None else [items]:
            n = root
            for j, x in enumerate(path):
                if isinstance(x, list):
                    for v in x:
                        n.child(v, i)
                else:
                    n = n.child(x, i)
    return root


def _pairs(items: list, at: int) -> list:
    """`set rulebase security rules R from a to b action allow`: one line may set several fields of a rule."""
    head, rest, out = items[:at], items[at:], []
    while rest:
        n = 2
        while n < len(rest) and not (isinstance(rest[n], str) and rest[n] in RULE_KEYS):
            n += 1
        out.append(head + rest[:n])
        rest = rest[n:]
    return out or [head]


# ---- meaning -------------------------------------------------------------------------------------------------------
def _find(node: Node, key: str, depth: int = 5):
    if key in node:
        yield node[key]
    elif depth:
        for k, c in node.items():
            if k not in ("address", "service", "rulebase"):
                yield from _find(c, key, depth - 1)


def _has_rules(n: Node) -> bool:
    return any(n.at(b, "security", "rules") for b in BASES)


class Reader:
    def __init__(self, scope: Node, shared: Node, title: str, panorama: bool):
        self.scope, self.shared, self.title, self.panorama = scope, shared, title, panorama

    def find(self, kind: str, name: str) -> Node | None:
        for place in (self.scope, self.shared):
            if name in place.at(kind):
                return place[kind][name]
        return None

    def table(self) -> Table:
        order = ([(self.shared, "pre-rulebase"), (self.scope, "pre-rulebase"), (self.scope, "rulebase"), (self.scope, "post-rulebase"),
                  (self.shared, "post-rulebase")] if self.scope is not self.shared else [(self.scope, b) for b in BASES])
        raw = [(n, r) for place, b in order for n, r in place.at(b, "security", "rules").items()]
        zones = {z: [i for kind in ("layer3", "layer2", "virtual-wire", "tap", "tunnel") for i in v.at("network", kind)]
                 for z, v in self.scope.at("zone").items()}
        self.zones_known = bool(zones)
        for _, r in raw:
            for z in [*r.at("from"), *r.at("to")]:
                if z not in ("any", "multicast"):
                    zones.setdefault(z, [])
        self.zones = zones
        t = Table(self.title, NAME, [x for n, r in raw for x in self.rule(n, r)], zones=zones)
        self.defaults(t)
        nat = [r for place, b in order for r in place.at(b, "nat", "rules").values() if r.one("disabled") != "yes"]
        if nat:
            t.notes.append(f"{plural(len(nat), 'address translation rule')} not converted")
        if any("destination-translation" in r or "dynamic-destination-translation" in r for r in nat):
            t.notes.append("for port forwarding, a Palo Alto rule names the public address and the inside zone. Test such a connection the same way")
        if self.panorama:
            t.notes.append("this is a Panorama: rules written on the firewall itself, or in a parent device group, are not in this text")
        if not self.zones_known:
            t.notes.append("the text does not list the zones, so only zones named in a rule are known")
        return t

    def defaults(self, t: Table):
        def action(name, normal):
            for place, b in ((self.scope, "rulebase"), (self.scope, "post-rulebase"), (self.shared, "post-rulebase")):
                a = place.at(b, "default-security-rules", "rules", name).one("action")
                if a:
                    return ACTION.get(a, "deny")
            return normal
        within, between = action("intrazone-default", "allow"), action("interzone-default", "deny")
        t.default = "allow" if between == "allow" else "deny"
        if within != t.default:
            t.rules += [Rule(f"intrazone-default {z}", 0, within, Side(any=True, zones=[z]), Side(any=True, zones=[z]), Services([Svc("all")]),
                             implied=True) for z in self.zones]
        t.notes.append(f"Palo Alto's own last rules were added: inside one zone everything is {'allowed' if within == 'allow' else 'blocked'}, and "
                       f"between zones everything else is {'allowed' if between == 'allow' else 'blocked'}")

    # ---- objects
    def address(self, name: str, depth: int = 0) -> Side:
        if name == "any":
            return Side(any=True)
        if depth > MAX_DEPTH:
            return Side(loose=[f"the group '{name}' contains itself"])
        a, g = self.find("address", name), self.find("address-group", name)
        if a is not None:
            text = a.one("ip-netmask") or a.one("ip-range")
            if not text:
                kind = next((k for k in ("fqdn", "ip-wildcard") if k in a), "")
                return Side(loose=[f"'{name}' is a domain name" if kind == "fqdn" else f"'{name}' is not a list of addresses"])
            try:
                s = span(text)
                return Side([(name, (s,))])
            except ValueError:
                return Side(loose=[f"the address '{name}' could not be read"])
        if g is not None:
            out = Side()
            for m in g.at("static"):
                out.add(self.address(m, depth + 1))
            if out.empty:
                return Side(loose=[f"the group '{name}' " + ("fills itself by tags" if "dynamic" in g else "is empty")])
            if out.any or out.loose:
                return out
            return Side([(name, tuple(sorted({s for _, p in out.parts for s in p})))])
        try:
            return Side([("", (span(name),))])
        except ValueError:
            what = "is a list from the internet" if self.find("external-list", name) is not None else \
                "is not defined in this text (a country, a list from the internet or a missing object)"
            return Side(loose=[f"'{name}' {what}"])

    def service(self, name: str, depth: int = 0) -> Services:
        out = Services()
        s, g = self.find("service", name), self.find("service-group", name)
        if depth > MAX_DEPTH:
            out.unknown(f"the service group '{name}' contains itself")
        elif s is not None:
            for p in s.at("protocol"):
                body = s.at("protocol", p)
                if p in ("tcp", "udp", "sctp"):
                    self.ports(out, name, p, ",".join(body.at("port")), ",".join(body.at("source-port")))
                else:
                    out.unknown(f"the service '{name}' is of the type {p}")
            if out.empty:
                out.unknown(f"the service '{name}' has no ports that could be read")
        elif g is not None:
            for m in g.at("members"):
                out.add(self.service(m, depth + 1))
            if out.empty:
                out.unknown(f"the service group '{name}' is empty")
        elif name == "any":
            out.known.append(Svc("all"))
        elif name == "application-default":
            out.unknown("each application may only use its own usual ports (`application-default`)")
        elif name in PREDEFINED:
            self.ports(out, name, "tcp", PREDEFINED[name], "")
        else:
            out.unknown(f"the service '{name}' is not defined in this text")
        return out

    @staticmethod
    def ports(out: Services, name: str, proto: str, ports: str, source: str):
        try:
            pairs = tuple(port_pair(*(int(x) for x in (p.split("-") * 2)[:2])) for p in ports.split(",") if p.strip())
        except ValueError:
            pairs = ()
        if not pairs:
            out.unknown(f"the ports of the service '{name}' could not be read", Svc(proto))
        elif source and source not in ("0-65535", "1-65535"):
            out.unknown(f"the service '{name}' also looks at the sender's port", Svc(proto, pairs))
        else:
            out.known.append(Svc(proto, pairs))

    # ---- rules
    def rule(self, name: str, r: Node) -> list[Rule]:
        if r.one("disabled") == "yes":
            return [Rule(name, r.line, skip="it is switched off on the Palo Alto")]
        act = r.one("action")
        base = Rule(name, r.line, ACTION.get(act, "allow"))
        if act not in ACTION:
            base.either = True
            base.why.append(f"its action is '{act}'" if act else "it has no action")
        for key, v in r.items():
            if key in READ | QUIET or set(v) <= {"any", "no", "none"}:
                continue
            if key == "profile-setting":
                base.notes.append("the Palo Alto also inspects the content (antivirus, web filter and so on) and may stop the connection later")
            elif key != "option":
                base.why.append(DEPENDS.get(key) or f"it uses the option '{key}', which is not known here")
        apps = [a for a in r.at("application") if a != "any"]
        if apps:
            base.why.append("it recognises the application itself (" + ", ".join(apps[:6]) + (" ..." if len(apps) > 6 else "") + "), not only the port")
        elif "application" not in r:
            base.why.append("it names no application")
        for s in r.at("service"):
            base.svcs.add(self.service(s))
        if base.svcs.empty:
            base.why.append("it names no service")
        for side, key in ((base.src, "source"), (base.dst, "destination")):
            side.negate = r.one(f"negate-{key}") == "yes"
            for a in r.at(key):
                side.add(self.address(a))
            if side.empty:
                side.loose.append(f"it does not say the {key} address")
        kind = r.one("rule-type", "universal")
        froms, tos = [z for z in r.at("from")], [z for z in r.at("to")]
        if not froms or not (tos or kind == "intrazone"):
            base.why.append("it does not name both zones")
        out = []
        for a, b in self.ways(kind, froms, tos, base):
            out.append(Rule(name, r.line, base.action, Side(base.src.parts, base.src.any, base.src.loose, base.src.negate, a),
                            Side(base.dst.parts, base.dst.any, base.dst.loose, base.dst.negate, b), base.svcs, base.why, base.notes, either=base.either))
        return out or [Rule(name, r.line, skip="no traffic can match it: it is only for traffic between zones, and names one zone")]

    def ways(self, kind: str, froms: list, tos: list, base: Rule) -> list[tuple]:
        """The pairs of (arrives in, leaves by) that the rule is about."""
        a, b = (None if not z or "any" in z else z for z in (froms, tos))
        if kind == "universal":
            return [(a, b)]
        if (a is None or (b is None and kind == "interzone")) and not self.zones_known:
            base.why.append("it is about every zone, and the text does not list the zones")
            return [(a, b if kind == "interzone" else None)]
        every = list(self.zones)
        if kind == "intrazone":
            return [([z], [z]) for z in a or every]
        if kind == "interzone":
            return [([z], other) for z in a or every if (other := [x for x in b or every if x != z])]
        base.why.append(f"its type is '{kind}'")
        return [(a, b)]


def read(text: str) -> list[Table]:
    first = text.lstrip()
    if first.startswith("<"):
        root = from_xml(text)
    elif re.search(r"^\s*set\s", text, re.M):
        root = from_set(text)
    else:
        root = from_braces(text)
    shared = next(_find(root, "shared"), Node())
    out = []
    for group, what in (("device-group", "device group"), ("vsys", "virtual system")):
        for box in _find(root, group):
            out += [Reader(n, shared, f"{what} {name}", group == "device-group").table() for name, n in box.items() if _has_rules(n)]
    if not out and _has_rules(root):
        out.append(Reader(root, shared, "security rules", False).table())
    if not out and _has_rules(shared):
        out.append(Reader(shared, shared, "shared rules", True).table())
    if not out:
        raise ImportError_("there are no security rules here. In configure mode, run `show` and copy all of it, or open a saved configuration (XML)")
    return out
