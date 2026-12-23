"""Line-oriented parser for the .pol policy format.

Grammar (one statement per line, '#' starts a comment):

    policy    <name>
    direction forward
    default   allow | deny
    stateful  yes | no                       (optional, default yes)
    family    ipv4 | dual                    (optional, default ipv4; dual adds IPv6)
    log_default yes | no                     (optional, default no; log what the default action decides)
    log_group <0-65535>                      (optional; send logs to nflog group N (ulogd2, tcpdump -i nflog:N)
                                              instead of the kernel log)
    net  <name> = <addr> [, <addr> ...]      addr: a.b.c.d/len | a.b.c.d
    port <name> = <port> [, <port> ...]      port: N | LO-HI
    zone <name> = <interface> [, <interface> ...]
    rule <ID> allow|deny tcp|udp from <src> to <dst> port <port-list> [log] [expires YYYY-MM-DD]
    rule <ID> allow|deny icmp from <src> to <dst> type <type-list> [log] [expires YYYY-MM-DD]
        <src>, <dst>:  <address-list> [in <zone-list>]  |  <zone-list>

    A zone is a name for the network cards (interfaces) of one part of the network. `from lan` means
    "arrived through an interface of lan", `to wan` means "leaves through an interface of wan", and
    `from pos in lan` asks for both the address and the interface.

    masquerade <ID> from <src> out <zone or interface>
    snat <ID> from <src> out <zone or interface> to <addr>
    dnat <ID> tcp|udp to <addr> port <port-list> [in <zone or interface>] -> <addr> [port <port>]

    NAT: `masquerade` rewrites the source of matching traffic to the address of the interface it leaves
    by (postrouting); `snat` rewrites it to the address you name. `dnat` is a port forward: connections
    to <addr>:<port> (arriving on that interface, if given) are sent to the internal address
    (prerouting). The forward rules always see the internal (translated) destination and the original
    source. An <addr> is one address, or a name that holds one IPv4 and/or one IPv6 address.

    `log` adds an nftables `log` statement (prefix "polc:<ID> <verdict> ") to that rule's nft rule(s).

    src/dst-list items: a net name, a literal CIDR/IP, or `any`
    port-list items:    a port name, a literal port or range, or `any`

The parser only checks shape. Name resolution, CIDR/port validity and
semantic checks happen in `validate.py`, so every token keeps its location.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from .diagnostics import DiagnosticSink, Loc

TOKEN_RE = re.compile(r"\s*(?:(?P<punct>[,=])|(?P<word>[^\s,=#]+))")

# Constructs users are likely to try that v1 deliberately does not support.
UNSUPPORTED_PROTOCOLS = {"icmpv6", "sctp", "ip", "ipv6", "all", "gre", "esp"}
UNSUPPORTED_DIRECTIVES = {
    "nat": "write `masquerade <ID> from <src> out <zone>`, `snat <ID> from <src> out <zone> to <addr>` or "
           "`dnat <ID> tcp to <addr> port <p> -> <addr>`",
    "interface": "interfaces are named in zones: `zone lan = eth1`",
    "include": "includes are not supported; keep the policy in one file",
    "log": "write `log` at the end of a rule (before `expires`), or `log_default yes` for the default action",
    "limit": "rate limiting is not supported in v1",
    "chain": "raw nftables chains are not supported; express intent with `rule`",
    "table": "raw nftables tables are not supported; the table is generated",
    "group": "groups are spelled `net` (addresses) or `port` (TCP ports)",
    "service": "services are spelled `port <name> = <number>` (TCP only)",
}


@dataclass
class Tok:
    text: str
    loc: Loc
    kind: str  # "word" | "punct"


@dataclass
class Ref:
    """A reference in a rule or a literal value, with its location."""
    text: str
    loc: Loc


@dataclass
class Setting:
    value: str
    loc: Loc


@dataclass
class Definition:
    kind: str  # "net" | "port" | "zone"
    name: str
    name_loc: Loc
    values: list[Ref]
    loc: Loc


@dataclass
class RuleAst:
    rule_id: str
    id_loc: Loc
    action: Ref
    proto: Ref
    src: list[Ref]
    dst: list[Ref]
    ports: list[Ref]
    loc: Loc
    expires: Optional[Ref] = None
    ports_kw: str = "port"  # "type" for ICMP rules
    log: bool = False
    src_in: list[Ref] = field(default_factory=list)  # `from <src> in <zones>`
    dst_in: list[Ref] = field(default_factory=list)


@dataclass
class NatAst:
    kind: str            # "masquerade" | "snat" | "dnat"
    nat_id: str
    id_loc: Loc
    loc: Loc
    src: list = field(default_factory=list)       # masquerade, snat: source list
    src_in: list = field(default_factory=list)    # ... `in <zones>`
    oif: Optional[Ref] = None                     # masquerade, snat: outgoing zone or interface
    proto: Optional[Ref] = None                   # dnat
    pub: Optional[Ref] = None                     # dnat: public address
    pub_ports: list = field(default_factory=list)
    iif: Optional[Ref] = None
    to: Optional[Ref] = None                      # dnat: internal address; snat: the new source address
    to_port: Optional[Ref] = None


@dataclass
class PolicyAst:
    file: str
    name: Optional[Setting] = None
    direction: Optional[Setting] = None
    default: Optional[Setting] = None
    stateful: Optional[Setting] = None
    family: Optional[Setting] = None
    log_default: Optional[Setting] = None
    log_group: Optional[Setting] = None
    definitions: list[Definition] = field(default_factory=list)
    rules: list[RuleAst] = field(default_factory=list)
    nat: list[NatAst] = field(default_factory=list)


class _ParseError(Exception):
    pass


SHAPES = {
    "policy": "policy <name>",
    "direction": "direction forward",
    "default": "default allow|deny",
    "stateful": "stateful yes|no",
    "family": "family ipv4|dual",
    "log_default": "log_default yes|no",
    "log_group": "log_group <0-65535>",
    "net": "net <name> = <cidr>[, <cidr>...]",
    "port": "port <name> = <port|lo-hi>[, ...]",
    "zone": "zone <name> = <interface>[, <interface>...]",
    "rule": "rule <ID> allow|deny tcp|udp from <src> [in <zone>] to <dst> [in <zone>] port <ports> [log] "
            "[expires YYYY-MM-DD]",
    "masquerade": "masquerade <ID> from <src> out <zone or interface>",
    "snat": "snat <ID> from <src> out <zone or interface> to <addr>",
    "dnat": "dnat <ID> tcp|udp to <addr> port <ports> [in <zone or interface>] -> <addr> [port <port>]",
}


def tokenize_line(text: str, file: str, lineno: int) -> list[Tok]:
    code = text.split("#", 1)[0]
    toks, pos = [], 0
    while pos < len(code):
        m = TOKEN_RE.match(code, pos)
        if not m or m.end() == pos:
            break
        kind = "punct" if m.group("punct") else "word"
        val = m.group(kind)
        start = m.start(kind)
        toks.append(Tok(val, Loc(file, lineno, start + 1, len(val)), kind))
        pos = m.end()
    return toks


class _LineParser:
    def __init__(self, toks: list[Tok], sink: DiagnosticSink, eol: Loc):
        self.toks, self.i, self.sink, self.eol = toks, 0, sink, eol
        shape = SHAPES.get(toks[0].text) if toks else None
        self.shape = f"expected shape: `{shape}`" if shape else None

    def peek(self) -> Optional[Tok]:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def next(self, what: str, help: str | None = None) -> Tok:
        t = self.peek()
        if t is None:
            self.sink.error("E001", f"expected {what}, found end of line", self.eol,
                            help=help or self.shape)
            raise _ParseError
        self.i += 1
        return t

    def word(self, what: str) -> Tok:
        t = self.next(what)
        if t.kind != "word":
            self.sink.error("E001", f"expected {what}, found '{t.text}'", t.loc, help=self.shape)
            raise _ParseError
        return t

    def keyword(self, kw: str, help: str | None = None) -> Tok:
        t = self.next(f"'{kw}'", help)
        if t.text != kw:
            self.sink.error("E001", f"expected '{kw}', found '{t.text}'", t.loc, help=help or self.shape)
            raise _ParseError
        return t

    def punct(self, p: str) -> Tok:
        t = self.next(f"'{p}'")
        if t.text != p:
            self.sink.error("E001", f"expected '{p}', found '{t.text}'", t.loc, help=self.shape)
            raise _ParseError
        return t

    def list_(self, what: str, stop: set[str]) -> list[Ref]:
        items = [self.word(what)]
        while (t := self.peek()) is not None and t.text == ",":
            self.i += 1
            items.append(self.word(what))
        t = self.peek()
        if t is not None and t.text not in stop:
            if t.kind == "word" and not stop:
                self.sink.error(
                    "E001", f"unexpected '{t.text}' after {what}", t.loc,
                    help="separate list items with commas, e.g. `a, b`",
                )
            elif t.kind == "word":
                expected = " or ".join(f"'{s}'" for s in sorted(stop))
                self.sink.error(
                    "E001", f"unexpected '{t.text}' after {what}; expected {expected}",
                    t.loc, help="separate list items with commas, e.g. `a, b`",
                )
            else:
                self.sink.error("E001", f"unexpected '{t.text}'", t.loc, help=self.shape)
            raise _ParseError
        return [Ref(x.text, x.loc) for x in items]

    def in_zones(self, stop: set[str]) -> list[Ref]:
        """An optional `in <zone>[, <zone>...]`."""
        if self.peek() is None or self.peek().text != "in":
            return []
        self.i += 1
        return self.list_("a zone name", stop)

    def end(self):
        t = self.peek()
        if t is not None:
            self.sink.error("E001", f"unexpected trailing '{t.text}'", t.loc,
                            help=(self.shape or "") + "; use '#' for comments")
            raise _ParseError


def parse(text: str, file: str, sink: DiagnosticSink) -> PolicyAst:
    sink.sources[file] = text
    ast = PolicyAst(file=file)
    for lineno, raw in enumerate(text.splitlines(), start=1):
        toks = tokenize_line(raw, file, lineno)
        if not toks:
            continue
        eol = Loc(file, lineno, len(raw.split("#", 1)[0].rstrip()) + 1)
        p = _LineParser(toks, sink, eol)
        try:
            _statement(p, ast, sink)
        except _ParseError:
            continue  # recover at next line; keep collecting diagnostics
    return ast


def _setting(p: _LineParser, ast: PolicyAst, sink: DiagnosticSink, head: Tok, attr: str):
    val = p.word(f"a value for '{head.text}'")
    p.end()
    prev = getattr(ast, attr)
    if prev is not None:
        sink.error(
            "E003", f"'{head.text}' is set more than once", head.loc,
            notes=[(prev.loc, "first set here")],
            help=f"keep a single `{head.text}` line",
        )
        return
    setattr(ast, attr, Setting(val.text, val.loc))


def _statement(p: _LineParser, ast: PolicyAst, sink: DiagnosticSink):
    head = p.word("a directive")
    kw = head.text
    if kw in ("policy", "direction", "default", "stateful", "family", "log_default", "log_group"):
        _setting(p, ast, sink, head, {"policy": "name"}.get(kw, kw))
    elif kw in ("net", "port", "zone"):
        name = p.word(f"a {kw} name")
        p.punct("=")
        values = p.list_({"net": "an address", "port": "a port", "zone": "an interface name"}[kw], stop=set())
        ast.definitions.append(Definition(kw, name.text, name.loc, values, head.loc))
    elif kw == "rule":
        rid = p.word("a rule ID")
        action = p.word("an action ('allow' or 'deny')")
        proto = p.word("a protocol ('tcp' or 'udp')")
        p.keyword("from", help="rules read: rule <ID> <action> tcp|udp from <src> to <dst> port <ports>")
        src = p.list_("a source", stop={"to", "in"})
        src_in = p.in_zones(stop={"to"})
        p.keyword("to")
        dst = p.list_("a destination", stop={"port", "type", "in"})
        dst_in = p.in_zones(stop={"port", "type"})
        nxt = p.peek()
        if nxt is not None and nxt.text == "type":
            p.keyword("type")
            ports = p.list_("an ICMP type", stop={"expires", "log"})
            ports_kw = "type"
        else:
            p.keyword("port", help="every rule names its ports explicitly; use `port any` for all ports "
                                   "(ICMP rules use `type`)")
            ports = p.list_("a port", stop={"expires", "log"})
            ports_kw = "port"
        log = False
        if p.peek() is not None and p.peek().text == "log":
            p.keyword("log")
            log = True
        expires = None
        if p.peek() is not None:
            p.keyword("expires")
            e = p.word("a date (YYYY-MM-DD)")
            expires = Ref(e.text, e.loc)
            p.end()
        ast.rules.append(
            RuleAst(rid.text, rid.loc, Ref(action.text, action.loc),
                    Ref(proto.text, proto.loc), src, dst, ports, head.loc, expires, ports_kw, log, src_in, dst_in)
        )
    elif kw in ("masquerade", "snat"):
        nid = p.word("a NAT rule ID")
        p.keyword("from")
        src = p.list_("a source", stop={"out", "in"})
        src_in = p.in_zones(stop={"out"})
        p.keyword("out")
        oif = p.word("a zone or interface name")
        to = None
        if kw == "snat":
            p.keyword("to")
            t = p.word("the new source address")
            to = Ref(t.text, t.loc)
        p.end()
        ast.nat.append(NatAst(kw, nid.text, nid.loc, head.loc, src=src, src_in=src_in, oif=Ref(oif.text, oif.loc), to=to))
    elif kw == "dnat":
        nid = p.word("a NAT rule ID")
        proto = p.word("a protocol ('tcp' or 'udp')")
        p.keyword("to")
        pub = p.word("the public address")
        p.keyword("port")
        pports = p.list_("the public port", stop={"in", "->"})
        iif = None
        if p.peek() is not None and p.peek().text == "in":
            p.keyword("in")
            t = p.word("a zone or interface name")
            iif = Ref(t.text, t.loc)
        p.keyword("->", help="a port forward reads: dnat <ID> tcp to <public addr> port <p> -> <internal addr> [port <p>]")
        to = p.word("the internal address")
        tport = None
        if p.peek() is not None:
            p.keyword("port")
            t = p.word("the internal port")
            tport = Ref(t.text, t.loc)
        p.end()
        ast.nat.append(NatAst("dnat", nid.text, nid.loc, head.loc, proto=Ref(proto.text, proto.loc),
                              pub=Ref(pub.text, pub.loc), pub_ports=pports, iif=iif,
                              to=Ref(to.text, to.loc), to_port=tport))
    elif kw in UNSUPPORTED_DIRECTIVES:
        sink.error("E008", f"'{kw}' is not supported", head.loc, help=UNSUPPORTED_DIRECTIVES[kw])
    else:
        sink.error(
            "E002", f"unknown directive '{kw}'", head.loc,
            help="valid directives: policy, direction, default, stateful, family, log_default, log_group, "
                 "net, port, zone, rule, masquerade, snat, dnat",
        )
