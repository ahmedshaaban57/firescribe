"""Line-oriented parser for the .pol policy format.

Grammar (one statement per line, '#' starts a comment):

    policy    <name>
    direction forward | input | output
    default   allow | deny
    stateful  yes | no                       (optional, default yes)
    family    ipv4 | dual                    (optional, default ipv4; dual adds IPv6)
    log_default yes | no                     (optional, default no; log what the default action decides)
    log_group <0-65535>                      (optional; send logs to nflog group N (ulogd2, tcpdump -i nflog:N)
                                              instead of the kernel log)
    log_limit <N>                            (optional; at most N log lines a second)
    timezone utc[+|-<hours>[:<minutes>]] | <Region/City>     (needed by `time`)
    antispoof yes | no                       (optional, default no; drop packets whose source address belongs
                                              behind another interface)
    clamp_mss yes | no                       (optional, default no; fit TCP segments to the outgoing link)
    include <file>                           (net, port, zone, time and expect lines shared by several policies)
    net  <name> = <addr> [, <addr> ...]      addr: a.b.c.d/len | a.b.c.d | a.b.c.d-e.f.g.h | <name defined above>
                                                   | file:<path>
    port <name> = <port> [, <port> ...]      port: N | LO-HI | <name defined above>
    time <name> = <days> <HH:MM-HH:MM> [, ...]   days: daily | mon | mon-fri
    zone <name> = <interface> [, <interface> ...]
    rule <ID> allow|deny|reject tcp|udp|sctp from <src> to <dst> port <port-list> [options]
    rule <ID> allow|deny|reject icmp from <src> to <dst> type <type-list> [options]
    rule <ID> allow|deny|reject esp|ah|gre|igmp|ospf|vrrp|all from <src> to <dst> [options]
        <src>, <dst>:  [not] <address-list> [in <zone-list>]  |  <zone-list>
        options, in any order:
            log                                          during <time name>
            limit <N>/second|minute|hour|day [burst <N>] [each]      connections <N> [each]
            expires YYYY-MM-DD

    expect <ID> allow|deny <what a rule says, from the protocol on> [during <time name>]
        Not a rule: a sentence that must stay true. No ruleset is made while any connection it covers gets the
        other answer. The addresses are the ones the client uses, before a port forward.

    A zone is a name for the network cards (interfaces) of one part of the network. `from lan` means
    "arrived through an interface of lan", `to wan` means "leaves through an interface of wan", and
    `from pos in lan` asks for both the address and the interface.

    masquerade <ID> from <src> out <zone or interface>
    snat <ID> from <src> out <zone or interface> to <addr>
    dnat <ID> tcp|udp to <addr> port <port-list> [in <zone or interface>] -> <addr> [, <addr> ...] [port <port>]
    netmap <ID> from <network> out <zone or interface> to <network of the same size>
    redirect <ID> tcp|udp to self|<addr> port <port-list> [in <zone or interface>] -> port <port>

    NAT: `masquerade` rewrites the source of matching traffic to the address of the interface it leaves
    by (postrouting); `snat` rewrites it to the address you name. `dnat` is a port forward: connections
    to <addr>:<port> (arriving on that interface, if given) are sent to the internal address
    (prerouting). The forward rules always see the internal (translated) destination and the original
    source. An <addr> is one address, or a name that holds one IPv4 and/or one IPv6 address.
    Several addresses after the arrow take turns, one connection each. `netmap` gives every machine of a
    network its own public address, in both directions. `redirect` is for `direction input`: connections to
    one port of this machine are answered by a program on another port of it.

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
from .ir import ALL, PORTLESS

TOKEN_RE = re.compile(r"\s*(?:(?P<punct>[,=])|(?P<word>[^\s,=#]+))")

# Constructs users are likely to try that v1 deliberately does not support.
UNSUPPORTED_PROTOCOLS = {"icmpv6", "ip", "ipv6", "ipip", "udplite", "dccp", "any"}
UNSUPPORTED_DIRECTIVES = {
    "nat": "write `masquerade <ID> from <src> out <zone>`, `snat <ID> from <src> out <zone> to <addr>` or "
           "`dnat <ID> tcp to <addr> port <p> -> <addr>`",
    "interface": "interfaces are named in zones: `zone lan = eth1`",
    "log": "write `log` at the end of a rule, or `log_default yes` for the default action",
    "limit": "write the limit on an allow rule: `rule ... port 22 limit 10/minute each`",
    "chain": "raw nftables chains are not supported; express intent with `rule`",
    "table": "raw nftables tables are not supported; the table is generated",
    "group": "groups are spelled `net` (addresses) or `port` (port numbers)",
    "service": "services are spelled `port <name> = <number>`",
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
    kind: str  # "net" | "port" | "zone" | "time" (values then come in pairs: days, hours)
    name: str
    name_loc: Loc
    values: list[Ref]
    loc: Loc


@dataclass
class LimitAst:
    kind: str                    # "limit" | "connections"
    value: Ref                   # "10/minute" or "20"
    burst: Optional[Ref] = None
    each: bool = False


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
    src_not: Optional[Ref] = None   # the word `not` before the list
    dst_not: Optional[Ref] = None
    during: Optional[Ref] = None
    limits: list = field(default_factory=list)   # LimitAst
    src_in: list[Ref] = field(default_factory=list)  # `from <src> in <zones>`
    dst_in: list[Ref] = field(default_factory=list)


@dataclass
class NatAst:
    kind: str            # "masquerade" | "snat" | "dnat" | "netmap" | "redirect"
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
    servers: list = field(default_factory=list)   # dnat: every internal address (`to` is the first)


@dataclass
class PolicyAst:
    file: str
    name: Optional[Setting] = None
    direction: Optional[Setting] = None
    default: Optional[Setting] = None
    stateful: Optional[Setting] = None
    family: Optional[Setting] = None
    log_default: Optional[Setting] = None
    expects: list[RuleAst] = field(default_factory=list)
    log_group: Optional[Setting] = None
    log_limit: Optional[Setting] = None
    timezone: Optional[Setting] = None
    antispoof: Optional[Setting] = None
    clamp_mss: Optional[Setting] = None
    includes: list = field(default_factory=list)   # Ref: the file names, in order
    definitions: list[Definition] = field(default_factory=list)
    rules: list[RuleAst] = field(default_factory=list)
    nat: list[NatAst] = field(default_factory=list)


class _ParseError(Exception):
    pass


OPTIONS = {"log", "expires", "during", "limit", "connections"}
EXPECT_OPTIONS = {"during"}

SHAPES = {
    "policy": "policy <name>",
    "direction": "direction forward|input|output",
    "default": "default allow|deny",
    "stateful": "stateful yes|no",
    "family": "family ipv4|dual",
    "log_default": "log_default yes|no",
    "log_group": "log_group <0-65535>",
    "log_limit": "log_limit <lines a second>",
    "timezone": "timezone utc+2, or a place such as timezone Africa/Cairo",
    "antispoof": "antispoof yes|no",
    "clamp_mss": "clamp_mss yes|no",
    "include": "include <file>",
    "time": "time <name> = <days> <HH:MM-HH:MM>[, <days> <HH:MM-HH:MM>...], e.g. time office = mon-fri 08:00-18:00",
    "net": "net <name> = <cidr>[, <cidr>...]",
    "port": "port <name> = <port|lo-hi>[, ...]",
    "zone": "zone <name> = <interface>[, <interface>...]",
    "rule": "rule <ID> allow|deny|reject tcp|udp from [not] <src> [in <zone>] to [not] <dst> [in <zone>] port <ports> "
            "[log] [during <time>] [limit N/minute] [connections N] [expires YYYY-MM-DD]",
    "expect": "expect <ID> allow|deny tcp|udp from [not] <src> [in <zone>] to [not] <dst> [in <zone>] port <ports> [during <time>]",
    "masquerade": "masquerade <ID> from <src> out <zone or interface>",
    "snat": "snat <ID> from <src> out <zone or interface> to <addr>",
    "dnat": "dnat <ID> tcp|udp to <addr> port <ports> [in <zone or interface>] -> <addr>[, <addr>...] [port <port>]",
    "netmap": "netmap <ID> from <network> out <zone or interface> to <network of the same size>",
    "redirect": "redirect <ID> tcp|udp to self port <ports> [in <zone or interface>] -> port <port>",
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

    def maybe(self, word: str) -> Optional[Ref]:
        t = self.peek()
        if t is None or t.text != word:
            return None
        self.i += 1
        return Ref(t.text, t.loc)

    def options(self, known: set[str]) -> dict:
        """What may follow a rule's ports, in any order, each at most once."""
        out, seen = {"limits": []}, set()
        while (t := self.peek()) is not None:
            if t.text not in known:
                self.sink.error("E001", f"unexpected '{t.text}'; expected {', '.join(sorted(known))} or the end of the line",
                                t.loc, help=self.shape)
                raise _ParseError
            if t.text in seen:
                self.sink.error("E003", f"'{t.text}' is written twice on this rule", t.loc, help="keep one of them")
                raise _ParseError
            seen.add(t.text)
            self.i += 1
            if t.text == "log":
                out["log"] = True
            elif t.text in ("expires", "during"):
                v = self.word("a date (YYYY-MM-DD)" if t.text == "expires" else "a time name")
                out[t.text] = Ref(v.text, v.loc)
            else:
                v = self.word("a rate such as 10/minute" if t.text == "limit" else "a number of connections")
                lim = LimitAst(t.text, Ref(v.text, v.loc))
                if t.text == "limit" and self.maybe("burst"):
                    b = self.word("a number after `burst`")
                    lim.burst = Ref(b.text, b.loc)
                lim.each = self.maybe("each") is not None
                out["limits"].append(lim)
        return out

    def end(self):
        t = self.peek()
        if t is not None:
            self.sink.error("E001", f"unexpected trailing '{t.text}'", t.loc,
                            help=(self.shape or "") + "; use '#' for comments")
            raise _ParseError


SHARED = ("net", "port", "zone", "time", "expect")  # what an included file may hold


def parse(text: str, file: str, sink: DiagnosticSink, files=None) -> PolicyAst:
    """`files` opens what `include` names (see files.py); None: this policy has no folder to look in."""
    ast = PolicyAst(file=file)
    _parse_into(ast, text, file, sink, files, ())
    return ast


def _parse_into(ast: PolicyAst, text: str, file: str, sink: DiagnosticSink, files, inside: tuple):
    sink.sources[file] = text
    for lineno, raw in enumerate(text.splitlines(), start=1):
        toks = tokenize_line(raw, file, lineno)
        if not toks:
            continue
        eol = Loc(file, lineno, len(raw.split("#", 1)[0].rstrip()) + 1)
        p = _LineParser(toks, sink, eol)
        try:
            if toks[0].text == "include":
                _include(p, ast, sink, files, inside)
            elif inside and toks[0].text not in SHARED:
                sink.error("E021", f"'{toks[0].text}' cannot be in an included file", toks[0].loc,
                           help="shared files hold net, port, zone, time and expect lines; rules and settings stay in the policy")
            else:
                _statement(p, ast, sink)
        except _ParseError:
            continue  # recover at next line; keep collecting diagnostics


def _include(p: "_LineParser", ast: PolicyAst, sink: DiagnosticSink, files, inside: tuple):
    p.word("include")
    name = p.word("a file name")
    p.end()
    if inside:
        sink.error("E021", "an included file cannot include another file", name.loc,
                   help="include both files from the policy itself")
        return
    if name.text in [r.text for r in ast.includes]:
        sink.error("E021", f"'{name.text}' is included twice", name.loc, help="keep one of the two lines")
        return
    ast.includes.append(Ref(name.text, name.loc))
    text = files.read(name.text, name.loc, sink) if files else _no_folder(name, sink)
    if text is not None:
        _parse_into(ast, text, name.text, sink, None, (name.text,))


def _no_folder(ref, sink: DiagnosticSink) -> None:
    sink.error("E021", f"cannot open '{ref.text}': this policy is not in a folder", ref.loc,
               help="save the policy next to that file and compile it from there")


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
    if kw in ("policy", "direction", "default", "stateful", "family", "log_default", "log_group", "log_limit",
              "timezone", "antispoof", "clamp_mss"):
        _setting(p, ast, sink, head, {"policy": "name"}.get(kw, kw))
    elif kw in ("net", "port", "zone"):
        name = p.word(f"a {kw} name")
        p.punct("=")
        values = p.list_({"net": "an address", "port": "a port", "zone": "an interface name"}[kw], stop=set())
        ast.definitions.append(Definition(kw, name.text, name.loc, values, head.loc))
    elif kw == "time":
        name = p.word("a time name")
        p.punct("=")
        values = []
        while True:
            days = p.word("the days, e.g. mon-fri or daily")
            hours = p.word("the hours, e.g. 08:00-18:00")
            values += [Ref(days.text, days.loc), Ref(hours.text, hours.loc)]
            if p.peek() is None or p.peek().text != ",":
                break
            p.punct(",")
        p.end()
        ast.definitions.append(Definition(kw, name.text, name.loc, values, head.loc))
    elif kw in ("rule", "expect"):
        known = OPTIONS if kw == "rule" else EXPECT_OPTIONS
        rid = p.word("a rule ID" if kw == "rule" else "a name for this expectation")
        action = p.word("an action ('allow', 'deny' or 'reject')" if kw == "rule" else "'allow' or 'deny'")
        proto = p.word("a protocol ('tcp' or 'udp')")
        p.keyword("from", help="rules read: rule <ID> <action> tcp|udp from <src> to <dst> port <ports>" if kw == "rule" else None)
        src_not = p.maybe("not")
        src = p.list_("a source", stop={"to", "in"})
        src_in = p.in_zones(stop={"to"})
        p.keyword("to")
        dst_not = p.maybe("not")
        bare = proto.text in PORTLESS or proto.text == ALL  # no port and no type to name
        after = {"port", "type"} | (known if bare else set())
        dst = p.list_("a destination", stop=after | {"in"})
        dst_in = p.in_zones(stop=after)
        nxt = p.peek()
        if nxt is not None and nxt.text == "type":
            p.keyword("type")
            ports = p.list_("an ICMP type", stop=known)
            ports_kw = "type"
        elif bare and (nxt is None or nxt.text != "port"):
            ports, ports_kw = [], "none"
        else:
            p.keyword("port", help="every rule names its ports explicitly; use `port any` for all ports "
                                   "(ICMP rules use `type`)")
            ports = p.list_("a port", stop=known)
            ports_kw = "port"
        opts = p.options(known)
        (ast.rules if kw == "rule" else ast.expects).append(
            RuleAst(rid.text, rid.loc, Ref(action.text, action.loc), Ref(proto.text, proto.loc), src, dst, ports,
                    head.loc, ports_kw=ports_kw, src_in=src_in, dst_in=dst_in, src_not=src_not, dst_not=dst_not, **opts)
        )
    elif kw in ("masquerade", "snat", "netmap"):
        nid = p.word("a NAT rule ID")
        p.keyword("from")
        src = p.list_("a source", stop={"out", "in"})
        src_in = p.in_zones(stop={"out"})
        p.keyword("out")
        oif = p.word("a zone or interface name")
        to = None
        if kw != "masquerade":
            p.keyword("to")
            t = p.word("the new source address" if kw == "snat" else "the public network")
            to = Ref(t.text, t.loc)
        p.end()
        ast.nat.append(NatAst(kw, nid.text, nid.loc, head.loc, src=src, src_in=src_in, oif=Ref(oif.text, oif.loc), to=to))
    elif kw in ("dnat", "redirect"):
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
        p.keyword("->", help="a port forward reads: dnat <ID> tcp to <public addr> port <p> -> <internal addr> [port <p>]"
                  if kw == "dnat" else None)
        servers = p.list_("the internal address", stop={"port"}) if kw == "dnat" else []
        tport = None
        if kw == "redirect" and p.peek() is None:
            p.keyword("port")
        if p.peek() is not None:
            p.keyword("port")
            t = p.word("the internal port")
            tport = Ref(t.text, t.loc)
        p.end()
        ast.nat.append(NatAst(kw, nid.text, nid.loc, head.loc, proto=Ref(proto.text, proto.loc),
                              pub=Ref(pub.text, pub.loc), pub_ports=pports, iif=iif,
                              to=servers[0] if servers else None, to_port=tport, servers=servers))
    elif kw in UNSUPPORTED_DIRECTIVES:
        sink.error("E008", f"'{kw}' is not supported", head.loc, help=UNSUPPORTED_DIRECTIVES[kw])
    else:
        sink.error(
            "E002", f"unknown directive '{kw}'", head.loc,
            help="valid directives: policy, direction, default, stateful, family, log_default, log_group, "
                 "log_limit, timezone, antispoof, clamp_mss, include, net, port, zone, time, rule, expect, masquerade, snat, dnat, netmap, redirect",
        )
