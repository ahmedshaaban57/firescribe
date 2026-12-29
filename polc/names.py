"""Names across many policy files: where one is used, renaming it everywhere, and looking up machine names.

A list shared by several firewalls lives in one file that each policy includes, so a change to it reaches all of them.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from dataclasses import dataclass

from .compiler import compile_text
from .diagnostics import DiagnosticSink, Loc
from .diff import diff, nat_diff, option_diff
from .files import Files
from .parser import PolicyAst, parse


@dataclass(frozen=True)
class Use:
    what: str    # "defined" or what uses it, e.g. "rule R1 source"
    loc: Loc


def uses(ast: PolicyAst, name: str) -> list[Use]:
    out = []

    def look(what, *refs):
        out.extend(Use(what, r.loc) for r in refs if r is not None and r.text == name)
    for d in ast.definitions:
        if d.name == name:
            out.append(Use("defined", d.name_loc))
        look(f"{d.kind} {d.name}", *d.values)
    for kind, r in [*(("rule", r) for r in ast.rules), *(("expect", r) for r in ast.expects)]:
        look(f"{kind} {r.rule_id} source", *r.src, *r.src_in)
        look(f"{kind} {r.rule_id} destination", *r.dst, *r.dst_in)
        if r.ports_kw == "port":
            look(f"{kind} {r.rule_id} port", *r.ports)
        look(f"{kind} {r.rule_id} time", r.during)
    for n in ast.nat:
        look(f"{n.kind} {n.nat_id}", *n.src, *n.src_in, n.oif, n.pub, *n.pub_ports, n.iif, *(n.servers or [n.to]), n.to_port)
    return out


def _read(path: str) -> str:
    with open(path, encoding="utf-8-sig") as f:
        return f.read()


def where(name: str, paths: list[str]) -> list[tuple[str, Use]]:
    """Uses in these files themselves; included files are looked at when they are listed too."""
    out = []
    for p in paths:
        ast = parse(_read(p), p, DiagnosticSink(), Files(os.path.dirname(os.path.abspath(p))))
        out += [(p, u) for u in uses(ast, name) if u.loc.file == p]
    return out


class RenameError(Exception):
    pass


def rename(old: str, new: str, paths: list[str]) -> dict[str, str]:
    """New text of every file that changes. Refused unless every policy still compiles and means the same."""
    texts = {p: _read(p) for p in paths}
    out = {}
    for p, text in texts.items():
        spots = sorted({(u.loc.line, u.loc.col) for f, u in where(old, [p])}, reverse=True)
        lines = text.split("\n")
        for ln, col in spots:
            s = lines[ln - 1]
            lines[ln - 1] = s[:col - 1] + new + s[col - 1 + len(old):]
        if spots:
            out[p] = "\n".join(lines)
    if not out:
        raise RenameError(f"no file uses the name '{old}'")
    full = {os.path.realpath(p): t for p, t in out.items()}
    for p, text in texts.items():
        if not any(ln.split()[:1] == ["policy"] for ln in text.splitlines()):
            continue  # a shared list: checked through the policies that include it
        before = _compile(p, text, {})
        if before.policy is None:
            raise RenameError(f"{p} has errors already; fix them first (`polc check {p}`)")
        after = _compile(p, out.get(p, text), full)
        if after.policy is None:
            first = after.sink.errors[0]
            raise RenameError(f"{p} would stop working: {first.message} ({first.loc}); if '{old}' comes from an included "
                              f"file, list that file and every policy that includes it")
        a, b = before.policy, after.policy
        if a.direction != b.direction or diff(a, b) or nat_diff(a, b) or option_diff(a, b):
            raise RenameError(f"{p} would mean something else, because '{new}' already has a meaning there")
    return out


class _Edited(Files):
    def __init__(self, folder, edited):
        super().__init__(folder)
        self.edited = edited

    def read(self, name, loc, sink):
        text = self.edited.get(os.path.realpath(self.folder / name))
        if text is None:
            return super().read(name, loc, sink)
        self.seen[name] = text
        return text


def _compile(path, text, edited):
    return compile_text(text, path, files=_Edited(os.path.dirname(os.path.abspath(path)), edited))


def resolve(hosts: list[str], today, families=(4,), lookup=socket.getaddrinfo) -> str:
    """The addresses of these names today, as a list for `net x = file:...`. A file, so that you see every change
    before it reaches the firewall, and a name that stops resolving never empties a rule."""
    fams = {4: socket.AF_INET, 6: socket.AF_INET6}
    out = [f"# written by `polc resolve` on {today}; run it again when the addresses change"]
    for h in hosts:
        found = set()
        for f in families:
            try:
                found |= {ipaddress.ip_address(x[4][0].split("%")[0]) for x in lookup(h, None, fams[f], socket.SOCK_STREAM)}
            except OSError:
                pass
        if not found:
            raise ValueError(f"'{h}' has no address; nothing was written")
        out += [f"{a}  # {h}" for a in sorted(found, key=lambda a: (a.version, a))]
    return "\n".join(out) + "\n"


def addresses(text: str) -> set[str]:
    return {w for ln in text.splitlines() for w in ln.split("#", 1)[0].replace(",", " ").split()}
