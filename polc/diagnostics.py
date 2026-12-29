"""Diagnostics with source locations, rendered compiler-style."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Optional

ERROR = "error"
WARNING = "warning"
NOTE = "note"

# Stable diagnostic codes. Keep these stable: tests and operators grep for them.
CODES = {
    "E001": "syntax error",
    "E002": "unknown directive",
    "E003": "duplicate definition",
    "E004": "undefined name",
    "E005": "invalid IP address or CIDR",
    "E006": "CIDR has host bits set",
    "E007": "invalid TCP port",
    "E008": "unsupported construct",
    "E009": "missing required directive",
    "E010": "duplicate rule ID",
    "E011": "invalid identifier",
    "E012": "invalid expiry date",
    "E019": "zone used in a way that cannot work",
    "E020": "limit that cannot work",
    "E021": "file problem",
    "E022": "invalid time or time zone",
    "E023": "`not` used where it cannot work",
    "E024": "imported rule that is not decided yet",
    "E025": "servers behind one port forward are not treated alike",
    "E026": "an `expect` line does not hold",
    "N501": "time window whose day depends on the kernel's time zone",
    "N502": "IPv4 and IPv6 connections are counted separately",
    "N503": "clocks change on a known day, so the file has to be made again",
    "N601": "a rule lets everyone reach everything",
    "N602": "a service that should not be public is open to everyone",
    "N603": "a service that sends passwords unprotected is allowed",
    "W105": "rule has expired and is not emitted",
    "N203": "rule expires soon",
    "E013": "rule mixes IPv4 and IPv6 and can never match",
    "N204": "dual-stack rule applies to one IP family only",
    "E900": "generated ruleset failed the semantic self-check",
    "W101": "rule fully shadowed by earlier rules with the same action (redundant)",
    "W102": "rule fully shadowed by an earlier rule with the opposite action (never takes effect)",
    "W103": "unused definition",
    "W104": "policy has no rules",
    "N201": "rule partially overlaps earlier rules but still has an effect",
    "N202": "implicit setting",
}


@dataclass(frozen=True)
class Loc:
    file: str
    line: int
    col: int  # 1-based
    length: int = 1

    def __str__(self) -> str:
        return f"{self.file}:{self.line}:{self.col}"


@dataclass
class Diagnostic:
    severity: str
    code: str
    message: str
    loc: Optional[Loc] = None
    help: Optional[str] = None
    notes: list = field(default_factory=list)  # list[(Loc|None, str)]
    rule_id: Optional[str] = None

    def to_dict(self) -> dict:
        d = {
            "severity": self.severity,
            "code": self.code,
            "message": self.message,
        }
        if self.loc:
            d["file"], d["line"], d["col"] = self.loc.file, self.loc.line, self.loc.col
        if self.rule_id:
            d["rule_id"] = self.rule_id
        if self.help:
            d["help"] = self.help
        if self.notes:
            d["notes"] = [
                {"location": str(l) if l else None, "message": m} for l, m in self.notes
            ]
        return d


class DiagnosticSink:
    def __init__(self, sources: dict[str, str] | None = None):
        self.items: list[Diagnostic] = []
        self.sources = sources or {}

    def add(self, severity, code, message, loc=None, help=None, notes=None, rule_id=None):
        self.items.append(
            Diagnostic(severity, code, message, loc, help, list(notes or []), rule_id)
        )

    def error(self, code, message, loc=None, **kw):
        self.add(ERROR, code, message, loc, **kw)

    def warning(self, code, message, loc=None, **kw):
        self.add(WARNING, code, message, loc, **kw)

    def note(self, code, message, loc=None, **kw):
        self.add(NOTE, code, message, loc, **kw)

    @property
    def errors(self):
        return [d for d in self.items if d.severity == ERROR]

    @property
    def warnings(self):
        return [d for d in self.items if d.severity == WARNING]

    def has_errors(self) -> bool:
        return bool(self.errors)

    def sorted(self):
        def key(d):
            l = d.loc
            return (l.file, l.line, l.col) if l else ("", 0, 0)
        return sorted(self.items, key=key)

    def _snippet(self, loc: Loc) -> str:
        text = self.sources.get(loc.file)
        if text is None:
            return ""
        lines = text.splitlines()
        if not (1 <= loc.line <= len(lines)):
            return ""
        src = lines[loc.line - 1]
        gutter = f"{loc.line:>4} | "
        caret = " " * (len(gutter) - 2) + "| " + " " * (loc.col - 1) + "^" * max(1, loc.length)
        return f"{gutter}{src}\n{caret}\n"

    def render(self, verbose: bool = True) -> str:
        """Errors and warnings always get a snippet; notes only when verbose."""
        out = []
        for d in self.sorted():
            where = f"{d.loc}: " if d.loc else ""
            out.append(f"{where}{d.severity}[{d.code}]: {d.message}\n")
            if d.severity == NOTE and not verbose:
                continue
            if d.loc:
                out.append(self._snippet(d.loc))
            for nloc, msg in d.notes:
                out.append(f"     = note: {msg}" + (f" ({nloc})" if nloc else "") + "\n")
            if d.help:
                out.append(f"     = help: {d.help}\n")
        e, w = len(self.errors), len(self.warnings)
        n = len(self.items) - e - w
        out.append(f"summary: {e} error(s), {w} warning(s), {n} note(s)\n")
        return "".join(out)

    def to_json(self) -> str:
        return json.dumps([d.to_dict() for d in self.sorted()], indent=2)
