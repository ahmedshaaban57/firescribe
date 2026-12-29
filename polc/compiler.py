"""Pipeline: parse -> validate/lower -> analyze -> generate."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

from .analysis import analyze, analyze_risk
from .diagnostics import DiagnosticSink
from .files import Files
from .ir import IRPolicy
from .nftgen import SET_THRESHOLD, generate
from .parser import parse
from .selfcheck import selfcheck
from .validate import lower


@dataclass
class Result:
    sink: DiagnosticSink
    policy: Optional[IRPolicy] = None
    facts: dict = field(default_factory=dict)
    nft: Optional[str] = None
    draft: Optional[IRPolicy] = None  # the policy when only `maybe-` rules stand in the way: to draw and to test, never to load
    file: str = "<policy>"  # what locations call the text itself; other names are included files

    @property
    def ok(self) -> bool:
        return self.nft is not None


def compile_text(text: str, file: str = "<policy>", strict: bool = False, today=None,
                 set_threshold: int = SET_THRESHOLD, files: Optional[Files] = None) -> Result:
    """`today` (datetime.date) fixes the date used for rule expiry; default: the real date.
    `set_threshold`: address lists with this many prefixes of one family become named sets (0 = never).
    `files`: where `include` and `file:` look; None refuses them."""
    sink = DiagnosticSink()
    ast = parse(text, file, sink, files)
    policy = lower(ast, text, sink, today, files)
    res = Result(sink, policy, file=file)
    if policy is None:
        return res  # errors: no ruleset is produced
    res.facts = analyze(policy, sink)
    if policy.maybe:
        res.policy, res.draft = None, policy
        return res
    if policy.nat:
        from .query import analyze_nat
        analyze_nat(policy, sink)
        if sink.errors:
            res.policy = None
            return res
    if policy.direction == "input":
        from .query import analyze_input
        analyze_input(policy, sink)
    analyze_risk(policy, res.facts, sink)
    if policy.expects:
        from .query import analyze_expects
        analyze_expects(policy, sink)
        if sink.errors:
            return res  # the policy itself is fine to look at and to test; only the ruleset is withheld
    if strict and sink.warnings:
        return res
    nft = generate(policy, res.facts, set_threshold)
    bad = selfcheck(policy, nft)
    if bad:
        pkt, exp, got = bad[0]
        what = (got if exp == "unreadable" else
                f"rule order {got} != policy order {exp}" if pkt is None else
                f"{pkt}: policy says {exp}, generated rules say {got}")
        sink.error("E900", f"internal error: generated ruleset does not match the policy ({len(bad)} "
                           f"probe(s) disagree); first: {what}",
                   help="this is a polc bug; no ruleset was written. Please report it with the policy file")
        return res
    res.nft = nft
    return res


def compile_file(path: str, strict: bool = False, today=None, set_threshold: int = SET_THRESHOLD) -> Result:
    with open(path, encoding="utf-8-sig") as f:
        text = f.read()
    return compile_text(text, path, strict, today, set_threshold, Files(os.path.dirname(os.path.abspath(path))))
