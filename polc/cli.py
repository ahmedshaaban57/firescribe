"""polc: compile network access policy to a reviewable nftables ruleset (offline; never loads rules)."""
from __future__ import annotations

import argparse
import datetime
import os
import sys
import tempfile
from pathlib import Path

from .compiler import compile_file
from .nftgen import SET_THRESHOLD
import json

from .diff import diff, nat_diff, render
from .evaluator import Packet, evaluate, explain


def _write_atomic(path: str, data: str):
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".polc-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(data)
    os.replace(tmp, path)


def main(argv=None) -> int:
    try:
        return _main(argv)
    except ValueError as e:  # bad --src/--dst values (e.g. mixed IP versions)
        sys.stderr.write(f"polc: error: {e}\n")
        return 2


def _main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="polc", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("compile", help="compile a policy to an nftables ruleset file")
    c.add_argument("policy")
    c.add_argument("-o", "--output", help="output .nft file (default: stdout)")
    c.add_argument("--strict", action="store_true", help="treat warnings as errors")
    c.add_argument("--diagnostics-json", metavar="FILE", help="also write diagnostics as JSON")
    c.add_argument("--set-threshold", type=int, default=SET_THRESHOLD, metavar="N",
                   help=f"emit address lists with N or more prefixes of one family as a named set "
                        f"shared by every rule that uses them (default {SET_THRESHOLD}; 0 = never)")

    k = sub.add_parser("check", help="validate and analyze a policy; produce no ruleset")
    k.add_argument("policy")
    k.add_argument("--strict", action="store_true")
    k.add_argument("--diagnostics-json", metavar="FILE")

    e = sub.add_parser("eval", help="evaluate a TCP connection against a policy (reference semantics)")
    e.add_argument("policy")
    e.add_argument("--src", required=True)
    e.add_argument("--dst", required=True)
    e.add_argument("--dport", type=int)
    e.add_argument("--proto", default="tcp", choices=["tcp", "udp", "icmp"])
    e.add_argument("--type", dest="icmp_type", help="ICMP type for --proto icmp (default echo-request)")

    x = sub.add_parser("explain", help="explain which rule decides a TCP connection, and why others do not")
    x.add_argument("policy")
    x.add_argument("--src", required=True)
    x.add_argument("--dst", required=True)
    x.add_argument("--dport", type=int)
    x.add_argument("--proto", default="tcp", choices=["tcp", "udp", "icmp"])
    x.add_argument("--type", dest="icmp_type", help="ICMP type for --proto icmp (default echo-request)")

    for p in (e, x):
        p.add_argument("--in", dest="iif", metavar="ZONE",
                       help="zone (or interface) the connection arrives through; needed when the policy's rules use zones "
                            "(`other`: an interface outside every zone)")
        p.add_argument("--out", dest="oif", metavar="ZONE", help="zone (or interface) it leaves through")

    q = sub.add_parser("query", help="find connections matching a question, e.g. what can quarantined POS reach?")
    q.add_argument("policy")
    q.add_argument("--src", help="source CIDR (default any)")
    q.add_argument("--dst", help="destination CIDR (default any)")
    q.add_argument("--dport", help="port or LO-HI (default any)")
    q.add_argument("--proto", choices=["tcp", "udp", "icmp"], help="default: all the policy uses")
    q.add_argument("--in", dest="iif", metavar="ZONE", help="arriving through this zone or interface (default any)")
    q.add_argument("--out", dest="oif", metavar="ZONE", help="leaving through this zone or interface (default any)")
    q.add_argument("--action", choices=["allow", "deny"], help="only connections with this decision")

    df = sub.add_parser("diff", help="exact diff between two policies: who can reach what, and NAT rules")
    df.add_argument("old")
    df.add_argument("new")
    df.add_argument("--json", metavar="FILE", help="also write the changes as JSON")
    df.add_argument("--old-today", type=datetime.date.fromisoformat, metavar="YYYY-MM-DD",
                    help="expiry date for OLD (default --today); diff a policy with itself across dates")
    df.add_argument("--new-today", type=datetime.date.fromisoformat, metavar="YYYY-MM-DD",
                    help="expiry date for NEW (default --today)")
    df.add_argument("--fail-on-change", action="store_true",
                    help="exit 3 if any connection changes between allow and deny, or any NAT rule changes")

    for p in (c, k, e, x, q, df):
        p.add_argument("--today", metavar="YYYY-MM-DD", type=datetime.date.fromisoformat,
                       help="evaluate rule expiry as of this date (default: today); makes builds reproducible")
        p.add_argument("-v", "--verbose", action="store_true", help="show source snippets and help for notes too")

    ap_ = sub.add_parser("apply", help="load the ruleset (atomically), verify the kernel copy, and roll back "
                                        "automatically unless confirmed (changes the firewall)")
    ap_.add_argument("policy")
    ap_.add_argument("--timeout", type=int, default=60, help="seconds to wait for `polc confirm` (default 60)")
    ap_.add_argument("--check-cmd", metavar="CMD",
                     help="run CMD right after loading; non-zero exit rolls back at once, zero confirms")
    ap_.add_argument("--allow-host", action="store_true",
                     help="allow changing the initial (host) network namespace")
    ap_.add_argument("--set-threshold", type=int, default=SET_THRESHOLD, metavar="N")
    vl = sub.add_parser("verify-live", help="check that the loaded table still means what the policy says "
                                             "(reads the kernel; changes nothing)")
    vl.add_argument("policy")
    vl.add_argument("--set-threshold", type=int, default=SET_THRESHOLD, metavar="N")
    au = sub.add_parser("audit", help="evaluate base chains in other tables on the policy's hook against what the "
                                       "policy allows (reads the kernel; changes nothing)")
    au.add_argument("policy")
    au.add_argument("--structural", action="store_true",
                    help="only list chains that can drop (round-3 W301), without evaluating their rules")
    au.add_argument("--json", metavar="OUT", help="write findings as JSON")
    for name in ("confirm", "rollback"):
        cr = sub.add_parser(name, help=f"{name} a pending `polc apply`")
        cr.add_argument("name", help="policy name")
        cr.add_argument("--allow-host", action="store_true")
    g = sub.add_parser("gui", help="open the local web page (127.0.0.1) to write, check and explain policies")
    g.add_argument("--port", type=int, default=8765)
    g.add_argument("--no-browser", action="store_true", help="do not open a browser window")
    sub.add_parser("services", help="print well-known service ports as polc `port` definitions to paste")
    sub.add_parser("doctor", help="check what works on this machine (Windows/WSL2/Linux); changes nothing")
    im = sub.add_parser("import", help="convert a Capirca/Aerleon .pol (nftables forward target) to a polc policy, "
                                        "refusing anything that would change behaviour")
    im.add_argument("pol")
    im.add_argument("--defs", required=True, help="Capirca/Aerleon definitions directory (NETWORK.net, SERVICES.svc)")
    im.add_argument("-o", "--output", help="write the polc policy here (default stdout)")
    im.add_argument("--name", help="policy name (default: from the file name)")
    wd = sub.add_parser("_watchdog")
    wd.add_argument("name")
    for p in (ap_, vl, au):
        p.add_argument("--today", metavar="YYYY-MM-DD", type=datetime.date.fromisoformat)
        p.add_argument("-v", "--verbose", action="store_true")

    a = ap.parse_args(argv)
    if a.cmd in ("eval", "explain"):
        if a.proto == "icmp":
            from .ir import ICMP_TYPES
            t = a.icmp_type or "echo-request"
            if t not in ICMP_TYPES:
                ap.error(f"--type must be one of: {', '.join(ICMP_TYPES)}")
            a.dport = ICMP_TYPES[t]
        elif a.dport is None:
            ap.error("--dport is required for tcp and udp")
    if a.cmd == "diff":
        return _diff(a)
    if a.cmd == "gui":
        from .gui.server import serve
        return serve(a.port, not a.no_browser)
    if a.cmd == "services":
        from .services import table_text
        print(table_text())
        return 0
    if a.cmd == "doctor":
        from .doctor import main as doctor
        return doctor()
    if a.cmd == "import":
        return _import(a)
    if a.cmd in ("confirm", "rollback", "_watchdog", "apply", "verify-live", "audit"):
        return _live(a)
    res = compile_file(a.policy, strict=getattr(a, "strict", False), today=a.today,
                       set_threshold=getattr(a, "set_threshold", SET_THRESHOLD))
    sys.stderr.write(res.sink.render(verbose=getattr(a, "verbose", False)))
    if getattr(a, "diagnostics_json", None):
        _write_atomic(a.diagnostics_json, res.sink.to_json() + "\n")

    if res.policy is None or (getattr(a, "strict", False) and res.sink.warnings):
        sys.stderr.write("polc: no ruleset produced\n")
        return 1

    if a.cmd == "compile":
        if res.nft is None:  # E900: the self-check rejected the generated text
            sys.stderr.write("polc: no ruleset produced\n")
            return 1
        if a.output:
            _write_atomic(a.output, res.nft)
            sys.stderr.write(f"polc: wrote {a.output} ({len(res.policy.rules)} policy rules)\n")
        else:
            sys.stdout.write(res.nft)
    elif a.cmd == "eval":
        from .evaluator import source_nat_of, translate
        sent = Packet(a.src, a.dst, a.dport, a.proto, *_ways(res.policy, a))
        pkt, dn = translate(res.policy, sent)
        d = evaluate(res.policy, pkt)
        via = f" (port forward {dn.nat_id}: forward hook sees {pkt})" if dn else ""
        m = source_nat_of(res.policy, pkt) if d.action == "allow" else None
        tail = "" if not m else f"; source masqueraded by {m.nat_id} when it leaves {m.oif_label}" \
            if m.kind == "masquerade" else f"; source changed to {m.to} by {m.nat_id} when it leaves {m.oif_label}"
        print(f"{sent} => {d}{via}{tail}")
    elif a.cmd == "query":
        from .query import render as qrender, search_nat
        sys.stdout.write(qrender(res.policy, search_nat(res.policy, a.action, a.src, a.dst, a.dport, a.proto,
                                                        a.iif, a.oif)))
    elif a.cmd == "explain":
        from .evaluator import translate
        pkt, dn = translate(res.policy, Packet(a.src, a.dst, a.dport, a.proto, *_ways(res.policy, a)))
        if dn:
            print(f"port forward {dn.nat_id} [{dn.loc.file}:{dn.loc.line}]: {a.dst}:{a.dport} -> {pkt.dst}:{pkt.dport} "
                  f"(prerouting, before the forward rules)")
        print("\n".join(explain(res.policy, pkt)))
    return 0


def _ways(policy, a) -> tuple:
    """--in/--out as interfaces. Required once a rule looks at them: guessing could show the wrong decision."""
    need = [("--in", a.iif, any(r.iif for r in policy.rules))]
    if policy.direction == "input":
        if a.oif:
            raise ValueError("--out makes no sense for `direction input`: the connection ends at this machine")
    else:
        need.append(("--out", a.oif, any(r.oif for r in policy.rules)))
    missing = [flag for flag, given, used in need if used and not given]
    if missing:
        raise ValueError(f"this policy's rules use zones, so say where the connection arrives and leaves: add "
                         f"{' and '.join(missing)} (one of: {', '.join([z for z, _ in policy.zones] + ['other'])})")
    return tuple(None if v is None else policy.interfaces.resolve(v) for v in (a.iif, a.oif))


def _diff(a) -> int:
    pols = []
    for path, day in ((a.old, a.old_today or a.today), (a.new, a.new_today or a.today)):
        r = compile_file(path, today=day)
        if r.policy is None:
            sys.stderr.write(r.sink.render())
            sys.stderr.write(f"polc: {path} has errors; cannot diff\n")
            return 1
        pols.append(r.policy)
    if pols[0].direction != pols[1].direction:
        sys.stderr.write(f"polc: cannot diff: {a.old} is `direction {pols[0].direction}` and {a.new} is "
                         f"`direction {pols[1].direction}`; they filter different traffic\n")
        return 1
    changes, nat = diff(*pols), nat_diff(*pols)
    sys.stdout.write(f"diff {a.old} -> {a.new}\n" + render(changes, *pols))
    if a.json:
        _write_atomic(a.json, json.dumps([c.to_dict() for c in changes] + nat, indent=2) + "\n")
    if a.fail_on_change and (nat or any(c.reachability_changed for c in changes)):
        return 3
    return 0


def _live(a) -> int:
    from . import live
    try:
        if a.cmd == "confirm":
            return live.confirm(a.name, a.allow_host)
        if a.cmd == "rollback":
            return live.rollback(a.name, a.allow_host)
        if a.cmd == "_watchdog":
            return live.watchdog(a.name)
        res = compile_file(a.policy, today=a.today, set_threshold=getattr(a, "set_threshold", SET_THRESHOLD))
        sys.stderr.write(res.sink.render(verbose=a.verbose))
        if res.policy is None:
            sys.stderr.write("polc: no ruleset produced; nothing changed\n")
            return 1
        if a.cmd == "apply":
            return live.apply(res, a.timeout, a.check_cmd, a.allow_host)
        if a.cmd == "verify-live":
            problems = live.verify(res.policy)
            for x in problems:
                print(f"polc: E901: {x}")
            print("polc: live table matches the policy" if not problems
                  else f"polc: live table does NOT match the policy ({len(problems)} problem(s))")
            return 1 if problems else 0
        found = live.audit(f"polc_{res.policy.name}", res.policy.direction,
                           policy=None if a.structural else res.policy)
        if a.json:
            Path(a.json).write_text(json.dumps(found, indent=2) + "\n")
        for f in found:
            print(f"polc: {f['code']}: {f['message']}")
        if not found:
            print(f"polc: no other base chain filters hook {res.policy.direction}; polc's decisions are final")
        return 3 if any(f["code"].startswith("W") for f in found) else 0
    except live.LiveError as e:
        sys.stderr.write(f"polc: error: {e}\n")
        return 2


def _import(a) -> int:
    from .importer import ImportError_, convert
    try:
        text, notes = convert(a.pol, a.defs, a.name)
    except ImportError_ as e:
        sys.stderr.write(f"polc import: {e}\n")
        return 1
    for n in notes:
        sys.stderr.write(f"polc import: note: {n}\n")
    # the imported policy must compile; its diagnostics (dead terms etc.) are shown here
    from .compiler import compile_text
    res = compile_text(text, a.output or "<imported>")
    sys.stderr.write(res.sink.render())
    if not res.ok:
        sys.stderr.write("polc import: the converted policy does not compile; nothing written\n")
        return 1
    if a.output:
        _write_atomic(a.output, text)
        sys.stderr.write(f"polc import: wrote {a.output} ({len(res.policy.rules)} rules)\n")
    else:
        sys.stdout.write(text)
    return 0
