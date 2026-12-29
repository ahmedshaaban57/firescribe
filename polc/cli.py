"""polc: compile network access policy to a reviewable nftables ruleset (offline; never loads rules)."""
from __future__ import annotations

import argparse
import contextlib
import datetime
import ipaddress
import os
import sys
import tempfile
from pathlib import Path

from .compiler import compile_file
from .nftgen import SET_THRESHOLD
import json

from .diff import diff, nat_diff, option_diff, render
from .evaluator import Packet, at_time, evaluate, explain, undecided
from .ir import PORT_PROTOCOLS, PROTOCOLS


def _write_atomic(path: str, data: str):
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".polc-")
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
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
    e.add_argument("--proto", default="tcp", choices=list(PROTOCOLS))
    e.add_argument("--type", dest="icmp_type", help="ICMP type for --proto icmp (default echo-request)")

    x = sub.add_parser("explain", help="explain which rule decides a TCP connection, and why others do not")
    x.add_argument("policy")
    x.add_argument("--src", required=True)
    x.add_argument("--dst", required=True)
    x.add_argument("--dport", type=int)
    x.add_argument("--proto", default="tcp", choices=list(PROTOCOLS))
    x.add_argument("--type", dest="icmp_type", help="ICMP type for --proto icmp (default echo-request)")

    for p in (e, x):
        p.add_argument("--in", dest="iif", metavar="ZONE",
                       help="zone (or interface) the connection arrives through; needed when the policy's rules use zones "
                            "(`other`: an interface outside every zone)")
        p.add_argument("--out", dest="oif", metavar="ZONE", help="zone (or interface) it leaves through")

        p.add_argument("--at", metavar="'mon 09:00'", help="day and time in the policy's time zone, for policies with "
                                                            "`during` (default: now)")

    q = sub.add_parser("query", help="find connections matching a question, e.g. what can quarantined POS reach?")
    q.add_argument("policy")
    q.add_argument("--src", help="source CIDR (default any)")
    q.add_argument("--dst", help="destination CIDR (default any)")
    q.add_argument("--dport", help="port or LO-HI (default any)")
    q.add_argument("--proto", choices=list(PROTOCOLS), help="default: all the policy uses")
    q.add_argument("--in", dest="iif", metavar="ZONE", help="arriving through this zone or interface (default any)")
    q.add_argument("--out", dest="oif", metavar="ZONE", help="leaving through this zone or interface (default any)")
    q.add_argument("--at", metavar="'mon 09:00'", help="only at this day and time, in the policy's time zone (default: any time)")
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
                    help="exit 3 if any connection changes between allow and deny, or any NAT rule or rule option changes")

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
    sc = sub.add_parser("script", help="write the ruleset as one shell script (check, start, try, confirm, rollback, stop, "
                                        "status, enable) for a machine without polc")
    sc.add_argument("policy")
    sc.add_argument("-o", "--output", help="output file (default: stdout)")
    ins = sub.add_parser("install", help="load the policy on other machines over SSH; each puts its old rules back by itself "
                                          "if the new ones block us (changes their firewall)")
    ins.add_argument("policy")
    ins.add_argument("--to", nargs="+", required=True, metavar="USER@HOST", help="machines, or names from ~/.ssh/config")
    ins.add_argument("--timeout", type=int, default=60, help="seconds until a machine puts the old rules back (default 60)")
    ins.add_argument("--check-cmd", metavar="CMD", help="run CMD here after loading; non-zero exit puts the old rules back")
    ins.add_argument("--at-boot", action="store_true", help="also load the rules at every start of the machine (systemd)")
    ins.add_argument("--dry-run", action="store_true", help="only check that each machine answers and accepts the file")
    hi = sub.add_parser("hits", help="how often each rule decided, from the kernel's counters (changes nothing)")
    hi.add_argument("policy")
    hi.add_argument("--unused", action="store_true", help="only rules that never decided anything")
    for p in (vl, hi, ins):
        if p is not ins:
            p.add_argument("--on", metavar="USER@HOST", help="read this machine over SSH instead of this one")
        p.add_argument("--ssh", default="ssh", metavar="CMD", help="ssh command, e.g. 'ssh -p 2222 -i key' (default: ssh)")
    wh = sub.add_parser("where", help="show every place that defines or uses a name")
    wh.add_argument("name")
    wh.add_argument("files", nargs="+")
    rn = sub.add_parser("rename", help="rename a network, service, zone or time in all these files; refused if any policy "
                                        "would then mean something else")
    rn.add_argument("old")
    rn.add_argument("new")
    rn.add_argument("files", nargs="+")
    rs = sub.add_parser("resolve", help="look up machine names and write their addresses as a list for `net x = file:LIST`")
    rs.add_argument("hosts", nargs="+")
    rs.add_argument("-o", "--output", help="list file (default: stdout)")
    rs.add_argument("--ipv6", action="store_true", help="IPv6 addresses too")
    rs.add_argument("--check", action="store_true", help="write nothing; exit 3 if the list in -o is out of date")
    ii = sub.add_parser("import-iptables", help="convert the output of iptables-save to a policy, refusing what has no exact "
                                                 "counterpart")
    ii.add_argument("file", help="output of iptables-save, or - for standard input")
    ii.add_argument("--chain", default="INPUT", choices=["INPUT", "FORWARD", "OUTPUT"], help="default INPUT")
    ii.add_argument("-o", "--output", help="write the policy here (default stdout)")
    ii.add_argument("--name", default="imported", help="policy name")
    ir = sub.add_parser("import-rules", help="convert the configuration of another firewall (Fortinet FortiGate, Palo Alto Networks, "
                                             "Huawei USG, Cisco ASA) to a policy; what cannot be said exactly becomes a `maybe-` rule")
    ir.add_argument("file", help="the saved configuration, or - for standard input")
    ir.add_argument("--vendor", choices=["fortigate", "paloalto", "huawei", "asa"], help="default: found from the text")
    ir.add_argument("--part", type=int, metavar="N", help="which rule list, when the file has several (virtual firewalls)")
    ir.add_argument("-o", "--output", help="write the policy here (default stdout)")
    ir.add_argument("--name", help="policy name")
    g = sub.add_parser("gui", help="open the local web page (127.0.0.1) to write, check and explain policies")
    g.add_argument("--port", type=int, default=8765)
    g.add_argument("--folder", metavar="DIR", help="let policies on the page read `include` and `file:` lists from this "
                                                    "folder, and from nowhere else (default: none)")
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
    for p in (ap_, vl, au, sc, ins, hi):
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
        elif a.proto not in PORT_PROTOCOLS:
            a.dport = 0
        elif a.dport is None:
            ap.error("--dport is required for tcp, udp and sctp")
    if a.cmd == "diff":
        return _diff(a)
    if a.cmd == "gui":
        from .gui.server import serve
        return serve(a.port, not a.no_browser, a.folder)
    if a.cmd == "services":
        from .services import table_text
        print(table_text())
        return 0
    if a.cmd == "doctor":
        from .doctor import main as doctor
        return doctor()
    if a.cmd == "import":
        return _import(a)
    if a.cmd == "import-iptables":
        return _import_iptables(a)
    if a.cmd == "import-rules":
        return _import_rules(a)
    if a.cmd in ("where", "rename", "resolve"):
        return _names(a)
    if a.cmd in ("confirm", "rollback", "_watchdog", "apply", "verify-live", "audit", "script", "install", "hits"):
        return _live(a)
    res = compile_file(a.policy, strict=getattr(a, "strict", False), today=a.today,
                       set_threshold=getattr(a, "set_threshold", SET_THRESHOLD))
    sys.stderr.write(res.sink.render(verbose=getattr(a, "verbose", False)))
    if getattr(a, "diagnostics_json", None):
        _write_atomic(a.diagnostics_json, res.sink.to_json() + "\n")

    if res.draft is not None and a.cmd in ("eval", "explain"):  # imported rules can be tested before every one is decided
        res.policy = res.draft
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
        sent = Packet(a.src, a.dst, a.dport, a.proto, *_ways(res.policy, a), *at_time(res.policy, a.at))
        pkt, dn = translate(res.policy, sent)
        d = evaluate(res.policy, pkt)
        via = f" ({_forward_name(dn)} {dn.nat_id}: {res.policy.direction} hook sees {pkt}{_turns(dn)})" if dn else ""
        m = source_nat_of(res.policy, pkt) if d.action == "allow" else None
        tail = "" if not m else f"; source masqueraded by {m.nat_id} when it leaves {m.oif_label}" \
            if m.kind == "masquerade" else f"; source changed to {m.translated(ipaddress.ip_address(pkt.src))} by {m.nat_id} when it leaves {m.oif_label}"
        r = next((r for r in res.policy.rules if r.rule_id == d.rule_id), None)
        if r and r.reject:
            tail += "; the sender is told at once (reject)"
        if r and r.limits:
            tail += "; only up to " + " and ".join(f"{x}" if x.per else f"{x} open connections" for x in r.limits)
        doubt = undecided(res.policy, pkt)
        if doubt:
            print(f"{sent} => can't be sure: {' or '.join(x.rule_id for x in doubt)} could decide it first; without that:")
        print(f"{sent} => {d}{via}{tail}")
    elif a.cmd == "query":
        from .query import render as qrender, search_nat
        sys.stdout.write(qrender(res.policy, search_nat(res.policy, a.action, a.src, a.dst, a.dport, a.proto,
                                                        a.iif, a.oif, at_time(res.policy, a.at)[0] if a.at else None)))
    elif a.cmd == "explain":
        from .evaluator import translate
        pkt, dn = translate(res.policy, Packet(a.src, a.dst, a.dport, a.proto, *_ways(res.policy, a),
                                               *at_time(res.policy, a.at)))
        if dn:
            print(f"{_forward_name(dn)} {dn.nat_id} [{dn.loc.file}:{dn.loc.line}]: {a.dst}:{a.dport} -> {pkt.dst}:{pkt.dport} "
                  f"(prerouting, before the {res.policy.direction} rules{_turns(dn)})")
        for r in undecided(res.policy, pkt):
            print(f"can't be sure: {r.rule_id} could {r.action} it first  [{r.loc.file}:{r.loc.line}]")
        print("\n".join(explain(res.policy, pkt)))
    return 0


def _forward_name(n) -> str:
    return n.word or "port forward"


def _turns(n) -> str:
    return f"; {', '.join(map(str, n.servers))} take turns, the decision is the same" if n.servers else ""


def _ways(policy, a) -> tuple:
    """--in/--out as interfaces. Required once a rule looks at them: guessing could show the wrong decision."""
    need = []
    if policy.direction != "output":
        need.append(("--in", a.iif, any(r.iif for r in policy.rules)))
    elif a.iif:
        raise ValueError("--in makes no sense for `direction output`: the connection starts at this machine")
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
    changes, nat, options = diff(*pols), nat_diff(*pols), option_diff(*pols)
    sys.stdout.write(f"diff {a.old} -> {a.new}\n" + render(changes, *pols))
    if a.json:
        _write_atomic(a.json, json.dumps([c.to_dict() for c in changes] + nat + options, indent=2) + "\n")
    if a.fail_on_change and (nat or options or any(c.reachability_changed for c in changes)):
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
        if a.cmd in ("script", "install"):
            return _deploy(a, res)
        if a.cmd == "hits":
            with _machine(a):
                return _hits(res.policy, live.hits(res.policy), a.unused)
        if a.cmd == "verify-live":
            with _machine(a):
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


def _machine(a):
    """The kernel that --on names, or this one."""
    from . import deploy, live
    return live.on(deploy.Host(a.on, a.ssh).nft) if a.on else contextlib.nullcontext()


def _deploy(a, res) -> int:
    from . import deploy
    if not res.ok:
        sys.stderr.write("polc: no ruleset produced; nothing changed\n")
        return 1
    if a.cmd == "install":
        if not 5 <= a.timeout <= 3600:
            raise ValueError("--timeout must be between 5 and 3600 seconds")
        return deploy.install(res, [deploy.Host(t, a.ssh) for t in a.to], a.timeout, a.check_cmd, a.at_boot, a.dry_run)
    if a.output:
        _write_atomic(a.output, deploy.script(res))
        os.chmod(a.output, 0o700)
        sys.stderr.write(f"polc: wrote {a.output}; on the machine to protect, run `sudo sh {os.path.basename(a.output)} try`\n")
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(newline="\n")       # `polc script x.pol > fw.sh` on Windows: sh cannot read \r
        sys.stdout.write(deploy.script(res))
    return 0


def _hits(policy, rows, unused: bool) -> int:
    kinds = {r.rule_id: r.verb for r in policy.rules}
    w = max([len(r["id"]) for r in rows] + [4])
    print(f"{'rule':<{w}}  {'action':<6}  {'packets':>10}  {'bytes':>12}  {'over limit':>10}")
    for r in rows:
        if unused and (r["decided"] or r["over"] or r["id"] not in kinds):
            continue
        print(f"{r['id']:<{w}}  {kinds.get(r['id'], ''):<6}  {r['decided']:>10}  {r['bytes']:>12}  {r['over'] or '':>10}".rstrip())
    print("Counted since the table was loaded." + (" The first packet of each connection only: polc's ct-state rule takes the rest."
                                                   if policy.stateful else ""))
    return 0


def _names(a) -> int:
    from . import names
    if a.cmd == "where":
        found = names.where(a.name, a.files)
        for _, u in found:
            print(f"{u.loc}: {u.what}")
        if not found:
            print(f"polc: no file defines or uses '{a.name}'")
        return 0 if found else 1
    if a.cmd == "rename":
        try:
            new = names.rename(a.old, a.new, a.files)
        except names.RenameError as e:
            sys.stderr.write(f"polc: nothing was changed: {e}\n")
            return 1
        for path, text in new.items():
            _write_atomic(path, text)
            print(f"polc: {path}: renamed {a.old} to {a.new}")
        return 0
    text = names.resolve(a.hosts, datetime.date.today(), (4, 6) if a.ipv6 else (4,))
    if a.check:
        if not a.output:
            raise ValueError("--check needs -o LIST")
        old, new = names.addresses(Path(a.output).read_text(encoding="utf-8")), names.addresses(text)
        for x in sorted(new - old):
            print(f"new:  {x}")
        for x in sorted(old - new):
            print(f"gone: {x}")
        print("polc: the list is out of date" if old != new else "polc: the list is up to date")
        return 3 if old != new else 0
    if a.output:
        _write_atomic(a.output, text)
        sys.stderr.write(f"polc: wrote {a.output}; use it as `net name = file:{os.path.basename(a.output)}`\n")
    else:
        sys.stdout.write(text)
    return 0


def _import_iptables(a) -> int:
    from .importer import ImportError_
    from .iptables import convert, other_chains
    try:
        old = sys.stdin.read() if a.file == "-" else Path(a.file).read_text(encoding="utf-8")
        text, notes = convert(old, a.chain, a.name)
        notes += [f"this is chain {a.chain} only; {c} filters traffic too: run it again with --chain {c}" for c in other_chains(old, a.chain)]
    except (ImportError_, OSError) as e:
        sys.stderr.write(f"polc import-iptables: {e}\nNothing was written.\n")
        return 1
    return _imported(a, text, notes)


def _import_rules(a) -> int:
    from .importer import ImportError_
    from .vendors import CONVERTED, LEFT_OUT, UNSURE, convert
    say = sys.stderr.write
    try:
        made = convert(sys.stdin.read() if a.file == "-" else Path(a.file).read_text(encoding="utf-8", errors="replace"), a.vendor, a.name)
        if a.part is not None and not 1 <= a.part <= len(made):
            raise ImportError_(f"--part must be from 1 to {len(made)}")
        if len(made) > 1 and a.part is None:
            raise ImportError_("this file has several rule lists; choose one with --part:\n" +
                               "\n".join(f"  {i}  {x.title} ({len(x.rules)} rules)" for i, x in enumerate(made, 1)))
    except (ImportError_, OSError) as e:
        say(f"polc import-rules: {e}\nNothing was written.\n")
        return 1
    x = made[(a.part or 1) - 1]
    for r in x.rules:
        if r.status != CONVERTED or r.why:
            say(f"line {r.line}: {r.name}: {r.status}" + (f": {'; '.join(r.why)}" if r.why else "") + "\n")
    for n in x.notes:
        say(f"note: {n}\n")
    say(f"{len(x.rules)} rules read: {x.count(CONVERTED)} converted, {x.count(UNSURE)} not sure, {x.count(LEFT_OUT)} left out. "
        "Read from the vendor's public documentation, never compared with the real device.\n")
    if a.output:
        _write_atomic(a.output, x.text)
        say(f"polc: wrote {a.output}\n")
    else:
        sys.stdout.write(x.text)
    return 0


def _import(a) -> int:
    from .importer import ImportError_, convert
    try:
        text, notes = convert(a.pol, a.defs, a.name)
    except ImportError_ as e:
        sys.stderr.write(f"polc import: {e}\n")
        return 1
    return _imported(a, text, notes)


def _imported(a, text, notes) -> int:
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
