"""Live operations: verify what the kernel holds, find other tables that can override polc,
and apply a ruleset with an automatic, verified rollback ("commit confirmed").

Why this exists (see RESEARCH.md, round 3):
- Foomuuri's `try-reload` reverts only after a human answers a y/n prompt; it cannot be
  driven from automation, and it does not check that the restored ruleset equals the old one.
- firewalld and OpenWrt firewall4 have no rollback at all.
- In nftables an `accept` ends only its own base chain. Another table's base chain on the same
  hook can still drop the packet (Docker docs; firewalld bug 1837129), so "polc says allow" is
  only true if no other table drops it. `audit` reports those chains.

polc's offline commands never touch the firewall. Everything here does, so `apply`,
`confirm` and `rollback` refuse to run in the host's initial network namespace unless
`--allow-host` is given. polc's own tests run them only inside throwaway namespaces.
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from .evaluator import evaluate_many
from .ir import ALL, ICMP_TYPES, PROTOCOLS
from .selfcheck import boundary_probes, option_problems, run_text_many, windows_of

STATE_DIR = Path(os.environ.get("POLC_STATE_DIR", "/run/polc"))


class LiveError(Exception):
    pass


def _here(args, stdin=None) -> subprocess.CompletedProcess:
    # nft shows `meta hour` in the time zone of whoever asks; polc writes and compares UTC
    return subprocess.run(["nft", *args], input=stdin, capture_output=True, text=True, env={**os.environ, "TZ": "UTC"})


_run_nft = _here


@contextlib.contextmanager
def on(run):
    """Read another machine's kernel: `run(args, stdin)` runs nft there (deploy.Host.nft)."""
    global _run_nft
    _run_nft, before = run, _run_nft
    try:
        yield
    finally:
        _run_nft = before


def nft(*args: str, stdin: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    p = _run_nft(args, stdin)
    if check and p.returncode:
        raise LiveError(f"nft {' '.join(args)} failed: {p.stderr.strip()}")
    return p


PROC_NET_INIT_INO = 0xEFFFFFF9  # fixed inode of init_net on recent kernels (include/linux/proc_ns.h)


def in_initial_netns() -> bool:
    me = os.stat("/proc/self/ns/net").st_ino
    if me == PROC_NET_INIT_INO:
        return True
    try:
        return me == os.stat("/proc/1/ns/net").st_ino
    except (PermissionError, FileNotFoundError):
        # Older kernels allocate init_net's inode dynamically and PID 1 may be unreadable.
        # Namespaces created after boot get higher inodes than init_net; below that bound we
        # cannot tell, so assume the worst.
        return me < 4026531900


def guard_host(allow_host: bool):
    if in_initial_netns() and not allow_host:
        raise LiveError("refusing to change the firewall of the host's initial network namespace; "
                        "run inside a network namespace, or pass --allow-host on a machine you mean to change")


# --------------------------------------------------------------------------- reading the kernel

def list_json(*what: str) -> list[dict]:
    p = nft("-j", "list", *what, check=False)
    if p.returncode:
        return []
    return json.loads(p.stdout)["nftables"]


_EACH = re.compile(r" add @\S+ \{ ip6? saddr (?:limit rate over (\d+)/(\w+)(?: burst (\d+) packets)?|ct count over (\d+)) \} .*# handle (\d+)$")


def _each_from_text(family: str, table: str) -> dict[int, dict]:
    """Rule handle -> the statement a rule runs for each source. nft 1.0.2 (Ubuntu 22.04) leaves it out of its JSON."""
    out = {}
    for line in nft("-a", "list", "table", family, table).stdout.splitlines():
        if m := _EACH.search(line):
            rate, per, burst, count, handle = m.groups()
            out[int(handle)] = {"ct count": {"val": int(count), "inv": True}} if count else {
                "limit": {"rate": int(rate), "per": per, "burst": int(burst or 5), "inv": True}}
    return out


def _elems(v, sets) -> list[str] | None:
    """Turn a JSON match right-hand side into address/port strings; None = unsupported."""
    if isinstance(v, str) and v.startswith("@"):
        if v[1:] not in sets:
            raise LiveError(f"rule references set {v} that is not in the table")
        return sets[v[1:]]
    if isinstance(v, (str, int)):
        return [str(v)]
    if isinstance(v, dict):
        if "prefix" in v:
            return [f"{v['prefix']['addr']}/{v['prefix']['len']}"]
        if "range" in v:
            a, b = v["range"]
            return [f"{a}-{b}"]
        if "set" in v:
            out = []
            for x in v["set"]:
                e = _elems(x, sets)
                if e is None:
                    return None
                out += e
            return out
    return None


def _nets(items: list[str]):
    out = []
    for x in items:
        if "-" in x and not x.replace("-", "").isdigit():
            a, b = x.split("-")
            out += ipaddress.summarize_address_range(ipaddress.ip_address(a), ipaddress.ip_address(b))
        else:
            out.append(ipaddress.ip_network(x, strict=False))
    return out


# Counts packets and accepts them all; loading it makes the kernel track the connections that are open now.
SEEN = "table inet polc_seen { " + " ".join(
    f"chain {c} {{ type filter hook {h} priority 0; ct state new,established counter; }};" for c, h in (("in", "input"), ("out", "output"))) + " }"


def _spoof_chain_ok(rules: list[dict], hook: str) -> bool:
    """One rule in a forward policy; behind two exceptions in an input policy (loopback, IPv6 neighbour discovery)."""
    if len(rules) != {"forward": 1, "input": 3}.get(hook) or rules[-1].get("comment") != "polc:builtin antispoof":
        return False
    fibs = {m["left"]["fib"]["result"]: m for e in rules[-1]["expr"] if "fib" in (m := e.get("match") or {"left": {}})["left"]}
    kind = fibs.get("type")
    return bool("oif" in fibs and any("drop" in e for e in rules[-1]["expr"]) and kind and kind["right"] == "unicast"
                and kind["op"] == ("==" if hook == "forward" else "!=") and all("accept" in r["expr"][-1] for r in rules[:-1]))


def read_live(table: str, family: str = "inet", hook: str = "forward"):
    """Read a polc table from the kernel (`nft -j list table`), independently of the text reader.

    Returns (default, rules, foreign, builtins, seq) where seq is the chain for selfcheck.option_problems(), builtins names the polc:builtin rules present
    (ct-state, log-default, and for input chains loopback and ipv6-discovery) and foreign lists rules in the table that polc did not
    write or that use expressions this reader does not understand. Any foreign rule makes the
    live ruleset unverifiable, so verify() reports it.
    """
    objs = list_json("table", family, table)
    if not objs:
        raise LiveError(f"table {family} {table} is not loaded")
    sets, default, rules, foreign, builtins, limits, seq, logged = {}, "deny", [], [], set(), {}, [], set()
    each, spoof = None, []
    for o in objs:
        if "set" in o:
            s = o["set"]
            sets[s["name"]] = [e for x in s.get("elem", []) for e in (_elems(x, {}) or [])]
        elif "limit" in o:
            limits[o["limit"]["name"]] = o["limit"]
        elif "chain" in o and o["chain"].get("hook") == hook and o["chain"]["name"] == hook:
            default = "allow" if o["chain"].get("policy") == "accept" else "deny"
    for o in objs:
        if "rule" in o and o["rule"].get("chain") == "antispoof":
            spoof.append(o["rule"])
            continue
        if "rule" in o and o["rule"].get("chain") == "clamp":
            cid = o["rule"].get("comment", "")
            if cid == "polc:builtin clamp-mss":
                builtins.add("clamp-mss")
            else:
                foreign.append({"handle": o["rule"].get("handle"), "why": "rule polc did not write", "expr": o["rule"]["expr"]})
        if "rule" not in o or o["rule"].get("chain") != hook:
            continue  # NAT chains are read by read_live_nat()
        r = o["rule"]
        cid = r.get("comment", "")
        if cid.startswith("polc:builtin "):
            builtins.add(cid.split()[1])
            continue
        if not cid.startswith("polc:"):
            foreign.append({"handle": r.get("handle"), "why": "rule without a polc comment (added by hand?)",
                            "expr": r["expr"]})
            continue
        rid = cid.split()[0].removeprefix("polc:")
        rule = {"id": rid, "verdict": None, "proto": None, "fams": {4, 6}, "src": None, "dst": None, "ports": None,
                "log": False, "iif": None, "oif": None, "not": set(), "when": None}
        ok, days, hours, does = True, None, None, None
        word = cid.split()[-1] if cid.split()[-1] in ("over-limit", "over-connections", "log") else None
        for e in r["expr"]:
            if "counter" in e:
                continue
            if "log" in e:
                rule["log"] = True
                continue
            if "accept" in e or "drop" in e or "reject" in e:
                rule["verdict"] = "allow" if "accept" in e else "deny"
                does = does or next(iter(e))
                continue
            if word and ("limit" in e or "set" in e or "ct count" in e):
                if "set" in e and "stmt" not in e["set"]:
                    each = _each_from_text(family, table) if each is None else each
                    e = {"set": {**e["set"], "stmt": [each[r["handle"]]] if r["handle"] in each else []}}
                does = _live_limit(e, word, limits)
                continue
            m = e.get("match")
            if not m or m.get("op") not in ("==", "in", "!="):
                ok = False
                break
            left, right = m["left"], m["right"]
            if m["op"] == "!=":
                if left.get("payload", {}).get("field") not in ("saddr", "daddr"):
                    ok = False
                    break
                rule["not"].add(left["payload"]["field"])
            if left.get("meta", {}).get("key") in ("hour", "day"):
                vals = _elems(right, {})
                if left["meta"]["key"] == "day":
                    days = vals
                else:
                    hours = tuple(map(_seconds, right["range"])) if "range" in right else None
            elif left.get("meta", {}).get("key") == "l4proto":
                if right in ("icmp", "ipv6-icmp"):
                    rule["proto"] = "icmp"
                    rule["fams"] = rule["fams"] & ({4} if right == "icmp" else {6})
                else:
                    rule["proto"] = _L4.get(str(right), str(right))
            elif left.get("meta", {}).get("key") in ("iifname", "oifname"):
                rule[left["meta"]["key"][:3]] = _elems(right, sets)
            elif left.get("meta", {}).get("key") == "nfproto":
                rule["fams"] = {4} if right == "ipv4" else {6}
            elif "payload" in left:
                proto, field = left["payload"]["protocol"], left["payload"]["field"]
                vals = _elems(right, sets)
                if vals is None:
                    ok = False
                    break
                if proto in ("ip", "ip6") and field in ("saddr", "daddr"):
                    rule["fams"] = {4} if proto == "ip" else {6}
                    rule["src" if field == "saddr" else "dst"] = _nets(vals)
                elif proto in ("icmp", "icmpv6") and field == "type":
                    rule["proto"] = "icmp"
                    rule["fams"] = {4} if proto == "icmp" else {6}
                    rule["ports"] = [(ICMP_TYPES[v], ICMP_TYPES[v]) for v in vals]
                elif proto in ("tcp", "udp", "sctp") and field == "dport":
                    rule["proto"] = proto  # nft folds `meta l4proto tcp` into the dport match
                    rule["ports"] = [(int(a), int(b or a)) for a, _, b in (v.partition("-") for v in vals)]
                else:
                    ok = False
                    break
            else:
                ok = False
                break
        rule["proto"] = rule["proto"] or ALL
        rule["when"] = windows_of(days, hours)
        if not ok or does is None or (rule["verdict"] is None) != (word == "log"):
            foreign.append({"handle": r.get("handle"), "why": f"rule {rid} uses expressions polc does not write",
                            "expr": r["expr"]})
            continue
        seq.append((rid, json.dumps([e for e in r["expr"] if "match" in e]), does))
        if word == "log":
            logged.add(rid)
        if word is None:
            rule["log"] = rule["log"] or rid in logged
            rules.append(rule)
    if _spoof_chain_ok(spoof, hook) and any("chain" in o and o["chain"]["name"] == "antispoof" and o["chain"].get("hook") == "prerouting" for o in objs):
        builtins.add("antispoof")
    elif spoof:
        foreign.append({"handle": spoof[0].get("handle"), "why": "the antispoof chain is not the one polc wrote", "expr": spoof[-1]["expr"]})
    return default, rules, foreign, builtins, seq


_L4 = {str(n): p for p, n in PROTOCOLS.items()}


def _seconds(clock) -> int:
    """"15:59:59" or a number of seconds."""
    h, m, s = (*map(int, str(clock).split(":")), 0, 0)[:3] if ":" in str(clock) else (0, 0, int(clock))
    return h * 3600 + m * 60 + s


def _live_limit(e: dict, word: str, limits: dict) -> tuple | None:
    """A limit statement in the kernel, as selfcheck.expected_options() writes it."""
    each = "set" in e
    if each:
        if e["set"].get("elem", {}).get("payload", {}).get("field") != "saddr" or len(e["set"].get("stmt", ())) != 1:
            return None
        e = e["set"]["stmt"][0]
    if "ct count" in e:
        return (word, e["ct count"]["val"], None, None, each) if e["ct count"].get("inv") else None
    x = e.get("limit")
    x = limits.get(x) if isinstance(x, str) else x
    if not x or bool(x.get("inv")) != (word != "log"):
        return None
    return word, x["rate"], x["per"], x.get("burst", 5), each


def read_live_nat(table: str, family: str = "inet") -> list[tuple]:
    """NAT rules of a loaded polc table, in the same tuple form as selfcheck.nat_tuples()."""
    dn, sn = [], []
    for o in list_json("table", family, table):
        r = o.get("rule")
        if r and r.get("chain") in ("prerouting", "postrouting"):
            (dn if r["chain"] == "prerouting" else sn).append(_live_nat_rule(r) or ("unreadable", r.get("handle")))
    return dn + sn


def _live_nat_rule(r: dict) -> tuple | None:
    if not r.get("comment", "").startswith("polc:"):
        return None
    rid = r["comment"].split()[0].removeprefix("polc:")
    f = dict.fromkeys(("iif", "oif", "saddr", "daddr", "proto", "dport", "fam"))
    act = None
    for e in r["expr"]:
        m = e.get("match")
        if "counter" in e:
            continue
        kind = next((k for k in ("dnat", "snat", "masquerade", "redirect") if k in e), None)
        if kind:
            act = (kind, e[kind] or {})
            continue
        if not m or m.get("op") not in ("==", "in"):
            return None
        if m["left"] == {"fib": {"result": "type", "flags": ["daddr"]}} and m["right"] == "local":
            f["local"] = True
            continue
        left, vals = m["left"], _elems(m["right"], {})
        key, pl = left.get("meta", {}).get("key"), left.get("payload", {})
        if vals is None:
            return None
        if key in ("iifname", "oifname"):
            f[key[:3]] = tuple(sorted(vals))
        elif key == "nfproto":
            f["fam"] = {"ipv4": 4, "ipv6": 6}.get(vals[0])
        elif key == "l4proto":
            f["proto"] = vals[0]
        elif pl.get("protocol") in ("ip", "ip6") and pl.get("field") in ("saddr", "daddr"):
            f["fam"] = 4 if pl["protocol"] == "ip" else 6
            f[pl["field"]] = tuple(sorted(str(n) for n in _nets(vals)))
        elif pl.get("protocol") in ("tcp", "udp") and pl.get("field") == "dport":
            f["proto"] = pl["protocol"]
            f["dport"] = tuple(sorted((int(a), int(b or a)) for a, _, b in (v.partition("-") for v in vals)))
        else:
            return None
    if act is None or set(act[1]) - {"addr", "port", "family", "flags", "type_flags"} or f.get("local", False) != (act[0] == "redirect"):
        return None
    to, port = _live_nat_target(act[1])
    if act[0] in ("dnat", "redirect"):
        pub = re.sub(r"/(32|128)$", "", f["daddr"][0]) if f["daddr"] and len(f["daddr"]) == 1 else f["daddr"]
        return ("dnat", rid, f["fam"], f["proto"], pub, f["dport"], f["iif"], to, port)
    return (act[0], rid, f["fam"], f["iif"], f["oif"], f["saddr"], to)


def _live_nat_target(act: dict) -> tuple:
    """(new address, new port) as selfcheck.nat_tuples() writes them; anything unexpected as it is, so that it differs."""
    to, port = act.get("addr"), act.get("port")
    if act.get("flags") or act.get("type_flags"):
        net = to.get("prefix") if isinstance(to, dict) else None
        # older nft (seen: 1.0.9) writes "netmap", 1.1.6 writes ["netmap"]
        good = net and [act.get(k) if isinstance(act.get(k), list) else [act.get(k)] for k in ("flags", "type_flags")] == \
            [["netmap"], ["prefix"]]
        return (f"{net['addr']}/{net['len']}" if good else str(act)), port
    if isinstance(to, dict):
        try:
            gen, turns = to["map"]["key"]["numgen"], to["map"]["data"]["set"]
            if gen != {"mode": "inc", "mod": len(turns), "offset": 0} or [k for k, _ in turns] != list(range(len(turns))):
                return str(to), port
            pairs = [v["concat"] if isinstance(v, dict) else [v, None] for _, v in turns]
            return (tuple(a for a, _ in pairs), pairs[0][1]) if len({p for _, p in pairs}) == 1 else (str(to), port)
        except (KeyError, TypeError, ValueError):
            return str(to), port
    return to, port


def verify(policy, table: str | None = None) -> list[str]:
    """Compare the kernel's copy of the table with the policy. Empty list = faithful."""
    table = table or f"polc_{policy.name}"
    try:
        default, rules, foreign, builtins, seq = read_live(table, hook=policy.direction)
    except LiveError as e:
        return [str(e)]
    problems = [f"handle {f['handle']}: {f['why']}" for f in foreign]
    want = [r.rule_id for r in policy.rules]
    seen = [r["id"] for r in rules]
    seen = [x for i, x in enumerate(seen) if i == 0 or seen[i - 1] != x]
    if seen != want:
        problems.append(f"rule order in kernel {seen} differs from policy {want}")
    problems += option_problems(policy, seq)
    need = {"loopback", "ipv6-discovery"} if policy.direction in ("input", "output") else set()
    need |= {x for x, on in (("antispoof", policy.antispoof), ("clamp-mss", policy.clamp_mss)) if on}
    if need - builtins:
        problems.append(f"the kernel table lacks polc's own {' and '.join(sorted(need - builtins))} rule")
    from .selfcheck import nat_tuples
    want_nat, got_nat = nat_tuples(policy), read_live_nat(table)
    if want_nat != got_nat:
        problems.append(f"NAT rules in kernel {got_nat} differ from policy {want_nat}")
    want_log = {r.rule_id for r in policy.rules if r.log}
    got_log = {r["id"] for r in rules if r["log"]}
    if want_log != got_log:
        problems.append(f"logging differs: policy logs {sorted(want_log)}, kernel table logs {sorted(got_log)}")
    if policy.log_default != ("log-default" in builtins):
        problems.append(f"log_default is {'yes' if policy.log_default else 'no'} in the policy but the kernel table "
                        f"{'lacks' if policy.log_default else 'has'} the log-default rule")
    probes = boundary_probes(policy)
    for pkt, exp, got in zip(probes, evaluate_many(policy, probes), run_text_many(default, rules, probes)):
        if got != (exp.action, exp.rule_id):
            problems.append(f"{pkt.proto} {pkt.src} -> {pkt.dst}:{pkt.dport}: policy says {exp.action} by "
                            f"{exp.rule_id}, kernel table gives {got[0]} by {got[1]}")
            if len(problems) > 20:
                break
    return problems


def hits(policy) -> list[dict]:
    """How often each rule decided since the table was loaded, from the kernel's own counters."""
    table = f"polc_{policy.name}"
    objs = list_json("table", "inet", table)
    if not objs:
        raise LiveError(f"table inet {table} is not loaded")
    seen: dict[str, dict] = {}
    for o in objs:
        r = o.get("rule")
        if not r or r.get("chain") not in (policy.direction, "antispoof") or not r.get("comment", "").startswith("polc:"):
            continue
        words = r["comment"].removeprefix("polc:").split()
        rid, kind = (words[1], "decided") if words[0] == "builtin" else (words[0], "over" if words[-1].startswith("over-") else "decided")
        if words[-1] == "log":
            continue
        row = seen.setdefault(rid, {"decided": 0, "bytes": 0, "over": 0})
        for e in r["expr"]:
            if "counter" in e:
                row[kind] += e["counter"]["packets"]
                row["bytes"] += e["counter"]["bytes"] if kind == "decided" else 0
    ids = [r.rule_id for r in policy.rules]
    return [{"id": i, **seen.get(i, {"decided": 0, "bytes": 0, "over": 0})} for i in ids] + \
        [{"id": f"polc:{i}", **row} for i, row in seen.items() if i not in ids]


# --------------------------------------------------------------------------- other tables

def audit(table: str, hook: str = "forward", policy=None) -> list[dict]:
    """Base chains in other tables on the same hook. Each can drop what polc allows.

    With `policy`, each such chain is also evaluated (polc/foreign.py): W302 names flows the
    policy allows and the chain drops, W303 rules it cannot evaluate, N304 a chain that accepts
    every allowed probe. Without it, only the structural W301/N302 summary is given.
    """
    objs = list_json("ruleset")
    if policy is not None:
        from .foreign import audit_policy
        txt = nft("-a", "list", "ruleset", check=False)
        return audit_policy(policy, objs, table, hook, text=txt.stdout if txt.returncode == 0 else None)
    chains, rules = [], {}
    for o in objs:
        if "rule" in o:
            r = o["rule"]
            rules.setdefault((r["family"], r["table"], r["chain"]), []).append(r)
    for o in objs:
        c = o.get("chain")
        if not c or c.get("hook") != hook or c["table"] == table or c["family"] not in ("inet", "ip", "ip6"):
            continue
        rs = rules.get((c["family"], c["table"], c["name"]), [])
        drops = sum(1 for r in rs if any("drop" in e or "reject" in e for e in r["expr"]))
        jumps = sum(1 for r in rs if any("jump" in e or "goto" in e for e in r["expr"]))
        accepts = sum(1 for r in rs if any("accept" in e for e in r["expr"]))
        pol = c.get("policy", "accept")
        if pol == "drop" or drops or jumps:
            code, msg = "W301", (f"{c['family']} {c['table']} chain {c['name']} (hook {hook}, priority {c.get('prio')}, "
                                 f"policy {pol}) also filters this traffic: {drops} drop/reject rule(s), {jumps} jump(s). "
                                 f"An allow in polc does not override its drops: a packet must be accepted by every base chain")
        else:
            code, msg = "N302", (f"{c['family']} {c['table']} chain {c['name']} (hook {hook}, priority {c.get('prio')}, "
                                 f"policy accept, {accepts} accept rule(s)) cannot drop traffic, and its accepts do not "
                                 f"override polc's denies")
        chains.append({"code": code, "family": c["family"], "table": c["table"], "chain": c["name"],
                       "priority": c.get("prio"), "policy": pol, "drops": drops, "jumps": jumps, "message": msg})
    return chains


# --------------------------------------------------------------------------- apply / rollback

def _state(name: str) -> Path:
    d = STATE_DIR / name
    d.mkdir(parents=True, exist_ok=True)
    return d


def snapshot(table: str) -> str | None:
    p = nft("list", "table", "inet", table, check=False)
    return p.stdout if p.returncode == 0 else None


def _restore_text(table: str, old: str | None) -> str:
    head = f"table inet {table}\ndelete table inet {table}\n"
    return head + (old or "")


def restore(name: str) -> tuple[bool, str]:
    """Put back the snapshot taken by apply, atomically, and check the result equals it."""
    st = _state(name)
    meta = json.loads((st / "pending.json").read_text())
    old = (st / "previous.nft").read_text() if meta["had_previous"] else None
    nft("-f", "-", stdin=_restore_text(meta["table"], old))
    now = snapshot(meta["table"])
    same = (now is None) if old is None else (_norm(now) == _norm(old))
    (st / "pending.json").unlink(missing_ok=True)
    msg = ("restored previous ruleset" if old else "removed the new table (there was none before)")
    msg += "; verified identical to the snapshot" if same else "; WARNING: restored ruleset differs from the snapshot"
    (st / "last-result").write_text(f"rolled back: {msg}\n")
    return same, msg


def _norm(text: str) -> str:
    """Without what the kernel changes by itself: packet counts, and the sources a limit is counting right now."""
    text = re.sub(r"counter packets \d+ bytes \d+", "counter", text)
    return re.sub(r"(flags dynamic[^}]*?)\n\s*elements = \{[^}]*\}", r"\1", text).strip()


def apply(res, timeout: int, check_cmd: str | None = None, allow_host: bool = False,
          skip_audit_fail: bool = False) -> int:
    """Load the compiled ruleset atomically, verify it in the kernel, then wait for confirmation.

    A detached watchdog restores the previous table after `timeout` seconds unless
    `polc confirm` runs first, so a dropped SSH session or a killed apply still rolls back.
    With --check-cmd, the command runs right after loading; if it fails, polc rolls back
    at once (non-interactive, for automation).
    """
    guard_host(allow_host)
    pol = res.policy
    table = f"polc_{pol.name}"
    st = _state(pol.name)
    if (st / "pending.json").exists():
        raise LiveError(f"an earlier apply of {pol.name} is still waiting for confirmation; "
                        f"run `polc confirm {pol.name}` or `polc rollback {pol.name}` first")
    nft("-c", "-f", "-", stdin=res.nft)  # whole transaction must be valid before anything changes
    old = snapshot(table)
    (st / "previous.nft").write_text(old or "")
    deadline = time.time() + timeout
    (st / "pending.json").write_text(json.dumps({"table": table, "had_previous": old is not None,
                                                 "deadline": deadline, "pid": os.getpid()}))
    (st / "confirmed").unlink(missing_ok=True)
    (st / "last-result").unlink(missing_ok=True)
    # The watchdog starts BEFORE the new rules are loaded, so a crash or SIGKILL at any later point (during
    # verify, the audit, or the check command) still restores the previous table at the deadline. Found by
    # tests/hard/test_apply_kill.py: with the watchdog started last, killing apply during verify left the new
    # rules loaded for good. restore()/confirm remove pending.json, which stops the watchdog.
    subprocess.Popen([sys.executable, "-m", "polc", "_watchdog", pol.name],
                     start_new_session=True, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     env=dict(os.environ, POLC_STATE_DIR=str(STATE_DIR)))
    if pol.direction == "output":
        # Answers leave only on connections the machine knows. If nothing tracked connections until now, the SSH connection
        # that runs this would freeze, so let it be seen first. The table that sees it accepts everything.
        nft("-f", "-", stdin=SEEN)
        print(f"polc: loading table inet {table}", flush=True)
        time.sleep(1)
    try:
        nft("-f", "-", stdin=res.nft)  # atomic: one transaction replaces only this table
    finally:
        if pol.direction == "output":
            nft("delete", "table", "inet", "polc_seen")
    print(f"polc: loaded table inet {table} ({len(pol.rules)} policy rules)")

    problems = verify(pol, table)
    if problems:
        print("polc: kernel copy does not match the policy:\n  " + "\n  ".join(problems[:10]))
        ok, msg = restore(pol.name)
        print(f"polc: {msg}")
        return 4
    print("polc: verified: the kernel's copy of the table gives the policy's decision on every boundary probe")

    for f in audit(table, pol.direction, policy=pol):
        print(f"polc: {f['code']}: {f['message']}")

    if check_cmd:
        p = subprocess.run(check_cmd, shell=True)
        if p.returncode:
            ok, msg = restore(pol.name)
            print(f"polc: check command failed (exit {p.returncode}); {msg}")
            return 5
        _confirm(pol.name)
        print("polc: check command passed; change confirmed")
        return 0

    print(f"polc: run `polc confirm {pol.name}` within {timeout}s to keep this ruleset; "
          f"otherwise the previous one is restored automatically")
    return 0


def _confirm(name: str):
    st = _state(name)
    (st / "confirmed").write_text(str(time.time()))
    (st / "pending.json").unlink(missing_ok=True)
    (st / "last-result").write_text("confirmed\n")


def confirm(name: str, allow_host: bool = False) -> int:
    guard_host(allow_host)
    st = _state(name)
    if not (st / "pending.json").exists():
        print(f"polc: nothing to confirm for {name}" + (f" ({(st / 'last-result').read_text().strip()})"
                                                       if (st / "last-result").exists() else ""))
        return 1
    _confirm(name)
    print(f"polc: confirmed; {name} stays loaded")
    return 0


def rollback(name: str, allow_host: bool = False) -> int:
    guard_host(allow_host)
    if not (_state(name) / "pending.json").exists():
        print(f"polc: no pending apply for {name}")
        return 1
    ok, msg = restore(name)
    print(f"polc: {msg}")
    return 0 if ok else 4


def watchdog(name: str) -> int:
    st = _state(name)
    try:
        meta = json.loads((st / "pending.json").read_text())
    except FileNotFoundError:
        return 0
    def mine() -> bool:  # still the apply this watchdog was started for (not confirmed, not a newer apply)
        try:
            return json.loads((st / "pending.json").read_text()) == meta
        except (FileNotFoundError, ValueError):
            return False
    while time.time() < meta["deadline"]:
        if not mine():
            return 0  # confirmed, rolled back by hand, or superseded by a newer apply
        time.sleep(0.2)
    if mine():
        restore(name)
    return 0
