#!/usr/bin/env python3
"""Zones and NAT on a real kernel: one small network per interface the policy names.

    [ns of eth1] ---- eth1 [            ] eth0 ---- [ns of eth0]
    [ns of eth2] ---- eth2 [  gateway   ] other0 -- [ns of an interface no zone names]

The gateway is a private namespace (`unshare -m -n`) with the UNMODIFIED polc ruleset. For every probe the source
address is put behind the interface it should arrive through and the destination behind the one it should leave by, a
real TCP / UDP / ICMP connection is opened, and three things are compared with polc's evaluator: was it answered, which
rules (filter and NAT) counted it, and which source address the server saw. The same address is tried behind several
interfaces, which is exactly what a zone rule has to tell apart.

Nothing touches the host: the namespace is checked to be empty first, and vanishes with the process.

Usage: tools/refenv_zones.py POLICY [--probe SRC,DST,PORT,PROTO,IN[,OUT] ...] [--cap N] [--json OUT]
"""
from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]

import refenv_forward as rf  # noqa: E402
from polc.compiler import compile_file  # noqa: E402
from polc.diff import example, partition  # noqa: E402
from polc.evaluator import Packet, evaluate, source_nat_of, translate  # noqa: E402
from polc.selfcheck import targeted_probes  # noqa: E402
from refenv import assert_fresh_netns, counters, kernel_has_ipv6  # noqa: E402

OTHER = "other0"  # the interface no zone names


def derive(pol, cap: int) -> list[Packet]:
    """Probes from every region of the policy, its boundaries, and every NAT rule seen from every interface."""
    names = [*pol.interfaces.names, OTHER]
    outs = [None] if pol.direction == "input" else names
    fixed = lambda p, i=None, o=None: Packet(p.src, p.dst, p.dport, p.proto,  # noqa: E731
                                             i or (p.iif if p.iif in names else OTHER),
                                             None if outs == [None] else o or (p.oif if p.oif in names else OTHER))
    found, own = [], {4: "10.77.0.1", 6: "fd00:77::1"}  # an address for the machine itself, for `to self`
    for b, _act, _rid in partition(pol):
        if b[2] == (0, 0) and b[3][0] != 1:
            continue
        if b[2][0] == 0 and b[3][0] != 1:
            b = (*b[:2], (1, b[2][1]), *b[3:])
        found.append(fixed(example(b, pol.interfaces)))
    for n in pol.nat:
        net = None if n.src is None or n.src.is_any else n.src.nets_of(n.fam)[0]
        src = str(net[min(9, net.num_addresses - 1)]) if net else {4: "192.0.2.77", 6: "2001:db8:77::1"}[n.fam]
        for i in names:
            for o in outs:
                if n.is_map:  # both directions, for two machines of the network
                    for k in {0, min(9, n.to.num_addresses - 1)}:
                        far = {4: "192.0.2.77", 6: "2001:db8:77::1"}[n.fam]
                        for q in [Packet("0.0.0.0", "0.0.0.0", 443, "tcp"), *found[:40]]:
                            p = Packet(far, str(n.pub[k]), q.dport, q.proto, i, o) if n.kind == "dnat" else \
                                Packet(str(next(iter(n.src.nets_of(n.fam)))[k]), far, q.dport, q.proto, i, o)
                            if n.kind == "dnat" or evaluate(pol, translate(pol, p)[0]).action == "allow":
                                found.append(p)
                elif n.kind == "dnat":
                    lo, hi = n.pub_ports.ranges[0].lo, n.pub_ports.ranges[-1].hi
                    found += [Packet(src, str(n.pub or own[n.fam]), p, n.proto, i, o) for p in {lo, hi, hi + 1}]
                else:  # any flow the policy lets through between these two interfaces
                    found += [Packet(src, q.dst, q.dport, q.proto, i, o) for q in list(found[:40])
                              if q.dst != src and (":" in q.dst) == (n.fam == 6)
                              and evaluate(pol, Packet(src, q.dst, q.dport, q.proto, i, o)).action == "allow"][:2]
    found += [fixed(p) for p in targeted_probes(pol, cap * 4)]
    by_rule: dict[tuple, list] = {}  # take turns between rules, so that a rule with few probes is not crowded out
    for p in dict.fromkeys(found):
        wire, dn = translate(pol, p)
        sn = source_nat_of(pol, wire)
        if usable(p, wire):
            by_rule.setdefault((evaluate(pol, wire).rule_id, dn and dn.nat_id, sn and sn.nat_id, ":" in p.src), []).append(p)
    out = []
    while len(out) < cap and any(by_rule.values()):
        out += [v.pop(0) for v in by_rule.values() if v]
    return out[:cap]


def usable(p: Packet, wire: Packet) -> bool:
    a, b = ipaddress.ip_address(p.src), ipaddress.ip_address(wire.dst)
    odd = any(x.is_multicast or x.is_loopback or x.is_link_local or x.is_unspecified or int(x) == 2**x.max_prefixlen - 1
              or (x.version == 4 and int(x) >> 28 == 15) or (x.version == 6 and int(x) >> 120 == 0) for x in (a, b))
    return not odd and a != b and p.iif != p.oif and (p.dport == 8 if p.proto == "icmp" else 0 < p.dport < 65536)


class Lab:
    """One namespace per interface, joined to the gateway by a cable (veth) with the interface's own name."""

    def __init__(self, names, local: bool):
        from pyroute2 import IPRoute, NetNS, netns
        os.makedirs(rf.NETNS_DIR, exist_ok=True)
        subprocess.run(["mount", "-t", "tmpfs", "polc-refenv", rf.NETNS_DIR], check=True)  # private mount ns
        self.gw, self.ns, self.dev, self.local = IPRoute(), {}, {}, local
        self.v6 = kernel_has_ipv6()
        for k, v in (("ipv4/ip_forward", "1"), ("ipv4/conf/all/rp_filter", "0"), ("ipv4/conf/default/rp_filter", "0"),
                     ("ipv6/conf/all/forwarding", "1"), ("ipv4/ip_nonlocal_bind", "1"), ("ipv6/ip_nonlocal_bind", "1")):
            if self.v6 or "ipv6" not in k:
                Path("/proc/sys/net", k).write_text(v)  # this namespace only
        self.lo = self.gw.link_lookup(ifname="lo")[0]
        self.gw.link("set", index=self.lo, state="up")
        for i, name in enumerate(names, 1):
            ns = f"n{i}"
            netns.create(ns)
            self.gw.link("add", ifname=name, kind="veth", peer=f"p{i}")
            self.gw.link("set", index=self.gw.link_lookup(ifname=f"p{i}")[0], net_ns_fd=ns)
            n = self.ns[name] = NetNS(ns)
            g, p = self.gw.link_lookup(ifname=name)[0], n.link_lookup(ifname=f"p{i}")[0]
            self.dev[name] = (g, p, i)
            n.link("set", index=n.link_lookup(ifname="lo")[0], state="up")
            for side, idx, last in ((self.gw, g, 1), (n, p, 2)):
                rf._addr(side, idx, f"172.31.{i}.{last}", 30)
                if self.v6:
                    rf._addr(side, idx, f"fd00:31:{i}::{last}", 64)
                side.link("set", index=idx, state="up")
            n.route("add", dst="0.0.0.0/0", gateway=f"172.31.{i}.1")
            if self.v6:
                n.route("add", dst="::/0", gateway=f"fd00:31:{i}::1")
            subprocess.run(["nsenter", f"--net={rf.NETNS_DIR}/{ns}", "sh", "-c",
                            "for f in 4 6; do echo 1 > /proc/sys/net/ipv$f/ip_nonlocal_bind; done 2>/dev/null; true"])

    def gateway_address(self, name: str, v6: bool) -> str:
        return f"fd00:31:{self.dev[name][2]}::1" if v6 else f"172.31.{self.dev[name][2]}.1"

    def place(self, verb: str, addr: str, name):
        """Put an address behind an interface (or, for name None, on the gateway itself), or take it away again."""
        size = 128 if ":" in addr else 32
        if name is None:
            return rf._addr(self.gw, self.lo, addr, size) if verb == "add" else \
                self.gw.addr("del", index=self.lo, address=addr, prefixlen=size)
        g, p, i = self.dev[name]
        hop = f"fd00:31:{i}::2" if ":" in addr else f"172.31.{i}.2"
        if verb == "add":
            rf._addr(self.ns[name], p, addr, size)
        else:
            self.ns[name].addr("del", index=p, address=addr, prefixlen=size)
        self.gw.route(verb, dst=f"{addr}/{size}", gateway=hop, oif=g)

    def run(self, name, *args) -> list[str]:
        """Command line that runs the harness helper in one namespace."""
        where = [] if name is None else ["nsenter", f"--net={rf.NETNS_DIR}/n{self.dev[name][2]}"]
        return [*where, sys.executable, "-c", rf.HELPER, *args]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("policy")
    ap.add_argument("--probe", action="append", default=[])
    ap.add_argument("--cap", type=int, default=120)
    ap.add_argument("--timeout", type=float, default=0.3)
    ap.add_argument("--today", type=datetime.date.fromisoformat)
    ap.add_argument("--json")
    a = ap.parse_args()
    res = compile_file(a.policy, today=a.today)
    if not res.ok:
        sys.exit("refenv_zones: policy did not compile\n" + res.sink.render())
    pol = res.policy
    if not pol.stateful:
        sys.exit("refenv_zones: needs `stateful yes` (replies use the ct rule)")
    local = pol.direction == "input"
    names = [*pol.interfaces.names, OTHER]
    probes = derive(pol, a.cap)
    if a.probe:
        probes = [Packet(x[0], x[1], int(x[2]), x[3], x[4], x[5] if len(x) > 5 else None)
                  for x in (y.split(",") for y in a.probe)]
    rf.reexec()
    assert_fresh_netns()
    skipped = [] if kernel_has_ipv6() else [p for p in probes if ":" in p.src]
    probes = [p for p in probes if p not in skipped]
    lab = Lab(names, local)
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write(res.nft)
    subprocess.run(["nft", "-f", f.name], check=True)  # private namespace only (asserted above)
    table = f"polc_{pol.name}"
    wires = {p: translate(pol, p)[0] for p in probes}
    tcp = ",".join(sorted({str(w.dport) for w in wires.values() if w.proto == "tcp"}))
    udp = ",".join(sorted({f"{w.dst}@{w.dport}" for p in probes for turn in range(4) for w in [translate(pol, p, turn)[0]] if w.proto == "udp"}))
    servers, logs = [], {}
    for name in ([None] if local else names):
        logs[name] = tempfile.NamedTemporaryFile(suffix=".peers", delete=False).name
        servers.append(subprocess.Popen(lab.run(name, "serve", tcp, udp, logs[name]), stdout=subprocess.PIPE, text=True))
    for s in servers:
        assert s.stdout.readline().strip() == "ready"
    rows, bad = [], 0
    try:
        for p in probes:
            wire, dn = translate(pol, p)
            want = evaluate(pol, wire)
            sn = source_nat_of(pol, wire) if want.action == "allow" else None
            lab.place("add", p.src, p.iif)
            for x in dn.servers if dn and dn.servers else (wire.dst,):  # servers that take turns: any of them may be next
                lab.place("add", str(x), p.oif)
            seen_before, before = Path(logs[p.oif]).stat().st_size, counters(table)
            mode = {"udp": "probe-udp", "icmp": "probe-icmp"}.get(p.proto, "probe")

            def send(t):
                return subprocess.run(lab.run(p.iif, mode, p.src, p.dst, str(p.dport), str(t)),
                                      capture_output=True, text=True).stdout.strip()
            got = send(a.timeout)
            after = counters(table)
            hit = {c.split()[0].removeprefix("polc:") for c in after
                   if after[c] > before.get(c, 0) and not c.startswith("polc:builtin")}
            nat_ids = {n.nat_id for n in pol.nat}
            rule = next(iter(hit - nat_ids), "default")
            retried = got == "deny" and want.action == "allow" and rule == want.rule_id
            if retried:  # allowed by the kernel (the rule counted it) but the reply came late: ask once more
                got = send(a.timeout * 5)
            nat = {n.nat_id for n in (dn, sn) if n}
            peer = want_peer = None
            if got == "allow" and p.proto != "icmp":
                want_peer = p.src if not sn else str(sn.translated(ipaddress.ip_address(p.src))) if sn.to else lab.gateway_address(p.oif, ":" in p.src)
                for _ in range(25):
                    lines = Path(logs[p.oif]).read_bytes()[seen_before:].decode().splitlines()
                    if lines:
                        peer = lines[-1].split()[3]
                        break
                    time.sleep(0.02)
            ok = got == want.action and rule == want.rule_id and hit & nat_ids == nat and peer == want_peer
            bad += not ok
            rows.append({"packet": str(p), "predicted": [want.action, want.rule_id], "observed": [got, rule],
                         "nat": sorted(nat), "nat_observed": sorted(hit & nat_ids), "source_seen": peer,
                         "source_expected": want_peer, "agree": ok, **({"retried": True} if retried else {})})
            lab.place("del", p.src, p.iif)
            for x in dn.servers if dn and dn.servers else (wire.dst,):
                lab.place("del", str(x), p.oif)
    finally:
        for s in servers:
            s.kill()
    for r in rows:
        print(f"{'OK  ' if r['agree'] else 'DIFF'} {r['packet']}: predicted {' by '.join(r['predicted'])}, observed "
              f"{' by '.join(r['observed'])}" + (f"; NAT {', '.join(r['nat_observed']) or 'none'}" if r["nat"] or r["nat_observed"] else "")
              + (f"; server saw {r['source_seen']}" if r["nat"] and r["source_seen"] else "")
              + ("" if r["agree"] else f"  [expected NAT {r['nat']}, source {r['source_expected']}]"))
    print(f"refenv_zones: {len(rows)} probes through {len(names)} interfaces, {bad} mismatches "
          f"(kernel {os.uname().release}, hook {pol.direction}, unmodified polc ruleset)")
    if skipped:
        print(f"refenv_zones: UNVERIFIED {len(skipped)} IPv6 probe(s) skipped: this kernel has no IPv6 support")
    if a.json:
        Path(a.json).write_text(json.dumps({"policy": a.policy, "kernel": os.uname().release, "hook": pol.direction,
                                            "probes": rows, "mismatches": bad, "ipv6_skipped": len(skipped)}, indent=1))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
