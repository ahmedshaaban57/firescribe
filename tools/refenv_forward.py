#!/usr/bin/env python3
"""Routed reference environment: test the generated ruleset on the REAL forward hook.

Topology, all inside a throwaway mount+network namespace (`unshare -m -n`):

    [cli netns] c0 ---- gw-c [gateway = outer private netns] gw-s ---- s0 [srv netns]
     probe source IPs        ip_forward=1, polc ruleset loaded        probe destination IPs
                             UNMODIFIED (hook forward)

With a `direction input` policy the gateway itself is the destination: it holds the probe destination IPs and runs
the server, so the same probes meet the unmodified ruleset on the real input hook.

Each probe opens a real TCP connection from the client namespace to the
server namespace, routed through the gateway. The gateway's per-rule counters
name the deciding rule, which is compared with polc's reference evaluator.
Nothing here touches the host: the outer namespace is created fresh, checked
to contain only `lo` and no tables, and vanishes with the process.

Usage: tools/refenv_forward.py POLICY [--probe SRC,DST,PORT ...] [--probes-from-diff JSON] [--json OUT]
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from polc.compiler import compile_file  # noqa: E402
from polc.evaluator import Packet, evaluate  # noqa: E402
from refenv import assert_fresh_netns, counters, derive_probes, fmt, kernel_has_ipv6, split_v6  # noqa: E402

MARK = "POLC_REFENV_FWD_PRIVATE"
NETNS_DIR = "/run/netns"

# Helper run inside the client/server namespaces via nsenter.
HELPER = r'''
import select, socket, sys, threading, time
def af(a):
    return socket.AF_INET6 if ":" in a else socket.AF_INET
try:
    socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).close(); V6 = True
except OSError:
    V6 = False
mode = sys.argv[1]
if mode == "serve":
    ports = sorted({int(p) for p in sys.argv[2].split(",") if p})
    # UDP: one socket per (address, port) so replies leave from the probed address
    # (a 0.0.0.0 socket would answer from the interface's primary address, which
    # conntrack on the gateway does not see as a reply).
    uports = sorted({(a, int(p)) for a, p in (x.rsplit("@", 1) for x in sys.argv[3].split(",") if x)})
    peers = open(sys.argv[4], "a", buffering=1) if len(sys.argv) > 4 else None  # who connected (NAT check)
    socks, udp = [], []
    for p in ports:
        for fam, any_addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::"))[:2 if socket.has_ipv6 and V6 else 1]:
            s = socket.socket(fam); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if fam == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind((any_addr, p)); s.listen(64); s.settimeout(0.02); socks.append(s)
    for a, p in uports:
        u = socket.socket(af(a), socket.SOCK_DGRAM); u.bind((a, p)); u.settimeout(0.02); udp.append(u)
    print("ready", flush=True)
    while True:  # select: answer whichever socket is ready, no per-socket polling delay
        ready, _, _ = select.select(socks + udp, [], [], 1.0)
        for s in ready:
            try:
                if s.type == socket.SOCK_DGRAM:
                    data, peer = s.recvfrom(64); s.sendto(data, peer)
                    loc = s.getsockname()
                    peers and peers.write(f"udp {loc[0]} {loc[1]} {peer[0]}\n")
                else:
                    c, peer = s.accept(); loc = c.getsockname(); c.close()
                    peers and peers.write(f"tcp {loc[0]} {loc[1]} {peer[0]}\n")
            except OSError:
                pass
elif mode == "probe-icmp":
    import os, struct
    src, dst, timeout = sys.argv[2], sys.argv[3], float(sys.argv[5])
    if ":" in src:  # ICMPv6 echo-request (128) / echo-reply (129); the kernel fills in the ICMPv6 checksum
        ident = os.getpid() & 0xffff
        s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6); s.bind((src, 0)); s.settimeout(timeout)
        s.sendto(struct.pack("!BBHHH", 128, 0, 0, ident, 1) + b"polc-probe", (dst, 0)); end = time.time() + timeout
        res = "deny"
        try:
            while time.time() < end:
                data, peer = s.recvfrom(1500)
                t, _, _, rid, _ = struct.unpack("!BBHHH", data[:8])
                if peer[0] == dst and t == 129 and rid == ident:
                    res = "allow"; break
        except (socket.timeout, TimeoutError):
            pass
        print(res); sys.exit()
    def csum(b):
        b += b"\0" * (len(b) % 2); s = sum(struct.unpack(f"!{len(b)//2}H", b))
        s = (s >> 16) + (s & 0xffff); s += s >> 16; return ~s & 0xffff
    ident = os.getpid() & 0xffff
    body = struct.pack("!BBHHH", 8, 0, 0, ident, 1) + b"polc-probe"
    pkt = body[:2] + struct.pack("!H", csum(body)) + body[4:]
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); s.bind((src, 0)); s.settimeout(timeout)
    s.sendto(pkt, (dst, 0)); end = time.time() + timeout; res = "deny"
    try:
        while time.time() < end:
            data, peer = s.recvfrom(1500)
            ihl = (data[0] & 0x0f) * 4
            t, _, _, rid, _ = struct.unpack("!BBHHH", data[ihl:ihl + 8])
            if peer[0] == dst and t == 0 and rid == ident:
                res = "allow"; break
    except (socket.timeout, TimeoutError):
        pass
    print(res)
elif mode == "probe-udp":
    src, dst, port, timeout = sys.argv[2], sys.argv[3], int(sys.argv[4]), float(sys.argv[5])
    u = socket.socket(af(src), socket.SOCK_DGRAM); u.settimeout(timeout); u.bind((src, 0))
    try:
        u.sendto(b"polc-probe", (dst, port)); print("allow" if u.recvfrom(64)[0] == b"polc-probe" else "deny")
    except (socket.timeout, TimeoutError):
        print("deny")
    except ConnectionRefusedError:
        print("refused")
else:
    src, dst, port, timeout = sys.argv[2], sys.argv[3], int(sys.argv[4]), float(sys.argv[5])
    s = socket.socket(af(src)); s.settimeout(timeout); s.bind((src, 0))
    try:
        s.connect((dst, port)); print("allow")
    except (socket.timeout, TimeoutError):
        print("deny")
    except ConnectionRefusedError:
        print("refused")
'''


def reexec():
    if os.environ.get(MARK) == "1":
        return
    if not shutil.which("unshare") or not shutil.which("nsenter"):
        sys.exit("refenv_forward: needs unshare and nsenter; refusing to run")
    env = dict(os.environ, **{MARK: "1"})
    os.execvpe("unshare", ["unshare", "-m", "-n", "--propagation", "private",
                           sys.executable, *sys.argv], env)


IFA_F_NODAD = 0x02  # skip IPv6 duplicate address detection: addresses are usable immediately
LINKS = (("gw-c", "c0", "cli", "172.31.0.1", "172.31.0.2", "fd00:31::1", "fd00:31::2"),
         ("gw-s", "s0", "srv", "172.31.1.1", "172.31.1.2", "fd00:31:1::1", "fd00:31:1::2"))


V6 = kernel_has_ipv6()


def _addr(ipr, index, a, plen):
    if ":" in a:
        ipr.addr("add", index=index, address=a, prefixlen=plen, flags=IFA_F_NODAD)
    else:
        ipr.addr("add", index=index, address=a, prefixlen=plen)


def build_topology(srcs, dsts, local=False):
    """local: the destination addresses belong to the gateway itself (input hook), not to the server behind it."""
    own, dsts = (dsts, set()) if local else (set(), dsts)
    from pyroute2 import IPRoute, NetNS, netns
    os.makedirs(NETNS_DIR, exist_ok=True)
    subprocess.run(["mount", "-t", "tmpfs", "polc-refenv", NETNS_DIR], check=True)  # private mount ns
    for n in ("cli", "srv"):
        netns.create(n)
    with IPRoute() as ipr:
        ipr.link("set", index=ipr.link_lookup(ifname="lo")[0], state="up")
        for gw_if, peer, ns, gw_ip, peer_ip, gw_ip6, peer_ip6 in LINKS:
            ipr.link("add", ifname=gw_if, kind="veth", peer=peer)
            ipr.link("set", index=ipr.link_lookup(ifname=peer)[0], net_ns_fd=ns)
            gi = ipr.link_lookup(ifname=gw_if)[0]
            _addr(ipr, gi, gw_ip, 30)
            if V6:
                _addr(ipr, gi, gw_ip6, 64)
            for a in sorted(own if gw_if == "gw-c" else ()):
                _addr(ipr, gi, a, 128 if ":" in a else 32)
            ipr.link("set", index=gi, state="up")
            with NetNS(ns) as n:
                pi = n.link_lookup(ifname=peer)[0]
                n.link("set", index=n.link_lookup(ifname="lo")[0], state="up")
                _addr(n, pi, peer_ip, 30)
                if V6:
                    _addr(n, pi, peer_ip6, 64)
                for a in sorted(srcs if ns == "cli" else dsts):
                    _addr(n, pi, a, 128 if ":" in a else 32)
                n.link("set", index=pi, state="up")
                n.route("add", dst="0.0.0.0/0", gateway=gw_ip)
                if V6:
                    n.route("add", dst="::/0", gateway=gw_ip6)
            for a in sorted(srcs if ns == "cli" else dsts):
                if ":" in a:
                    ipr.route("add", dst=f"{a}/128", gateway=peer_ip6)
                else:
                    ipr.route("add", dst=f"{a}/32", gateway=peer_ip)
    for k, v in (("net/ipv4/ip_forward", "1"), ("net/ipv4/conf/all/rp_filter", "0"),
                 ("net/ipv4/conf/default/rp_filter", "0"), ("net/ipv6/conf/all/forwarding", "1")):
        if V6 or "ipv6" not in k:
            Path("/proc/sys", k).write_text(v)  # this netns only


def ns_run(ns, *args, **kw):
    return subprocess.run(["nsenter", f"--net={NETNS_DIR}/{ns}", sys.executable, "-c", HELPER, *args],
                          capture_output=True, text=True, **kw)


def extra_overlap_probes(pol, text: str):
    """The audit's overlap probes for a ruleset file, read in a scratch netns (needs unshare)."""
    from polc.foreign import Ruleset, overlap_probes
    p = subprocess.run(["unshare", "-n", "sh", "-c", "nft -f - && nft -j list ruleset"], input=text,
                       capture_output=True, text=True)
    if p.returncode:
        sys.exit(f"refenv_forward: --extra-nft does not load: {p.stderr.strip()}")
    rs = Ruleset(json.loads(p.stdout)["nftables"])
    # The audit may probe TCP/UDP destination port 0 (`port any` decides it), but this harness
    # cannot open a socket on port 0, so those probes are left out here (1..65535 only).
    return [(x.src, x.dst, x.dport, x.proto) for x in overlap_probes(rs, rs.base_chains(pol.direction), pol)
            if x.proto == "icmp" or x.dport != 0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("policy")
    ap.add_argument("--probe", action="append", default=[])
    ap.add_argument("--probes-from-diff", metavar="JSON")
    ap.add_argument("--json")
    ap.add_argument("--timeout", type=float, default=0.5)
    ap.add_argument("--today", type=datetime.date.fromisoformat, help="date for rule expiry (YYYY-MM-DD)")
    ap.add_argument("--raw-nft", metavar="FILE",
                    help="load this third-party ruleset (must hook forward) instead of polc's output; "
                         "POLICY then only supplies the intended decisions for comparison")
    ap.add_argument("--setup-cmd", metavar="CMD",
                    help="instead of loading a ruleset, run this shell command in the gateway namespace (e.g. "
                         "upstream/zones/ufw/run.sh to let a real firewall manager build its rules); POLICY then "
                         "only supplies the intended decisions")
    ap.add_argument("--extra-cmd", metavar="CMD",
                    help="like --extra-nft, but the other table(s) are built by running CMD in the gateway "
                         "namespace next to polc's ruleset (e.g. ufw via upstream/zones/ufw/run.sh)")
    ap.add_argument("--extra-nft", metavar="FILE",
                    help="also load this ruleset (e.g. a Docker-like table on the same hook) next to polc's; "
                         "predictions then combine polc's evaluator with `polc audit`'s evaluation of the other "
                         "base chains, and overlap probes from the audit are added")
    a = ap.parse_args()

    res = compile_file(a.policy, today=a.today)
    if not res.ok:
        sys.stderr.write(res.sink.render()); sys.exit("refenv_forward: policy did not compile")
    pol = res.policy
    if not pol.stateful:
        sys.exit("refenv_forward: needs `stateful yes` (replies use the ct rule)")
    probes = [tuple(x.split(",")) for x in a.probe]
    if a.probes_from_diff:
        probes += [(c["example"]["src"], c["example"]["dst"], c["example"]["dport"], c["example"].get("proto", "tcp"))
                   for c in json.loads(Path(a.probes_from_diff).read_text()) if "example" in c]
    probes = [(x[0], x[1], int(x[2]), x[3] if len(x) > 3 else "tcp") for x in (probes or derive_probes(pol))]
    if a.extra_nft:
        probes = list(dict.fromkeys(probes + extra_overlap_probes(pol, Path(a.extra_nft).read_text())))
    probes, no_v6 = split_v6(probes)
    icmp_other = [p for p in probes if p[3] == "icmp" and p[2] != 8]
    probes = [p for p in probes if not (p[3] == "icmp" and p[2] != 8)]
    # a probe whose src and dst are the same address cannot be routed through the gateway
    skipped = [p for p in probes if p[0] == p[1]]
    probes = [p for p in probes if p[0] != p[1]]
    from polc.evaluator import source_nat_of, translate
    if pol.uses_interfaces or any(n.is_map or n.servers or n.word == "redirect" for n in pol.nat):
        sys.exit("refenv_forward: this policy has zones or a newer kind of NAT; use tools/refenv_zones.py, which builds one network per interface")
    if pol.nat and not a.raw_nft:
        base_srcs = sorted({x[0] for x in probes if ":" not in x[0]})[:3] + ["192.0.2.77"]
        probes += [(s, str(n.pub), n.pub_ports.ranges[0].lo, n.proto) for n in pol.nat
                   if n.kind == "dnat" and n.fam == 4 for s in base_srcs]
        probes = list(dict.fromkeys(probes))
    # what the server side sees: the destination after the port forwards (prerouting dnat)
    wire = {x: translate(pol, Packet(*x)) for x in probes}
    srcs, dsts = {x[0] for x in probes}, {wire[x][0].dst for x in probes}
    both = srcs & dsts
    if both:
        sys.exit(f"refenv_forward: addresses used as both source and destination: {sorted(both)}")

    reexec()
    assert_fresh_netns()
    local = pol.direction == "input"
    build_topology(srcs, dsts, local)
    if a.setup_cmd:
        sp = subprocess.run(["sh", "-c", a.setup_cmd], capture_output=True, text=True)  # private netns (asserted)
        print(sp.stdout + sp.stderr, end="")
        if sp.returncode:
            sys.exit(f"refenv_forward: --setup-cmd failed (exit {sp.returncode})")
        a.raw_nft = a.raw_nft or "(set up by --setup-cmd)"
        load = None
    elif a.raw_nft:
        text = Path(a.raw_nft).read_text()
        if "hook forward" not in text:
            sys.exit("refenv_forward: --raw-nft ruleset must hook forward")
        load = a.raw_nft
    else:
        with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
            f.write(res.nft)  # unmodified: hook forward
        load = f.name
    if load:
        subprocess.run(["nft", "-f", load], check=True)  # private netns only (asserted above)
    table = None if a.raw_nft else f"polc_{pol.name}"
    foreign = None
    if a.extra_cmd:
        sp = subprocess.run(["sh", "-c", a.extra_cmd], capture_output=True, text=True)  # private netns (asserted)
        print(sp.stdout + sp.stderr, end="")
    if a.extra_nft or a.extra_cmd:
        if a.extra_nft:
            subprocess.run(["nft", "-f", a.extra_nft], check=True)  # private netns only (asserted above)
        from polc.foreign import Ruleset, eval_base_chain
        rs = Ruleset(json.loads(subprocess.run(["nft", "-j", "list", "ruleset"], capture_output=True, text=True,
                                               check=True).stdout)["nftables"],
                     subprocess.run(["nft", "-a", "list", "ruleset"], capture_output=True, text=True).stdout)
        foreign = (rs, rs.base_chains(pol.direction, table))

    nflog = None
    if pol.log_group is not None and (pol.log_default or any(r.log for r in pol.rules)) and not a.raw_nft:
        if shutil.which("tcpdump"):
            pcap = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False).name
            nflog = (subprocess.Popen(["tcpdump", "-i", f"nflog:{pol.log_group}", "-U", "-w", pcap],
                                      stderr=subprocess.PIPE, text=True), pcap)
            nflog[0].stderr.readline()  # "listening on nflog:N ..." once the capture is open
        else:
            print("refenv_forward: UNVERIFIED log delivery: tcpdump not installed (needed to read nflog)")
    peers_file = tempfile.NamedTemporaryFile(suffix=".peers", delete=False).name
    server = subprocess.Popen([*([] if local else ["nsenter", f"--net={NETNS_DIR}/srv"]), sys.executable, "-c", HELPER,
                               "serve", ",".join(str(wire[x][0].dport) for x in probes if x[3] == "tcp"),
                               ",".join(f"{wire[x][0].dst}@{wire[x][0].dport}" for x in probes if x[3] == "udp"),
                               peers_file],
                              stdout=subprocess.PIPE, text=True)
    nat_ids = {n.nat_id for n in pol.nat}
    peer_pos = 0

    def last_peer(proto, dst, port):
        """Source address the server saw for the latest connection to dst:port (None if none yet)."""
        import time as _t
        nonlocal peer_pos
        for _ in range(20):
            with open(peers_file) as fh:
                fh.seek(peer_pos)
                new = fh.read()
            hit = [l.split()[3] for l in new.splitlines() if l.split()[:3] == [proto, dst, str(port)]]
            if hit:
                peer_pos += len(new.encode())
                return hit[-1]
            _t.sleep(0.02)
        return None
    assert server.stdout.readline().strip() == "ready"
    rows, mismatches = [], 0
    try:
        for s, d, p, proto in probes:
            before = counters(table) if table else {}
            mode = {"udp": "probe-udp", "icmp": "probe-icmp"}.get(proto, "probe")
            observed = ns_run("cli", mode, s, d, str(p), str(a.timeout)).stdout.strip()
            after = counters(table) if table else {}
            moved = [c for c in after if after[c] > before.get(c, 0) and not c.startswith("polc:builtin")
                     and c.split()[0].removeprefix("polc:") not in nat_ids]
            first = moved[0].split()[0].removeprefix("polc:") if moved else ("default" if table else "n/a")
            fwd_pkt, dn = wire[(s, d, p, proto)]
            pred = evaluate(pol, fwd_pkt)
            retried = False
            if observed == "deny" and pred.action == "allow" and table and first == pred.rule_id:
                # The kernel counted the packet on the allowing rule, so the firewall let it through, yet no
                # reply arrived in time: on a fresh IPv6 link the first connection can lose its reply to
                # neighbour discovery (seen on GitHub's 7.0 kernel). Send it once more and record that we did;
                # a real drop is never turned into an allow by this (the rule counter must name the allow rule).
                observed = ns_run("cli", mode, s, d, str(p), str(a.timeout * 4)).stdout.strip()
                retried = True
            want, by, fdrop = pred.action, pred.rule_id, False
            for c in (foreign[1] if foreign else ()):
                v = eval_base_chain(foreign[0], c, Packet(s, d, p, proto))
                if v.kind != "accept":
                    fdrop = True
                    if want == "allow":
                        want, by = ("deny" if v.kind == "drop" else "unknown"), v.where
                    break
            # a foreign chain that runs before polc's (lower priority) and drops leaves polc's counters untouched
            ok = observed == want and (first == pred.rule_id or not table or (fdrop and first == "default"))
            row = {"proto": proto, "src": s, "dst": d, "dport": p, "predicted": [want, by],
                   "polc": [pred.action, pred.rule_id], "observed": [observed, first]}
            if retried:
                row["retried"] = True
            if dn:
                row["dnat"] = [dn.nat_id, f"{fwd_pkt.dst}:{fwd_pkt.dport}"]
            if observed == "allow" and proto in ("tcp", "udp") and table:
                # source NAT: the server must see the gateway's address exactly when a masquerade rule applies
                m = source_nat_of(pol, fwd_pkt, oif="gw-s")
                want_peer = s if not m else str(m.to) if m.to else LINKS[1][5 if ":" in s else 3]
                seen_peer = last_peer(proto, fwd_pkt.dst, fwd_pkt.dport)
                row["peer"] = [want_peer, seen_peer] + ([m.nat_id] if m else [])
                ok = ok and seen_peer == want_peer
            row["agree"] = ok
            mismatches += not ok
            rows.append(row)
    finally:
        server.kill()

    log_ok = None
    if nflog:
        import re as _re
        import time as _time
        _time.sleep(0.5)
        nflog[0].terminate(); nflog[0].wait()
        seen = {}
        for m in _re.finditer(rb"polc:([\w.\-]+) (accept|drop) ", Path(nflog[1]).read_bytes()):
            k = f"polc:{m.group(1).decode()} {m.group(2).decode()}"
            seen[k] = seen.get(k, 0) + 1
        want = {}
        rule_of = {r.rule_id: r for r in pol.rules}
        for r in rows:
            rid = r["polc"][1] if "polc" in r else r["predicted"][1]
            if rid in rule_of and rule_of[rid].log:
                k = f"polc:{rid} {'accept' if rule_of[rid].action == 'allow' else 'drop'}"
            elif rid == "default" and pol.log_default:
                k = f"polc:default {'accept' if pol.default_action == 'allow' else 'drop'}"
            else:
                continue
            want[k] = want.get(k, 0) + 1
        # >= : a dropped TCP SYN may be retransmitted and logged again; nothing unexpected may appear
        log_ok = set(seen) == set(want) and all(seen[k] >= n for k, n in want.items())
        print(f"refenv_forward: nflog group {pol.log_group}: expected at least {want}, captured {seen}: "
              f"{'OK' if log_ok else 'MISMATCH'}")
        mismatches += not log_ok
    nftv = subprocess.run(["nft", "--version"], capture_output=True, text=True).stdout.strip()
    for r in rows:
        nat = (f"  dnat {r['dnat'][0]} -> {r['dnat'][1]}" if "dnat" in r else "") + \
              (f"  server saw src {r['peer'][1]}" + (f" (rewritten by {r['peer'][2]})" if len(r['peer']) > 2 else "")
               if "peer" in r and (len(r["peer"]) > 2 or r["peer"][0] != r["peer"][1]) else "")
        print(f"{'OK  ' if r['agree'] else 'DIFF'} {r['proto']} {r['src']:>15} -> {fmt(r['dst'], r['dport'])} "
              f"predicted {r['predicted'][0]:5} by {r['predicted'][1]:<8} "
              f"observed {r['observed'][0]:5} by {r['observed'][1]}{nat}")
    nretry = sum(1 for r in rows if r.get("retried"))
    if nretry:
        print(f"refenv_forward: {nretry} probe(s) allowed by the firewall had no reply in time and were sent once more")
    for r in rows:  # repeat the disagreements at the end, where a truncated log still shows them
        if not r["agree"]:
            print(f"refenv_forward: DIFF {r['proto']} {r['src']} -> {r['dst']}:{r['dport']} predicted {r['predicted']} "
                  f"observed {r['observed']}")
    print(f"refenv_forward: {len(rows)} probes {'sent to' if local else 'routed through'} the gateway, {mismatches} mismatches, "
          f"{len(skipped)} skipped (src == dst) ({nftv}, kernel {os.uname().release}, hook {pol.direction}, "
          f"{'third-party ruleset ' + a.raw_nft + ' vs intended policy' if a.raw_nft else 'unmodified polc ruleset'}"
          f"{' + ' + (a.extra_nft or a.extra_cmd) + ' (predictions include polc audit)' if (a.extra_nft or a.extra_cmd) else ''})")
    if no_v6:
        print(f"refenv_forward: UNVERIFIED {len(no_v6)} IPv6 probe(s) skipped: this kernel has no IPv6 support")
    if icmp_other:
        print(f"refenv_forward: UNVERIFIED {len(icmp_other)} ICMP probe(s) of types other than echo-request skipped "
              f"(the harness can only originate echo-request)")
    if a.json:
        Path(a.json).write_text(json.dumps({"policy": a.policy, "hook": pol.direction, "nft": nftv,
                                            "probes": rows, "mismatches": mismatches, "nflog_ok": log_ok,
                                            "ipv6_skipped": [list(p) for p in no_v6]}, indent=1))
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
