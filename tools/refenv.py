#!/usr/bin/env python3
"""Reference environment: check polc's predictions against the real nftables kernel.

SAFETY: this script only ever touches a *private, throwaway* network namespace.
It re-executes itself under `unshare -n` (new, empty netns that disappears when
the process exits) and refuses to load anything if it cannot confirm it is in a
fresh namespace. The host firewall is never modified.

How it works
  1. Compile the policy with polc (IR + generated ruleset).
  2. In the private netns: bring up `lo` and add every probe address as a /32 on it.
  3. Load the generated ruleset with one change: `hook forward` -> `hook output`,
     because probes are locally generated packets (the match expressions,
     their order, the ct rules and the default policy are byte-identical).
  4. For each probe flow, open a real TCP connection and read the per-rule
     packet counters (`nft -j list ruleset`). The first policy rule whose
     counter moved decided the packet; if none moved, the chain policy did.
  5. Compare (action, rule ID) with polc's reference evaluator.

Usage: tools/refenv.py POLICY [--probe SRC,DST,PORT ...] [--json OUT]
Without --probe, a boundary-value probe set is derived from the policy.
"""
from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from polc.compiler import compile_file  # noqa: E402
from polc.evaluator import Packet, evaluate  # noqa: E402

MARK = "POLC_REFENV_IN_PRIVATE_NETNS"


def reexec_in_private_netns():
    if os.environ.get(MARK) == "1":
        return
    unshare = shutil.which("unshare")
    if not unshare:
        sys.exit("refenv: `unshare` not available; refusing to run (would need the host netns)")
    env = dict(os.environ, **{MARK: "1"})
    os.execvpe(unshare, [unshare, "-n", sys.executable, *sys.argv], env)


def assert_fresh_netns():
    """A fresh netns has only `lo` and no nftables tables."""
    ifaces = sorted(name for _, name in socket.if_nameindex())  # netlink view of *this* netns
    if ifaces != ["lo"]:
        sys.exit(f"refenv: not a private netns (interfaces: {ifaces}); refusing to load rules")
    out = subprocess.run(["nft", "list", "tables"], capture_output=True, text=True, check=True).stdout
    if out.strip():
        sys.exit("refenv: netns already has nftables tables; refusing to continue")


def setup_addresses(addrs):
    from pyroute2 import IPRoute
    with IPRoute() as ipr:
        lo = ipr.link_lookup(ifname="lo")[0]
        ipr.link("set", index=lo, state="up")
        for a in sorted(addrs):
            if a.startswith("127.") or a == "::1":
                continue
            try:  # loopback addresses skip IPv6 duplicate address detection, so they are usable at once
                ipr.addr("add", index=lo, address=a, prefixlen=128 if ":" in a else 32)
            except Exception as e:  # already present
                if "File exists" not in str(e):
                    raise


def derive_probes(policy, cap=240):
    """Boundary probes: first/last/just-outside addresses of every CIDR, port edges, per IP family.

    Always includes an IPv6 connection, even for `family ipv4` policies (it must get the default).
    """
    from polc.analysis import ip_of
    from polc.ir import FAMILY_MAX
    srcs = {4: {"192.0.2.1"}, 6: {"2001:db8::1"}}
    dsts = {4: {"198.51.100.1"}, 6: {"2001:db8:1::1"}}
    # Kernel harnesses cannot open a socket on port 0, so these probes stay 1..65535 (selfcheck.py
    # probes port 0 for `port any` rules; polc's evaluator and the z3 cross-check cover it).
    ports = {1, 65535}
    for r in policy.rules:
        for side, bag in ((r.src, srcs), (r.dst, dsts)):
            for n in (side.nets or ()):
                lo, hi = int(n.network_address), int(n.broadcast_address)
                for v in (lo, hi, lo - 1, hi + 1, (lo + hi) // 2):
                    if 0 < v < FAMILY_MAX[n.version]:
                        bag[n.version].add(str(ip_of(v, n.version)))
        for pr in (r.dport.ranges or ()):
            ports.update(p for p in (pr.lo - 1, pr.lo, pr.hi, pr.hi + 1) if 1 <= p <= 65535)
    # keep the matrix bounded
    ports = sorted(ports)[:12]
    protos = sorted({r.proto for r in policy.rules}) or ["tcp"]
    key = ipaddress.ip_address
    allp = [(s, d, p, pr) for f in (4, 6) for pr in protos for s in sorted(srcs[f], key=key)
            for d in sorted(dsts[f], key=key) for p in (ports if pr != "icmp" else [8])]  # icmp: echo-request
    # One representative connection from every region each rule actually decides (so every
    # effective rule is exercised), then an even sample of the boundary matrix.
    from polc.diff import example, partition
    reps, seen = [], set()
    for b in (b for b, act, rid in partition(policy) if rid != "default"):
        if b[2] == (0, 0) and b[3][0] != 1:
            continue  # a TCP/UDP port-0-only region: no socket can be opened on port 0 (see above)
        if b[2][0] == 0 and b[3][0] != 1 and b[2][1] > 0:
            b = (b[0], b[1], (1, b[2][1]), *b[3:])  # same region minus port 0
        ex = example(b, policy.interfaces)
        rep = (ex.src, ex.dst, ex.dport, ex.proto)
        if rep not in seen:
            seen.add(rep); reps.append(rep)
    reps = reps[:cap // 3]
    v6 = ("2001:db8::1", "2001:db8:1::1", ports[0], protos[0])
    if v6 not in reps:
        reps.append(v6)
    if len(allp) + len(reps) <= cap:
        return reps + allp
    rest = cap - len(reps)
    step = len(allp) / rest  # deterministic even sample; selfcheck covers the full set offline
    return reps + [allp[int(i * step)] for i in range(rest)]


def counters(table):
    data = json.loads(subprocess.run(["nft", "-j", "list", "table", "inet", table],
                                     capture_output=True, text=True, check=True).stdout)
    out = {}
    for item in data["nftables"]:
        rule = item.get("rule")
        if not rule or "comment" not in rule:
            continue
        pk = next((e["counter"]["packets"] for e in rule["expr"] if "counter" in e), 0)
        out[rule["comment"]] = out.get(rule["comment"], 0) + pk  # dual-stack rules: one nft rule per family
    return out


class Listeners:
    """TCP accept loop and UDP echo on every probed port."""
    def __init__(self, ports, udp_ports=()):
        """udp_ports: (address, port) pairs; one socket each so replies come from the probed address."""
        self.socks, self.udp = [], []
        for p in sorted(set(ports)):
            for fam, any_addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::"))[:2 if kernel_has_ipv6() else 1]:
                s = socket.socket(fam)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if fam == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.bind((any_addr, p))
                s.listen(64)
                s.settimeout(0.1)
                self.socks.append(s)
        for a, p in sorted(set(udp_ports)):
            u = socket.socket(af(a), socket.SOCK_DGRAM)
            u.bind((a, p))
            u.settimeout(0.02)
            self.udp.append(u)
        self.stop = False
        self.t = threading.Thread(target=self._accept, daemon=True)
        self.t.start()

    def _accept(self):
        while not self.stop:
            ready, _, _ = select.select(self.socks + self.udp, [], [], 0.1)
            for s in ready:
                try:
                    if s.type == socket.SOCK_DGRAM:
                        data, peer = s.recvfrom(64)
                        s.sendto(data, peer)
                    else:
                        c, _ = s.accept()
                        c.close()
                except OSError:
                    pass

    def close(self):
        self.stop = True
        self.t.join()
        for s in self.socks + self.udp:
            s.close()


def kernel_has_ipv6() -> bool:
    """Some kernels (e.g. this sandbox's 6.18 build) are compiled without IPv6."""
    try:
        socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).close()
        return True
    except OSError:
        return False


def split_v6(probes):
    """(runnable, skipped): IPv6 probes are skipped, and reported, when the kernel has no IPv6."""
    if kernel_has_ipv6():
        return probes, []
    return [p for p in probes if ":" not in p[0]], [p for p in probes if ":" in p[0]]


def af(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


def probe(src, dst, port, timeout, proto="tcp"):
    if proto == "udp":  # allowed = our datagram reached the echo server and the reply came back
        u = socket.socket(af(src), socket.SOCK_DGRAM)
        u.settimeout(timeout)
        u.bind((src, 0))
        try:
            u.sendto(b"polc-probe", (dst, port))
            return "allow" if u.recvfrom(64)[0] == b"polc-probe" else "deny"
        except (socket.timeout, TimeoutError, PermissionError):  # EPERM: dropped by the output hook
            return "deny"
        except ConnectionRefusedError:
            return "refused"
        finally:
            u.close()
    s = socket.socket(af(src))
    s.settimeout(timeout)
    s.bind((src, 0))
    try:
        s.connect((dst, port))
        return "allow"
    except (socket.timeout, TimeoutError, PermissionError):
        return "deny"
    except ConnectionRefusedError:
        return "refused"
    finally:
        s.close()


def fmt(addr, port):
    """addr:port, with IPv6 in brackets."""
    return f"[{addr}]:{port:<5}" if ":" in addr else f"{addr:>15}:{port:<5}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("policy")
    ap.add_argument("--probe", action="append", default=[], help="SRC,DST,PORT")
    ap.add_argument("--probes-from-diff", metavar="JSON", help="use the example connections of a `polc diff --json` file")
    ap.add_argument("--json", help="write results as JSON here")
    ap.add_argument("--timeout", type=float, default=0.4)
    ap.add_argument("--today", type=datetime.date.fromisoformat, help="date for rule expiry (YYYY-MM-DD)")
    a = ap.parse_args()

    res = compile_file(a.policy, today=a.today)
    if not res.ok:
        sys.stderr.write(res.sink.render())
        sys.exit("refenv: policy did not compile")
    pol = res.policy
    if not pol.stateful:
        sys.exit("refenv: harness needs `stateful yes` (SYN-ACK replies use the ct rule)")

    probes = [tuple(x.split(",")) for x in a.probe]  # SRC,DST,PORT[,PROTO]
    if a.probes_from_diff:
        probes += [(c["example"]["src"], c["example"]["dst"], c["example"]["dport"], c["example"].get("proto", "tcp"))
                   for c in json.loads(Path(a.probes_from_diff).read_text()) if "example" in c]
    probes = probes or derive_probes(pol)
    probes = [(x[0], x[1], int(x[2]), x[3] if len(x) > 3 else "tcp") for x in probes]

    probes, no_v6 = split_v6(probes)
    reexec_in_private_netns()
    assert_fresh_netns()
    setup_addresses({x[0] for x in probes} | {x[1] for x in probes})

    harness = res.nft.replace("type filter hook forward priority filter;",
                              "type filter hook output priority filter;")
    assert harness.count("hook output") == 1
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write(harness)
    subprocess.run(["nft", "-f", f.name], check=True)  # private netns only (asserted above)
    table = f"polc_{pol.name}"

    lst = Listeners([p for _, _, p, pr in probes if pr == "tcp"], [(d, p) for _, d, p, pr in probes if pr == "udp"])
    rows, mismatches = [], 0
    try:
        for s, d, p, proto in probes:
            before = counters(table)
            observed = probe(s, d, p, a.timeout, proto)
            after = counters(table)
            moved = [c for c in after if after[c] > before.get(c, 0) and not c.startswith("polc:builtin")]
            first = moved[0].split()[0].removeprefix("polc:") if moved else "default"
            # the dict preserves ruleset order, so moved[0] is the earliest rule that matched
            pred = evaluate(pol, Packet(s, d, p, proto))
            ok = (observed == pred.action) and (first == pred.rule_id)
            mismatches += not ok
            rows.append({"proto": proto, "src": s, "dst": d, "dport": p, "predicted": [pred.action, pred.rule_id],
                         "observed": [observed, first], "agree": ok})
    finally:
        lst.close()

    nftv = subprocess.run(["nft", "--version"], capture_output=True, text=True).stdout.strip()
    for r in rows:
        mark = "OK  " if r["agree"] else "DIFF"
        print(f"{mark} {r['proto']} {r['src']:>15} -> {fmt(r['dst'], r['dport'])} "
              f"predicted {r['predicted'][0]:5} by {r['predicted'][1]:<8} "
              f"observed {r['observed'][0]:5} by {r['observed'][1]}")
    print(f"refenv: {len(rows)} probes, {mismatches} mismatches ({nftv}, kernel {os.uname().release}, "
          f"private netns, hook output harness)")
    if no_v6:
        print(f"refenv: UNVERIFIED {len(no_v6)} IPv6 probe(s) skipped: this kernel has no IPv6 support")
    if a.json:
        Path(a.json).write_text(json.dumps({"policy": a.policy, "nft": nftv, "kernel": os.uname().release,
                                            "probes": rows, "mismatches": mismatches,
                                            "ipv6_skipped": [list(p) for p in no_v6]}, indent=1))
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
