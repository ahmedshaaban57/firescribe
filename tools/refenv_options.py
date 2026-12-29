#!/usr/bin/env python3
"""Rule options on a real kernel: reject, limit, connections, during, not, other protocols, antispoof, clamp_mss,
direction output, log_limit, and the kinds of NAT that refenv_zones.py does not try (netmap, servers that take turns,
redirect, a public address used from inside), each with real traffic.

    client (10.1.0.0/24) ---- c0 [ gateway ] s0 ---- server (10.2.0.10)

The gateway is a private network namespace (`unshare -n`) with the UNMODIFIED polc ruleset; client and server are two
more. Nothing touches the host: the namespace is checked to be empty first, and vanishes with the process.

With --ipv6 the same checks run over IPv6 (client fd00:1::/64, server fd00:2::10) with `family dual`. A kernel without IPv6
needs tools/vmkernel.sh; there, --slow 5 waits longer for answers, because an emulated machine is slow.

Usage: tools/refenv_options.py [--ipv6] [--slow N] [--json OUT] [--only NAME]
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]

from polc.compiler import compile_text  # noqa: E402

BASE = """policy lab
direction forward
default deny
stateful yes
net client = 10.1.0.0/24
net second = 10.1.0.12
net server = 10.2.0.10
"""
V6 = [("10.1.0.0/24", "fd00:1::/64"), ("10.2.0.0/24", "fd00:2::/64"), ("10.3.0.0/24", "fd00:3::/64"), ("203.0.113.0/24", "2001:db8:5::/64"),
      ("10.3.0.", "fd00:3::"), ("203.0.113.", "2001:db8:5::"), ("10.9.0.0/16", "fd00:9::/48"), ("10.1.0.", "fd00:1::"), ("10.2.0.", "fd00:2::"),
      ("127.0.0.1", "::1"), ("0.0.0.0", "::"), ("AF = socket.AF_INET", "AF = socket.AF_INET6")]
ipv6 = "--ipv6" in sys.argv


def here(text: str) -> str:
    """The checks are written with IPv4 addresses; this gives their IPv6 counterparts when --ipv6 is on."""
    for a, b in V6 if ipv6 else ():
        text = text.replace(a, b)
    return text


# what one connection attempt meets: open, refused (told no), silent (no answer at all)
HELPER = r'''
import socket, sys, time
AF = socket.AF_INET
SLOW = 1
def tcp(src, dst, port, wait=0.4):
    s = socket.socket(AF); s.settimeout(wait * SLOW); s.bind((src, 0))
    try: s.connect((dst, port)); return "open", s
    except socket.timeout: return "silent", s
    except ConnectionRefusedError: return "refused", s
    except OSError as e: return "refused" if e.errno in (111, 113, 101) else str(e), s
def udp(src, dst, port):
    s = socket.socket(AF, socket.SOCK_DGRAM); s.settimeout(0.4 * SLOW); s.bind((src, 0)); s.connect((dst, port))
    try: s.send(b"x"); s.recv(9); return "open"
    except socket.timeout: return "silent"
    except ConnectionRefusedError: return "refused"
'''
SERVER = r'''
import socket, threading, sys
AF = socket.AF_INET
def serve(port):
    s = socket.socket(AF); s.setsockopt(1, 2, 1); s.bind(("0.0.0.0", port)); s.listen(50); keep = []
    while True:
        c, _ = s.accept(); keep.append(c)
        try: c.send(str(c.getsockopt(6, 2)).encode())
        except OSError: pass
for p in (22, 80, 443): threading.Thread(target=serve, args=(p,), daemon=True).start()
def who(port):  # tells the caller which address it reached and which address it came from
    s = socket.socket(AF); s.setsockopt(1, 2, 1); s.bind(("0.0.0.0", port)); s.listen(50)
    while True:
        c, a = s.accept(); c.send(f"{c.getsockname()[0]} {a[0]}".encode()); c.close()
for p in (8080, 8081): threading.Thread(target=who, args=(p,), daemon=True).start()
u = socket.socket(AF, 2); u.bind(("0.0.0.0", 53)); print("ready", flush=True)
while True: d, a = u.recvfrom(99); u.sendto(d, a)
'''


def sh(cmd: str, check=True) -> str:
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{cmd}: {p.stderr}")
    return p.stdout


class Lab:
    def __init__(self, slow: float = 1):
        self.slow = slow
        ifs = {x["ifname"] for x in json.loads(sh("ip -j link"))}
        if ifs != {"lo"} or sh("nft list tables").strip():
            sys.exit("refenv_options: this is not an empty network namespace; refusing to continue")
        self.pids = {}
        self.procs = []
        sh("ip link set lo up; echo 1 > /proc/sys/net/ipv4/ip_forward; echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter; "
           "echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter")
        if ipv6:
            sh("echo 1 > /proc/sys/net/ipv6/conf/all/forwarding")
        size = "64 nodad" if ipv6 else "24"
        for name, dev, gw, addrs in (("client", "c0", "10.1.0.1", ("10.1.0.11", "10.1.0.12")), ("server", "s0", "10.2.0.1", ("10.2.0.10",))):
            p = subprocess.Popen(["unshare", "-n", "sh", "-c", "echo up; exec sleep 600"], stdout=subprocess.PIPE, text=True)
            p.stdout.readline()
            self.procs.append(p)
            self.pids[name] = p.pid
            sh(f"ip link add {dev} type veth peer name eth0 netns {p.pid}; ip addr add {here(gw)}/{size} dev {dev}; ip link set {dev} up")
            self.at(name, "ip link set lo up; ip link set eth0 up; " + "; ".join(f"ip addr add {here(a)}/{size} dev eth0" for a in addrs)
                    + f"; ip route add default via {here(gw)}")
        for name, more in (("client", ()), ("server", ("10.2.0.11", "10.2.0.12"))):
            for x in more:
                self.at(name, f"ip addr add {here(x)}/{size} dev eth0")
            self.serve(name)
        self.at("client", f"ip addr add {here('10.2.0.77')}/{128 if ipv6 else 32} dev lo")  # an address that belongs on the server's side

    def serve(self, name: str | None):
        """Start the test server in a namespace, or on the gateway itself."""
        where = [] if name is None else ["nsenter", "-t", str(self.pids[name]), "-n"]
        s = subprocess.Popen([*where, sys.executable, "-c", here(SERVER)], stdout=subprocess.PIPE, text=True)
        s.stdout.readline()
        self.procs.append(s)
        return s

    def at(self, name: str, cmd: str) -> str:
        return sh(f"nsenter -t {self.pids[name]} -n sh -c '{cmd}'")

    def client(self, code: str, name: str = "client"):
        p = subprocess.run(["nsenter", "-t", str(self.pids[name]), "-n", sys.executable, "-c", here(HELPER + code).replace("SLOW = 1", f"SLOW = {self.slow}")], capture_output=True, text=True)
        if p.returncode:
            raise RuntimeError(p.stderr)
        return json.loads(p.stdout)

    def load(self, rules: str, base: str = BASE, where: str | None = None):
        res = compile_text(("family dual\n" if ipv6 else "") + here(base + rules), "lab.pol")
        if not res.ok:
            raise RuntimeError(res.sink.render())
        into = [] if where is None else ["nsenter", "-t", str(self.pids[where]), "-n"]
        for cmd in (["nft", "flush", "ruleset"], ["conntrack", "-F"], ["nft", "-f", "-"]):
            p = subprocess.run([*into, *cmd], input=res.nft, capture_output=True, text=True) if cmd[0] == "nft" else None
            if p and p.returncode:
                raise RuntimeError(p.stderr)

    def count(self, comment: str) -> int:
        """Packets counted by the rules whose comment contains this text."""
        return sum(int(m) for ln in sh("nft list ruleset").splitlines() if comment in ln for m in re.findall(r"counter packets (\d+)", ln))

    def close(self):
        for p in self.procs:
            p.kill()


ONE = 'import json; print(json.dumps([tcp("{src}", "10.2.0.10", p)[0] for p in {ports}]))'
MANY = 'import json; print(json.dumps([tcp("{src}", "10.2.0.10", {port}, 0.15)[0] for _ in range({n})]))'


def reject(lab):
    lab.load("rule A reject tcp from client to server port 80\nrule B deny tcp from client to server port 22\n"
             "rule C allow tcp from client to server port 443\nrule D reject udp from client to server port 53\n")
    yield "tcp: reject answers, deny is silent, allow opens", lab.client(ONE.format(src="10.1.0.11", ports=(80, 22, 443))), ["refused", "silent", "open"]
    yield "udp: reject answers", lab.client('import json; print(json.dumps(udp("10.1.0.11", "10.2.0.10", 53)))'), "refused"


def limit(lab):
    lab.load("rule A allow tcp from client to server port 80 limit 1/minute burst 3 each\n")
    yield "each: the 4th try in a row is dropped", lab.client(MANY.format(src="10.1.0.11", port=80, n=5)), ["open"] * 3 + ["silent"] * 2
    yield "each: another machine has its own count", lab.client(MANY.format(src="10.1.0.12", port=80, n=1)), ["open"]
    lab.load("rule A allow tcp from client to server port 80 limit 1/minute burst 3\n")
    lab.client(MANY.format(src="10.1.0.11", port=80, n=4))
    yield "shared: another machine finds it used up", lab.client(MANY.format(src="10.1.0.12", port=80, n=1)), ["silent"]


def connections(lab):
    lab.load("rule A allow tcp from client to server port 80 connections 2 each\n")
    code = '''
import json
a, b, c = (tcp("10.1.0.11", "10.2.0.10", 80) for _ in range(3))
other = tcp("10.1.0.12", "10.2.0.10", 80)
import struct
for s in (a[1], b[1]): s.setsockopt(1, 13, struct.pack("ii", 1, 0)); s.close()
time.sleep(0.3)
print(json.dumps([a[0], b[0], c[0], other[0], tcp("10.1.0.11", "10.2.0.10", 80)[0]]))'''
    yield "two at a time; a third waits until one ends", lab.client(code), ["open", "open", "silent", "open", "open"]


def during(lab):
    now = datetime.datetime.now(datetime.timezone.utc)
    if now.minute > 57:  # keep the hour from ending in the middle of the test
        time.sleep(60 * (60 - now.minute))
        now = datetime.datetime.now(datetime.timezone.utc)
    days = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
    for offset in (0, 2, -5):
        t = now + datetime.timedelta(hours=offset)
        here, next_hour, tomorrow = f"{t.hour:02}:00-{t.hour + 1:02}:00", f"{(t.hour + 1) % 24:02}:00-{(t.hour + 1) % 24 + 1:02}:00", days[(t.weekday() + 1) % 7]
        lab.load(f"timezone utc{offset:+}\ntime now = {days[t.weekday()]} {here}\ntime later = daily {next_hour}\n"
                 f"time wrong_day = {tomorrow} {here}\n"
                 "rule A allow tcp from client to server port 80 during now\nrule B allow tcp from client to server port 22 during later\n"
                 "rule C allow tcp from client to server port 443 during wrong_day\n")
        yield f"clock at utc{offset:+}: this hour opens, next hour and tomorrow do not", \
            lab.client(ONE.format(src="10.1.0.11", ports=(80, 22, 443))), ["open", "silent", "silent"]


def exclude(lab):
    lab.load("net group = second, 10.1.0.200-10.1.0.220\nrule A allow tcp from not group to not 10.9.0.0/16 port 80\n")
    yield "not group: .11 passes", lab.client(ONE.format(src="10.1.0.11", ports=(80,))), ["open"]
    yield "not group: .12 is in the group", lab.client(ONE.format(src="10.1.0.12", ports=(80,))), ["silent"]


RAW = '''
import json, struct
def crc32c(data):
    c = 0xffffffff
    for b in data:
        c ^= b
        for _ in range(8): c = c >> 1 ^ (0x82f63b78 if c & 1 else 0)
    return c ^ 0xffffffff
# a real SCTP INIT: the connection tracker calls anything less "invalid"
init = struct.pack("!BBHIIHHI", 1, 0, 20, 7, 65535, 1, 1, 9)
sctp = struct.pack("!HHI", 8080, 80, 0)
sctp += struct.pack("<I", crc32c(sctp + b"\\0" * 4 + init)) + init
for p in (50, 47, 89, 132):
    s = socket.socket(AF, socket.SOCK_RAW, p); s.bind(("10.1.0.11", 0)); s.sendto(sctp if p == 132 else b"\\0" * 32, ("10.2.0.10", 0))
print(json.dumps("sent"))'''


def protocols(lab):
    lab.load("rule ESP allow esp from client to server\nrule GRE deny gre from client to server\nrule S deny sctp from client to server port 80\n"
             "rule REST allow all from client to server\n")
    lab.client(RAW)
    time.sleep(0.2)
    yield "esp, gre, sctp and the rest each reach their own rule", [lab.count(f"polc:{x} ") for x in ("ESP", "GRE", "S", "REST")], [1, 1, 1, 1]


def antispoof(lab):
    rule = "rule A allow tcp from any to server port 80\n"
    lab.load("antispoof yes\n" + rule)
    yield "an address from the wrong side is dropped", lab.client(ONE.format(src="10.2.0.77", ports=(80,))), ["silent"]
    yield "... by the antispoof rule", lab.count("polc:builtin antispoof") > 0, True
    yield "a normal address still passes", lab.client(ONE.format(src="10.1.0.11", ports=(80,))), ["open"]
    lab.load(rule)
    lab.client(ONE.format(src="10.2.0.77", ports=(80,)))
    yield "without it the policy rule lets the packet in", lab.count("polc:A ") > 0, True
    lab.load("antispoof yes\n" + rule + "dnat P tcp to 203.0.113.5 port 80 -> server\n")
    yield "through a port forward: the false address is dropped, a normal one passes", \
        [lab.client(ONE.format(src=s, ports=(80,)).replace("10.2.0.10", "203.0.113.5"))[0] for s in ("10.2.0.77", "10.1.0.11")], ["silent", "open"]
    server = lab.serve(None)
    try:
        for on in ("yes", "no"):
            lab.load(f"antispoof {on}\nrule A allow tcp from any to self port 80\n", BASE.replace("direction forward", "direction input"))
            sh("ip neigh flush all")  # in IPv6, asking for the neighbour again must still work
            yield f"input, antispoof {on}: a normal address reaches this machine", lab.client(ONE.format(src="10.1.0.11", ports=(80,)).replace("10.2.0.10", "10.1.0.1")), ["open"]
            before = lab.count("polc:A ")
            lab.client(ONE.format(src="10.2.0.77", ports=(80,)).replace("10.2.0.10", "10.1.0.1"))
            yield f"input, antispoof {on}: a false address {'is stopped before' if on == 'yes' else 'reaches'} the rules", lab.count("polc:A ") > before, on == "no"
    finally:
        server.kill()


def clamp_mss(lab):
    sh("ip link set s0 mtu 1300")
    most = 1300 - (60 if ipv6 else 40)  # the link, less the IP and TCP headers
    code = f'import json; s = tcp("10.1.0.11", "10.2.0.10", 80)[1]; print(json.dumps(int(s.recv(9)) <= {most}))'
    try:
        for on in ("no", "yes"):
            lab.load(f"clamp_mss {on}\nrule A allow tcp from client to server port 80\n")
            yield f"clamp_mss {on}: the server learns the smaller size", lab.client(code), on == "yes"
    finally:
        sh("ip link set s0 mtu 1500")


def output(lab):
    sh("nft flush ruleset")
    base = BASE.replace("direction forward", "direction output")
    lab.load("rule A allow tcp from self to server port 443\nrule B reject tcp from self to server port 80\n", base, "client")
    yield "the machine itself may only open what the policy lists", lab.client(ONE.format(src="10.1.0.11", ports=(443, 80, 22))), ["open", "refused", "silent"]
    yield "its own programs still talk to each other", lab.client(
        'import json; s = socket.socket(AF); s.bind(("127.0.0.1", 0)); s.listen(); print(json.dumps(tcp("127.0.0.1", "127.0.0.1", s.getsockname()[1])[0]))'), "open"
    lab.at("client", "nft flush ruleset")


def log_limit(lab):
    for setting, most in (("", 99), ("log_limit 2\n", 4)):
        lab.load(f"log_group 7\n{setting}rule A deny tcp from client to server port 80 log\n")
        dump = subprocess.Popen(["tcpdump", "-l", "-n", "-i", "nflog:7"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        dump.stderr.readline(), dump.stderr.readline()
        time.sleep(0.3)
        took = lab.client('import json; t = time.time(); [tcp("10.1.0.11", "10.2.0.10", 80, 0.01) for _ in range(20)]; print(time.time() - t)')
        time.sleep(1.5 * lab.slow)  # the kernel hands log messages over in batches, once a second
        dump.terminate()
        seen = len(dump.communicate()[0].splitlines())
        yield (f"{setting.strip() or 'no log_limit'}: 20 dropped tries, log lines", seen >= 20 if not setting else 1 <= seen <= most + 2 * took, True)


MEET = """import json
def meet(src, dst, port):
    what, s = tcp(src, dst, port)
    return s.recv(99).decode().split() if what == "open" else [what]
print(json.dumps([meet(*x) for x in {tries}]))"""
OFFICE = "net office = 10.2.0.0/24\nnet public = 203.0.113.0/24\n"


def ips(*pairs):
    return [[here(x) for x in p] for p in pairs]


def meet(lab, *tries, by="client"):
    return lab.client(MEET.replace("{tries}", repr(tries)), by)


def netmap(lab):
    lab.load(OFFICE + "rule IN allow tcp from any to office port 8080\nrule OUT allow tcp from office to any port 8080\n"
             "netmap N from office out c0 to public\n")
    yield "arriving: public .11 is inside .11, and .12 is .12", meet(lab, ("10.1.0.11", "203.0.113.11", 8080), ("10.1.0.11", "203.0.113.12", 8080)), \
        ips(("10.2.0.11", "10.1.0.11"), ("10.2.0.12", "10.1.0.11"))
    yield "leaving: inside .12 is seen as public .12", meet(lab, ("10.2.0.12", "10.1.0.11", 8080), by="server"), ips(("10.1.0.11", "203.0.113.12"))
    yield "a port the rules do not allow stays closed", meet(lab, ("10.1.0.11", "203.0.113.11", 8081)), [["silent"]]


def turns(lab):
    lab.load("net farm = 10.2.0.10, 10.2.0.11, 10.2.0.12\nrule A allow tcp from any to farm port 8080\n"
             "dnat LB tcp to 203.0.113.5 port 80 in c0 -> 10.2.0.10, 10.2.0.11, 10.2.0.12 port 8080\n")
    got = meet(lab, *[("10.1.0.11", "203.0.113.5", 80)] * 6)
    yield "six connections go around the three servers twice", got, ips(*[(f"10.2.0.{n}", "10.1.0.11") for n in (10, 11, 12)] * 2)


def server_down(lab):
    """polc does not watch the servers: one that is gone keeps its turn. Its turns fail, the others are not disturbed."""
    farm = "10.2.0.11", "10.2.0.12", "10.2.0.13"            # .13 is an address that no machine has
    lab.load(f"net farm = {', '.join(farm)}\nrule A allow tcp from any to farm port 8080\n"
             f"dnat LB tcp to 203.0.113.5 port 80 in c0 -> {', '.join(farm)} port 8080\n")
    # After about 3 seconds the gateway gives up looking for the machine and tells the client. Either way nothing opened.
    got = [["silent"] if x == ["refused"] else x for x in meet(lab, *[("10.1.0.11", "203.0.113.5", 80)] * 9)]
    yield "one of three servers is gone: every third connection fails, the rest arrive", got, \
        ips(*[("10.2.0.11", "10.1.0.11"), ("10.2.0.12", "10.1.0.11"), ("silent",)] * 3)
    farm = farm[:2]
    lab.load(f"net farm = {', '.join(farm)}\nrule A allow tcp from any to farm port 8080\n"
             f"dnat LB tcp to 203.0.113.5 port 80 in c0 -> {', '.join(farm)} port 8080\n")
    yield "taken out of the policy, and nothing fails any more", meet(lab, *[("10.1.0.11", "203.0.113.5", 80)] * 6), \
        ips(*[(a, "10.1.0.11") for a in farm] * 3)


def redirect(lab):
    server = lab.serve(None)
    base = BASE.replace("direction forward", "direction input")
    try:
        lab.load("rule A allow tcp from client to self port 8080\nredirect R tcp to self port 80 in c0 -> port 8080\n", base)
        yield "port 80 is answered by the program on 8080, at both addresses of the machine", \
            [x[1:] or x for x in meet(lab, ("10.1.0.11", "10.1.0.1", 80), ("10.1.0.11", "10.2.0.1", 80))], ips(("10.1.0.11",)) * 2
        yield "another port stays closed", meet(lab, ("10.1.0.11", "10.1.0.1", 443)), [["silent"]]
        yield "connections that only pass through are left alone", lab.client(ONE.format(src="10.1.0.11", ports=(80,))), ["open"]
        yield "... and never met the redirect", lab.count("polc:R "), 2
        lab.load("net me = 10.2.0.1\nrule A allow tcp from client to me port 8080\nredirect R tcp to me port 80 -> port 8080\n", base)
        yield "for one address of the machine", meet(lab, ("10.1.0.11", "10.2.0.1", 80), ("10.1.0.11", "10.1.0.1", 80)), ips(("10.2.0.1", "10.1.0.11"), ("silent",))
    finally:
        server.kill()


def hairpin(lab):
    """A machine inside uses the public address of a server in its own network."""
    size = "64 nodad" if ipv6 else "24"
    sh(f"ip link add br0 type bridge; ip addr add {here('10.3.0.1')}/{size} dev br0; ip link set br0 up")
    # a real switch does not show bridged packets to the gateway's connection tracking; some kernels' bridges do
    sh("for f in /proc/sys/net/bridge/bridge-nf-call-ip*tables; do [ ! -e $f ] || echo 0 > $f; done")
    for name, a in (("web", "10.3.0.10"), ("desk", "10.3.0.20")):
        p = subprocess.Popen(["unshare", "-n", "sh", "-c", "echo up; exec sleep 600"], stdout=subprocess.PIPE, text=True)
        p.stdout.readline()
        lab.procs.append(p)
        lab.pids[name] = p.pid
        sh(f"ip link add {name} type veth peer name eth0 netns {p.pid}; ip link set {name} master br0; ip link set {name} up")
        lab.at(name, f"ip link set lo up; ip link set eth0 up; ip addr add {here(a)}/{size} dev eth0; ip route add default via {here('10.3.0.1')}")
    lab.serve("web")
    time.sleep(1)
    rules = ("net lan = 10.3.0.0/24\nrule A allow tcp from any to 10.3.0.10 port 8080\n"
             "dnat WEB tcp to 203.0.113.5 port 80 -> 10.3.0.10 port 8080\n")
    lab.load(rules)
    yield "without a masquerade the answer goes past the gateway and is lost", meet(lab, ("10.3.0.20", "203.0.113.5", 80), by="desk"), [["silent"]]
    lab.load(rules + "masquerade HAIR from lan out br0\n")
    yield "with it, the machine inside gets through", meet(lab, ("10.3.0.20", "203.0.113.5", 80), by="desk"), ips(("10.3.0.10", "10.3.0.1"))
    yield "from outside, the server still sees the real sender", meet(lab, ("10.1.0.11", "203.0.113.5", 80)), ips(("10.3.0.10", "10.1.0.11"))


SCENARIOS = (reject, limit, connections, during, exclude, protocols, antispoof, clamp_mss, output, log_limit, netmap, turns, server_down, redirect, hairpin)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--json")
    ap.add_argument("--only")
    ap.add_argument("--ipv6", action="store_true", help="run every check over IPv6")
    ap.add_argument("--slow", type=float, default=1, help="wait this many times longer for answers")
    ap.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args()
    if not a.inside:
        os.execvp("unshare", ["unshare", "-n", sys.executable, *sys.argv, "--inside"])
    lab, rows = Lab(a.slow), []
    try:
        for s in SCENARIOS:
            if a.only in (None, s.__name__):
                for what, got, want in s(lab):
                    rows.append({"option": s.__name__, "check": what, "expected": want, "observed": got, "agree": got == want})
                    print(f"{'OK  ' if got == want else 'DIFF'} {s.__name__}: {what}" + ("" if got == want else f"  expected {want}, observed {got}"), flush=True)
    finally:
        lab.close()
    bad = sum(not r["agree"] for r in rows)
    print(f"refenv_options: {len(rows)} checks, {bad} mismatches ({'IPv6' if ipv6 else 'IPv4'}, kernel {os.uname().release}, unmodified polc ruleset)")
    if a.json:
        Path(a.json).write_text(json.dumps({"kernel": os.uname().release, "ip": 6 if ipv6 else 4, "checks": rows, "mismatches": bad}, indent=1) + "\n")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
