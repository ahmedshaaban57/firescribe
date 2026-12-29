"""`lab.py nat`: every kind of address translation, with real traffic between separate machines.

The answer to each probe is written by the machine that received it: its name, the address the caller had when the
packet arrived, and the address and port it arrived on. That is compared with answers written by hand below.

The same probes run three times: with nat.pol and redirect.pol (every line must match), with the same rules but no
translation at all, and with every translation wrong on purpose. In the last two every line must NOT match, otherwise
the check could not have noticed a mistake.
"""
from __future__ import annotations

import base64
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ALL = ("gateway", "server", "client", "web")

# name: (IPv4, IPv6)
A = {
    "client": ("10.20.0.15", "fd20::15"), "web": ("10.20.0.81", "fd20::81"), "server": ("10.50.1.10", "fd50::10"),
    "pos": ("10.20.0.100", "fd20::100"), "cam3": ("10.20.0.35", "fd20::1:3"), "cam8": ("10.20.0.40", "fd20::1:8"),
    "gw_lan": ("10.20.0.254", "fd20::254"), "gw_wan": ("10.50.1.254", "fd50::254"),
    "public": ("203.0.113.5", "2001:db8:5::5"), "pos_ip": ("203.0.113.6", "2001:db8:5::6"),
    "cam3_ip": ("198.51.100.19", "2001:db8:16::13"), "cam8_ip": ("198.51.100.24", "2001:db8:16::18"),
}

# id, kind of NAT, what it means, sender, protocol, from, to, port, times,
# expected answers: (machine that must answer, address it must see the caller on, its own address, its own port)
CHECKS = [
    ("M1", "masquerade", "client opens a TCP service", "client", "tcp", "client", "server", 7443, 1, [("server", "gw_wan", "server", 7443)]),
    ("M2", "masquerade", "client asks a UDP service", "client", "udp", "client", "server", 7053, 1, [("server", "gw_wan", "-", 7053)]),
    ("M3", "masquerade", "client pings", "client", "ping", "client", "server", 0, 1, [("server", "gw_wan", "-", 0)]),
    ("S1", "snat", "the cash machine leaves with its fixed address", "client", "tcp", "pos", "server", 7443, 1, [("server", "pos_ip", "server", 7443)]),
    ("D1", "dnat", "one port, to another port inside", "server", "tcp", "server", "public", 8443, 1, [("web", "server", "web", 7443)]),
    ("D2", "dnat, UDP", "one UDP port", "server", "udp", "server", "public", 53, 1, [("web", "server", "-", 7053)]),
    ("D3", "dnat, port range", "first port of the range", "server", "tcp", "server", "public", 50000, 1, [("web", "server", "web", 50000)]),
    ("D4", "dnat, port range", "last port of the range", "server", "tcp", "server", "public", 50002, 1, [("web", "server", "web", 50002)]),
    ("B1", "servers in turns", "8 connections, 4 for each machine", "server", "tcp", "server", "public", 443, 8,
     [("web", "server", "web", 7443), ("client", "server", "client", 7443)] * 4),
    ("N1", "netmap, going out", "camera .3 leaves as public .19", "client", "tcp", "cam3", "server", 7443, 1, [("server", "cam3_ip", "server", 7443)]),
    ("N2", "netmap, going out", "camera .8 leaves as public .24", "client", "tcp", "cam8", "server", 7443, 1, [("server", "cam8_ip", "server", 7443)]),
    ("N3", "netmap, coming in", "public .19 reaches camera .3", "server", "tcp", "server", "cam3_ip", 7443, 1, [("client", "server", "cam3", 7443)]),
    ("N4", "netmap, coming in", "public .24 reaches camera .8", "server", "tcp", "server", "cam8_ip", 7443, 1, [("client", "server", "cam8", 7443)]),
    ("H1", "hairpin", "client uses the public address, 5 times", "client", "tcp", "client", "public", 8443, 5, [("web", "gw_lan", "web", 7443)] * 5),
    ("R1", "redirect", "from inside, port 80 to 8080", "client", "tcp", "client", "gw_lan", 80, 1, [("gateway", "client", "gw_lan", 8080)]),
    ("R2", "redirect", "from outside, port 80 to 8080", "server", "tcp", "server", "gw_wan", 80, 1, [("gateway", "server", "gw_wan", 8080)]),
]
# These do not depend on the translation being right, so they must come out the same in all three runs.
STEADY = [
    ("X1", "not published", "a public port nobody opened stays closed", "server", "tcp", "server", "public", 8444, 1, ["silent"]),
]
SETS = (("right", "nat.pol", "redirect.pol"), ("none", "nat.pol", "redirect.pol"), ("wrong", "nat-wrong.pol", "redirect-wrong.pol"))
NAT_LINE = re.compile(r"^(masquerade|snat|dnat|netmap|redirect)\b.*\n?", re.M)


def policy_text(name: str, which: str) -> str:
    text = (HERE / name).read_text(encoding="utf-8")
    return NAT_LINE.sub("", text) if which == "none" else text


def expected(check, v: int) -> list[str]:
    out = []
    for e in check[9]:
        if isinstance(e, str):
            out.append(e)
        else:
            host, caller, me, port = e
            out.append(f"{host}|{A[caller][v]}|{A[me][v] if me != '-' else '-'}|{port}")
    return out


def matches(check, v: int, got: list[str]) -> bool:
    want = expected(check, v)
    if check[1] != "servers in turns":
        return got == want
    # The counter is shared by both IP versions and earlier runs, so either machine may be first; after that strictly in turns.
    return got in (want, want[1:] + want[:1])


def ping_callers(seen: list[str], mark: str) -> set[str]:
    """Who sent the ping with this mark. The mark repeats after 16 bytes of time; the time itself may contain anything."""
    return {x.split()[0] for x in seen if mark * 3 in x.split()[1][32:]}


def setup_scripts() -> dict[str, str]:
    code = base64.b64encode((HERE / "natnode.py").read_bytes()).decode()

    def machine(name, dev_net, v6, extra, tcp, udp, more):
        lines = ["set -e", "mkdir -p /opt/natlab", f"echo {code} | base64 -d > /opt/natlab/natnode.py",
                 f"dev=$(ip -o -4 addr show to {dev_net} | awk '{{print $2; exit}}')",
                 'sysctl -qw net.ipv6.conf.all.disable_ipv6=0 "net.ipv6.conf.$dev.disable_ipv6=0"']
        lines += [f'ip -6 addr replace {a} dev "$dev" nodad' if ":" in a else f'ip addr replace {a} dev "$dev"' for a in [v6, *extra]]
        lines += more + ["systemctl stop natlab 2>/dev/null || true", "systemctl reset-failed natlab 2>/dev/null || true",
                         f"systemd-run -q --unit natlab python3 /opt/natlab/natnode.py serve {name} {tcp} '{udp}'"]
        return "\n".join(lines) + "\n"

    def via(gw4, gw6, *nets):
        return [f"ip -6 route replace {n} via {gw6}" if ":" in n else f"ip route replace {n} via {gw4}" for n in nets]

    public = ("203.0.113.0/24", "198.51.100.0/24", "2001:db8::/32")
    inside = via(*A["gw_lan"], "10.50.1.0/24", "fd50::/64", *public)
    return {
        "client": machine("client", "10.20.0.15", "fd20::15/64",
                          ["10.20.0.100/24", "10.20.0.35/24", "10.20.0.40/24", "fd20::100/64", "fd20::1:3/64", "fd20::1:8/64"],
                          "7443", "7053", inside),
        "web": machine("web", "10.20.0.81", "fd20::81/64", [], "7443,50000,50001,50002", "7053", inside),
        "server": machine("server", "10.50.1.10", "fd50::10/64", [], "7443", "7053",
                          via(*A["gw_wan"], "10.20.0.0/24", "fd20::/64", *public)),
        "gateway": machine("gateway", "10.20.0.254", "fd20::254/64", [], "8080,8081", "", [
            'test "$dev" = eth1  # the card names in nat.pol',
            "ip -o -4 addr show dev eth2 | grep -q 10.50.1.254/",
            "sysctl -qw net.ipv6.conf.eth2.disable_ipv6=0 net.ipv6.conf.all.forwarding=1",
            "ip -6 addr replace fd50::254/64 dev eth2 nodad",
            # without NAT nothing may slip out through the management card
            "for n in 203.0.113.0/24 198.51.100.0/24; do ip route replace blackhole $n; done",
            "ip -6 route replace blackhole 2001:db8::/32",
            "for t in lab natlab redirlab; do nft delete table inet polc_$t 2>/dev/null || true; rm -rf /run/polc/$t; done"]),
    }


CLEAN = {
    "gateway": "for t in natlab redirlab; do nft delete table inet polc_$t; rm -rf /run/polc/$t; done\n"
               "ip route del blackhole 203.0.113.0/24; ip route del blackhole 198.51.100.0/24\n"
               "ip -6 route del blackhole 2001:db8::/32; sysctl -qw net.ipv6.conf.all.forwarding=0\n",
    "server": "ip route del unreachable 10.20.0.0/24; ip -6 route del unreachable fd20::/64\n"
              "ip route replace 10.20.0.0/24 via 10.50.1.254\n",
    "client": "for a in 100 35 40; do ip addr del 10.20.0.$a/24 dev \"$(ip -o -4 addr show to 10.20.0.15 | awk '{print $2; exit}')\"; done\n",
    "web": "",
}
HIDE_LAN = ("ip route del 10.20.0.0/24; ip -6 route del fd20::/64\n"
            "ip route replace unreachable 10.20.0.0/24; ip -6 route replace unreachable fd20::/64\n")


def load(lab, policies: dict[str, str]) -> str:
    """Load the policies on the gateway and say LOADED once for each. A lab without Python on its gateway brings its own."""
    if hasattr(lab, "load"):
        return lab.load(policies)
    script = "cd /opt/firescribe\n"
    for f, text in policies.items():
        b64 = base64.b64encode(text.encode()).decode()
        name = "natlab" if f.startswith("nat") else "redirlab"
        script += (f"echo {b64} | base64 -d > {f}\npython3 -m polc apply {f} --allow-host --timeout 60 > /tmp/{name}.out 2>&1 "
                   f"&& python3 -m polc confirm {name} --allow-host >> /tmp/{name}.out 2>&1 && echo LOADED {name} || cat /tmp/{name}.out\n")
    return lab.on("gateway", script)


def run(lab) -> int:
    start, bad = time.time(), []

    def everywhere(scripts):
        with ThreadPoolExecutor(4) as pool:
            return dict(zip(scripts, pool.map(lambda m: lab.on(m, scripts[m]), scripts)))

    def probe(checks, tag):
        """Send every check over both IP versions. Returns (id, version) -> list of answers."""
        specs, pings = {"client": [], "server": []}, {}
        for c in checks:
            for v in (0, 1):
                proto = c[4]
                if proto == "ping":
                    pings[c[0], v] = f"{tag}{v}{len(pings):04x}"
                    proto += pings[c[0], v]
                specs[c[3]].append(f"{c[0]}/{v} {proto} {A[c[5]][v]} {A[c[6]][v]} {c[7]} {c[8]}")
        out = everywhere({m: "python3 /opt/natlab/natnode.py send <<'END'\n" + "\n".join(s) + "\nEND\n" for m, s in specs.items() if s})
        got = {}
        for line in "".join(out.values()).splitlines():
            pid, _, answers = line.partition(" ")
            got[pid.split("/")[0], int(pid[-1])] = answers.split()
        if pings:  # who did the receiver see?
            seen = lab.on("server", "cat /run/natlab-pings").splitlines()
            for key, mark in pings.items():
                callers = ping_callers(seen, mark)
                if got.get(key) == ["answered"] and len(callers) == 1:
                    got[key] = [f"server|{callers.pop()}|-|0"]
        return got

    print("[1] Prepare the four machines and send traffic without any rules or translation.")
    for m in ("gateway", "web"):  # one at a time: two vagrants at once lock each other out; later calls are plain ssh
        lab.on(m, "true")
    for m, text in everywhere({m: s + "echo READY\n" for m, s in setup_scripts().items()}).items():
        if "READY" not in text:
            raise lab.LabError(f"{m} could not be prepared for the NAT test: {text}")
    time.sleep(1.5)
    print("    gateway: " + lab.on("gateway", "echo \"$(uname -r) | $(nft --version)\"").strip())
    direct = [("P1", "", "client reaches server", "client", "tcp", "client", "server", 7443, 1, [("server", "client", "server", 7443)]),
              ("P2", "", "server reaches web", "server", "tcp", "server", "web", 7443, 1, [("web", "server", "web", 7443)])]
    got = probe(direct, "a")
    for c in direct:
        for v in (0, 1):
            ok = got.get((c[0], v)) == expected(c, v)
            print(f"    IPv{4 + 2 * v} {c[2]}, real addresses visible: {'OK' if ok else 'WRONG ' + str(got.get((c[0], v)))}")
            if not ok:
                bad.append(f"without rules: {c[2]} (IPv{4 + 2 * v}) gave {got.get((c[0], v))}")
    print("    From here on the server has no route to the inside addresses, like the internet.")
    lab.on("server", HIDE_LAN)

    results = {}
    try:
        for n, (which, *files) in enumerate(SETS):
            said = load(lab, {f: policy_text(f, which) for f in files})
            if said.count("LOADED") != 2:
                raise lab.LabError(f"the rules did not load on the gateway ({which}):\n{said}")
            loaded = time.time()
            results[which] = probe(CHECKS + STEADY, "bcd"[n])
            print(f"    ({which} translation: traffic took {time.time() - loaded:.0f} seconds)", flush=True)
            if which == "right":
                counters = lab.on("gateway", "for t in natlab redirlab; do nft list table inet polc_$t; done | "
                                             "grep -E 'counter packets [0-9]+ bytes [0-9]+ (dnat|snat|masquerade|redirect)'")
    finally:
        everywhere({m: s + "systemctl stop natlab\n" for m, s in CLEAN.items()})

    print(f"\n[2] nat.pol and redirect.pol, loaded with {getattr(lab, 'HOW', 'polc apply')}. What the receiving machine reported:")
    for c in CHECKS + STEADY:
        for v in (0, 1):
            got = results["right"].get((c[0], v), ["missing"])
            ok = matches(c, v, got)
            short = got[0] if len(set(got)) == 1 else " ".join(g.split("|")[0] for g in got)
            print(f"    {c[0]:3} IPv{4 + 2 * v}  {c[1]:18} {c[2]:46} {'OK   ' if ok else 'WRONG'} {short}")
            if not ok:
                bad.append(f"{c[0]} IPv{4 + 2 * v} {c[1]}: expected {expected(c, v)}, got {got}")
    print("\n    Counters of the gateway's translation rules:")
    print(lab.indent("\n".join(re.sub(r'comment "polc:(\S+) .*', r"<- \1", x) for x in counters.splitlines())))

    print("\n[3] Can these checks fail? The same traffic without translation, then with every translation wrong.")
    for which, what in (("none", "no translation"), ("wrong", "wrong translation")):
        noticed = 0
        for c in CHECKS:
            for v in (0, 1):
                got = results[which].get((c[0], v), ["missing"])
                if "missing" in got or matches(c, v, got):
                    bad.append(f"{c[0]} IPv{4 + 2 * v} did not notice: {what} gave {got}")
                else:
                    noticed += 1
        steady = all(matches(c, v, results[which].get((c[0], v), [])) for c in STEADY for v in (0, 1))
        if not steady:
            bad.append(f"{what}: an unpublished port answered")
        print(f"    {what}: {noticed}/{2 * len(CHECKS)} checks came out wrong, as they must")
    print("    With the wrong translation the machines reported, for example:")
    for pid in ("M1", "S1", "D1", "B1", "N1", "H1", "R1"):
        print(f"      {pid}: {' '.join(sorted(set(results['wrong'].get((pid, 0), ['missing']))))}")

    print(f"\nRESULT: {'PASS' if not bad else 'FAIL'} ({len(CHECKS) + len(STEADY)} checks x IPv4 and IPv6, {time.time() - start:.0f} seconds)")
    for b in bad:
        print("  - " + b)
    return 1 if bad else 0
