"""FireScribe's rules on OpenWrt, the router system, between separate machines.

  python3 lab/openwrt/openwrt.py fetch DIR     download OpenWrt's own image and kernel from Docker Hub (about 95 MB)
  python3 lab/openwrt/openwrt.py run DIR       boot it in QEMU and send real traffic through it; the result is DIR/result.txt

Two virtual machines: OpenWrt, unchanged apart from its addresses and an ssh key, and one with the client, web and server
machines (network namespaces on an Ubuntu kernel, tools/vmkernel.sh explains that kernel). The two cables between them are
QEMU sockets inside DIR. Nothing is connected to this computer's network and its firewall is not touched.

Needs qemu-system-x86, virtme-ng, Go (for responder.go) and the kernel tools/vmkernel.sh uses.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VERSION = "25.12.7"
HOW = "nft -f, as on a router without Python"
KERNEL = "builder/build_dir/target-x86_64_musl/linux-x86_64/bzImage"
LAN, WAN = "br-lan", "eth1"          # OpenWrt's own names for its two sides
sys.path[:0] = [str(ROOT), str(ROOT / "lab/gateway")]


class LabError(Exception):
    pass


# ---- OpenWrt's files -------------------------------------------------------------------------------------------------
def fetch(d: Path):
    def layers(repo):
        ask = lambda u, **h: urllib.request.urlopen(urllib.request.Request(u, headers=h))  # noqa: E731
        with ask(f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull") as r:
            key = {"Authorization": "Bearer " + json.load(r)["token"]}
        base = f"https://registry-1.docker.io/v2/{repo}/"
        kinds = ("application/vnd.oci.image.index.v1+json,application/vnd.oci.image.manifest.v1+json,"
                 "application/vnd.docker.distribution.manifest.list.v2+json,application/vnd.docker.distribution.manifest.v2+json")
        m = json.load(ask(f"{base}manifests/x86-64-v{VERSION}", Accept=kinds, **key))
        if "manifests" in m:
            m = json.load(ask(base + "manifests/" + m["manifests"][0]["digest"], Accept=kinds, **key))
        return m["layers"], lambda digest: ask(base + "blobs/" + digest, **key)

    d.mkdir(parents=True, exist_ok=True)
    for repo, name in (("openwrt/rootfs", "rootfs.tgz"), ("openwrt/imagebuilder", "builder.tgz")):
        found, blob = layers(repo)
        layer = found[-1]                     # the image builder's last layer holds the kernel
        with blob(layer["digest"]) as r:
            data = r.read()
        if "sha256:" + hashlib.sha256(data).hexdigest() != layer["digest"]:
            raise LabError(f"{repo}: the download is damaged")
        (d / name).write_bytes(data)
        print(f"{name}: {len(data):,} bytes, {layer['digest']}")


NETWORK = """config interface 'loopback'
	option device 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'
	option netmask '255.0.0.0'

config device
	option name 'br-lan'
	option type 'bridge'
	list ports 'eth0'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '10.20.0.254'
	option netmask '255.255.255.0'
	list ip6addr 'fd20::254/64'

config interface 'wan'
	option device 'eth1'
	option proto 'static'
	option ipaddr '10.50.1.254'
	option netmask '255.255.255.0'
	list ip6addr 'fd50::254/64'
"""


def ramdisk(d: Path, extra: dict[str, tuple[int, bytes]]):
    """OpenWrt's files plus `extra`, as the archive Linux unpacks into memory. Nothing is unpacked on this computer."""
    out, n = bytearray(), 0

    def add(name, mode, data=b"", dev=(0, 0)):
        nonlocal n
        n += 1
        raw = name.encode() + b"\0"
        head = "070701" + "".join(f"{x:08x}" for x in (n, mode, 0, 0, 1, 0, len(data), 0, 0, *dev, len(raw), 0))
        out.extend(head.encode() + raw)
        out.extend(b"\0" * (-len(out) % 4))
        out.extend(data)
        out.extend(b"\0" * (-len(out) % 4))

    with tarfile.open(d / "rootfs.tgz") as t:
        for m in t:
            name = m.name.removeprefix("./").strip("/")
            if not name or name == "." or name in extra:
                continue
            if m.isdir():
                add(name, 0o040000 | m.mode)
            elif m.issym():
                add(name, 0o120777, m.linkname.encode())
            elif m.isfile():
                add(name, 0o100000 | m.mode, t.extractfile(m).read())
            else:
                raise LabError(f"unexpected kind of file in the image: {name}")
    add("dev/console", 0o020600, dev=(5, 1))
    for name, (mode, data) in extra.items():
        add(name, 0o100000 | mode, data)
    add("TRAILER!!!", 0)
    (d / "ramdisk.cpio").write_bytes(out)


def run(d: Path) -> int:
    d = d.resolve()
    if not (d / "builder.tgz").exists():
        raise LabError(f"first run: python3 lab/openwrt/openwrt.py fetch {d}")
    with tarfile.open(d / "builder.tgz") as t:
        (d / "bzImage").write_bytes(t.extractfile(KERNEL).read())
    vm = d / "vm"
    vm.mkdir(exist_ok=True)
    for f in ("key", "key.pub", "lan.sock", "wan.sock", "done"):
        (vm / f).unlink(missing_ok=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "lab", "-f", str(vm / "key")], check=True)
    subprocess.run(["go", "build", "-ldflags=-s -w", "-o", str(d / "responder"), str(HERE / "responder.go")], check=True,
                   env=dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH="amd64"))
    ramdisk(d, {"etc/config/network": (0o644, NETWORK.encode()), "etc/dropbear/authorized_keys": (0o600, (vm / "key.pub").read_bytes()),
                "root/responder": (0o755, (d / "responder").read_bytes())})
    card = lambda i, name, mac, role: ["-netdev", f"stream,id=n{i},{role},addr.type=unix,addr.path={vm / name}",  # noqa: E731
                                       "-device", f"virtio-net-pci,netdev=n{i},mac=52:54:00:00:0{mac}:0{i}"]
    with open(d / "openwrt-console.log", "wb") as log:
        router = subprocess.Popen(
            ["qemu-system-x86_64", "-m", "384", "-smp", "2", "-nographic", "-no-reboot", "-nodefaults", "-serial", "stdio",
             "-kernel", str(d / "bzImage"), "-initrd", str(d / "ramdisk.cpio"), "-append", "console=ttyS0 rdinit=/sbin/init",
             *(["-enable-kvm", "-cpu", "host"] if os.access("/dev/kvm", os.W_OK) else ["-cpu", "max"]),
             *card(1, "lan.sock", 1, "server=on"), *card(2, "wan.sock", 1, "server=on")],
            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        try:
            time.sleep(2)
            env = dict(os.environ, POLC_VM_QEMU=" ".join(card(1, "lan.sock", 2, "server=off") + card(2, "wan.sock", 2, "server=off")))
            rc = subprocess.run([str(ROOT / "tools/vmkernel.sh"), str(vm), f"python3 lab/openwrt/openwrt.py inside {vm}"], env=env).returncode
        finally:
            router.terminate()
            router.wait()
    (d / "result.txt").write_text((vm / "vm.log").read_text())
    return rc


# ---- inside the second machine ---------------------------------------------------------------------------------------
KEY = Path()
SHELL = """M=%s; export NATLAB_PINGS=/run/$M-pings
systemctl() { [ "$1" != stop ] || [ ! -f /run/$M.pid ] || { kill $(cat /run/$M.pid); rm /run/$M.pid; }; return 0; }
systemd-run() { shift 3; setsid "$@" </dev/null >/dev/null 2>/run/$M.err & echo $! >/run/$M.pid; }
"""


def on(machine: str, script: str) -> str:
    """Run a shell script as root on one machine: OpenWrt over ssh, the others in their namespace."""
    if machine == "gateway":
        cmd = ["ip", "netns", "exec", "client", "ssh", "-T", "-i", str(KEY), "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR",
               "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes", "root@10.20.0.254", "sh"]
    else:
        cmd = ["ip", "netns", "exec", machine, "bash"]
        script = SHELL % machine + script.replace("/run/natlab-pings", f"/run/{machine}-pings")
    p = subprocess.run(cmd, input=script.encode(), capture_output=True)
    if machine == "gateway" and p.returncode == 255:
        raise LabError("cannot reach OpenWrt: " + p.stderr.decode(errors="replace"))
    return (p.stdout + (p.stderr if p.returncode else b"")).decode(errors="replace")


def indent(text: str) -> str:
    return "\n".join("    " + " ".join(x.split()) for x in text.strip().splitlines())


def for_openwrt(text: str) -> str:
    """The lab's policies name the cards eth1 and eth2; on OpenWrt the two sides are br-lan and eth1."""
    return re.sub(r"^(zone lan *=) *eth1", rf"\1 {LAN}", re.sub(r"^(zone wan *=) *eth2", rf"\1 {WAN}", text, flags=re.M), flags=re.M)


def put(text: str, then: str = "") -> str:
    """Compile here, load the file on the router with its own nft, then run `then` there. Returns nft's complaint, or nothing."""
    from polc.compiler import compile_text
    res = compile_text(text)
    if res.nft is None:
        raise LabError(res.sink.render())
    script = f"cat > /tmp/rules.nft <<'END OF RULES'\n{res.nft}\nEND OF RULES\nnft -f /tmp/rules.nft 2>&1 || echo \"nft said no: $?\"\n"
    table = "polc_" + res.policy.name.replace("-", "_")
    return on("gateway", script + f"nft list tables | grep -q ' {table}$' || echo 'the table {table} is not there'\n" + then).strip()


def load(policies: dict[str, str]) -> str:
    said = [put(for_openwrt(text)) for text in policies.values()]
    return "\n".join(x or "LOADED" for x in said)


def sh(*lines):
    for x in lines:
        subprocess.run(x, shell=True, check=True)


def cables():
    macs = {(Path("/sys/class/net") / n / "address").read_text().strip(): n for n in os.listdir("/sys/class/net")}
    lan, wan = macs["52:54:00:00:02:01"], macs["52:54:00:00:02:02"]
    sh("modprobe -a bridge veth", "mount -t tmpfs none /opt", "mkdir -p /opt/firescribe /run/netns", f"cp {ROOT}/lab/gateway/*.py /opt/firescribe/",
       "sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0",
       "ip link add lan type bridge", f"ip link set {lan} master lan up", "ip link set lan up")
    for m, addr in (("client", "10.20.0.15"), ("web", "10.20.0.81")):
        sh(f"ip netns add {m}", f"ip link add v-{m} type veth peer name eth1 netns {m}", f"ip link set v-{m} master lan up",
           f"ip -n {m} addr add {addr}/24 dev eth1", f"ip -n {m} link set eth1 up", f"ip -n {m} link set lo up")
    sh("ip netns add server", f"ip link set {wan} netns server", f"ip -n server link set {wan} name eth1",
       "ip -n server addr add 10.50.1.10/24 dev eth1", "ip -n server link set eth1 up", "ip -n server link set lo up",
       "ip -n client addr add 10.20.0.200/24 dev eth1", "ip -n client route add 10.50.1.0/24 via 10.20.0.254",
       "ip -n server route add 10.20.0.0/24 via 10.50.1.254")


def filtering(title: str) -> tuple[list[str], dict[str, str]]:
    """lab.pol: the eleven kinds of traffic of lab/gateway, without the rules, with them, and once more without."""
    import lab as gw
    lab_pol, bad = (ROOT / "lab/gateway/lab.pol").read_text(), []
    expected = gw.predict(ROOT / "lab/gateway/lab.pol")

    def send(tag):
        def one(m):
            return on(m, f"python3 /opt/firescribe/probe.py {tag} " + " ".join(f"{p[0]},{p[3]},{p[4]},{p[5]},{p[6]}" for p in gw.PROBES if p[1] == m))
        with ThreadPoolExecutor(2) as pool:
            return dict(x.split(" ", 1) for x in "".join(pool.map(one, ("client", "server"))).splitlines())

    before = send("a")
    said = put(lab_pol)
    if said:
        raise LabError(said)
    after = send("b")
    counters = on("gateway", "nft list table inet polc_lab | grep comment; nft delete table inet polc_lab")
    again = send("c")
    arrived = {w.rsplit("-", 1)[1] for w in Path("/run/firescribe-seen.log").read_text().split() if w.startswith("b-")}
    print(f"\n{title}\n    {'id':4} {'what':40} {'without rules':14} {'policy says':14} with the rules")
    for pid, _, what, proto, _, _, port, _ in gw.PROBES:
        action, rule = expected[pid]
        a, b, c = (x.get(pid, "missing").split()[0] for x in (before, after, again))
        # What OpenWrt itself blocks stays blocked: polc's table can only take away.
        want = {a} if action == "allow" else {"silent", "refused"} if a == "refused" else {"silent"}
        ok = b in want and c == a and (proto == "icmp" or port == 22 or (pid in arrived) == (b == "open"))
        print(f"    {pid:4} {what:40} {a:14} {action + ' ' + rule:14} {b:8} {'OK' if ok else 'WRONG'}")
        if not ok:
            bad.append(f"{title}: {pid} was {a}, then {b}, then {c}; the policy says {action}")
    print("    The router's counters:\n" + indent(counters))
    return bad, before


# Two of polc's options use kernel modules that OpenWrt's image does not carry. OpenWrt must then refuse the whole file, and
# load it once the option is taken out.  example: (the option in the policy, the kernel module it needs)
MODULES = {"store_hours.pol": (r" connections \d+( each)?", "nft_connlimit"), "store_logged.pol": (r"^log_group.*\n", "nfnetlink_log")}


def every_example() -> list[str]:
    """Can OpenWrt's kernel and nft load every kind of rule polc writes?"""
    bad = []
    print("\n[4] Every example policy, really loaded on the router and removed again")
    from polc.compiler import compile_file
    for p in sorted((ROOT / "examples").glob("*.pol")):
        name = "polc_" + compile_file(str(p)).policy.name.replace("-", "_")
        # Removed in the same breath: the policies for a server's own traffic rightly close the ssh this lab uses.
        text, remove = p.read_text(), f"nft delete table inet {name} 2>&1\n"
        said, note = put(text, remove), ""
        ok = not said
        if p.name in MODULES:
            option, module = MODULES[p.name]
            ok = "Could not process rule" in said and "is not there" in said and not put(re.sub(option, "", text, flags=re.M), remove)
            note = f" without its `{re.search(option, text, re.M)[0].strip()}`; with it OpenWrt refuses the whole file: no {module} in its image"
        print(f"    {p.name:28} {name:24} {'loaded' + note if ok else 'NOT LOADED: ' + ' / '.join(said.splitlines()[:3])}")
        if not ok:
            bad.append(f"{p.name} did not load")
    return bad


def inside(vm: Path) -> int:
    global KEY
    sh("mkdir -p /run/lab", f"cp {vm}/key /run/lab/key", "chmod 600 /run/lab/key")
    KEY = Path("/run/lab/key")
    cables()
    for _ in range(90):
        try:
            on("gateway", "true")
            break
        except LabError as e:
            last = e
            time.sleep(2)
    else:
        raise last
    print("[1] The router")
    on("gateway", "for i in $(seq 30); do ubus call system board >/dev/null 2>&1 && nft list table inet fw4 >/dev/null 2>&1 && break; sleep 2; done")
    print(indent(on("gateway", ". /etc/openwrt_release; echo \"$DISTRIB_DESCRIPTION | kernel $(uname -r) | $(nft --version) | $(ip -o -4 addr | awk '/br-lan|eth1/ {print $2, $4}' | tr '\\n' ' ')\"; nft list tables")))
    for m, args in (("server", "--address 10.50.1.10 --tcp 443,8080 --udp 53,123"), ("client", "--address 10.20.0.15 --tcp 8080")):
        on(m, f"systemd-run -q --unit service python3 /opt/firescribe/service.py {args}")
    on("server", "setsid python3 -c 'import socket\ns = socket.create_server((\"10.50.1.10\", 22))\nwhile 1: s.accept()[0].sendall(b\"SSH-2.0-lab\")' </dev/null >/dev/null 2>&1 &")
    time.sleep(2)
    bad, before = filtering("[2] polc's rules beside OpenWrt's own firewall, which stays on")
    on("gateway", "/etc/init.d/firewall stop; /etc/init.d/firewall disable")
    left = on("gateway", "nft list tables").strip()
    more, before = filtering(f"[3] The same with OpenWrt's own firewall switched off (tables left: {left or 'none'})")
    bad += more + [f"[3] {p} did not get through without rules: {r}" for p, r in before.items() if not r.startswith("open")]
    bad += every_example()

    print("\n[5] Address translation: the checks of lab/gateway/natlab.py, IPv4 and IPv6\n")
    import natlab
    on("gateway", "setsid /root/responder 8080 8081 </dev/null >/dev/null 2>&1 &")
    original = natlab.setup_scripts

    def setup():
        s = original()
        s["gateway"] = ("sysctl -qw net.ipv6.conf.all.forwarding=1\n"
                        "for n in 203.0.113.0/24 198.51.100.0/24; do ip route add blackhole $n; done; ip -6 route add blackhole 2001:db8::/32\n")
        for m in ("client", "server"):       # their services of the first part
            on(m, "systemctl stop service")
        return s
    natlab.setup_scripts, natlab.CLEAN = setup, dict(natlab.CLEAN, gateway="true\n")
    natlab.policy_text, plain = (lambda f, which: for_openwrt(plain(f, which))), natlab.policy_text
    nat = natlab.run(sys.modules[__name__])
    print(f"\nRESULT ON OPENWRT: {'PASS' if not bad and not nat else 'FAIL'}")
    for b in bad:
        print("  - " + b)
    return 1 if bad or nat else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    if len(sys.argv) != 3 or sys.argv[1] not in ("fetch", "run", "inside"):
        sys.exit(__doc__)
    try:
        sys.exit({"fetch": fetch, "run": run, "inside": inside}[sys.argv[1]](Path(sys.argv[2])))
    except LabError as e:
        sys.exit(f"openwrt lab: {e}")
