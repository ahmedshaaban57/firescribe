"""Run FireScribe on a real gateway between two separate machines (three VirtualBox VMs).

  python lab/gateway/lab.py up       create and start client, gateway and server
  python lab/gateway/lab.py test     send real traffic without rules, then with the policy, and compare
  python lab/gateway/lab.py up --nat   the same plus a fourth machine, web, beside the client
  python lab/gateway/lab.py nat      test every kind of address translation (needs `up --nat`)
  python lab/gateway/lab.py stop     switch the machines off (keeps them)
  python lab/gateway/lab.py delete   delete the machines (only the lab's own)

Edit lab.pol and run `test` again to see the gateway follow the new policy.
Rules are only ever loaded inside the gateway VM, never on the machine that runs this script.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from polc.compiler import compile_file  # noqa: E402
from polc.evaluator import Packet, evaluate  # noqa: E402

BOX = "bento/ubuntu-22.04"
MACHINES = ("gateway", "server", "client")
WEB = "web"  # the fourth machine, only for the NAT test
POLICY = HERE / "lab.pol"
MISTAKE = HERE / "mistake.pol"
NORMAL, QUARANTINED, SERVER = "10.20.0.15", "10.20.0.200", "10.50.1.10"

# id, machine that sends, what it means, protocol, from, to, port, decision written by hand for the shipped lab.pol
PROBES = [
    ("P1", "client", "normal device opens the https service", "tcp", NORMAL, SERVER, 443, "allow"),
    ("P2", "client", "normal device asks DNS", "udp", NORMAL, SERVER, 53, "allow"),
    ("P3", "client", "normal device pings the server", "icmp", NORMAL, SERVER, 0, "allow"),
    ("P4", "client", "normal device tries ssh", "tcp", NORMAL, SERVER, 22, "deny"),
    ("P5", "client", "normal device tries port 8080", "tcp", NORMAL, SERVER, 8080, "deny"),
    ("P6", "client", "normal device tries NTP", "udp", NORMAL, SERVER, 123, "deny"),
    ("P7", "client", "quarantined device tries https", "tcp", QUARANTINED, SERVER, 443, "deny"),
    ("P8", "client", "quarantined device tries DNS", "udp", QUARANTINED, SERVER, 53, "deny"),
    ("P9", "client", "quarantined device pings the server", "icmp", QUARANTINED, SERVER, 0, "deny"),
    ("P10", "server", "server opens a connection to the client", "tcp", SERVER, NORMAL, 8080, "deny"),
    ("P11", "server", "server pings the client", "icmp", SERVER, NORMAL, 0, "deny"),
]


class LabError(Exception):
    pass


def vagrant(*args: str, capture: bool = False, memory: int = 384) -> str:
    env = dict(os.environ, VAGRANT_DEFAULT_PROVIDER="virtualbox", LAB_MEMORY=str(memory))
    try:
        p = subprocess.run(["vagrant", *args], cwd=HERE, env=env, capture_output=capture,
                           text=True, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        raise LabError("vagrant is not installed (https://developer.hashicorp.com/vagrant/install)")
    if p.returncode:
        raise LabError(f"vagrant {args[0]} failed (exit {p.returncode})\n{(p.stdout or '') + (p.stderr or '')}")
    return p.stdout or ""


def on(machine: str, script: str) -> str:
    """Run a shell script as root inside one VM.

    Vagrant is asked once how to reach the machines; after that this is plain ssh. Starting vagrant for every
    command is slow, and two vagrants starting at the same moment can fail while loading their plugins.
    """
    names = (WEB,) if machine == WEB else MACHINES  # vagrant refuses when it is asked about a machine that is off
    config = HERE / ".vagrant" / f"ssh-config-{names[0]}"
    if machine not in _reachable:
        config.write_text(vagrant("ssh-config", *names, capture=True), encoding="utf-8")
        _reachable.update(names)
    p = subprocess.run(["ssh", "-T", "-F", str(config), "-o", "ConnectTimeout=20", machine, "sudo bash"],
                       input=script.encode(), capture_output=True)
    if p.returncode == 255:
        raise LabError(f"cannot reach {machine}: {p.stderr.decode(errors='replace')}")
    return p.stdout.decode(errors="replace").replace("\r", "")


_reachable: set[str] = set()


def free_memory_mb() -> int | None:
    if os.name != "nt":
        return None

    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
            (n, ctypes.c_ulonglong) for n in ("total", "avail", "tp", "ap", "tv", "av", "ax")]
    s = Status(length=ctypes.sizeof(Status))
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s))
    return s.avail // 2**20


def prepared(machine: str) -> Path:
    """Marker: this machine finished its first start and can live with little memory."""
    return HERE / ".vagrant" / f"{machine}.prepared"


def need_memory(machine: str, need: int):
    free = free_memory_mb()
    print(f"--- {machine}" + (f" ({free} MB free)" if free is not None else ""), flush=True)
    if free is not None and free < need:
        raise LabError(f"{free} MB of memory is free and {machine} needs {need}, so it was not started. Close some "
                       "programs and run `up` again; it continues from here.")


def up(a) -> int:
    if BOX not in vagrant("box", "list", capture=True) and not a.download:
        raise LabError(f"the Ubuntu image {BOX} is not on this computer. It is a download of about 0.8 GB.\n"
                       "If that is fine, run: python lab/gateway/lab.py up --download")
    machines = MACHINES + ((WEB,) if a.nat else ())
    new = [m for m in machines if not prepared(m).exists()]
    if new:
        vagrant("halt")  # a first start needs much more memory, so nothing else runs beside it
    for m in new:
        need_memory(m, 1200)
        vagrant("up", m, "--provision", memory=1024)
        vagrant("halt", m)
        prepared(m).touch()
    for m in machines:
        need_memory(m, 500)
        vagrant("up", m)
    print(f"\nThe {len(machines)} machines are running. Next: python lab/gateway/lab.py {'nat' if a.nat else 'test'}")
    return 0


def predict(policy_file: Path) -> dict[str, tuple[str, str]]:
    res = compile_file(str(policy_file))
    if res.policy is None or res.nft is None:
        raise LabError(f"{policy_file.name} has errors; see: python -m polc check {policy_file}")
    if res.policy.name != "lab" or res.policy.direction != "forward":
        raise LabError("keep `policy lab` and `direction forward` in lab.pol")
    out = {}
    for pid, _, _, proto, src, dst, port, _ in PROBES:
        d = evaluate(res.policy, Packet(src, dst, 8 if proto == "icmp" else port, proto))
        out[pid] = (d.action, d.rule_id or "default")
    return out


def send(tag: str, only: tuple[str, ...] = ()) -> dict[str, str]:
    """Send the probes from the machines they belong to. Returns id -> what the sender saw."""
    def run(machine):
        specs = [f"{p[0]},{p[3]},{p[4]},{p[5]},{p[6]}" for p in PROBES if p[1] == machine and (not only or p[0] in only)]
        return on(machine, f"python3 /opt/firescribe/probe.py {tag} {' '.join(specs)}") if specs else ""
    with ThreadPoolExecutor(2) as pool:
        text = "".join(pool.map(run, ("client", "server")))
    got = {}
    for line in text.splitlines():
        pid, _, result = line.partition(" ")
        got[pid] = result.strip()
    return got


def arrived(tag: str) -> set[str]:
    """Probe ids whose message the receiving machine itself wrote down (our services only: not ssh or ping)."""
    with ThreadPoolExecutor(2) as pool:
        text = "".join(pool.map(lambda m: on(m, "cat /run/firescribe-seen.log 2>/dev/null || true"), ("client", "server")))
    return {w.rsplit("-", 1)[1] for w in text.split() if w.startswith(tag + "-")}


def put(policy_file: Path) -> str:
    b64 = base64.b64encode(policy_file.read_bytes()).decode()
    return f"cd /opt/firescribe\necho {b64} | base64 -d > {policy_file.name}\n"


COMPARE = """Every probe is sent twice: first with no rules on the gateway, then with the rules made from lab.pol."""


def test(a) -> int:
    start = time.time()
    expected = predict(POLICY)
    bad = []

    print(COMPARE)
    print("\n[1] The gateway without rules: everything must get through, otherwise a later block proves nothing.")
    info = on("gateway", "nft delete table inet polc_lab 2>/dev/null; rm -rf /run/polc/lab\n"
                         "echo \"$(uname -r) | $(nft --version) | forwarding=$(cat /proc/sys/net/ipv4/ip_forward)\"\n"
                         "echo \"tables: $(nft list tables | tr '\\n' ' ')\"")
    print("    gateway: " + info.strip().replace("\n", "\n             "))
    tag = f"r{int(start)}"
    before = send(tag + "a")
    for pid, _, what, *_ in PROBES:
        ok = before.get(pid, "missing").startswith("open")
        if not ok:
            bad.append(f"{pid} did not get through without rules: {before.get(pid)}")
    print(f"    {sum(v.startswith('open') for v in before.values())}/{len(PROBES)} got through. "
          f"Ping reply {before.get('P3', '').partition(' ')[2]} (64 minus one hop: it crossed the gateway)")
    if "ttl=63" not in before.get("P3", ""):
        bad.append("the ping did not cross exactly one router")

    print("\n[2] Load the rules on the gateway: polc apply, then polc confirm.")
    print(indent(on("gateway", put(POLICY) + "python3 -m polc apply lab.pol --allow-host --timeout 60 2>&1 | grep '^polc:'\n"
                                             "python3 -m polc confirm lab --allow-host\n")))

    print("\n[3] The same traffic again.")
    after = send(tag + "b")
    got_there = arrived(tag + "b")
    print(f"    {'id':4} {'what':42} {'policy says':18} {'real result':12} {'':4}")
    for pid, _, what, proto, _, _, port, by_hand in PROBES:
        action, rule = expected[pid]
        real = after.get(pid, "missing").split()[0]
        ok = real == ("open" if action == "allow" else "silent")
        if proto != "icmp" and port != 22 and (pid in got_there) != (action == "allow"):
            ok = False
            bad.append(f"{pid}: the receiver's own log disagrees")
        note = "" if action == by_hand else "  (the original lab.pol said " + by_hand + ")"
        print(f"    {pid:4} {what:42} {action + ' (' + rule + ')':18} {real:12} {'OK' if ok else 'WRONG'}{note}")
        if not ok:
            bad.append(f"{pid}: policy says {action}, traffic was {real}")

    print("\n[4] The gateway's own counters, one line per rule:")
    print(indent(on("gateway", "nft list table inet polc_lab | grep comment")))

    print("\n[5] A mistake: load rules that forgot https, and do not confirm. The gateway must undo it alone (12 seconds).")
    print(indent(on("gateway", put(MISTAKE) + "python3 -m polc apply mistake.pol --allow-host --timeout 12 2>&1 | grep '^polc:'\n")))
    during = send(tag + "c", ("P1",)).get("P1", "missing")
    deadline = time.time() + 45
    while on("gateway", "cat /run/polc/lab/pending.json 2>/dev/null || true").strip() and time.time() < deadline:
        time.sleep(2)
    later = send(tag + "d", ("P1",)).get("P1", "missing")
    print(f"    https with the mistake: {during}.  https after the automatic undo: {later}.")
    if (during, later) != ("silent", "open" if expected["P1"][0] == "allow" else "silent"):
        bad.append(f"rollback: https was {during}, then {later}")

    print(f"\nRESULT: {'PASS' if not bad else 'FAIL'} ({len(PROBES)} kinds of traffic, {time.time() - start:.0f} seconds)")
    for b in bad:
        print("  - " + b)
    return 1 if bad else 0


def indent(text: str) -> str:
    return "\n".join("    " + " ".join(x.split()) for x in text.strip().splitlines())


def nat(a) -> int:
    import natlab
    return natlab.run(sys.modules[__name__])


def stop(a) -> int:
    vagrant("halt")
    return 0


def delete(a) -> int:
    vagrant("destroy", "-f")
    for m in (*MACHINES, WEB):
        prepared(m).unlink(missing_ok=True)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("up")
    u.add_argument("--download", action="store_true", help="allow downloading the Ubuntu image (about 0.8 GB)")
    u.add_argument("--nat", action="store_true", help="also start the fourth machine, for the NAT test")
    u.set_defaults(run=up)
    for name, f in (("test", test), ("nat", nat), ("stop", stop), ("delete", delete)):
        sub.add_parser(name).set_defaults(run=f)
    a = p.parse_args(argv)
    try:
        return a.run(a)
    except LabError as e:
        print(f"lab: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
