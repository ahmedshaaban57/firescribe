#!/usr/bin/env python3
"""Heavy traffic through a gateway with polc rules, on a real kernel in private network namespaces (nothing on the host).

For no rules, a small policy and one of 1000 rules whose last rule is the one that fits: bytes a second of one long transfer,
new connections a second from several senders at once, and, the part that must never bend, whether every allowed connection got
through and no forbidden one did while the machine was busy. The numbers belong to this machine's CPU, not to a network card.

Usage: tools/load_test.py [--seconds 4] [--senders 3] [--json OUT]
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent)]
from refenv_options import Lab, sh  # noqa: E402

SERVER = r'''
import socket, threading
def pour(c):
    b = bytes(1 << 20)
    try:
        while True: c.sendall(b)
    except OSError: pass
def serve(port, answer):
    s = socket.socket(); s.setsockopt(1, 2, 1); s.bind(("0.0.0.0", port)); s.listen(4096)
    while True:
        c, _ = s.accept()
        if answer: threading.Thread(target=pour, args=(c,), daemon=True).start()
        else: c.close()
for p in (5001, 9999): threading.Thread(target=serve, args=(p, p == 5001), daemon=True).start()
print("ready", flush=True); serve(7000, False)
'''
PULL = r'''
import json, socket, sys, time
s = socket.create_connection(("10.2.0.10", 5001), 5); end = time.time() + SECONDS; n = 0; b = bytearray(1 << 20); t = time.time()
while time.time() < end: n += s.recv_into(b)
print(json.dumps(n / (time.time() - t) / 1e6))
'''
KNOCK = r'''
import json, socket, time
end = time.time() + SECONDS; ok = bad = 0
while time.time() < end:
    s = socket.socket(); s.settimeout(3); s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, __import__("struct").pack("ii", 1, 0))
    try: s.connect(("10.2.0.10", 7000)); ok += 1
    except OSError: bad += 1
    s.close()
print(json.dumps([ok, bad]))
'''
SNEAK = r'''
import json, socket, time
end = time.time() + SECONDS; tried = leaked = 0
while time.time() < end:
    s = socket.socket(); s.settimeout(0.02); tried += 1
    try: s.connect(("10.2.0.10", 9999)); leaked += 1
    except OSError: pass
    s.close()
print(json.dumps([tried, leaked]))
'''


def policy(rules: int) -> str:
    filler = "".join(f"net h{i} = 172.16.{i // 250}.{i % 250 + 1}\n" for i in range(rules)) + "".join(f"rule H{i} allow tcp from client to h{i} port {1000 + i}\n" for i in range(rules))
    return filler + "rule GO allow tcp from client to server port 5001, 7000\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seconds", type=float, default=4)
    ap.add_argument("--senders", type=int, default=3)
    ap.add_argument("--json")
    ap.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args()
    if not a.inside:
        os.execvp("unshare", ["unshare", "-n", sys.executable, *sys.argv, "--inside"])
    lab, rows = Lab(), []
    at = lambda name, code: subprocess.Popen(["nsenter", "-t", str(lab.pids[name]), "-n", sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)  # noqa: E731
    try:
        s = at("server", SERVER)
        s.stdout.readline()
        lab.procs.append(s)
        for name, rules in (("no rules", None), ("1 rule", 0), ("1001 rules, the last one fits", 1000)):
            sh("nft flush ruleset") if rules is None else lab.load(policy(rules))
            speed = json.loads(at("client", PULL.replace("SECONDS", str(a.seconds))).communicate()[0])
            jobs = [at("client", KNOCK.replace("SECONDS", str(a.seconds))) for _ in range(a.senders)]
            sneak = at("client", SNEAK.replace("SECONDS", str(a.seconds))) if rules is not None else None
            got = [json.loads(j.communicate()[0]) for j in jobs]
            ok, bad = (sum(g[i] for g in got) for i in range(2))
            tried, leaked = json.loads(sneak.communicate()[0]) if sneak else (0, 0)
            rows.append({"rules": name, "MB_per_s": round(speed), "connections_per_s": round(ok / a.seconds), "allowed_ok": ok, "allowed_failed": bad, "forbidden_tried": tried, "forbidden_passed": leaked})
            print(rows[-1], flush=True)
    finally:
        lab.close()
    wrong = sum(r["allowed_failed"] + r["forbidden_passed"] for r in rows)
    print(f"load_test: {sum(r['allowed_ok'] for r in rows)} allowed connections, {sum(r['forbidden_tried'] for r in rows)} forbidden ones, {wrong} wrong")
    if a.json:
        Path(a.json).write_text(json.dumps({"kernel": os.uname().release, "cpus": os.cpu_count(), "rows": rows}, indent=1) + "\n")
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
