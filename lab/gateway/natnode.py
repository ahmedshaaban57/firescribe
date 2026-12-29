"""Runs inside the lab machines for `lab.py nat`: a service that says who it is and what it saw, and a sender.

  natnode.py serve NAME TCP_PORTS UDP_PORTS     answer everyone with: NAME|address the caller had|my address|my port
  natnode.py send < SPECS                       one probe per line: ID PROTO FROM TO PORT TIMES; prints ID and the answers

Pings cannot carry an answer, so the service writes every ping request it receives to /run/natlab-pings.
"""
import ipaddress
import os
import re
import socket
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

PINGS = os.environ.get("NATLAB_PINGS", "/run/natlab-pings")


def plain(address):
    a = ipaddress.ip_address(address.split("%")[0])
    return str(getattr(a, "ipv4_mapped", None) or a)


def dual(kind, port):
    s = socket.socket(socket.AF_INET6, kind)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("::", port))
    return s


def tcp(name, port):
    s = dual(socket.SOCK_STREAM, port)
    s.listen(64)
    while True:
        c, peer = s.accept()
        with c:
            try:
                me = c.getsockname()
                c.sendall(f"{name}|{plain(peer[0])}|{plain(me[0])}|{me[1]}".encode())
            except OSError:
                pass


def udp(name, port):
    s = dual(socket.SOCK_DGRAM, port)
    while True:
        _, peer = s.recvfrom(200)
        s.sendto(f"{name}|{plain(peer[0])}|-|{port}".encode(), peer)


def pings(family, proto, request):
    s = socket.socket(family, socket.SOCK_RAW, proto)
    while True:
        data, peer = s.recvfrom(2000)
        icmp = data[(data[0] & 15) * 4:] if family == socket.AF_INET else data
        if icmp[0] == request:
            with open(PINGS, "a") as f:
                f.write(f"{plain(peer[0])} {icmp[8:].hex()}\n")


def serve(name, tcp_ports, udp_ports):
    open(PINGS, "w").close()
    jobs = [(tcp, name, int(p)) for p in tcp_ports.split(",") if p] + [(udp, name, int(p)) for p in udp_ports.split(",") if p]
    jobs += [(pings, socket.AF_INET, socket.IPPROTO_ICMP, 8), (pings, socket.AF_INET6, socket.IPPROTO_ICMPV6, 128)]
    for f, *args in jobs:
        threading.Thread(target=f, args=args).start()


def once(proto, src, dst, port):
    if proto.startswith("ping"):  # pingXXXX: XXXX is written into the packet, so the receiver can tell it apart
        r = subprocess.run(["ping", "-n", "-c", "1", "-W", "2", "-p", proto[4:], "-I", src, dst], capture_output=True, text=True)
        return "answered" if re.search(r"bytes from .*ttl=", r.stdout) else "silent"
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET6 if ":" in dst else socket.AF_INET, kind) as s:
        s.settimeout(2)
        try:
            s.bind((src, 0))
            s.connect((dst, int(port)))  # after this only packets that really come from dst:port count as an answer
            if proto == "udp":
                s.sendall(b"hello")
            return s.recv(200).decode() or "closed"
        except socket.timeout:
            return "silent"
        except OSError as e:
            return f"error:{e.strerror.replace(' ', '_')}"


def send():
    def run(line):
        pid, proto, src, dst, port, times = line.split()
        answers = []
        for _ in range(int(times)):
            answers.append(once(proto, src, dst, port))
            if answers[-1] == "silent":  # a series with a hole is wrong already; do not wait for the rest
                break
        return pid + " " + " ".join(answers)
    with ThreadPoolExecutor(32) as pool:
        for out in pool.map(run, sys.stdin.read().splitlines()):
            print(out)


if __name__ == "__main__":
    serve(*sys.argv[2:]) if sys.argv[1] == "serve" else send()
