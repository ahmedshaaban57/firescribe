"""Test service for the lab: answers every TCP connection and UDP packet with what it received.

It writes one line per message to /run/firescribe-seen.log, so we can check on the receiving machine itself
that a blocked message really never arrived.
"""
import argparse
import socket
import threading

LOG = "/run/firescribe-seen.log"
lock = threading.Lock()


def seen(proto, port, peer, data):
    with lock, open(LOG, "a") as f:
        f.write(f"{proto} {port} {peer[0]} {data.decode(errors='replace')}\n")


def tcp(address, port):
    s = socket.create_server((address, port), backlog=16)
    while True:
        c, peer = s.accept()
        with c:
            c.settimeout(3)
            try:
                data = c.recv(200)
                seen("tcp", port, peer, data)
                c.sendall(b"ok " + data)
            except OSError:
                pass


def udp(address, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((address, port))
    while True:
        data, peer = s.recvfrom(200)
        seen("udp", port, peer, data)
        s.sendto(b"ok " + data, peer)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--address", required=True)
    p.add_argument("--tcp", default="")
    p.add_argument("--udp", default="")
    a = p.parse_args()
    jobs = [(tcp, x) for x in a.tcp.split(",") if x] + [(udp, x) for x in a.udp.split(",") if x]
    threads = [threading.Thread(target=f, args=(a.address, int(x))) for f, x in jobs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
