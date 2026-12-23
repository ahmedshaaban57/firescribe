"""Send real traffic from this machine and say what happened. Runs inside the client and server VMs.

usage: probe.py RUN_TAG ID,PROTO,SRC,DST,PORT ...
Prints one line per probe: ID RESULT
  open       the other side answered
  silent     no answer at all within 2 seconds (what a firewall drop looks like)
  refused    the machine was reached but nothing listens there (a broken test, not a firewall block)
"""
import re
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

WAIT = 2


def probe(tag, spec):
    pid, proto, src, dst, port = spec.split(",")
    if proto == "icmp":
        r = subprocess.run(["ping", "-n", "-c", "2", "-i", "0.3", "-W", str(WAIT), "-I", src, dst],
                           capture_output=True, text=True)
        ttl = re.search(r"ttl=(\d+)", r.stdout)
        return f"{pid} open ttl={ttl[1]}" if ttl else f"{pid} silent"
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    message = f"{tag}-{pid}".encode()
    with socket.socket(socket.AF_INET, kind) as s:
        s.settimeout(WAIT)
        s.bind((src, 0))
        try:
            s.connect((dst, int(port)))
            if (dst, port) != ("10.50.1.10", "22"):  # ssh speaks first and is not our service
                s.sendall(message)
            answer = s.recv(200)
        except socket.timeout:
            return f"{pid} silent"
        except ConnectionRefusedError:
            return f"{pid} refused"
        except OSError as e:
            return f"{pid} error:{e.errno}"
    return f"{pid} open" if answer else f"{pid} closed"


if __name__ == "__main__":
    with ThreadPoolExecutor(16) as pool:
        for line in pool.map(lambda s: probe(sys.argv[1], s), sys.argv[2:]):
            print(line)
