"""Run by test_deploy.py inside `unshare -m -n`: a connection that nothing tracked is open while rules for outgoing traffic are
loaded, as the SSH connection of the person who loads them is. Usage: lab_freeze.py FOLDER script|apply"""
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
work, how = Path(sys.argv[1]), sys.argv[2]


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, check=True).stdout


assert not sh("nft list ruleset").strip() and sh("ip -o link").count("\n") <= 4      # private and empty
other = subprocess.Popen(["unshare", "-n", "sh", "-c", "echo up; exec sleep 60"], stdout=subprocess.PIPE, text=True)
other.stdout.readline()
there = f"nsenter -t {other.pid} -n"
sh(f"ip link set lo up; ip link add gw0 type veth peer name pc0 netns {other.pid}; ip addr add 10.9.0.1/24 dev gw0; ip link set gw0 up")
sh(f"{there} ip addr add 10.9.0.2/24 dev pc0; {there} ip link set pc0 up")
listen = socket.create_server(("10.9.0.1", 22))
person = subprocess.Popen([*there.split(), sys.executable, "-c", """
import socket
s = socket.create_connection(("10.9.0.1", 22))
while d := s.recv(9): s.sendall(b"pong")
"""])
conn, _ = listen.accept()
conn.settimeout(3)


def alive():
    try:
        conn.sendall(b"ping")
        return conn.recv(9) == b"pong"
    except OSError:
        return False


assert alive()
pol = work / "out.pol"
pol.write_text("policy out\ndirection output\ndefault deny\nstateful yes\nrule R1 allow tcp from self to any port 443\n")
env = {**os.environ, "POLC_STATE_DIR": str(work / "state")}
if how == "script":
    (work / "fw.sh").write_bytes(subprocess.run([sys.executable, "-m", "polc", "script", str(pol)], cwd=ROOT, capture_output=True, check=True).stdout)
    cmd = ["sh", str(work / "fw.sh"), "start"]
else:
    cmd = [sys.executable, "-m", "polc", "apply", str(pol), "--timeout", "30"]
run = subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
while run.poll() is None:       # what the command prints travels over the connection
    alive()
    time.sleep(0.1)
print(json.dumps({"rc": run.returncode, "tables": sh("nft list tables").split("\n")[:-1], "alive": alive()}))
person.kill()
other.kill()
