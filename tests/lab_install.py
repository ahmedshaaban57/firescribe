"""Run by test_deploy.py inside `unshare -n`: `polc install` from one namespace to a real sshd in another."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
from refenv_options import Lab, sh  # noqa: E402

work = Path(sys.argv[1])
ADDR = "10.2.0.10"
NAME = "installtest"
POLICY = f"""policy {NAME}
direction input
default deny
stateful yes
time work = mon-sun 00:00-24:00
timezone utc
rule SSH allow tcp from {{who}} to self port 22 limit 100/second connections 50 each
rule WEB allow tcp from any to self port 80 during work
"""
lab, out = Lab(), {}
for k in ("host", "user"):
    sh(f"ssh-keygen -q -t ed25519 -N '' -f {work}/{k}")
(work / "auth").write_text((work / "user.pub").read_text())
(work / "sshd_config").write_text(f"""Port 2222
ListenAddress {ADDR}
HostKey {work}/host
AuthorizedKeysFile {work}/auth
PidFile none
StrictModes no
PasswordAuthentication no
SetEnv POLC_STATE_DIR={work}/state
""")
os.makedirs("/run/sshd", exist_ok=True)
sshd = subprocess.Popen(["nsenter", "-t", str(lab.pids["server"]), "-n", "/usr/sbin/sshd", "-D", "-e", "-f", f"{work}/sshd_config"],
                        stderr=subprocess.PIPE, text=True)
sshd.stderr.readline()
SSH = f"ssh -p 2222 -i {work}/user -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"


def polc(*args):
    p = subprocess.run(["nsenter", "-t", str(lab.pids["client"]), "-n", sys.executable, "-m", "polc", *args],
                       capture_output=True, text=True, cwd=ROOT)
    return p.returncode, p.stdout + "".join(x for x in p.stderr.splitlines(True) if "note" not in x)


def there():
    return lab.at("server", "TZ=UTC nft -s list ruleset")


def policy(who, extra=""):
    f = work / f"{NAME}.pol"
    f.write_text(POLICY.format(who=who).replace("port 22", "port 2222") + extra)
    return str(f)


def install(*args):
    return polc("install", policy(*args[0]), "--to", f"root@{ADDR}", "--ssh", SSH, "--timeout", "6", *args[1:])


try:
    good, blocked = ("10.1.0.0/24",), ("10.99.0.0/24",)
    out["dry"] = *install(good, "--dry-run"), there()
    out["good"] = install(good)
    first = there()
    out["loaded"] = "polc:SSH" in first
    out["verify"] = polc("verify-live", policy(*good), "--on", f"root@{ADDR}", "--ssh", SSH)
    out["hits"] = polc("hits", policy(*good), "--on", f"root@{ADDR}", "--ssh", SSH)
    t = time.time()
    out["locked_out"] = polc("install", policy(*blocked), "--to", f"root@{ADDR}", "--ssh", SSH + " -o ConnectTimeout=2", "--timeout", "6")
    time.sleep(max(0, 9 - (time.time() - t)))
    now = there()
    out["old_rules_back"] = "10.1.0.0/24" in now and "10.99.0.0/24" not in now
    out["ssh_works_again"] = polc("verify-live", policy(*good), "--on", f"root@{ADDR}", "--ssh", SSH)
    out["check_failed"] = install((*good, "rule X allow tcp from any to self port 99\n"), "--check-cmd", "false")
    out["check_rolled_back"] = "polc:X" not in there()
    out["second_machine_down"] = polc("install", policy(*good, "rule Y allow tcp from any to self port 98\n"), "--to", f"root@{ADDR}",
                                      "root@10.2.0.99", "--ssh", SSH + " -o ConnectTimeout=2")
    out["nothing_changed"] = "polc:Y" not in there()
finally:
    sshd.terminate()
    lab.close()
    Path(f"/root/polc-{NAME}.sh").unlink(missing_ok=True)
print(json.dumps(out))
