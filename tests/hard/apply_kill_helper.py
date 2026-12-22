"""Run inside a fresh network namespace (unshare -n): apply/rollback under failure.

Loads policy A and confirms it, then repeatedly starts `polc apply B` and SIGKILLs it after a delay that sweeps
the whole apply (before load, during load, during verify, after the watchdog starts). After the confirmation
timeout, the kernel must hold A again, byte for byte (counters ignored). Prints one JSON line per kill point."""
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

A, B, N, STATE = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
TIMEOUT = 2
env = dict(os.environ, POLC_STATE_DIR=STATE)
PY = [sys.executable, "-m", "polc"]


def nft_table():
    p = subprocess.run(["nft", "list", "table", "inet", "polc_hk"], capture_output=True, text=True)
    import re
    return re.sub(r"counter packets \d+ bytes \d+", "counter", p.stdout).strip() if p.returncode == 0 else None


def run(*a, **kw):
    return subprocess.run(PY + list(a), capture_output=True, text=True, env=env, **kw)


assert run("apply", A, "--check-cmd", "true").returncode == 0
good = nft_table()
t0 = time.time(); r = run("apply", B, "--timeout", "30"); full = time.time() - t0
run("rollback", "hk")
assert nft_table() == good, "plain rollback did not restore A"
print(json.dumps({"apply_seconds": round(full, 3)}), flush=True)
for k in range(N):
    delay = full * (k + 0.5) / N
    p = subprocess.Popen(PY + ["apply", B, "--timeout", str(TIMEOUT)], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(delay)
    killed = p.poll() is None
    if killed:
        p.send_signal(signal.SIGKILL)
    p.wait()
    time.sleep(TIMEOUT + 2.5)  # the watchdog's deadline plus slack
    now = nft_table()
    pending = Path(STATE, "hk", "pending.json").exists()
    ok = now == good
    print(json.dumps({"k": k, "delay": round(delay, 3), "killed": killed, "restored": ok, "pending_left": pending}),
          flush=True)
    if not ok or pending:  # leave a clean state for the next kill point
        run("rollback", "hk")
        if nft_table() != good:
            run("apply", A, "--check-cmd", "true")
