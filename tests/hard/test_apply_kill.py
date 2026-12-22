"""apply/rollback under failure: kill `polc apply` at every point of its run and confirm the old rules come back
by themselves (the detached watchdog), inside a throwaway network namespace."""
import json
import subprocess
import sys

import pytest
from conftest import ROOT, env_int, netns_ok, write_result

pytestmark = pytest.mark.skipif(not netns_ok(), reason="needs root, nft and network namespaces")


def _policy(n_rules):
    lines = ["policy hk", "direction forward", "default deny", "stateful yes"]
    lines += [f"rule R{i} allow tcp from 10.{i // 250}.{i % 250}.0/24 to 192.168.{i % 250}.1 port {1000 + i}"
              for i in range(n_rules)]
    return "\n".join(lines) + "\n"


def test_killed_apply_restores_previous_rules(tmp_path):
    a, b = tmp_path / "a.pol", tmp_path / "b.pol"
    a.write_text(_policy(3)); b.write_text(_policy(1500))
    n = env_int("POLC_HARD_KILL_N", 20)
    p = subprocess.run(["unshare", "-n", sys.executable, str(ROOT / "tests/hard/apply_kill_helper.py"), str(a), str(b),
                        str(n), str(tmp_path / "state")], capture_output=True, text=True, cwd=ROOT, timeout=1800)
    rows = [json.loads(x) for x in p.stdout.splitlines() if x.startswith("{")]
    points = [x for x in rows if "k" in x]
    bad = [x for x in points if not x["restored"] or x["pending_left"]]
    write_result("apply_kill", {"apply_seconds": rows[0].get("apply_seconds") if rows else None,
                                "kill_points": len(points), "killed_mid_run": sum(x["killed"] for x in points),
                                "restored": sum(1 for x in points if x["restored"] and not x["pending_left"]),
                                "failures": bad, "helper_rc": p.returncode, "stderr": p.stderr[-2000:]})
    assert p.returncode == 0 and len(points) == n, p.stderr[-2000:]
    assert not bad, bad
