"""The real Linux kernel as ground truth: compile random policies, load the unmodified nft file on the forward
hook of a gateway namespace, send real TCP/UDP/ICMP packets from a client namespace to a server namespace, and
compare every packet's real fate (and the deciding rule, read from kernel counters) with the policy.

IPv4 runs on any kernel with network namespaces. IPv6 needs a kernel with IPv6: this test reports the IPv6
part as skipped with the reason when the kernel has none (run it under tools/vmkernel.sh)."""
import datetime
import json
import subprocess
import sys

import pytest
from conftest import ROOT, env_int, netns_ok, write_result

TODAY = "2026-12-21"
pytestmark = pytest.mark.skipif(not netns_ok(), reason="needs root, nft and network namespaces (unshare -m -n)")


def _probes(text, fam, cap):
    from gen import random_policy  # noqa: F401
    from polc.compiler import compile_text
    from refenv import derive_probes
    res = compile_text(text, "k.pol", today=datetime.date.fromisoformat(TODAY))
    if not res.ok:
        return None
    ps = [p for p in derive_probes(res.policy, cap=400) if (":" in p[0]) == (fam == 6) and p[0] != p[1]]
    step = max(1, len(ps) // (cap * 2))
    keep, srcs, dsts = [], set(), set()
    for p in ps[::step] + ps:  # the harness needs source and destination addresses to be disjoint
        if p not in keep and p[0] not in dsts and p[1] not in srcs:
            keep.append(p); srcs.add(p[0]); dsts.add(p[1])
        if len(keep) >= cap:
            break
    return keep


def _run(fam, n, cap, tmp_path, direction="forward"):
    from gen import random_policy
    from refenv import kernel_has_ipv6
    if fam == 6 and not kernel_has_ipv6():
        pytest.skip("UNVERIFIED here: this kernel has no IPv6; run under tools/vmkernel.sh")
    rows, seed = [], 0
    while len(rows) < n and seed < n * 5:
        seed += 1
        text = random_policy(10_000 * fam + seed, stateful="yes", families=("dual",) if fam == 6 else ("ipv4",),
                             log=False, direction=direction)
        probes = _probes(text, fam, cap)
        if not probes:
            continue
        pol = tmp_path / f"k{fam}_{seed}.pol"
        pol.write_text(text)
        out = tmp_path / f"k{fam}_{seed}.json"
        args = [sys.executable, str(ROOT / "tools/refenv_forward.py"), str(pol), "--today", TODAY, "--json", str(out),
                "--timeout", "0.4"]
        for p in probes:
            args += ["--probe", ",".join(map(str, p))]
        r = subprocess.run(args, capture_output=True, text=True, timeout=900)
        data = json.loads(out.read_text()) if out.exists() else {}
        sent = len(data.get("probes", []))
        rows.append({"seed": seed, "rc": r.returncode, "sent": sent, "mismatches": data.get("mismatches", []),
                     "tail": (r.stdout + r.stderr).strip().splitlines()[-2:], "policy": text if r.returncode else None})
    return rows


@pytest.mark.parametrize("direction", ["forward", "input"])
@pytest.mark.parametrize("fam", [4, 6])
def test_kernel_fate_matches_policy(fam, direction, tmp_path):
    n = env_int("POLC_HARD_KERNEL_N", 30) if fam == 4 else env_int("POLC_HARD_KERNEL6_N", 6)
    rows = _run(fam, n, cap=24, tmp_path=tmp_path, direction=direction)
    bad = [x for x in rows if x["rc"] != 0 or x["mismatches"]]
    write_result(f"kernel_v{fam}" + ("" if direction == "forward" else "_input"),
                 {"family": fam, "hook": direction, "policies": len(rows), "packets": sum(x["sent"] for x in rows),
                                    "failed_policies": len(bad),
                                    "mismatched_packets": sum(x["mismatches"] or 0 for x in rows),
                                    "kernel": subprocess.run(["uname", "-r"], capture_output=True, text=True).stdout.strip(),
                                    "failures": bad[:20]})
    assert not bad, bad[:3]


def test_kernel_zones_and_nat(tmp_path):
    """Random policies with zones and NAT, one namespace per interface (tools/refenv_zones.py): fate, deciding rule,
    NAT rule and the source address the server sees. IPv6 probes are sent only where the kernel has IPv6."""
    from gen import random_policy
    from polc.compiler import compile_text
    n, rows, seed = env_int("POLC_HARD_KERNEL_ZONES_N", 20), [], 0
    while len(rows) < n and seed < n * 5:
        seed += 1
        text = random_policy(70_000 + seed, stateful="yes", log=False, zones=True)
        res = compile_text(text, "z.pol", today=datetime.date.fromisoformat(TODAY))
        if not res.ok:
            continue
        pol, out = tmp_path / f"z{seed}.pol", tmp_path / f"z{seed}.json"
        pol.write_text(text)
        r = subprocess.run([sys.executable, str(ROOT / "tools/refenv_zones.py"), str(pol), "--today", TODAY, "--cap", "40",
                            "--timeout", "0.4", "--json", str(out)], capture_output=True, text=True, timeout=900)
        data = json.loads(out.read_text()) if out.exists() else {"probes": []}
        rows.append({"seed": seed, "rc": r.returncode, "sent": len(data["probes"]), "skipped": data.get("ipv6_skipped"),
                     "translated": sum(1 for p in data["probes"] if p["nat"]), "mismatches": data.get("mismatches"),
                     "tail": (r.stdout + r.stderr).strip().splitlines()[-2:], "policy": text if r.returncode else None})
    bad = [x for x in rows if x["rc"] != 0 or x["mismatches"]]
    write_result("kernel_zones", {
        "policies": len(rows), "packets": sum(x["sent"] for x in rows), "translated": sum(x["translated"] for x in rows),
        "ipv6_not_sent": sum(x["skipped"] or 0 for x in rows), "failed_policies": len(bad), "failures": bad[:20],
        "kernel": subprocess.run(["uname", "-r"], capture_output=True, text=True).stdout.strip()})
    assert not bad, bad[:3]
