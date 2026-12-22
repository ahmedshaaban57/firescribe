"""Differential check against Aerleon 1.18.0 on the same random policies.

Each random policy is written in Aerleon/Capirca format. Aerleon generates its own nftables ruleset; polc imports
the same .pol (`polc import`, exact or refused) and compiles it. Both rulesets are then loaded, one at a time,
on the forward hook of a gateway namespace and the same real packets are sent through each. Every packet's
fate through Aerleon's rules and through polc's rules must equal the policy (polc's evaluator of the imported
policy). IPv4 TCP/UDP only: Aerleon 1.18.0's dual-stack output is refused by nft (F10) and ICMP with types
crashes it (F21); those are known upstream bugs, not re-tested here.

Batfish, the other differential oracle in the brief, needs its Docker image (WAITING FOR DOWNLOAD)."""
import datetime
import json
import random
import subprocess
import sys

import pytest
from conftest import ROOT, env_int, netns_ok, write_result

pytest.importorskip("aerleon", reason="aerleon not installed (requirements-dev.txt)")
pytestmark = pytest.mark.skipif(not netns_ok(), reason="needs root, nft and network namespaces")
TODAY = "2026-12-21"
NETS = {"A": "10.1.0.0/24", "B": "10.1.0.0/25", "C": "10.1.0.128/25", "D": "10.1.0.7/32", "E": "10.2.0.0/24",
        "F": "10.2.0.10/32", "G": "10.1.0.0/23", "H": "10.3.0.0/16"}
SVCS = {"S22": ["22/tcp"], "S443": ["443/tcp"], "SDNS": ["53/udp", "53/tcp"], "SWEB": ["80/tcp", "443/tcp"],
        "SRANGE": ["1000-2000/tcp"], "SHI": ["60000-65535/udp"], "SNTP": ["123/udp"]}


def random_aerleon(seed):
    r = random.Random(seed)
    out = ['header {\n  target:: nftables mixed forward\n}\n']
    for i in range(r.randint(1, 8)):
        t = [f"term t{i} {{"]
        if r.random() < 0.85:
            t.append("  source-address:: " + " ".join(sorted(set(r.sample(sorted(NETS), r.randint(1, 2))))))
        if r.random() < 0.85:
            t.append("  destination-address:: " + " ".join(sorted(set(r.sample(sorted(NETS), r.randint(1, 2))))))
        proto = r.choice(["tcp", "udp", "tcp udp"])
        svcs = [s for s in SVCS if any(p.endswith(proto.split()[0]) for p in SVCS[s])]
        if r.random() < 0.8 and svcs:
            t.append("  destination-port:: " + " ".join(sorted(set(r.sample(svcs, min(len(svcs), r.randint(1, 2)))))))
        t.append(f"  protocol:: {proto}")
        t.append(f"  action:: {r.choice(['accept', 'deny'])}")
        out.append("\n".join(t) + "\n}\n")
    return "\n".join(out)


def _setup(d, seed):
    (d / "policies/pol").mkdir(parents=True)
    (d / "def").mkdir()
    (d / "def/NETWORK.net").write_text("".join(f"{k} = {v}\n" for k, v in NETS.items()))
    (d / "def/SERVICES.svc").write_text("".join(f"{k} = " + "\n    ".join(v) + "\n" for k, v in SVCS.items()))
    pol = d / "policies/pol/d.pol"
    pol.write_text(random_aerleon(seed))
    return pol


def _probes(polfile, cap=20):
    from polc.compiler import compile_file
    from refenv import derive_probes
    res = compile_file(str(polfile), today=datetime.date.fromisoformat(TODAY))
    keep, srcs, dsts = [], set(), set()
    for p in derive_probes(res.policy, cap=300):
        if ":" in p[0] or p[0] == p[1] or p[3] == "icmp":
            continue
        if p[0] not in dsts and p[1] not in srcs and p not in keep:
            keep.append(p); srcs.add(p[0]); dsts.add(p[1])
        if len(keep) >= cap:
            break
    return keep


def _fwd(polc_pol, probes, raw=None):
    args = [sys.executable, str(ROOT / "tools/refenv_forward.py"), str(polc_pol), "--today", TODAY, "--timeout", "0.4"]
    for p in probes:
        args += ["--probe", ",".join(map(str, p))]
    if raw:
        args += ["--raw-nft", str(raw)]
    r = subprocess.run(args, capture_output=True, text=True, timeout=900)
    return r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1:]


def test_aerleon_and_polc_agree_in_the_kernel(tmp_path):
    n = env_int("POLC_HARD_DIFF_N", 20)
    rows = []
    for seed in range(1, n + 1):
        d = tmp_path / f"d{seed}"
        pol = _setup(d, seed)
        g = subprocess.run([sys.executable, "-m", "aerleon.aclgen", "--base_directory=policies",
                            "--definitions_directory=def", "--output_directory=out"], cwd=d, capture_output=True, text=True)
        aer = d / "out/d.nft"
        imp = d / "imported.pol"
        i = subprocess.run([sys.executable, "-m", "polc", "import", str(pol), "--defs", str(d / "def"), "-o", str(imp),
                            "--name", f"d{seed}"], capture_output=True, text=True, cwd=ROOT)
        row = {"seed": seed, "aerleon_rc": g.returncode, "aerleon_out": aer.exists(), "import_rc": i.returncode}
        if g.returncode or not aer.exists() or i.returncode:
            row["note"] = (g.stderr[-300:] if g.returncode else "") + (i.stderr[-300:] if i.returncode else "")
            row["policy"] = pol.read_text()
            rows.append(row)
            continue
        probes = _probes(imp)
        row["probes"] = len(probes)
        row["polc"] = _fwd(imp, probes)
        row["aerleon"] = _fwd(imp, probes, raw=aer)
        if row["polc"][0] or row["aerleon"][0]:
            row["policy"] = pol.read_text()
        rows.append(row)
    ran = [x for x in rows if "probes" in x]
    bad = [x for x in ran if x["polc"][0] or x["aerleon"][0]]
    not_run = [x for x in rows if "probes" not in x]
    write_result("aerleon_diff", {"policies": n, "compared": len(ran), "packets_each": sum(x["probes"] for x in ran),
                                  "polc_mismatch_policies": sum(1 for x in ran if x["polc"][0]),
                                  "aerleon_mismatch_policies": sum(1 for x in ran if x["aerleon"][0]),
                                  "not_compared": not_run, "differences": bad})
    assert not [x for x in ran if x["polc"][0]], "polc's own rules disagree with the policy"
    assert not bad and not not_run, (bad[:3], not_run[:3])
