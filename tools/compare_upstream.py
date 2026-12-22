#!/usr/bin/env python3
"""Same task, same conditions: POS payments policy through polc, Aerleon, Capirca master and
Capirca 2.0.9, each output loaded on the real forward hook (private namespaces) and probed with
the same connections. Prints a comparison table. Needs ./setup.sh (aerleon, capirca, pyroute2).
"""
import re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = str(ROOT / ".venv" / "bin" / "python")
SCN = ROOT / "upstream" / "scenario"
POLICY = ROOT / "examples" / "pos_payments.pol"
ARGS = ["--base_directory=policies", "--definitions_directory=def", "--logtostderr=false"]
PROBES = ["10.20.0.15,10.50.1.10,443", "10.20.0.15,10.50.1.10,80", "10.20.0.15,10.50.1.10,22",
          "10.20.0.15,8.8.8.8,443", "10.20.0.127,10.50.1.10,443", "10.20.0.128,10.50.1.10,443",
          "10.20.0.200,10.50.1.10,443", "10.20.1.0,10.50.1.10,443"]


def gen(name, module, env=None):
    out = SCN / f"out-{name}"
    subprocess.run(["rm", "-rf", str(out)]); out.mkdir()
    r = subprocess.run([PY, "-m", module, *ARGS, f"--output_directory={out}"], cwd=SCN,
                       capture_output=True, text=True, env=env)
    return out, r


def run(raw=None, hook="forward"):
    tool = "refenv_forward.py" if hook == "forward" else "refenv.py"
    args = [PY, str(ROOT / "tools" / tool), str(POLICY)]
    for p in PROBES:
        args += ["--probe", p]
    if raw and hook == "forward":
        args += ["--raw-nft", str(raw)]
    if raw and hook == "output":  # third-party output-hook file: plain probe, compare by hand
        args = [PY, str(ROOT / "tools" / "nftprobe.py"), str(raw), *PROBES]
    return subprocess.run(args, capture_output=True, text=True, timeout=300).stdout


def score_raw(out):
    from polc.compiler import compile_file
    from polc.evaluator import Packet, evaluate
    pol = compile_file(str(POLICY)).policy
    ok, wrong = 0, []
    for line in out.splitlines():
        m = re.match(r"tcp (\S+) -> (\S+):(\d+) => (\w+)", line)
        if m:
            s, d, p, obs = m.group(1), m.group(2), int(m.group(3)), m.group(4)
            exp = evaluate(pol, Packet(s, d, p)).action
            ok += obs == exp
            if obs != exp:
                wrong.append(f"{s}->{d}:{p} {obs} (intended {exp})")
    return ok, wrong


def main():
    sys.path.insert(0, str(ROOT))
    rows = []
    out = run()
    n = int(re.search(r"(\d+) probes", out).group(1)); bad = int(re.search(r"(\d+) mismatches", out).group(1))
    rows.append(("polc", "forward", f"{n - bad}/{n}", "deciding rule named for every probe"))
    import os
    for name, module, env in (("aerleon", "aerleon.aclgen", None),
                              ("capirca-master", "capirca.aclgen", dict(os.environ, PYTHONPATH=str(ROOT / ".cache/upstream/capirca"))),
                              ("capirca-2.0.9", "capirca.aclgen", None)):
        d, r = gen(name, module, env)
        fwd = d / "pos_forward.nft"
        if fwd.exists():
            o = run(fwd)
            n = int(re.search(r"(\d+) probes", o).group(1)); bad = int(re.search(r"(\d+) mismatches", o).group(1))
            dup = sum(1 for l in fwd.read_text().splitlines() if l.strip().startswith("ip saddr")) - 2
            rows.append((name, "forward", f"{n - bad}/{n}", f"{dup} duplicated rule(s)" if dup > 0 else "-"))
        else:
            err = (re.search(r"forward is not a supported nftables hook[^\n]*", r.stdout + r.stderr) or [""])[0]
            rows.append((name, "forward", "n/a", err or "no forward output"))
            ok, wrong = score_raw(run(d / "pos_output.nft", hook="output"))
            rows.append((name, "output", f"{ok}/{len(PROBES)}", "; ".join(wrong) or "-"))
    w = max(len(r[0]) for r in rows)
    print(f"{'product':<{w}}  hook     correct  notes")
    for r in rows:
        print(f"{r[0]:<{w}}  {r[1]:<7}  {r[2]:<7}  {r[3]}")


main()
