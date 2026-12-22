#!/usr/bin/env python3
# Usage: .venv/bin/python -I tools/split_probes.py <repo root> POLICY OUTDIR  -> OUTDIR/probes_{a,b}.txt for refenv_forward
# Split derived boundary probes into two sweeps with disjoint source/destination address sets
# (refenv_forward needs that: partners are a source in some rules and a destination in others).
import sys, datetime
sys.path.insert(0, sys.argv[1]); sys.path.insert(0, sys.argv[1] + "/tools")
from polc.compiler import compile_file
from refenv import derive_probes
from polc.evaluator import Packet, evaluate
pol = compile_file(sys.argv[2], today=datetime.date(2026, 12, 12)).policy
probes = derive_probes(pol, cap=100000)
A = [p for p in probes if p[0].startswith("10.") and p[1].startswith("198.")]
B = [p for p in probes if p[0].startswith("198.18.") and p[1].startswith("10.")]
for name, ps, n in (("a", A, 200), ("b", B, 160)):
    step = max(1, len(ps) // n)
    with open(f"{sys.argv[3]}/probes_{name}.txt", "w") as f:
        per = {}
        for q in ps:  # up to 4 probes for every deciding rule, then an even sample
            per.setdefault(evaluate(pol, Packet(*q)).rule_id, []).append(q)
        must = [q for v in per.values() for q in v[::max(1, len(v) // 4)][:4]]
        chosen = list(dict.fromkeys(must + ps[::step][:n]))
        for s, d, port, proto in chosen:
            f.write(f"--probe={s},{d},{port},{proto}\n")
    print(name, len(ps), "->", min(n, len(ps[::step])))
