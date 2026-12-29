"""Mutation test: put one small bug at a time into polc, and see whether the tests notice.

    python3 tools/mutate.py --n 200 --seed 1 --jobs 3 --json out/mutants.json [--modules query,analysis] [--full]

Each bug goes into a copy of the repository in a temporary folder; the real files are never touched. A bug that no test
notices is a "survivor": either a missing test, or a change that makes no difference (an equal mutant). Read each one.
Without --full the quick tests are used; --full adds the random ones and those that need a Linux kernel.
"""
import argparse
import ast
import concurrent.futures as cf
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULES = "analysis,query,evaluator,nftgen,selfcheck,validate,parser,ir,diff,files,names"
QUICK = ["tests/test_edges.py", "tests/test_polc.py", "tests/test_expect.py", "tests/test_zones.py", "tests/test_nat.py", "tests/test_language.py", "tests/test_icmp.py",
         "tests/test_ipv6.py", "tests/test_input.py", "tests/test_port0.py", "tests/test_round3.py", "tests/test_sets.py", "tests/test_logging.py",
         "tests/test_features.py", "tests/test_v2.py", "tests/test_services.py", "tests/test_gui.py", "tests/test_fastmatch.py"]
SLOW = "random_policies or random_conditions or real_kernel"
SWAP = {ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt, ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.In: ast.NotIn, ast.NotIn: ast.In,
        ast.Is: ast.IsNot, ast.IsNot: ast.Is, ast.And: ast.Or, ast.Or: ast.And, ast.Add: ast.Sub, ast.Sub: ast.Add, ast.BitAnd: ast.BitOr, ast.BitOr: ast.BitAnd}


def places(tree):
    """(line, description, function that changes the tree) for every bug this tool can make."""
    out, texts = [], set()
    for n in ast.walk(tree):                     # text for people (messages, docstrings) and type hints are not the target
        for f in ("annotation", "returns"):
            if getattr(n, f, None) is not None:
                texts.update(map(id, ast.walk(getattr(n, f))))
    def put(node, what, fn):
        out.append((node.lineno, what, fn))
    for n in ast.walk(tree):
        if id(n) in texts:
            continue
        if isinstance(n, ast.Compare) and len(n.ops) == 1 and type(n.ops[0]) in SWAP:
            put(n, f"{type(n.ops[0]).__name__} to {SWAP[type(n.ops[0])].__name__}", lambda n=n: n.ops.__setitem__(0, SWAP[type(n.ops[0])]()))
        elif isinstance(n, (ast.BoolOp, ast.BinOp)) and type(n.op) in SWAP:
            put(n, f"{type(n.op).__name__} to {SWAP[type(n.op)].__name__}", lambda n=n: setattr(n, "op", SWAP[type(n.op)]()))
        elif isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            put(n, "drop `not`", lambda n=n: (setattr(n, "op", ast.UAdd()), setattr(n, "operand", ast.Call(ast.Name("bool", ast.Load()), [n.operand], []))))
        elif isinstance(n, (ast.If, ast.IfExp)):
            put(n, "condition always false", lambda n=n: setattr(n, "test", ast.Constant(False)))
        elif isinstance(n, ast.Constant) and type(n.value) is bool:
            put(n, f"{n.value} to {not n.value}", lambda n=n: setattr(n, "value", not n.value))
        elif isinstance(n, ast.Constant) and type(n.value) is int:
            put(n, f"{n.value} to {n.value + 1}", lambda n=n: setattr(n, "value", n.value + 1))
        elif isinstance(n, ast.Expr) and isinstance(n.value, ast.Call):
            put(n, "drop this call", lambda n=n: setattr(n, "value", ast.Constant(None)))
        elif isinstance(n, (ast.Continue, ast.Break)):
            put(n, f"drop {type(n).__name__.lower()}", lambda n=n: (setattr(n, "__class__", ast.Pass)))
    return out


def one(job):
    module, index, full = job
    src = (ROOT / f"polc/{module}.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    line, what, change = places(tree)[index]
    change()
    with tempfile.TemporaryDirectory(prefix="mutant") as d:
        d = Path(d) / "r"
        shutil.copytree(ROOT, d, ignore=shutil.ignore_patterns(".git", ".venv", "out", ".cache", "node_modules", "__pycache__", "evidence", "img", "windows"), symlinks=True)
        (d / f"polc/{module}.py").write_text(ast.unparse(ast.fix_missing_locations(tree)), encoding="utf-8")
        cmd = [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *QUICK] + (["-m", "not slow"] if full else ["-m", "not kernel and not slow", "-k", f"not ({SLOW})"])
        try:
            r = subprocess.run(cmd, cwd=d, capture_output=True, text=True, timeout=900 if full else 240, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
            by = next((x for x in r.stdout.splitlines() if x.startswith(("FAILED", "ERROR"))), "")[:160]
            state = "caught" if r.returncode in (1, 2, 4) else "survived" if r.returncode == 0 else f"odd exit {r.returncode}"
        except subprocess.TimeoutExpired:
            by, state = "too slow", "caught"
    return {"module": module, "index": index, "line": line, "bug": what, "code": src.splitlines()[line - 1].strip()[:170], "state": state, "by": by}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--modules", default=MODULES)
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--only", help="JSON file of an earlier run: try its survivors again")
    ap.add_argument("--json")
    a = ap.parse_args()
    if a.only:
        jobs = [(x["module"], x["index"], a.full) for x in json.loads(Path(a.only).read_text()) if x["state"] != "caught"]
    else:
        every = [(m, i, a.full) for m in a.modules.split(",") for i in range(len(places(ast.parse((ROOT / f"polc/{m}.py").read_text(encoding="utf-8")))))]
        jobs = random.Random(a.seed).sample(every, min(a.n, len(every)))
        print(f"{len(every)} possible bugs, trying {len(jobs)}", flush=True)
    rows = []
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        for f in cf.as_completed([ex.submit(one, j) for j in jobs]):
            rows.append(f.result())
            x = rows[-1]
            if x["state"] != "caught":
                print(f"{x['state'].upper()} polc/{x['module']}.py:{x['line']} [{x['bug']}] {x['code']}", flush=True)
            if a.json:
                Path(a.json).parent.mkdir(parents=True, exist_ok=True)
                Path(a.json).write_text(json.dumps(rows, indent=1, ensure_ascii=False))
    print(f"{sum(x['state'] == 'caught' for x in rows)} of {len(rows)} caught")


if __name__ == "__main__":
    main()
