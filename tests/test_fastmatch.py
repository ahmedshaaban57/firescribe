"""The first-match index (polc/fastmatch.py) must give exactly the plain scan's answers."""
import random
import subprocess
import sys
import time
from pathlib import Path

from polc.compiler import compile_file, compile_text
from polc.evaluator import evaluate, evaluate_many
from polc.selfcheck import boundary_probes, read_rules, run_text, run_text_many, selfcheck

ROOT = Path(__file__).resolve().parent.parent


def _random_policy(rng: random.Random) -> str:
    nets4 = ["10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.128/25", "10.1.2.7", "192.168.0.0/16", "192.168.5.5"]
    nets6 = ["fd00::/16", "fd00:1::/32", "fd00:1:2::/48", "fd00:1:2::7"]
    L = ["policy r", "direction forward", f"default {rng.choice(['deny', 'allow'])}", "stateful yes", "family dual"]
    for i in range(6):
        items = rng.sample(nets4, rng.randint(1, 3)) + rng.sample(nets6, rng.randint(0, 2))
        L.append(f"net n{i} = " + ", ".join(items))
    for i in range(rng.randint(3, 25)):
        proto = rng.choice(["tcp", "udp", "icmp"])
        src = rng.choice(["any", "n0", "n1", "n2", "n3", "n4", "n5"])
        dst = rng.choice(["any", "n0", "n1", "n2", "n3", "n4", "n5"])
        if proto == "icmp":
            what = "type " + rng.choice(["any", "echo-request", "echo-request, time-exceeded"])
        else:
            what = "port " + rng.choice(["any", "443", "80, 443", "1000-2000", "53"])
        L.append(f"rule R{i} {rng.choice(['allow', 'deny'])} {proto} from {src} to {dst} {what}")
    return "\n".join(L) + "\n"


def test_index_equals_plain_scan_on_random_policies():
    rng = random.Random(20261212)
    checked = 0
    for _ in range(30):
        res = compile_text(_random_policy(rng), "r.pol")
        if not res.ok:
            continue  # e.g. E013 family mismatch; nothing to compare
        probes = boundary_probes(res.policy)
        assert [(d.action, d.rule_id) for d in evaluate_many(res.policy, probes)] == \
            [(d.action, d.rule_id) for d in (evaluate(res.policy, p) for p in probes)]
        default, rules = read_rules(res.nft)
        assert run_text_many(default, rules, probes) == [run_text(default, rules, p) for p in probes]
        checked += 1
    assert checked > 20


def test_selfcheck_on_1000_rules_is_fast_and_still_catches_a_dropped_port(tmp_path):
    big = tmp_path / "big.pol"
    subprocess.run([sys.executable, str(ROOT / "tools" / "gen_big_policy.py"), "1000", str(big)], check=True)
    t = time.monotonic()
    res = compile_file(str(big))
    assert res.ok and time.monotonic() - t < 5, "1000-rule compile took >5 s (was ~13 s before the index)"
    mutated = res.nft.replace("tcp dport 1500 ", "", 1)  # rule H500 loses its port: allows all TCP
    assert mutated != res.nft
    bad = selfcheck(res.policy, mutated)
    assert bad and all(got[1] == "H500" for _, _, got in bad if _ is not None)
