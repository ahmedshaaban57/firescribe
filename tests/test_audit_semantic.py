"""Semantic audit (polc/foreign.py): evaluate other tables' base chains against the policy.

Offline tests feed `nft -j` JSON objects directly. The kernel tests load a polc table plus a
hand-written table into a throwaway `unshare -n` namespace, and one routes real traffic through
the forward hook to confirm that the audit's predictions are what the kernel does.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from polc.compiler import compile_file, compile_text
from polc.evaluator import Packet
from polc.foreign import Ruleset, audit_policy, eval_base_chain

ROOT = Path(__file__).resolve().parent.parent
ZONES = ROOT / "examples" / "store_zones.pol"
OTHER = ROOT / "tests" / "fixtures" / "foreign_forward.nft"
PY = sys.executable

POL = """policy p
direction forward
default deny
net lan = 10.1.0.0/24
net srv = 10.2.0.10
rule A1 allow tcp from lan to srv port 443, 8080
rule A2 allow udp from lan to srv port 53
rule A3 allow icmp from lan to srv type echo-request
"""


def chain(name="fw", family="ip", table="other", policy="accept", hook="forward", prio=-1):
    return {"chain": {"family": family, "table": table, "name": name, "handle": 1, "type": "filter",
                      "hook": hook, "prio": prio, "policy": policy}}


def rule(*expr, chain="fw", family="ip", table="other", handle=10):
    return {"rule": {"family": family, "table": table, "chain": chain, "handle": handle, "expr": list(expr)}}


def m(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def pl(proto, field):
    return {"payload": {"protocol": proto, "field": field}}


DROP, ACCEPT = {"drop": None}, {"accept": None}


def _audit(objs):
    pol = compile_text(POL, "p.pol").policy
    return {f["code"]: f for f in audit_policy(pol, objs, "polc_p")}


def test_drop_of_one_allowed_port_is_named_with_handle():
    f = _audit([chain(), rule(m(pl("tcp", "dport"), 8080), DROP, handle=7)])
    assert set(f) == {"W302"}
    assert f["W302"]["examples"][0]["flow"] == "tcp 10.1.0.0 -> 10.2.0.10:8080"
    assert f["W302"]["examples"][0]["polc"] == "A1"
    assert f["W302"]["examples"][0]["dropped_by"] == "ip other chain fw handle 7"


def test_drop_outside_what_polc_allows_is_not_a_conflict():
    f = _audit([chain(), rule(m(pl("tcp", "dport"), 22), DROP), rule(m(pl("ip", "saddr"),
                {"prefix": {"addr": "192.168.0.0", "len": 16}}), DROP, handle=11)])
    assert set(f) == {"N304"}


def test_overlap_probe_finds_a_single_address_inside_a_prefix():
    # 10.1.0.77 is not a boundary of anything in the policy; only the overlap probe hits it
    f = _audit([chain(), rule(m(pl("ip", "saddr"), "10.1.0.77"), m(pl("th", "dport"), {"range": [50, 60]}), DROP)])
    assert f["W302"]["examples"][0]["flow"] == "udp 10.1.0.77 -> 10.2.0.10:53"


def test_policy_drop_chain_with_accepts_and_named_set_and_jump():
    objs = [chain(policy="drop"), chain(name="sub", hook=None),
            {"set": {"family": "ip", "table": "other", "name": "ok", "type": "ipv4_addr",
                     "elem": [{"prefix": {"addr": "10.1.0.0", "len": 25}}]}},
            rule(m({"ct": {"key": "state"}}, ["established", "related"], "in"), ACCEPT, handle=1),
            rule(m(pl("ip", "saddr"), "@ok"), {"jump": {"target": "sub"}}, handle=2),
            rule(m(pl("tcp", "dport"), {"set": [443, 8080]}), ACCEPT, chain="sub", handle=3),
            rule({"return": None}, chain="sub", handle=4)]
    f = _audit(objs)
    # .0-.127 reach sub: tcp accepted, udp/icmp return and fall to policy drop; .128-.255 policy drop
    assert f["W302"]["count"] > 0
    flows = {e["flow"] for e in f["W302"]["examples"]}
    rs = Ruleset(objs)
    c = rs.base_chains("forward")[0]
    assert eval_base_chain(rs, c, Packet("10.1.0.5", "10.2.0.10", 443, "tcp")).kind == "accept"
    assert eval_base_chain(rs, c, Packet("10.1.0.200", "10.2.0.10", 443, "tcp")).kind == "drop"
    assert eval_base_chain(rs, c, Packet("10.1.0.5", "10.2.0.10", 53, "udp")).where.endswith("policy drop")
    assert flows


def test_unknown_match_is_reported_not_guessed():
    f = _audit([chain(), rule(m({"meta": {"key": "iifname"}}, "eth0"), m(pl("tcp", "dport"), 443), DROP, handle=9)])
    assert set(f) == {"W303"}
    assert "handle 9: meta iifname" in f["W303"]["message"]


def test_known_mismatch_beats_unknown_match():
    # same unknown iifname, but on a port polc never allows: decided "no match" without guessing
    assert set(_audit([chain(), rule(m({"meta": {"key": "iifname"}}, "eth0"), m(pl("tcp", "dport"), 22), DROP)])) == {"N304"}


def test_ip6_chain_does_not_see_ipv4_and_ct_vmap_new_drop():
    objs = [chain(family="ip6"), rule(DROP, family="ip6")]
    assert set(_audit(objs)) == {"N304"}
    objs = [chain(family="inet"), rule({"vmap": {"key": {"ct": {"key": "state"}},
                                                 "data": {"set": [["new", DROP]]}}}, family="inet")]
    assert _audit(objs)["W302"]["count"] > 0


def test_own_table_is_skipped():
    objs = [chain(family="inet", table="polc_p", policy="drop")]
    assert _audit(objs) == {}


def _netns_ok():
    return shutil.which("nft") and shutil.which("unshare") and \
        subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0


@pytest.mark.kernel
@pytest.mark.skipif(not _netns_ok(), reason="UNVERIFIED: needs unshare -n and nft")
def test_audit_cli_in_netns_reads_the_kernel(tmp_path):
    out = tmp_path / "zones.nft"
    assert subprocess.run([PY, "-m", "polc", "compile", str(ZONES), "-o", str(out)], cwd=ROOT,
                          capture_output=True).returncode == 0
    js = tmp_path / "a.json"
    script = f"nft -f {out} && nft -f {OTHER} && {PY} -m polc audit {ZONES} --json {js}"
    r = subprocess.run(["unshare", "-n", "sh", "-c", script], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 3, r.stdout + r.stderr
    found = {f["code"]: f for f in json.loads(js.read_text())}
    assert found["W302"]["examples"][0]["dropped_by"] == "ip other chain sub handle 14"


@pytest.mark.kernel
@pytest.mark.skipif(not _netns_ok(), reason="UNVERIFIED: needs unshare -n and nft")
def test_audit_predictions_match_real_forward_hook_traffic(tmp_path):
    """refenv_forward routes real connections through polc's table plus the foreign table; the
    combined prediction (polc evaluator + audit) must equal what the kernel does on every probe."""
    js = tmp_path / "fw.json"
    r = subprocess.run([PY, str(ROOT / "tools" / "refenv_forward.py"), str(ZONES), "--extra-nft", str(OTHER),
                        "--json", str(js)], capture_output=True, text=True, timeout=600, cwd=ROOT)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr
    rows = json.loads(js.read_text())["probes"]
    # at least one flow polc allows is dropped by the other table, and the kernel agrees
    flipped = [x for x in rows if x["polc"][0] == "allow" and x["observed"][0] == "deny"]
    assert flipped and all(x["agree"] for x in rows)


@pytest.mark.skipif(not _netns_ok(), reason="UNVERIFIED: needs unshare -n and nft")
def test_audit_sees_other_protocols_and_timed_rules():
    """A drop of ESP and of a port that is only open at night, in somebody else's table."""
    script = ("nft 'table ip other { chain f { type filter hook forward priority 10; ip protocol esp drop; tcp dport 873 drop; }; }'; "
              "python3 -m polc audit examples/store_hours.pol 2>/dev/null")
    out = subprocess.run(["unshare", "-n", "sh", "-c", script], capture_output=True, text=True, cwd=ROOT).stdout
    assert "esp 203.0.113.9 -> 10.50.1.10" in out and "polc BACKUP allows" in out
