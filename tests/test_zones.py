"""Zones: names for the interfaces of one part of the network, used as the source or destination of a rule.

A zone must narrow a rule in every place polc reads the policy (nft text, evaluator, shadowing analysis, query,
diff, self-check, verify-live, audit), so each of them is tested on its own here; z3 and real traffic follow.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from polc.compiler import compile_file, compile_text
from polc.diff import diff
from polc.evaluator import Packet, evaluate
from polc.query import search
from polc.selfcheck import selfcheck

ROOT = Path(__file__).resolve().parent.parent
ROUTER = ROOT / "examples" / "store_router.pol"
INPUT = ROOT / "tests/fixtures/zones_input.pol"
PY = sys.executable
HEAD = """policy z
direction forward
default deny
stateful no
zone lan = eth1, wlan0
zone wan = eth0
zone dmz = eth2
net pos = 10.20.0.0/24
net web = 10.30.0.80
"""


def _c(rules, head=HEAD):
    return compile_text(head + rules, "z.pol")


def codes(res):
    return [d.code for d in res.sink.items]


def decide(pol, iif, oif, src="10.20.0.5", dst="10.30.0.80", port=443):
    return evaluate(pol, Packet(src, dst, port, "tcp", iif, oif)).rule_id


def cli(*a):
    return subprocess.run([PY, "-m", "polc", *map(str, a)], capture_output=True, text=True, cwd=ROOT)


# ---- language and generated text ----------------------------------------------------------------------------
def test_zones_become_interface_matches():
    res = _c("rule R1 allow tcp from lan to wan port 443\nrule R2 allow tcp from pos in lan to web in dmz port 443\n")
    assert res.ok, res.sink.render()
    r1, r2 = (next(l for l in res.nft.splitlines() if f"polc:{r} " in l) for r in ("R1", "R2"))
    assert 'iifname { "eth1", "wlan0" }' in r1 and 'oifname "eth0"' in r1 and "saddr" not in r1
    assert 'iifname { "eth1", "wlan0" }' in r2 and 'oifname "eth2"' in r2
    assert "ip saddr 10.20.0.0/24" in r2 and "ip daddr 10.30.0.80" in r2


def test_a_policy_without_zones_has_no_interface_matches():
    res = compile_file(str(ROOT / "examples/store_gateway.pol"))
    assert "iifname" not in res.nft and "oifname" not in res.nft


@pytest.mark.parametrize("rules,code", [
    ("zone lan = eth9\n", "E003"),                                       # same name twice
    ("zone pos = eth9\n", "E003"),                                       # a net has this name
    ("zone other = eth9\n", "E011"),                                     # reserved
    ("zone x = eth0\n", "E019"),                                         # eth0 is in wan
    ("zone x = this-name-is-too-long\n", "E019"),
    ("rule R1 allow tcp from lan, pos to wan port 80\n", "E019"),        # a list cannot mix them
    ("rule R1 allow tcp from lan in wan to any port 80\n", "E019"),      # a zone inside a zone
    ("rule R1 allow tcp from pos in lna to wan port 80\n", "E004"),      # typo
    ("rule R1 allow tcp from lna to wan port 80\n", "E004"),
    ("rule R1 allow tcp from lan to wan port lan\n", "E004"),            # a zone is not a port
])
def test_errors(rules, code):
    res = _c(rules)
    assert not res.ok and code in codes(res), res.sink.render()


def test_a_zone_cannot_be_the_destination_of_an_input_policy():
    res = _c("rule R1 allow tcp from any to lan port 22\n", HEAD.replace("forward", "input"))
    assert "E018" in codes(res)


def test_an_unused_zone_is_reported_and_a_nat_use_counts():
    unused = lambda res: [d.message for d in res.sink.items if d.code == "W103" and "'wan'" in d.message]
    base = "rule R1 allow tcp from pos in lan to web in dmz port 443\n"
    assert len(unused(_c(base))) == 1
    assert not unused(_c(base + "masquerade M1 from lan out wan\n"))


# ---- meaning ------------------------------------------------------------------------------------------------
def test_evaluator_uses_the_interfaces():
    pol = _c("rule R1 allow tcp from pos in lan to web in dmz port 443\n").policy
    assert decide(pol, "eth1", "eth2") == decide(pol, "wlan0", "eth2") == "R1"
    assert decide(pol, "eth0", "eth2") == "default"      # the right address on the wrong card (spoofed)
    assert decide(pol, "eth1", "eth0") == "default"
    assert decide(pol, "eth1", "eth2", src="10.21.0.5") == "default"
    assert decide(pol, "tun0", "eth2") == "default"      # a card outside every zone


def test_same_zone_traffic_needs_a_rule():
    pol = _c("rule R1 allow tcp from lan to wan port 443\n").policy
    assert decide(pol, "eth1", "wlan0") == "default"
    assert decide(_c("rule R1 allow tcp from lan to lan port 443\n").policy, "eth1", "wlan0") == "R1"


def test_shadowing_knows_zones():
    other = _c("rule R1 deny tcp from lan to any port 443\nrule R2 allow tcp from wan to any port 443\n")
    assert not {"W101", "W102"} & set(codes(other))
    dead = _c("rule R1 deny tcp from lan to any port 443\nrule R2 allow tcp from pos in lan to web in dmz port 443\n")
    assert "W102" in codes(dead)
    every = "".join(f"rule R{i} deny tcp from {z} to any port 443\n" for i, z in enumerate(("lan", "wan", "dmz")))
    last = "rule R9 allow tcp from any to any port 443\n"
    assert "W102" not in codes(_c(every + last))         # cards outside every zone still reach R9


def test_query_and_diff_see_zones():
    old = _c("rule R1 allow tcp from lan to web in dmz port 443\n").policy
    new = _c("rule R1 allow tcp from lan, wan to web in dmz port 443\n").policy
    assert search(old, "allow", iif="lan", oif="dmz") and not search(old, "allow", iif="wan")
    ch = [c for c in diff(old, new) if c.reachability_changed]
    assert ch and all(c.example.iif == "eth0" and c.example.oif == "eth2" for c in ch)
    for c in ch:
        assert evaluate(old, c.example).action == "deny" and evaluate(new, c.example).action == "allow"


def test_diff_sees_an_interface_moving_to_another_zone():
    rule = "rule R1 allow tcp from lan to wan port 443\n"
    old, new = _c(rule).policy, _c(rule, HEAD.replace("eth1, wlan0", "eth1")).policy
    ch = [c for c in diff(old, new) if c.reachability_changed]
    assert ch and {c.example.iif for c in ch} == {"wlan0"}


@pytest.mark.parametrize("a,b", [('iifname { "eth1", "wlan0" } ', ""), ('oifname "eth2" ', ""),
                                 ('oifname "eth2"', 'oifname "eth0"'), ('{ "eth1", "wlan0" }', '"eth1"')])
def test_selfcheck_catches_a_wrong_interface(a, b):
    res = _c("rule R1 allow tcp from lan to web in dmz port 443\n")
    assert a in res.nft and selfcheck(res.policy, res.nft) == []
    assert selfcheck(res.policy, res.nft.replace(a, b))


def test_command_line_asks_for_the_interfaces():
    web = ("--src", "10.20.0.5", "--dst", "10.30.0.80", "--dport", "443")
    r = cli("eval", ROUTER, *web)
    assert r.returncode == 2 and "--in" in r.stderr + r.stdout
    assert "allow (by R300)" in cli("eval", ROUTER, *web, "--in", "lan", "--out", "dmz").stdout
    assert "R300" not in cli("eval", ROUTER, *web, "--in", "guest", "--out", "dmz").stdout
    assert cli("eval", ROUTER, *web, "--in", "lna", "--out", "dmz").returncode == 2


# ---- z3 and the kernel --------------------------------------------------------------------------------------
@pytest.mark.parametrize("path", [INPUT, ROOT / "tests/fixtures/zones_nat.pol"], ids=lambda p: p.name)
def test_z3_agrees(path):
    pytest.importorskip("z3")
    sys.path.insert(0, str(ROOT / "tools"))
    import z3_crosscheck as zc
    text = path.read_text()
    good = compile_text(text, path.name).nft
    rep = zc.crosscheck_text(text, path.name, samples=80)
    assert rep.disagreements == [] and rep.equivalent is True
    line = next(l for l in good.splitlines() if "polc:R1 " in l)
    start = line.index("iifname")
    end = line.index("} ", start) + 2 if line[start + 8] == "{" else line.index('" ', start) + 2
    broken = good.replace(line, line[:start] + line[end:])
    assert zc.crosscheck_text(text, path.name, samples=80, nft_text=broken).disagreements


def _netns_ok():
    return shutil.which("nft") and shutil.which("unshare") and \
        subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0


kernel = [pytest.mark.kernel, pytest.mark.skipif(not _netns_ok(), reason="UNVERIFIED: needs unshare -n and nft")]


@pytest.mark.parametrize("path", [
    pytest.param(p, marks=kernel, id=p.stem) for p in
    (ROUTER, INPUT, ROOT / "tests/fixtures/zones_nat.pol", ROOT / "examples/office_nat.pol", ROOT / "examples/server_redirect.pol")])
def test_zones_on_real_traffic(path, tmp_path):
    """One network namespace per interface; decision, rule counter, NAT counter and sender address of each probe."""
    js = tmp_path / "z.json"
    r = subprocess.run([PY, str(ROOT / "tools/refenv_zones.py"), str(path), "--cap", "50", "--json", str(js)],
                       capture_output=True, text=True, timeout=600, cwd=ROOT)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
    assert json.loads(js.read_text())


@pytest.mark.parametrize("path", [pytest.param(p, marks=kernel, id=p.stem) for p in (ROUTER, INPUT)])
def test_verify_live_reads_zones_and_sees_a_dropped_interface(path, tmp_path):
    out, bad = tmp_path / "z.nft", tmp_path / "bad.nft"
    text = compile_file(str(path)).nft
    out.write_text(text)
    line = next(l for l in text.splitlines() if "iifname" in l and "polc:R" in l and "masquerade" not in l)
    start = line.index("iifname")
    end = line.index("} ", start) + 2 if line[start + 8] == "{" else line.index('" ', start) + 2
    bad.write_text(text.replace(line, line[:start] + line[end:]))
    script = "; ".join(f"nft flush ruleset; nft -f {f} && {PY} -m polc verify-live {path} >/dev/null 2>&1; echo $?"
                       for f in (out, bad))
    r = subprocess.run(["unshare", "-n", "sh", "-c", script], capture_output=True, text=True, cwd=ROOT)
    assert r.stdout.split() == ["0", "1"], r.stdout + r.stderr
