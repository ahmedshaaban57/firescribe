"""Named sets for large address lists, and scale (1000 rules, 1000-prefix lists)."""
import datetime
import ipaddress
import random
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from polc import nftgen
from polc.compiler import compile_file, compile_text
from polc.evaluator import Packet, evaluate
from polc.ir import AddrMatch
from polc.selfcheck import boundary_probes, read_rules, run_text

ROOT = Path(__file__).resolve().parent.parent
PARTNERS = ROOT / "examples" / "partner_sets.pol"
TODAY = datetime.date(2026, 12, 12)
H = "policy t\ndirection forward\ndefault deny\nstateful yes\n"


def nets(n, fmt="100.{a}.{b}.0/24"):
    return ", ".join(fmt.format(a=64 + i // 125, b=(i % 125) * 2) for i in range(n))


def big_policy(n_rules, n_partners=1000):
    L = [H, f"net partners = {nets(n_partners)}",
         "net stores = " + ", ".join(f"10.{i}.0.0/24" for i in range(1, 81, 2)), "net pos = 10.200.0.0/24"]
    L += [f"net h{i} = 172.16.{i // 250}.{i % 250 + 1}" for i in range(n_rules - 3)]
    L += ["rule P1 allow tcp from stores to partners port 443",
          "rule P2 allow udp from stores to partners port 53",
          "rule P3 deny  tcp from partners to stores port any"]
    L += [f"rule H{i} allow tcp from pos to h{i} port {1000 + i}" for i in range(n_rules - 3)]
    return "\n".join(L) + "\n"


def test_large_list_becomes_one_shared_set():
    r = compile_file(str(PARTNERS), today=TODAY)
    assert r.ok, r.sink.render()
    assert r.nft.count("set partners_v4 {") == 1 and r.nft.count("@partners_v4") == 4
    assert "set stores_v4 {" in r.nft and "set blocked_partners_v4 {" in r.nft
    assert "flags interval;" in r.nft
    assert "10.1.0.0/16" in r.nft and "@hq" not in r.nft  # 1 prefix: stays inline


def test_threshold_zero_restores_inline_form():
    r = compile_file(str(PARTNERS), today=TODAY, set_threshold=0)
    assert r.ok and "@" not in r.nft and " set " not in r.nft
    assert "{ 198.18.0.0/24, 198.18.2.0/24," in r.nft


def test_below_threshold_output_unchanged():
    # every shipped example except partner_sets has <= 2 prefixes per list: byte-identical either way
    for p in ("pos_payments", "pos_payments_v2", "store_gateway", "store_dualstack"):
        f = str(ROOT / "examples" / f"{p}.pol")
        assert compile_file(f, today=TODAY).nft == compile_file(f, today=TODAY, set_threshold=0).nft


def test_dual_stack_lists_get_one_set_per_family():
    v4 = ", ".join(f"10.{i}.0.0/24" for i in range(0, 8, 2))
    v6 = ", ".join(f"2001:db8:{i}::/48" for i in range(0, 8, 2))
    r = compile_text(H + f"family dual\nnet big = {v4}, {v6}\nrule A allow tcp from big to any port 443\n", "t.pol")
    assert r.ok, r.sink.render()
    assert "type ipv4_addr;" in r.nft and "type ipv6_addr;" in r.nft
    assert "ip saddr @big_v4" in r.nft and "ip6 saddr @big_v6" in r.nft


def test_set_names_are_valid_and_unique():
    four = ", ".join(f"10.{i}.0.0/24" for i in range(0, 8, 2))
    other = ", ".join(f"10.{i}.0.0/24" for i in range(1, 9, 2))
    r = compile_text(H + f"net a = {four}\nnet b = {other}\n"
                     "rule X allow tcp from a, b to any port 1\n"
                     "rule Y allow tcp from b to a port 2\n"
                     "rule Z allow tcp from a to b port 3\n", "t.pol")
    assert r.ok, r.sink.render()
    names = [ln.split()[1] for ln in r.nft.splitlines() if ln.startswith("\tset ")]
    assert names == ["a_b_v4", "b_v4", "a_v4"] and len(set(names)) == len(names)


def test_selfcheck_resolves_sets_and_catches_a_wrong_set(monkeypatch):
    real = nftgen._elems
    r = compile_file(str(PARTNERS), today=TODAY)
    default, rules = read_rules(r.nft)
    assert len(rules[1]["dst"]) == 8  # P200's @partners_v4 resolved to its 8 prefixes
    # drop the last element from every emitted set: the self-check must refuse the output
    monkeypatch.setattr(nftgen, "_elems", lambda ns: real(ns)[:-1] if len(ns) >= 4 else real(ns))
    bad = compile_file(str(PARTNERS), today=TODAY)
    assert bad.nft is None and any(d.code == "E900" for d in bad.sink.errors)


def test_selfcheck_rejects_undeclared_set():
    r = compile_file(str(PARTNERS), today=TODAY)
    broken = r.nft.replace("set partners_v4 {", "set renamed_v4 {")
    from polc.selfcheck import selfcheck
    assert selfcheck(r.policy, broken)[0][1] == "unreadable"


def test_bisect_contains_matches_linear_scan():
    rnd = random.Random(1)
    ns = tuple(ipaddress.collapse_addresses(
        ipaddress.ip_network(f"10.{rnd.randint(0, 3)}.{rnd.randint(0, 255)}.0/{rnd.choice([22, 24, 26, 28])}",
                             strict=False) for _ in range(300)))
    m = AddrMatch(ns, "x")
    for _ in range(3000):
        ip = ipaddress.ip_address(f"10.{rnd.randint(0, 4)}.{rnd.randint(0, 255)}.{rnd.randint(0, 255)}")
        assert m.contains(ip) == any(ip in n for n in ns)
    assert not m.contains(ipaddress.ip_address("2001:db8::1"))


def test_probe_set_is_bounded_and_covers_every_rule():
    r = compile_text(big_policy(300), "big.pol")
    assert r.ok, r.sink.render()
    probes = boundary_probes(r.policy)
    assert len(probes) <= 30000
    deciders = {evaluate(r.policy, p).rule_id for p in probes}
    assert {x.rule_id for x in r.policy.rules} <= deciders


def test_1000_rules_with_1000_prefix_list_compiles():
    # Before 2026-12-12 this ran out of memory (full probe cross product) and took O(n^2 boxes).
    t = time.time()
    r = compile_text(big_policy(1000), "big.pol")
    assert r.ok, r.sink.render()
    assert time.time() - t < 120
    assert r.nft.count("set partners_v4 {") == 1 and r.nft.count("@partners_v4") == 3
    default, rules = read_rules(r.nft)
    p = Packet("10.39.0.5", "100.71.248.9", 443, "tcp")  # last partner prefix
    assert run_text(default, rules, p) == (evaluate(r.policy, p).action, evaluate(r.policy, p).rule_id) \
        == ("allow", "P1")


def _unshare_ok():
    return shutil.which("nft") and shutil.which("unshare") and \
        subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _unshare_ok(), reason="UNVERIFIED: needs nft and unshare -n")
def test_nft_accepts_named_sets_in_private_netns(tmp_path):
    for name, text in (("partners", compile_file(str(PARTNERS), today=TODAY).nft),
                       ("big", compile_text(big_policy(1000), "big.pol").nft)):
        f = tmp_path / f"{name}.nft"
        f.write_text(text)
        # -c: check only; and inside a private, throwaway netns anyway
        p = subprocess.run(["unshare", "-n", "nft", "-c", "-f", str(f)], capture_output=True, text=True)
        assert p.returncode == 0, p.stderr
