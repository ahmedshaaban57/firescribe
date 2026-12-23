"""Dual-stack (`family dual`): parsing, validation, evaluation, analysis, generation, self-check."""
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from polc import nftgen
from polc.compiler import compile_file, compile_text
from polc.diff import diff
from polc.evaluator import Packet, evaluate, explain
from polc.query import search
from polc.selfcheck import boundary_probes, read_rules, run_text

ROOT = Path(__file__).resolve().parent.parent
DUAL = ROOT / "examples" / "store_dualstack.pol"
SAMPLE = ROOT / "examples" / "pos_payments.pol"
H4 = "policy t\ndirection forward\ndefault deny\nstateful yes\n"
H6 = H4 + "family dual\n"


@pytest.fixture(scope="module")
def dual():
    r = compile_file(str(DUAL))
    assert r.ok, r.sink.render()
    return r


def codes(r):
    return [d.code for d in r.sink.items]


# ---------------------------------------------------------------- validation

def test_ipv6_needs_family_dual():
    r = compile_text(H4 + "net v6 = 2001:db8::/32\nrule A allow tcp from v6 to any port 1\n")
    assert not r.ok and "E008" in codes(r) and r.nft is None
    assert "family dual" in r.sink.render()


def test_invalid_family_value():
    r = compile_text(H4 + "family ipv6\nrule A allow tcp from any to any port 1\n")
    assert not r.ok and "E001" in codes(r)


@pytest.mark.parametrize("bad, code", [
    ("2001:db8::/129", "E005"), ("2001:db8::g", "E005"), ("2001:db8::1/32", "E006"),
])
def test_bad_ipv6_literals(bad, code):
    r = compile_text(H6 + f"net n = {bad}\nrule A allow tcp from n to any port 1\n")
    assert not r.ok and code in codes(r)


def test_host_bits_help_uses_128():
    r = compile_text(H6 + "net n = 2001:db8::1/32\nrule A allow tcp from n to any port 1\n")
    assert "2001:db8::1/128" in r.sink.render() and "2001:db8::/32" in r.sink.render()


def test_mixed_family_rule_is_rejected():
    r = compile_text(H6 + "net a = 10.0.0.0/8\nnet b = 2001:db8::/32\nrule X allow tcp from a to b port 443\n")
    assert not r.ok and "E013" in codes(r) and r.nft is None


def test_mixed_net_restricts_rule_to_common_family():
    r = compile_text(H6 + "net a = 10.0.0.0/8, 2001:db8::/32\nnet b = 192.0.2.1\nrule X allow tcp from a to b port 443\n")
    assert r.ok
    assert r.policy.rules[0].families == (4,)
    assert "ip6" not in r.nft.split("table inet")[-1]


# ---------------------------------------------------------------- evaluation

def test_ipv6_evaluation(dual):
    p = dual.policy
    assert evaluate(p, Packet("fd00:20::15", "fd00:50:1::10", 443)).rule_id == "R200"
    assert evaluate(p, Packet("fd00:20::15", "fd00:50:1::11", 443)).rule_id == "default"
    assert evaluate(p, Packet("fd00:20::15", "fd00:50:1::10", 80)).rule_id == "default"
    assert evaluate(p, Packet("fd00:20::8000:0:0:1", "fd00:50:1::10", 443)).rule_id == "R100"  # quarantine half
    assert evaluate(p, Packet("fd00:20::15", "fd00:30::53", 53, "udp")).rule_id == "R300"
    assert evaluate(p, Packet("10.20.0.15", "10.50.1.10", 443)).rule_id == "R200"


@pytest.mark.parametrize("src, expected", [
    ("fd00:20::", "R200"),                                   # first address of the /64
    ("fd00:20::7fff:ffff:ffff:ffff", "R200"),                # last address before quarantine /65
    ("fd00:20::8000:0:0:0", "R100"),                         # first address of quarantine /65
    ("fd00:20::ffff:ffff:ffff:ffff", "R100"),                # last address of the /64
    ("fd00:1f:ffff:ffff:ffff:ffff:ffff:ffff", "default"),    # one below the /64
    ("fd00:20:0:1::", "default"),                            # one above the /64
])
def test_ipv6_prefix_boundaries(dual, src, expected):
    assert evaluate(dual.policy, Packet(src, "fd00:50:1::10", 443)).rule_id == expected


def test_ipv4_only_rule_ignores_ipv6(dual):
    # R400 targets an IPv4-only printer; an IPv6 POS device has no rule for it
    assert evaluate(dual.policy, Packet("10.20.0.15", "10.20.0.40", 631)).rule_id == "R400"
    lines = explain(dual.policy, Packet("fd00:20::15", "fd00:20::40", 631))
    assert any("R400" in l and "IPv6 is not compiled for this rule" in l for l in lines)


def test_any_any_rule_covers_both_families(dual):
    assert evaluate(dual.policy, Packet("2001:db8::1", "2001:db8:1::1", 23)).rule_id == "R500"
    assert evaluate(dual.policy, Packet("192.0.2.1", "198.51.100.1", 23)).rule_id == "R500"


def test_ipv4_policy_gives_ipv6_the_default():
    r = compile_file(str(SAMPLE))
    assert evaluate(r.policy, Packet("::1", "::2", 443)).rule_id == "default"
    any_rule = compile_text(H4 + "rule A allow tcp from any to any port 443\n")
    assert evaluate(any_rule.policy, Packet("2001:db8::1", "2001:db8::2", 443)).rule_id == "default"
    assert "meta nfproto ipv4 meta l4proto tcp tcp dport 443" in any_rule.nft


def test_mixed_version_packet_is_refused(dual):
    with pytest.raises(ValueError):
        evaluate(dual.policy, Packet("10.20.0.15", "fd00:50:1::10", 443))


# ---------------------------------------------------------------- analysis

def test_shadowing_is_per_family():
    # R2's IPv6 half is covered by R1, its IPv4 half is not: partial overlap, not shadowed
    r = compile_text(H6 + "net a = 10.0.0.0/8, 2001:db8::/32\nnet b = 2001:db8::/32\n"
                          "rule R1 deny tcp from b to any port any\nrule R2 allow tcp from a to any port 443\n")
    assert r.ok and "N201" in codes(r) and "W101" not in codes(r) and "W102" not in codes(r)
    assert "src 10.0.0.0/8" in r.sink.render()


def test_fully_shadowed_across_both_families():
    r = compile_text(H6 + "rule R1 deny tcp from any to any port any\nrule R2 allow tcp from any to any port 443\n")
    assert "W102" in codes(r)


def test_ipv4_rule_does_not_shadow_ipv6_rule():
    r = compile_text(H6 + "net v6 = 2001:db8::/32\n"
                          "rule R1 deny tcp from 0.0.0.0/0 to any port any\nrule R2 allow tcp from v6 to any port 443\n")
    assert r.ok and not {"W101", "W102", "N201"} & set(codes(r))


# ---------------------------------------------------------------- generation

def test_one_line_per_family_same_comment(dual):
    lines = [l.strip() for l in dual.nft.splitlines() if 'comment "polc:R200 ' in l]
    assert len(lines) == 2
    assert lines[0].startswith("meta nfproto ipv4 ip saddr 10.20.0.0/24 ip daddr 10.50.1.10 ")
    assert lines[1].startswith("meta nfproto ipv6 ip6 saddr fd00:20::/64 ip6 daddr fd00:50:1::10 ")
    r500 = [l.strip() for l in dual.nft.splitlines() if 'comment "polc:R500 ' in l]
    assert r500 == ['meta l4proto tcp tcp dport 23 counter drop comment "polc:R500 store_dualstack.pol:29"']
    r400 = [l for l in dual.nft.splitlines() if 'comment "polc:R400 ' in l]
    assert len(r400) == 1 and "ip6" not in r400[0]


def test_ipv4_golden_unchanged():
    r = compile_file(str(SAMPLE))
    assert r.nft == (ROOT / "examples" / "pos_payments.nft").read_text()


def test_dual_golden(dual):
    assert dual.nft == (ROOT / "examples" / "store_dualstack.nft").read_text()


# ---------------------------------------------------------------- self-check

def test_selfcheck_probes_ipv6_even_for_ipv4_policies():
    r = compile_file(str(SAMPLE))
    probes = boundary_probes(r.policy)
    assert any(":" in p.src for p in probes) and any(":" not in p.src for p in probes)


def test_selfcheck_catches_missing_ipv6_rule(monkeypatch):
    real = nftgen._line
    monkeypatch.setattr(nftgen, "_line", lambda r, n, f, **k: real(r, n, 4 if f == 6 else f, **k))  # v6 half rendered as v4
    r = compile_file(str(DUAL))
    assert not r.ok and "E900" in codes(r) and r.nft is None


def test_selfcheck_catches_family_widening(monkeypatch):
    # dropping `meta nfproto ipv4` from an any/any rule in an IPv4 policy would let IPv6 through
    real = nftgen._line
    monkeypatch.setattr(nftgen, "_line", lambda r, n, f, **k: real(r, n, f, **k).replace("meta nfproto ipv4 ", ""))
    r = compile_text(H4 + "rule A allow tcp from any to any port 443\n")
    assert not r.ok and "E900" in codes(r)


def test_reader_infers_family(dual):
    default, rules = read_rules(dual.nft)
    fams = {(x["id"], tuple(sorted(x["fams"]))) for x in rules}
    assert ("R500", (4, 6)) in fams and ("R400", (4,)) in fams and ("R200", (6,)) in fams
    assert run_text(default, rules, Packet("fd00:20::15", "fd00:50:1::10", 443)) == ("allow", "R200")


# ---------------------------------------------------------------- diff / query

def test_diff_adding_family_dual_shows_new_ipv6_reachability():
    v4 = compile_text(H4 + "net pos = 10.20.0.0/24\nrule R200 allow tcp from pos to any port 443\n").policy
    v6 = compile_text(H6 + "net pos = 10.20.0.0/24, fd00:20::/64\nrule R200 allow tcp from pos to any port 443\n").policy
    ch = diff(v4, v6)
    assert len(ch) == 1 and ch[0].old == ("deny", "default") and ch[0].new == ("allow", "R200")
    assert ":" in ch[0].example.src and "ipv6 tcp src fd00:20::/64" in ch[0].to_dict()["traffic"]


def test_query_ipv6(dual):
    res = search(dual.policy, "allow", src="fd00:20::15/128")
    rules = [rid for _, rid, _, _ in res]
    assert rules == ["R200", "R300", "R310"] and all(":" in ex.src for *_, ex in res)
    res4 = search(dual.policy, "allow", src="10.20.0.15/32")
    assert [rid for _, rid, _, _ in res4] == ["R200", "R300", "R310", "R400"]


def test_query_unrestricted_covers_both_families(dual):
    res = search(dual.policy, "allow", dst="fd00:50:1::10/128")
    assert [rid for _, rid, _, _ in res] == ["R200"]


def test_cli_eval_ipv6():
    r = subprocess.run([sys.executable, "-m", "polc", "eval", str(DUAL), "--src", "fd00:20::15",
                        "--dst", "fd00:50:1::10", "--dport", "443"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0 and "allow (by R200)" in r.stdout, r.stdout + r.stderr


def test_regression_no_ip_protocol_on_ipv6_lines(dual):
    """Aerleon 1.18.0 and master 6035765 render a port-less dual-stack term as `ip6 saddr X ip protocol tcp`,
    which nft rejects ("conflicting protocols specified: ip6 vs. ip"), so the whole ruleset fails to load
    (docs/evidence/rea/FINDINGS.md F10). polc's port-less R100 must use meta l4proto on both families."""
    rules = [l for l in dual.nft.splitlines() if 'comment "polc:' in l]
    assert not any("ip protocol" in l for l in rules)
    r100 = [l for l in rules if "polc:R100 " in l]
    assert len(r100) == 2 and "ip6 saddr" in r100[1] and "meta l4proto tcp" in r100[1]


def test_nft_check_dual(tmp_path):
    if not shutil.which("nft") or subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode:
        pytest.skip("UNVERIFIED: nft or an isolated network namespace is not available")
    f = tmp_path / "d.nft"
    f.write_text(compile_file(str(DUAL)).nft)
    r = subprocess.run(["unshare", "-n", "nft", "-c", "-f", str(f)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def _fwd_ok():
    py = ROOT / ".venv" / "bin" / "python"
    return all(shutil.which(x) for x in ("unshare", "nsenter", "nft")) and py.exists() and \
        subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0 and \
        subprocess.run([str(py), "-c", "import pyroute2"], capture_output=True).returncode == 0


@pytest.mark.kernel
@pytest.mark.skipif(not _fwd_ok(), reason="UNVERIFIED: routed netns harness unavailable")
def test_kernel_dual_stack_ruleset_on_forward_hook():
    """The dual-stack ruleset loads unmodified on the forward hook and agrees with the evaluator.
    IPv6 probes run when the kernel has IPv6; otherwise they are reported as UNVERIFIED, never as passed."""
    import socket
    probes = ["10.20.0.15,10.50.1.10,443", "10.20.0.200,10.50.1.10,443", "10.20.0.15,10.20.0.40,631",
              "10.20.0.15,10.30.0.53,53,udp", "192.0.2.1,198.51.100.1,23",
              "fd00:20::15,fd00:50:1::10,443", "fd00:20::8000:0:0:1,fd00:50:1::10,443",
              "fd00:20::15,fd00:20::40,631", "fd00:20::15,fd00:30::53,53,udp"]
    args = [str(ROOT / ".venv" / "bin" / "python"), str(ROOT / "tools" / "refenv_forward.py"), str(DUAL)]
    for p in probes:
        args += ["--probe", p]
    r = subprocess.run(args, capture_output=True, text=True, timeout=180)
    assert r.returncode == 0 and "0 mismatches" in r.stdout, r.stdout + r.stderr
    try:
        socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).close(); has_v6 = True
    except OSError:
        has_v6 = False
    if has_v6:
        assert "9 probes routed" in r.stdout and "observed allow by R200" in r.stdout
    else:
        assert "5 probes routed" in r.stdout and "UNVERIFIED 4 IPv6 probe(s) skipped" in r.stdout


def test_cli_mixed_versions_is_a_clean_error():
    r = subprocess.run([sys.executable, "-m", "polc", "eval", str(DUAL), "--src", "10.20.0.15",
                        "--dst", "fd00:50:1::10", "--dport", "443"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 2 and "different IP versions" in r.stderr and "Traceback" not in r.stderr


def test_single_family_rule_in_dual_policy_gets_a_note(dual):
    """Aerleon 1.18.0 and Capirca master also emit only the IPv4 half of such a term, but say nothing
    (docs/evidence/rea/FINDINGS.md F10). polc says which side is single-stack."""
    n = [d for d in dual.sink.items if d.code == "N204"]
    assert [d.rule_id for d in n] == ["R400"]
    assert "legacy_printer has none" in n[0].message


def test_diff_example_avoids_ipv6_loopback_and_special_block():
    """Found on the first real IPv6 kernel run: the example for an IPv6 `any` region was ::1, which
    Linux refuses on any interface but lo, so the kernel harness crashed. Examples now avoid ::/8."""
    from polc.diff import example, partition
    from polc.compiler import compile_file
    pol = compile_file("examples/store_dualstack.pol").policy
    for b, _act, _rid in partition(pol):
        ex = example(b, pol.interfaces)
        for a in (ex.src, ex.dst):
            if ":" in a:
                import ipaddress
                assert int(ipaddress.ip_address(a)) >> 120 != 0, (a, b)
        if ":" in ex.src:
            assert ex.src != ex.dst
