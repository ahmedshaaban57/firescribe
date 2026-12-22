"""ICMP rules (round 3): `rule <ID> allow|deny icmp from <src> to <dst> type <types>`.

Aerleon, Capirca, OpenWrt firewall4 and Foomuuri all filter ICMP; polc rejected it until now.
One policy keyword covers ICMP (IPv4) and ICMPv6 (IPv6), with one nft rule per family.
"""
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from polc.compiler import compile_file, compile_text
from polc.diff import diff
from polc.evaluator import Packet, evaluate
from polc.selfcheck import selfcheck

ROOT = Path(__file__).resolve().parent.parent
ICMP = ROOT / "examples" / "store_icmp.pol"
PY = ROOT / ".venv" / "bin" / "python"

H = textwrap.dedent("""\
    policy t
    direction forward
    default deny
    stateful yes
    family dual
    net mon = 10.40.0.5, fd00:40::5
    net pos = 10.20.0.0/24, fd00:20::/64
    """)


def test_icmp_rule_emits_icmp_and_icmpv6_lines():
    r = compile_text(H + "rule P1 allow icmp from mon to pos type echo-request\n", "t.pol")
    assert r.ok, r.sink.render()
    lines = [l.strip() for l in r.nft.splitlines() if 'polc:P1 ' in l and not l.strip().startswith("#")]
    assert lines == [
        'meta nfproto ipv4 ip saddr 10.40.0.5 ip daddr 10.20.0.0/24 meta l4proto icmp icmp type echo-request '
        'counter accept comment "polc:P1 t.pol:8"',
        'meta nfproto ipv6 ip6 saddr fd00:40::5 ip6 daddr fd00:20::/64 meta l4proto ipv6-icmp icmpv6 type '
        'echo-request counter accept comment "polc:P1 t.pol:8"',
    ]


def test_icmp_any_any_still_splits_per_family():
    r = compile_text(H + "rule P1 allow icmp from any to any type any\n", "t.pol")
    lines = [l for l in r.nft.splitlines() if 'polc:P1 ' in l and not l.strip().startswith("#")]
    assert len(lines) == 2 and "meta l4proto icmp " in lines[0] and "meta l4proto ipv6-icmp " in lines[1]


def test_evaluator_icmp_semantics():
    r = compile_file(str(ICMP))
    assert evaluate(r.policy, Packet("10.40.0.5", "10.20.0.7", 8, "icmp")).rule_id == "R300"
    assert evaluate(r.policy, Packet("fd00:40::5", "fd00:20::7", 8, "icmp")).rule_id == "R300"
    assert evaluate(r.policy, Packet("10.40.0.5", "10.20.0.7", 0, "icmp")).rule_id == "default"  # echo-reply
    assert evaluate(r.policy, Packet("10.20.0.200", "10.30.0.53", 8, "icmp")).rule_id == "R100"
    # ICMP rules never match TCP and vice versa
    assert evaluate(r.policy, Packet("10.40.0.5", "10.20.0.7", 8, "tcp")).rule_id == "default"


@pytest.mark.parametrize("rule,code", [
    ("rule P1 allow icmp from mon to pos port any\n", "E014"),
    ("rule P1 allow tcp from mon to pos type echo-request\n", "E014"),
    ("rule P1 allow icmp from mon to pos type echo\n", "E015"),
    ("rule P1 allow icmp from mon to pos type any, echo-request\n", "E001"),
])
def test_icmp_mistakes_are_errors(rule, code):
    r = compile_text(H + rule, "t.pol")
    assert not r.ok and any(d.code == code for d in r.sink.errors), r.sink.render()


def test_selfcheck_catches_a_dropped_icmp_type_match():
    """The Capirca-2.0.9 bug class for ICMP: a rendering that loses `icmp type` allows every ICMP type."""
    r = compile_file(str(ICMP))
    widened = r.nft.replace(" icmp type echo-request", "", 1)
    assert widened != r.nft
    assert selfcheck(r.policy, r.nft) == []
    bad = selfcheck(r.policy, widened)
    assert bad and any(p is not None and p.proto == "icmp" for p, _, _ in bad)


def test_shadowed_icmp_rule_reported():
    r = compile_file(str(ICMP))
    assert r.facts["R320"]["status"] == "shadowed-conflict"
    assert r.facts["R320"]["overlaps"] == ["R100", "R310"]


def test_diff_reports_icmp_change():
    old = compile_text(H + "rule P1 allow icmp from mon to pos type echo-request\n", "a.pol").policy
    new = compile_text(H + "rule P1 allow icmp from mon to pos type echo-request, time-exceeded\n", "b.pol").policy
    ch = [c for c in diff(old, new) if c.reachability_changed]
    assert ch and all(c.example.proto == "icmp" and c.example.dport == 11 for c in ch)


def test_tcp_only_examples_unchanged_by_icmp_support():
    """Existing outputs stay byte-identical (ICMP adds nothing to policies that do not use it)."""
    for name in ("pos_payments", "store_dualstack"):
        r = compile_file(str(ROOT / "examples" / f"{name}.pol"), today=None)
        assert r.nft == (ROOT / "examples" / f"{name}.nft").read_text(), name


def _fwd_ok():
    return all(shutil.which(x) for x in ("unshare", "nsenter", "nft")) and PY.exists() and \
        subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0


@pytest.mark.kernel
@pytest.mark.skipif(not _fwd_ok(), reason="UNVERIFIED: routed netns harness unavailable")
def test_acceptance_icmp_on_the_real_forward_hook():
    probes = ["10.40.0.5,10.50.1.10,8,icmp", "10.40.0.5,10.30.0.53,8,icmp", "10.20.0.15,10.30.0.53,8,icmp",
              "10.20.0.200,10.30.0.53,8,icmp", "10.20.0.15,10.50.1.10,8,icmp", "10.20.0.15,10.50.1.10,443"]
    args = [str(PY), str(ROOT / "tools" / "refenv_forward.py"), str(ICMP)] + \
        [x for p in probes for x in ("--probe", p)]
    r = subprocess.run(args, capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "6 probes routed through the gateway, 0 mismatches" in r.stdout
    assert "observed allow by R300" in r.stdout and "observed deny  by R100" in r.stdout


@pytest.mark.kernel
@pytest.mark.skipif(not _fwd_ok(), reason="UNVERIFIED: needs unshare -n and nft")
def test_live_reader_understands_icmp_rules():
    script = (f"export POLC_STATE_DIR=$(mktemp -d); {sys.executable} -m polc apply {ICMP} --check-cmd true "
              f">/dev/null 2>&1 && {sys.executable} -m polc verify-live {ICMP} 2>/dev/null")
    r = subprocess.run(["unshare", "-n", "bash", "-c", script], capture_output=True, text=True, timeout=120, cwd=ROOT)
    assert r.returncode == 0 and "live table matches the policy" in r.stdout, r.stdout + r.stderr
