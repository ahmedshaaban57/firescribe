"""Tests for capabilities added after milestone 1: self-check, diff, explain,
and the acceptance tests derived from the upstream findings (docs/evidence/rea/FINDINGS.md)."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import polc.nftgen as nftgen
from polc.compiler import compile_file, compile_text
from polc.diff import diff
from polc.evaluator import Packet, evaluate, explain

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "examples" / "pos_payments.pol"
SAMPLE_V2 = ROOT / "examples" / "pos_payments_v2.pol"
SHADOWED = ROOT / "tests" / "fixtures" / "shadowed.pol"
VENV_PY = ROOT / ".venv" / "bin" / "python"
H = "policy t\ndirection forward\ndefault deny\nstateful yes\n"


def _cli(*args):
    return subprocess.run([sys.executable, "-m", "polc", *args], cwd=ROOT, capture_output=True, text=True)


# ---------------------------------------------------------------- self-check (F4)

def test_selfcheck_catches_dropped_port(monkeypatch):
    """Reproduce the Capirca 2.0.9 bug class inside polc's generator: the port match is lost.
    nft -c would accept the result; the self-check must refuse it."""
    real = nftgen._match
    monkeypatch.setattr(nftgen, "_match", lambda *a: [x for x in real(*a) if x != "tcp dport 443"])
    res = compile_file(str(SAMPLE))
    assert res.nft is None
    e = [d for d in res.sink.errors if d.code == "E900"]
    assert e and "443" not in e[0].message.split("first:")[0]  # message names a disagreeing probe
    assert "generated rules say ('allow', 'R200')" in e[0].message


def test_selfcheck_catches_reordered_rules(monkeypatch):
    real = nftgen.generate
    def swapped(policy, facts=None, *a, **k):
        out = real(policy, facts, *a, **k).splitlines()
        idx = [i for i, l in enumerate(out) if 'comment "polc:R' in l]
        out[idx[0]], out[idx[1]] = out[idx[1]], out[idx[0]]
        return "\n".join(out)
    monkeypatch.setattr("polc.compiler.generate", swapped)
    res = compile_file(str(SAMPLE))
    assert res.nft is None and any(d.code == "E900" for d in res.sink.errors)


def test_selfcheck_passes_on_real_output():
    for p in (SAMPLE, SAMPLE_V2, SHADOWED):
        assert compile_file(str(p)).ok


# ---------------------------------------------------------------------- explain

def test_explain_names_decider_and_unreached_rules():
    pol = compile_file(str(SAMPLE)).policy
    out = "\n".join(explain(pol, Packet("10.20.0.200", "10.50.1.10", 443)))
    assert "deny (by R100)" in out
    assert "R200     would match (allow) but is not reached: R100 decided first" in out


def test_explain_default_lists_every_miss():
    pol = compile_file(str(SAMPLE)).policy
    out = "\n".join(explain(pol, Packet("10.20.0.15", "10.50.1.10", 80)))
    assert "port 80 not in https" in out and "not in quarantined_pos" in out
    assert "default action 'deny' applies" in out


# ------------------------------------------------------------------------- diff

def test_diff_identical_policies_is_empty():
    p = compile_file(str(SAMPLE)).policy
    assert diff(p, p) == []


def test_diff_finds_changed_reachability_with_responsible_rules():
    old, new = compile_file(str(SAMPLE)).policy, compile_file(str(SAMPLE_V2)).policy
    ch = diff(old, new)
    reach = {(c.old, c.new) for c in ch if c.reachability_changed}
    assert reach == {
        (("deny", "R100"), ("allow", "R200")),     # un-quarantined registers reach HTTPS
        (("deny", "R100"), ("allow", "R210")),     # ... and the new health port
        (("deny", "default"), ("allow", "R210")),  # whole VLAN gains the health port
    }
    for c in ch:  # every example really behaves as reported, on both sides
        assert (evaluate(old, c.example).action, evaluate(old, c.example).rule_id) == c.old
        assert (evaluate(new, c.example).action, evaluate(new, c.example).rule_id) == c.new
    https = next(c for c in ch if c.new == ("allow", "R200"))
    assert https.regions == [((int.from_bytes(bytes([10, 20, 0, 128]), "big"),
                               int.from_bytes(bytes([10, 20, 0, 191]), "big")),
                              (int.from_bytes(bytes([10, 50, 1, 10]), "big"),) * 2, (443, 443), (6, 6), (4, 4), (0, 0), (0, 0), (0, 10079))]


def test_diff_detects_pure_reordering():
    a = compile_text(H + "net h = 10.1.2.3\nrule D deny tcp from h to any port any\n"
                         "rule A allow tcp from any to any port 443\n", "a.pol").policy
    b = compile_text(H + "net h = 10.1.2.3\nrule A allow tcp from any to any port 443\n"
                         "rule D deny tcp from h to any port any\n", "b.pol").policy
    ch = [c for c in diff(a, b) if c.reachability_changed]
    assert len(ch) == 1 and ch[0].old == ("deny", "D") and ch[0].new == ("allow", "A")
    assert (ch[0].example.src, ch[0].example.dport) == ("10.1.2.3", 443)


def test_diff_cli_json_and_exit_code(tmp_path):
    j = tmp_path / "d.json"
    r = _cli("diff", str(SAMPLE), str(SAMPLE_V2), "--json", str(j), "--fail-on-change")
    assert r.returncode == 3, r.stderr
    data = json.loads(j.read_text())
    assert sum(c["reachability_changed"] for c in data) == 3
    assert _cli("diff", str(SAMPLE), str(SAMPLE), "--fail-on-change").returncode == 0


def test_diff_refuses_invalid_input():
    r = _cli("diff", str(SAMPLE), str(ROOT / "tests" / "fixtures" / "invalid.pol"))
    assert r.returncode == 1 and "cannot diff" in r.stderr


# ------------------------------------------- acceptance tests from upstream findings

def test_acceptance_strict_exit_code(tmp_path):
    """F3: Capirca --shade_check wrote no file but exited 0. polc must exit non-zero."""
    out = tmp_path / "x.nft"
    r = _cli("compile", str(SHADOWED), "--strict", "-o", str(out))
    assert r.returncode == 1 and not out.exists()
    assert "W101" in r.stderr and "W102" in r.stderr


def _unshare_ok():
    return shutil.which("nft") and shutil.which("unshare") and \
        subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _unshare_ok(), reason="UNVERIFIED: nft/unshare unavailable")
def test_acceptance_nft_accepts_what_polc_flags(tmp_path):
    """F1: nft -c accepts the ruleset with dead rules (exit 0, silent); polc flags them."""
    res = compile_file(str(SHADOWED))
    f = tmp_path / "s.nft"; f.write_text(res.nft)
    r = subprocess.run(["unshare", "-n", "nft", "-c", "-f", str(f)], capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout == "" and r.stderr == ""
    assert {d.code for d in res.sink.warnings} == {"W101", "W102"}


def _kernel_ok():
    return _unshare_ok() and VENV_PY.exists() and \
        subprocess.run([str(VENV_PY), "-c", "import pyroute2"], capture_output=True).returncode == 0


def _refenv(policy, *probes):
    args = [str(VENV_PY), str(ROOT / "tools" / "refenv.py"), str(policy)]
    for p in probes:
        args += ["--probe", p]
    return subprocess.run(args, capture_output=True, text=True, timeout=120)


@pytest.mark.kernel
@pytest.mark.skipif(not _kernel_ok(), reason="UNVERIFIED: private-netns kernel harness unavailable")
def test_acceptance_kernel_first_match():
    """F2: in the real kernel the earliest matching rule decides, as the evaluator predicts."""
    r = _refenv(SHADOWED, "10.20.0.7,10.50.1.10,443", "10.20.0.7,10.50.1.10,80")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "observed allow by R100" in r.stdout and "observed deny  by default" in r.stdout


@pytest.mark.kernel
@pytest.mark.skipif(not _kernel_ok(), reason="UNVERIFIED: private-netns kernel harness unavailable")
def test_acceptance_kernel_port_enforced():
    """F4: polc's HTTPS rule must allow 443 and nothing else in the kernel (Capirca 2.0.9 allowed 80/22)."""
    r = _refenv(SAMPLE, "10.20.0.15,10.50.1.10,443", "10.20.0.15,10.50.1.10,80",
                "10.20.0.15,10.50.1.10,22", "10.20.0.15,10.50.1.10,444")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.count("observed allow") == 1 and "443   predicted allow by R200" in r.stdout


@pytest.mark.kernel
@pytest.mark.skipif(not _kernel_ok(), reason="UNVERIFIED: private-netns kernel harness unavailable")
def test_acceptance_kernel_diff_predictions(tmp_path):
    """Change simulation: each changed decision predicted by `polc diff` is what the kernel does."""
    j = tmp_path / "d.json"
    assert _cli("diff", str(SAMPLE), str(SAMPLE_V2), "--json", str(j)).returncode == 0
    for pol in (SAMPLE, SAMPLE_V2):
        r = subprocess.run([str(VENV_PY), str(ROOT / "tools" / "refenv.py"), str(pol),
                            "--probes-from-diff", str(j)], capture_output=True, text=True, timeout=120)
        assert r.returncode == 0 and "0 mismatches" in r.stdout, r.stdout + r.stderr


# ------------------------------------------------ competitor regressions (docs/research/docs/research/RESEARCH.md)

@pytest.mark.skipif(not _unshare_ok(), reason="UNVERIFIED: nft/unshare unavailable")
def test_regression_nft_optimizer_does_not_crash_on_polc_output(tmp_path):
    """F8: nft 1.0.9 `-o` segfaults merging `ct state ... counter <verdict>` rules (fixed upstream in
    ac77f38, nftables >= 1.1.0). polc emits one ct-state vmap so `nft -c -o` works on 1.0.9."""
    crash = subprocess.run(["unshare", "-n", "nft", "-c", "-o", "-f", str(ROOT / "tests/fixtures/nft_o_crash.nft")],
                           capture_output=True, text=True)
    f = tmp_path / "p.nft"; f.write_text(compile_file(str(SAMPLE)).nft)
    ours = subprocess.run(["unshare", "-n", "nft", "-c", "-o", "-f", str(f)], capture_output=True, text=True)
    assert ours.returncode == 0, ours.stderr
    if crash.returncode == 0:
        pytest.skip("this nft no longer crashes on the upstream repro (fixed version); polc check still passed")
    assert crash.returncode in (139, -11)


def test_one_nft_rule_per_policy_rule():
    """Aerleon 1.18.0 emits each IPv4 term twice in an inet table (ip protocol + meta l4proto).
    polc emits exactly one rule per policy rule, in order."""
    res = compile_file(str(SAMPLE))
    lines = [l for l in res.nft.splitlines() if 'comment "polc:R' in l]
    assert [l.split('polc:')[1].split()[0] for l in lines] == [r.rule_id for r in res.policy.rules]


def test_a_file_saved_with_a_byte_order_mark_compiles_the_same(tmp_path):
    """Windows PowerShell 5.1 (`Set-Content -Encoding UTF8`) puts three invisible bytes in front of the text."""
    source = Path(__file__).resolve().parent.parent / "examples" / "pos_payments.pol"
    marked = tmp_path / "pos_payments.pol"
    marked.write_bytes(b"\xef\xbb\xbf" + source.read_bytes())
    r = compile_file(str(marked))
    assert r.nft and r.nft.replace(str(marked), str(source)) == compile_file(str(source)).nft
