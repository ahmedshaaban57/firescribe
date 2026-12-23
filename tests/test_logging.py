"""Logging: `log` on a rule, `log_default yes`, `log_group N` (nflog).

Logging must never change a decision. The kernel test routes real traffic through the forward hook
and reads nflog with tcpdump inside the throwaway namespace, so it also proves the logs arrive with
the right prefix and the expected count.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from polc.compiler import compile_file, compile_text
from polc.selfcheck import selfcheck

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "store_logged.pol"
PY = sys.executable

BASE = """policy p
direction forward
default deny
net lan = 10.1.0.0/24
rule A1 allow tcp from lan to any port 443{log}
rule D1 deny udp from lan to any port any
"""


def test_log_statement_on_rule_and_default_with_group():
    res = compile_file(str(EX), today=__import__("datetime").date(2026, 12, 14))
    assert res.ok
    lines = [l for l in res.nft.splitlines() if "polc:" in l and not l.lstrip().startswith("#")]
    by = {l.split('comment "polc:')[1].split()[0]: l for l in lines}
    assert 'log prefix "polc:R100 drop " group 7 drop' in by["R100"]
    assert 'log prefix "polc:R900 accept " group 7 accept' in by["R900"]
    assert " log " not in by["R200"]
    ct = [l for l in lines if "polc:builtin ct-state" in l]
    assert len(ct) == 1 and " log " not in ct[0]
    assert lines[-1].strip() == 'counter log prefix "polc:default drop " group 7 comment "polc:builtin log-default"'
    assert "# logging:   R100, R101, R900 + default action (nflog group 7" in res.nft


def test_kernel_log_without_group_and_no_logging_unchanged():
    res = compile_text(BASE.format(log=" log"), "p.pol")
    assert 'log prefix "polc:A1 accept " accept' in res.nft and "group" not in res.nft
    plain = compile_text(BASE.format(log=""), "p.pol")
    assert " log " not in plain.nft and "# logging:" not in plain.nft


def test_log_does_not_change_decisions():
    a = compile_text(BASE.format(log=" log"), "p.pol")
    b = compile_text(BASE.format(log=""), "p.pol")
    from polc.diff import diff
    assert diff(a.policy, b.policy) == [] or not diff(a.policy, b.policy)


@pytest.mark.parametrize("line,code", [
    ("log_default maybe", "E001"),
    ("log_group 70000", "E001"),
    ("log_group seven", "E001"),
])
def test_bad_log_settings(line, code):
    res = compile_text(BASE.format(log="") + line + "\n", "p.pol")
    assert not res.ok and code in [d.code for d in res.sink.items]


def test_options_go_in_any_order_but_only_once():
    a, b = (compile_text(BASE.format(log=x), "p.pol") for x in (" expires 2099-01-01 log", " log expires 2099-01-01"))
    assert a.ok and a.nft.split("table inet", 1)[1] == b.nft.split("table inet", 1)[1]
    assert not compile_text(BASE.format(log=" log log"), "p.pol").ok


def test_selfcheck_catches_missing_log_and_a_verdict_hidden_by_the_prefix():
    res = compile_text(BASE.format(log=" log"), "p.pol")
    assert selfcheck(res.policy, res.nft) == []
    no_log = res.nft.replace('log prefix "polc:A1 accept " ', "")
    assert any("log on" in str(x[1]) for x in selfcheck(res.policy, no_log))
    # verdict flipped but the prefix still says "accept": the reader must not be fooled by the string
    flipped = res.nft.replace('"polc:A1 accept " accept', '"polc:A1 accept " drop')
    assert any(x[0] is not None for x in selfcheck(res.policy, flipped))


def _netns_ok():
    return shutil.which("nft") and shutil.which("unshare") and \
        subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0


@pytest.mark.kernel
@pytest.mark.skipif(not _netns_ok(), reason="UNVERIFIED: needs unshare -n and nft")
def test_verify_live_reports_removed_log(tmp_path):
    out = tmp_path / "l.nft"
    assert subprocess.run([PY, "-m", "polc", "compile", str(EX), "-o", str(out), "--today", "2026-12-14"],
                          cwd=ROOT, capture_output=True).returncode == 0
    script = (f"nft -f {out} && {PY} -m polc verify-live {EX} --today 2026-12-14 >/dev/null 2>&1; echo clean=$?; "
              "H=$(nft -a list table inet polc_store_logged | grep 'polc:R100' | sed 's/.*# handle //'); "
              "nft replace rule inet polc_store_logged forward handle $H ip saddr 10.20.0.128/25 meta l4proto tcp "
              "counter drop comment '\"polc:R100 store_logged.pol:21\"'; "
              f"{PY} -m polc verify-live {EX} --today 2026-12-14 2>/dev/null | grep -c 'logging differs'")
    r = subprocess.run(["unshare", "-n", "sh", "-c", script], capture_output=True, text=True, cwd=ROOT)
    assert r.stdout.split() == ["clean=0", "1"], r.stdout + r.stderr


@pytest.mark.kernel
@pytest.mark.skipif(not (_netns_ok() and shutil.which("tcpdump")), reason="UNVERIFIED: needs netns and tcpdump")
def test_logs_arrive_on_nflog_with_exact_prefixes(tmp_path):
    js = tmp_path / "fw.json"
    r = subprocess.run([PY, str(ROOT / "tools" / "refenv_forward.py"), str(EX), "--today", "2026-12-14",
                        "--json", str(js)], capture_output=True, text=True, timeout=900, cwd=ROOT)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr
    j = json.loads(js.read_text())
    assert j["nflog_ok"] is True and j["mismatches"] == 0
    assert "polc:R100 drop" in r.stdout and "polc:default drop" in r.stdout
