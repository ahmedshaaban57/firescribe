"""The shell script and its installation over SSH, hit counts, names across files, and importing iptables."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from polc import live
from polc.cli import main
from polc.compiler import compile_file, compile_text
from polc.deploy import Host, SshError, script
from polc.evaluator import Packet, evaluate
from polc.importer import ImportError_
from polc.iptables import convert
from polc.names import RenameError, rename, resolve, where

ROOT = Path(__file__).resolve().parent.parent
SHARED = ROOT / "examples/shared"
netns = shutil.which("nft") and shutil.which("unshare") and subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0
needs_kernel = pytest.mark.skipif(not netns, reason="UNVERIFIED: needs root, unshare, nft and ip")


def inside(cmds: str, tmp_path) -> str:
    p = subprocess.run(["unshare", "-n", "sh", "-c", cmds], capture_output=True, text=True, timeout=60,
                       env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "POLC_STATE_DIR": str(tmp_path / "state")})
    return p.stdout + p.stderr


@needs_kernel
def test_script_try_confirm_rollback_and_timer(tmp_path):
    old, new = tmp_path / "old.sh", tmp_path / "new.sh"
    src = (ROOT / "examples/store_hours.pol").read_text()
    old.write_text(script(compile_text(src, "s.pol")))
    new.write_text(script(compile_text(src.replace("rule PAY ", "rule PAID"), "s.pol")))
    show = "nft list ruleset | grep -o 'polc:PA[A-Z]*' | sort -u"
    out = inside(f"sh {old} check; {show}; sh {old} start; {show}; sh {new} try 30; {show}; sh {new} try 30; sh {new} rollback; {show}; "
                 f"sh {new} try 1; {show}; sleep 2; {show}; sh {new} confirm; sh {new} try 1; sh {new} confirm; sleep 2; {show}; "
                 f"sh {new} status; sh {new} stop; {show}; sh {new} try x; sh {new} nonsense", tmp_path)
    for x in ("the rules are valid here; nothing was changed", "an earlier try is still waiting", "nothing to confirm: the old rules came back",
              "polc_store_hours is loaded", "removed polc_store_hours", "seconds must be a number", "unknown command"):
        assert x in out, out
    assert [ln for ln in out.splitlines() if ln in ("polc:PAY", "polc:PAID")] == [
        "polc:PAY", "polc:PAID", "polc:PAY", "polc:PAID", "polc:PAY", "polc:PAID"], out


@pytest.mark.skipif(not (netns and shutil.which("sshd") and shutil.which("ip")), reason="UNVERIFIED: needs root, sshd and ip")
def test_install_over_ssh_and_a_lockout_heals_itself(tmp_path):
    p = subprocess.run(["unshare", "-n", sys.executable, str(ROOT / "tests/lab_install.py"), str(tmp_path)], capture_output=True, text=True, timeout=100)
    assert p.returncode == 0, p.stderr
    r = json.loads(p.stdout)
    assert r["dry"][0] == 0 and r["dry"][2] == ""                         # --dry-run changed nothing
    assert r["good"][0] == 0 and r["loaded"] and r["verify"][0] == 0
    assert r["hits"][0] == 0 and "SSH " in r["hits"][1]
    assert r["locked_out"][0] == 4 and "blocked" in r["locked_out"][1]    # the new rules shut us out ...
    assert r["old_rules_back"] and r["ssh_works_again"][0] == 0           # ... and the machine undid them alone
    assert r["check_failed"][0] == 4 and r["check_rolled_back"]
    assert r["second_machine_down"][0] == 1 and r["nothing_changed"]      # all machines are checked before any changes


def test_ssh_targets_cannot_be_options():
    for bad in ("-oProxyCommand=x", "a b", ""):
        with pytest.raises(SshError):
            Host(bad)
    assert Host("root@gw").ssh[-2:] == ["--", "root@gw"]


@pytest.mark.skipif(sys.platform != "win32", reason="backslashes are escapes everywhere else")
def test_ssh_command_may_hold_windows_paths():
    assert Host("gw", r'ssh -i C:\keys\id -F "C:\my files\config"').ssh[:5] == ["ssh", "-i", r"C:\keys\id", "-F", r"C:\my files\config"]


@pytest.mark.parametrize("old, new", [("", ""), ("saddr ct count over 50", "saddr ct count over 51"), ("rate over 3/minute", "rate over 4/minute")])
def test_verify_reads_limits_of_each_source_from_an_older_nft(monkeypatch, old, new):
    """tests/fixtures/nft-1.0.2.*: what nft 1.0.2 of Ubuntu 22.04 printed for this policy. Its JSON leaves the limits out."""
    fixtures = ROOT / "tests/fixtures"
    text = (fixtures / "nft-1.0.2.txt").read_text(encoding="utf-8").replace(old, new)

    def nft(*args, **_):
        out = (fixtures / "nft-1.0.2.json").read_text(encoding="utf-8") if "-j" in args else text
        return subprocess.CompletedProcess(args, 0, out, "")
    monkeypatch.setattr(live, "nft", nft)
    found = live.verify(compile_file(fixtures / "nft-1.0.2.pol").policy)
    assert bool(found) == bool(old), found          # a different number in the kernel is still caught


def test_where_and_rename_across_files(tmp_path):
    for f in SHARED.iterdir():
        shutil.copy(f, tmp_path)
    names, cairo, giza = (str(tmp_path / f) for f in ("names.pol", "branch_cairo.pol", "branch_giza.pol"))
    assert [(Path(p).name, u.what) for p, u in where("web", [names, cairo, giza])] == [
        ("names.pol", "defined"), ("branch_cairo.pol", "rule WORK port"), ("branch_giza.pol", "rule WORK port")]
    new = rename("web", "sites", [names, cairo, giza])
    assert set(new) == {names, cairo, giza} and "port sites        = 80, 443" in new[names]
    for args in (("nope", "x", [names]), ("web", "staff", [names, cairo, giza])):  # not there; already means something else
        with pytest.raises(RenameError):
            rename(*args)
    with pytest.raises(RenameError, match="would stop working"):
        rename("web", "sites", [cairo])


def test_resolve_writes_a_list_and_never_an_empty_one():
    def lookup(host, *_):
        if host != "shop.example":
            raise OSError
        return [(2, 1, 6, "", (a, 0)) for a in ("192.0.2.9", "192.0.2.8")]
    text = resolve(["shop.example"], "2026-12-23", lookup=lookup)
    assert text.splitlines()[1:] == ["192.0.2.8  # shop.example", "192.0.2.9  # shop.example"]
    with pytest.raises(ValueError, match="nothing was written"):
        resolve(["shop.example", "gone.example"], "2026-12-23", lookup=lookup)


IPT = """*filter
:INPUT DROP [0:0]
:FORWARD ACCEPT [0:0]
:SSHIN - [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j SSHIN
-A INPUT -p tcp -m multiport --dports 80,8000:8010 -m comment --comment "web servers" -j ACCEPT
-A INPUT ! -s 10.0.0.0/8 -i eth0 -p udp -m udp --dport 53 -j REJECT --reject-with icmp-port-unreachable
{extra}-A SSHIN -s 10.1.0.0/24 -j ACCEPT
-A SSHIN -j LOG --log-prefix "ssh "
-A SSHIN -j DROP
COMMIT
"""


def test_iptables_import_means_the_same():
    text, notes = convert(IPT.format(extra=""), "INPUT", "box")
    r = compile_text(text)
    assert r.ok and "web servers" in text and any("reset" in n for n in notes) is False
    want = {("10.1.0.9", 22): "allow", ("10.2.0.9", 22): "deny", ("10.2.0.9", 80): "allow", ("10.2.0.9", 8010): "allow", ("10.2.0.9", 8011): "deny"}
    assert {k: evaluate(r.policy, Packet(k[0], "10.9.9.9", k[1])).action for k in want} == want
    assert next(x for x in r.policy.rules if x.reject).iif == ("eth0",)
    assert [x.log for x in r.policy.rules] == [False, True, False, False]


@pytest.mark.parametrize("line, why", [
    ("-A INPUT -p tcp --sport 1024 -j ACCEPT", "--sport"), ("-A INPUT -m mac --mac-source 00:11:22:33:44:55 -j ACCEPT", "mac"),
    ("-A INPUT ! -i eth0 -j DROP", "! -i"), ("-A INPUT -i ppp+ -j DROP", "ppp"), ("-A INPUT -j NFQUEUE", "NFQUEUE"),
    ("-A INPUT -p tcp -m limit --limit 3/min -j DROP", "limit"), ("-A INPUT -m state --state ESTABLISHED -s 10.0.0.1 -j ACCEPT", "return traffic")])
def test_iptables_import_refuses_instead_of_guessing(line, why):
    with pytest.raises(ImportError_, match=why):
        convert(IPT.format(extra=line + "\n"), "INPUT", "box")


def test_cli_writes_the_script(tmp_path, capsys):
    out = tmp_path / "fw.sh"
    assert main(["script", str(ROOT / "examples/store_hours.pol"), "-o", str(out)]) == 0
    assert os.name == "nt" or out.stat().st_mode & 0o777 == 0o700      # Windows has no such permission bits
    text = out.read_bytes()
    assert compile_file(ROOT / "examples/store_hours.pol").nft.encode() in text and b"\r" not in text   # sh cannot read \r


def test_chain_names_are_not_words_of_the_nft_language():
    """nft 1.0.2 (Ubuntu 22.04) refused `chain mss`: mss is a keyword there."""
    nft = compile_file(ROOT / "examples/store_hours.pol").nft
    assert "maxseg size set rt mtu" in nft and "chain mss" not in nft


def test_script_on_standard_output_keeps_unix_line_ends():
    p = subprocess.run([sys.executable, "-m", "polc", "script", str(ROOT / "examples/store_hours.pol")], capture_output=True, cwd=ROOT)
    assert p.stdout.startswith(b"#!/bin/sh\n") and b"\r" not in p.stdout


def test_script_keeps_unix_line_ends_when_sent_from_windows(monkeypatch):
    """Text mode on Windows writes \\r\\n, which sh on the other machine cannot read, so bytes are sent."""
    sent = {}

    def run(args, **kw):
        sent.update(kw)
        return subprocess.CompletedProcess(args, 0, b"ok\r\n", b"")
    monkeypatch.setattr("polc.deploy.subprocess.run", run)
    assert Host("root@gw").run("cat", "a\nb\n").stdout == "ok\n"
    assert sent["input"] == b"a\nb\n" and not sent.get("text")


@pytest.mark.kernel
@pytest.mark.skipif(sys.platform == "win32" or not shutil.which("nft") or not shutil.which("ip") or subprocess.run(["unshare", "-m", "-n", "true"], capture_output=True).returncode != 0,
                    reason="UNVERIFIED: needs root, unshare, nft and ip")
@pytest.mark.parametrize("how", ["script", "apply"])
def test_rules_for_outgoing_traffic_do_not_freeze_the_connection_that_loads_them(how, tmp_path):
    p = subprocess.run(["unshare", "-m", "-n", sys.executable, str(ROOT / "tests/lab_freeze.py"), str(tmp_path), how],
                       capture_output=True, text=True, timeout=90)
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout) == {"rc": 0, "tables": ["table inet polc_out"], "alive": True}


def test_iptables_import_says_that_other_chains_filter_too(tmp_path):
    f = tmp_path / "old.txt"
    f.write_text("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A FORWARD -s 10.0.0.0/8 -p tcp -m tcp --dport 443 -j ACCEPT\nCOMMIT\n")
    say = lambda *a: subprocess.run([sys.executable, "-m", "polc", "import-iptables", str(f), *a], capture_output=True, text=True, cwd=ROOT)  # noqa: E731
    assert "FORWARD filters traffic too" in say().stderr and "OUTPUT filters" not in say().stderr
    assert "filters traffic too" not in say("--chain", "FORWARD").stderr
    f.write_text(f.read_text().replace(":INPUT ACCEPT [0:0]\n", ""))
    r = say()
    assert r.returncode == 1 and "choose FORWARD or OUTPUT with --chain" in r.stderr
