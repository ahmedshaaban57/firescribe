"""The newer policy words, each through the whole compiler: what it means, what it writes, what it refuses."""
import datetime
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from polc.cli import main
from polc.compiler import compile_file, compile_text
from polc.diff import diff, option_diff
from polc.evaluator import Packet, evaluate
from polc.selfcheck import selfcheck

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests/hard")]
TODAY = datetime.date(2026, 12, 23)
HEAD = "policy t\ndirection forward\ndefault deny\nstateful yes\nnet lan = 10.1.0.0/24\nnet srv = 10.2.0.10\n"
A, B = "10.1.0.5", "10.2.0.10"


def comp(body, head=HEAD):
    r = compile_text(head + body, "t.pol", today=TODAY)
    assert r.ok, r.sink.render()
    return r


def codes(body, head=HEAD):
    return {d.code for d in compile_text(head + body, "t.pol", today=TODAY).sink.errors}


def says(r, *pkt, **kw):
    d = evaluate(r.policy, Packet(*pkt, **kw))
    return d.action, d.rule_id


def test_reject_is_a_deny_that_answers():
    r = comp("rule A reject tcp from lan to srv port 80\nrule B reject udp from lan to srv port 53\nrule C allow tcp from lan to srv port 80\n")
    assert says(r, A, B, 80) == ("deny", "A")
    assert "reject with tcp reset" in r.nft and "reject with icmpx port-unreachable" in r.nft
    assert [d.rule_id for d in r.sink.items if d.code == "W102"] == ["C"]


def test_limits_drop_above_the_limit_with_the_same_match():
    r = comp("rule A allow tcp from lan to srv port 80 limit 10/minute burst 3 each connections 4 each\n")
    lines = [ln.strip() for ln in r.nft.splitlines() if 'comment "polc:A' in ln]
    match = "meta nfproto ipv4 ip saddr 10.1.0.0/24 ip daddr 10.2.0.10 meta l4proto tcp tcp dport 80 "
    assert [ln.startswith(match) for ln in lines] == [True] * 3
    assert "limit rate over 10/minute burst 3" in lines[0] and "counter drop" in lines[0]
    assert "ct count over 4" in lines[1] and lines[2].split(match)[1].startswith("counter accept")


@pytest.mark.parametrize("body, code", [
    ("rule A deny tcp from lan to srv port 80 limit 1/minute\n", "E020"),
    ("rule A allow tcp from lan to srv port 80 limit 0/minute\n", "E020"),
    ("rule A allow tcp from lan to srv port 80 limit 5/week\n", "E020"),
    ("rule A allow tcp from lan to srv port 80 connections none\n", "E020"),
    ("time t = mon-fri 08:00-18:00\n", "E022"),
    ("timezone utc+2\ntime t = mon-fri 08:00-25:00\n", "E022"),
    ("timezone utc+2\ntime t = funday 08:00-10:00\n", "E022"),
    ("timezone cairo\n", "E022"),
    ("rule A allow tcp from not any to srv port 80\n", "E023"),
    ("rule A allow tcp from lan to srv port 80 during never\n", "E004"),
    ("net x = file:list.txt\n", "E021"),
    ("net x = 10.0.0.9-10.0.0.1\n", "E005"),
    ("net x = lna\n", "E004"),
])
def test_what_cannot_work_is_refused(body, code):
    assert code in codes(body)


def test_limit_needs_stateful():
    assert "E020" in codes("rule A allow tcp from lan to srv port 80 limit 1/second\n", HEAD.replace("stateful yes", "stateful no"))


def test_hours_follow_the_policy_clock_and_cross_midnight():
    r = comp("timezone utc+2\ntime night = fri 22:00-06:00\nrule A allow tcp from lan to srv port 80 during night\n")
    fri = 4 * 1440
    for local, want in ((fri + 21 * 60 + 59, "deny"), (fri + 22 * 60, "allow"), (fri + 1440 + 359, "allow"), (fri + 1440 + 360, "deny")):
        assert says(r, A, B, 80, minute=local - 120)[0] == want
    assert 'meta day "Friday" meta hour 72000-86399' in r.nft and 'meta day "Saturday" meta hour 0-14399' in r.nft


def test_a_rule_hidden_only_at_night_still_runs_by_day():
    r = comp("timezone utc\ntime night = daily 20:00-06:00\nrule A deny tcp from lan to srv port 80 during night\n"
             "rule B allow tcp from lan to srv port 80\nrule C deny tcp from lan to srv port 80 during night\n")
    assert r.facts["B"]["status"] == "partial-overlap" and r.facts["C"]["status"].startswith("shadowed")


def test_not_and_ranges_and_groups():
    r = comp("net some = 10.1.0.10-10.1.0.20, srv\nrule A allow tcp from not some to srv port 80\n")
    assert [says(r, a, B, 80)[0] for a in ("10.1.0.9", "10.1.0.10", "10.1.0.20", "10.1.0.21", B)] == ["allow", "deny", "deny", "allow", "deny"]
    assert "ip saddr != " in r.nft


def test_other_protocols_and_all():
    r = comp("rule A allow gre from lan to srv\nrule B deny sctp from lan to srv port 80\nrule C allow all from lan to srv\n")
    assert [says(r, A, B, p, proto) for proto, p in (("gre", 0), ("sctp", 80), ("sctp", 81), ("other", 0), ("tcp", 1))] == [
        ("allow", "A"), ("deny", "B"), ("allow", "C"), ("allow", "C"), ("allow", "C")]
    assert "meta l4proto 47" in r.nft


def test_output_direction_keeps_the_machine_working():
    r = compile_file(ROOT / "examples/server_output.pol")
    assert r.ok and "hook output" in r.nft and 'oif "lo"' in r.nft
    assert "E018" in codes("rule A allow tcp from lan to self port 80\n", HEAD.replace("forward", "output"))


def test_files_and_includes(tmp_path):
    r = compile_file(ROOT / "examples/shared/branch_cairo.pol")
    assert r.ok and says(r, "10.21.0.4", "203.0.113.7", 80) == ("deny", "BAD")
    p = tmp_path / "p.pol"
    p.write_text(HEAD + "net bad = file:bad.txt\nrule A deny tcp from bad to srv port 80\n")
    (tmp_path / "bad.txt").write_text("10.9.0.0/16\n")
    one = compile_file(p)
    (tmp_path / "bad.txt").write_text("10.8.0.0/16\n")
    assert one.policy.source_sha256 != compile_file(p).policy.source_sha256
    (tmp_path / "bad.txt").write_text("# nothing yet\n")
    assert {d.code for d in compile_file(p).sink.errors} == {"E021"}
    (tmp_path / "bad.txt").write_text("10.8.0.0/16\n10.7.0.1/16\n")
    err = compile_file(p).sink.errors[0]
    assert (err.code, err.loc.file, err.loc.line) == ("E006", "bad.txt", 2)
    (tmp_path / "p.pol").write_text("include p.pol\n" + HEAD)
    assert not compile_file(p).ok


def test_the_web_page_cannot_read_outside_its_folder(tmp_path):
    from polc.files import Files
    (tmp_path / "in").mkdir()
    (tmp_path / "secret.txt").write_text("10.0.0.1\n")
    r = compile_text(HEAD + "net x = file:../secret.txt\n", files=Files(tmp_path / "in", fenced=True))
    assert "outside" in r.sink.errors[0].message


@pytest.mark.parametrize("old, new", [
    ("limit rate over 6/minute", "limit rate over 60/minute"), ("ct count over 20", "ct count over 200"),
    ("reject with tcp reset", "accept"), ("meta l4proto 50", "meta l4proto 51"), ("!= 10.0.0.0/8", "10.0.0.0/8"),
    ("fib saddr . iif oif missing", "fib saddr . iif oif exists"), ("rt mtu", "1400"), ("rate 10/second", "rate 1000/second"),
    ("meta hour ", "meta hour 1-2 meta hour ")])
def test_selfcheck_notices_a_changed_option(old, new):
    r = compile_file(ROOT / "examples/store_hours.pol", today=TODAY)
    assert r.ok and old in r.nft and not selfcheck(r.policy, r.nft)
    assert selfcheck(r.policy, r.nft.replace(old, new, 1))


def test_diff_reports_options():
    a = comp("rule A allow tcp from lan to srv port 80\nrule B deny tcp from lan to srv port 81\n").policy
    b = comp("antispoof yes\nrule A allow tcp from lan to srv port 80 limit 5/minute\nrule B reject tcp from lan to srv port 81\n").policy
    assert not diff(a, b)
    assert [(c["id"], c["new"]) for c in option_diff(a, b)] == [("A", "allow, limit 5/minute"), ("B", "reject"), ("antispoof", "yes")]


def test_eval_and_query_at_a_time(capsys):
    f = str(ROOT / "examples/store_hours.pol")
    ask = ["eval", f, "--src", "10.20.0.5", "--dst", "8.8.8.8", "--dport", "443", "--at"]
    main([*ask, "sun 10:00"]), main([*ask, "sun 08:59"])
    out = capsys.readouterr().out.splitlines()
    assert "allow (by STAFF)" in out[0] and "deny (by NOWEB)" in out[1] and "told at once" in out[1]
    assert main([*ask, "someday"]) == 2
    main(["query", f, "--action", "allow", "--dport", "873", "--at", "mon 12:00"])
    assert "no matching" in capsys.readouterr().out


@pytest.mark.skipif(importlib.util.find_spec("z3") is None, reason="z3-solver is not installed")
@pytest.mark.parametrize("seed", range(12))
def test_z3_agrees_on_random_policies_with_every_option(seed):
    import gen
    import z3_crosscheck
    text = gen.enriched_policy(seed, direction=("forward", "input", "output")[seed % 3], zones=seed % 4 == 0, max_rules=6)
    if compile_text(text, "x.pol", today=TODAY).ok:
        assert z3_crosscheck.crosscheck_text(text, "x.pol", TODAY, samples=40).disagreements == []


def _lab():
    return all(shutil.which(x) for x in ("nft", "unshare", "nsenter", "ip", "tcpdump")) and \
        subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _lab(), reason="UNVERIFIED: needs root, nft, ip and tcpdump")
def test_every_option_on_a_real_kernel(tmp_path):
    out = tmp_path / "r.json"
    p = subprocess.run([sys.executable, str(ROOT / "tools/refenv_options.py"), "--json", str(out)], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
    assert len(json.loads(out.read_text())["checks"]) >= 22


@pytest.mark.kernel
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0 or not shutil.which("nft"), reason="UNVERIFIED: needs root and nft")
@pytest.mark.parametrize("direction", ["forward", "input"])
def test_verify_live_reads_the_antispoof_chain(direction, tmp_path):
    to = "10.9.0.0/24" if direction == "forward" else "self"
    pol = tmp_path / "a.pol"
    pol.write_text(f"policy a\ndirection {direction}\ndefault deny\nantispoof yes\nrule A allow tcp from any to {to} port 80\n")
    text = compile_file(pol).nft
    changes = [("", ""), ("oif missing counter drop", "oif missing counter accept"), ("hook prerouting priority dstnat", "hook postrouting priority srcnat"),
               ("daddr type unicast", "daddr type multicast") if direction == "forward" else ("type != unicast", "type unicast")]
    for i, (old, new) in enumerate(changes):
        assert old in text
        (tmp_path / f"{i}.nft").write_text(text.replace(old, new) if old else text)
    script = "; ".join(f"nft -f {tmp_path}/{i}.nft; {sys.executable} -m polc verify-live {pol} >/dev/null 2>&1; echo $?" for i in range(len(changes)))
    r = subprocess.run(["unshare", "-n", "sh", "-c", script], capture_output=True, text=True, cwd=ROOT)
    codes = r.stdout.split()
    assert codes[0] == "0" and "0" not in codes[1:] and len(codes) == len(changes), r.stdout + r.stderr
