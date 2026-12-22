"""UDP, rule expiry, connection query, and the routed forward-hook harness."""
import datetime
import subprocess
import sys
from pathlib import Path

import pytest

from polc.compiler import compile_file, compile_text
from polc.diff import diff
from polc.evaluator import Packet, evaluate, explain
from polc.query import search

ROOT = Path(__file__).resolve().parent.parent
STORE = ROOT / "examples" / "store_gateway.pol"
SAMPLE = ROOT / "examples" / "pos_payments.pol"
VENV_PY = ROOT / ".venv" / "bin" / "python"
H = "policy t\ndirection forward\ndefault deny\nstateful yes\n"
D = datetime.date


def store(day="2027-01-20"):
    r = compile_file(str(STORE), today=D.fromisoformat(day))
    assert r.ok, r.sink.render()
    return r


# ------------------------------------------------------------------------- UDP

def test_udp_rules_evaluate_and_generate():
    r = store()
    p = r.policy
    assert evaluate(p, Packet("10.20.0.15", "10.30.0.53", 53, "udp")).rule_id == "R300"
    assert evaluate(p, Packet("10.20.0.15", "10.30.0.53", 123, "udp")).rule_id == "R300"
    assert evaluate(p, Packet("10.20.0.15", "10.30.0.53", 123, "tcp")).rule_id == "default"  # NTP is UDP only
    assert evaluate(p, Packet("10.20.0.15", "10.30.0.53", 53, "tcp")).rule_id == "R310"
    assert evaluate(p, Packet("10.20.0.15", "10.50.1.10", 443, "udp")).rule_id == "default"  # no QUIC
    assert evaluate(p, Packet("10.20.0.200", "10.30.0.53", 53, "udp")).rule_id == "R101"
    assert "meta l4proto udp udp dport { 53, 123 } counter accept" in r.nft


def test_tcp_and_udp_rules_do_not_shadow_each_other():
    r = compile_text(H + "rule T allow tcp from any to any port 53\nrule U allow udp from any to any port 53\n", "t.pol")
    assert r.ok and r.facts["U"]["status"] == "effective" and not r.sink.warnings
    r = compile_text(H + "rule U allow udp from any to any port any\nrule U2 deny udp from any to any port 53\n", "t.pol")
    assert r.facts["U2"]["status"] == "shadowed-conflict"


def test_explain_reports_protocol_mismatch():
    out = "\n".join(explain(store().policy, Packet("10.20.0.15", "10.30.0.53", 123, "tcp")))
    assert "protocol tcp is not udp" in out and out.startswith("tcp 10.20.0.15 -> 10.30.0.53:123 => deny")


def test_selfcheck_covers_udp(monkeypatch):
    import polc.nftgen as g
    real = g._line
    monkeypatch.setattr(g, "_line", lambda rule, n, f, **k: real(rule, n, f, **k).replace("meta l4proto udp udp dport", "meta l4proto tcp tcp dport"))
    r = compile_file(str(STORE), today=D(2027, 1, 20))
    assert r.nft is None and any(d.code == "E900" for d in r.sink.errors)


def test_still_rejects_other_protocols():
    for proto in ("icmpv6", "sctp", "gre"):  # icmp is supported since round 3 (with `type`)
        r = compile_text(H + f"rule A allow {proto} from any to any port any\n", "t.pol")
        assert not r.ok and any(d.code == "E008" for d in r.sink.errors)


# ---------------------------------------------------------------------- expiry

def test_rule_active_before_expiry_with_notice():
    r = store("2027-01-20")
    assert "R900" in [x.rule_id for x in r.policy.rules]
    assert any(d.code == "N203" and d.rule_id == "R900" for d in r.sink.items)
    assert "# expires 2027-01-31" in r.nft
    assert evaluate(r.policy, Packet("10.20.0.15", "203.0.113.5", 443)).rule_id == "R900"


def test_rule_still_active_on_its_last_day():
    r = store("2027-01-31")
    assert "R900" in [x.rule_id for x in r.policy.rules]


def test_expired_rule_is_dropped_loudly():
    r = store("2027-02-01")
    assert "R900" not in [x.rule_id for x in r.policy.rules]
    assert [x.rule_id for x in r.policy.expired] == ["R900"]
    w = [d for d in r.sink.warnings if d.code == "W105"]
    assert w and "left OUT" in w[0].message
    assert "polc:R900" not in r.nft and "R900  EXPIRED 2027-01-31 (as of 2027-02-01): NOT emitted" in r.nft
    assert evaluate(r.policy, Packet("10.20.0.15", "203.0.113.5", 443)).rule_id == "default"


def test_expired_rule_blocks_strict_build():
    r = compile_file(str(STORE), strict=True, today=D(2027, 2, 1))
    assert r.nft is None


def test_expiry_diff_shows_what_will_close():
    before, after = store("2027-01-31").policy, store("2027-02-01").policy
    ch = [c for c in diff(before, after) if c.reachability_changed]
    assert len(ch) == 1 and ch[0].old == ("allow", "R900") and ch[0].new == ("deny", "default")


def test_build_is_reproducible_for_a_given_date():
    assert store("2027-01-20").nft == store("2027-01-20").nft


@pytest.mark.parametrize("bad", ["2027-13-01", "31-01-2027", "tomorrow", "2027-1-5"])
def test_invalid_expiry_date(bad):
    r = compile_text(H + f"rule A allow tcp from any to any port 1 expires {bad}\n", "t.pol")
    e = [d for d in r.sink.errors if d.code == "E012"]
    assert e and e[0].help and r.nft is None


def test_trailing_garbage_after_ports_is_an_error():
    r = compile_text(H + "rule A allow tcp from any to any port 1 forever\n", "t.pol")
    assert not r.ok and any(d.code == "E001" for d in r.sink.errors)


# ----------------------------------------------------------------------- query

def test_query_quarantined_device_reaches_nothing():
    assert search(store().policy, "allow", src="10.20.0.200/32") == []


def test_query_lists_everything_pos_can_reach_with_examples():
    res = search(store().policy, "allow", src="10.20.0.0/24")
    assert [rid for _, rid, _, _ in res] == ["R200", "R300", "R310", "R900"]
    for act, rid, _, ex in res:
        d = evaluate(store().policy, ex)
        assert (d.action, d.rule_id) == (act, rid)


def test_query_who_can_reach_payment_service():
    res = search(compile_file(str(SAMPLE)).policy, "allow", dst="10.50.1.10/32")
    assert len(res) == 1 and res[0][1] == "R200" and res[0][3].dport == 443


def test_query_cli():
    r = subprocess.run([sys.executable, "-m", "polc", "query", str(STORE), "--today", "2027-01-20",
                        "--src", "10.20.0.0/24", "--proto", "udp", "--action", "allow"],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0 and "allow by R300" in r.stdout and "R200" not in r.stdout


# ---------------------------------------------------- routed forward-hook harness

def _fwd_ok():
    import shutil
    return all(shutil.which(x) for x in ("unshare", "nsenter", "nft")) and VENV_PY.exists() and \
        subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0 and \
        subprocess.run([str(VENV_PY), "-c", "import pyroute2"], capture_output=True).returncode == 0


@pytest.mark.kernel
@pytest.mark.skipif(not _fwd_ok(), reason="UNVERIFIED: routed netns harness unavailable")
def test_acceptance_forward_hook_tcp_and_udp():
    """Unmodified ruleset on the real forward hook: client netns -> gateway -> server netns."""
    probes = ["10.20.0.15,10.50.1.10,443", "10.20.0.15,10.50.1.10,80", "10.20.0.200,10.50.1.10,443",
              "10.20.0.15,10.30.0.53,53,udp", "10.20.0.15,10.30.0.53,123,udp", "10.20.0.15,10.30.0.53,123",
              "10.20.0.200,10.30.0.53,53,udp", "10.20.0.15,203.0.113.5,443"]
    args = [str(VENV_PY), str(ROOT / "tools" / "refenv_forward.py"), str(STORE), "--today", "2027-02-01"]
    for p in probes:
        args += ["--probe", p]
    r = subprocess.run(args, capture_output=True, text=True, timeout=180)
    assert r.returncode == 0 and "0 mismatches" in r.stdout, r.stdout + r.stderr
    assert "observed allow by R300" in r.stdout and "hook forward" in r.stdout
    # expired vendor rule (as of 2027-02-01) really is closed in the kernel
    assert "203.0.113.5:443   predicted deny  by default  observed deny  by default" in r.stdout


def test_diff_cli_across_dates():
    r = subprocess.run([sys.executable, "-m", "polc", "diff", str(STORE), str(STORE), "--old-today", "2027-01-31",
                        "--new-today", "2027-02-01", "--fail-on-change"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 3 and "allow by R900" in r.stdout and "reachability changes: 1" in r.stdout
