"""NAT: masquerade, snat and port forwards (dnat), IPv4 and IPv6.

The forward rules see the translated destination and the original source. The kernel test routes
real connections through refenv_forward's gateway and checks three things per probe: the decision,
the deciding rule's counter, and the source address the server actually saw (the gateway's address
exactly when a masquerade rule applies).
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from polc.compiler import compile_file, compile_text
from polc.evaluator import Packet, evaluate, source_nat_of, translate
from polc.selfcheck import nat_tuples, read_nat, selfcheck

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "store_nat.pol"
FIX = ROOT / "tests" / "fixtures" / "nat_refenv.pol"
PY = sys.executable

HEAD = """policy p
direction forward
default deny
net lan = 10.20.0.0/24
net web = 10.50.1.10
rule R1 allow tcp from any to web port 443
rule R2 allow tcp from lan to any port any
"""


def _c(extra):
    return compile_text(HEAD + extra, "p.pol")


def test_generates_nat_chains_and_checks_them():
    res = compile_file(str(EX))
    assert res.ok, res.sink.render()
    assert "type nat hook prerouting priority dstnat; policy accept;" in res.nft
    assert "type nat hook postrouting priority srcnat; policy accept;" in res.nft
    assert ('iifname "eth0" ip daddr 203.0.113.5 meta l4proto tcp tcp dport 8443 counter '
            'dnat ip to 10.30.0.80:443 comment "polc:P1 store_nat.pol:22"') in res.nft
    assert 'oifname "eth0" meta nfproto ipv4 ip saddr 10.20.0.0/24 counter masquerade' in res.nft
    assert read_nat(res.nft) == nat_tuples(res.policy)


def test_no_nat_no_nat_chains():
    assert "type nat" not in _c("").nft


def test_selfcheck_catches_changed_dnat_target_and_dropped_masquerade():
    res = _c("masquerade M1 from lan out wan0\ndnat P1 tcp to 203.0.113.5 port 8443 -> web port 443\n")
    assert selfcheck(res.policy, res.nft) == []
    assert selfcheck(res.policy, res.nft.replace("dnat ip to 10.50.1.10:443", "dnat ip to 10.50.1.11:443"))
    no_masq = "\n".join(l for l in res.nft.splitlines() if "masquerade comment" not in l)
    assert selfcheck(res.policy, no_masq)


def test_evaluator_translates_port_forwards():
    pol = _c("dnat P1 tcp to 203.0.113.5 port 8443 -> web port 443\n").policy
    pkt, n = translate(pol, Packet("198.51.100.7", "203.0.113.5", 8443))
    assert n.nat_id == "P1" and (pkt.dst, pkt.dport) == ("10.50.1.10", 443)
    assert evaluate(pol, pkt).rule_id == "R1"
    same, none = translate(pol, Packet("198.51.100.7", "203.0.113.5", 8444))
    assert none is None and same.dport == 8444
    assert translate(pol, Packet("198.51.100.7", "203.0.113.5", 8443, "udp"))[1] is None


def test_masquerade_lookup():
    pol = _c("masquerade M1 from lan out wan0\n").policy
    assert source_nat_of(pol, Packet("10.20.0.5", "8.8.8.8", 80)).nat_id == "M1"
    assert source_nat_of(pol, Packet("10.21.0.5", "8.8.8.8", 80)) is None
    assert source_nat_of(pol, Packet("10.20.0.5", "8.8.8.8", 80), oif="lan0") is None


def test_dead_port_forward_is_a_warning_and_partial_is_a_note():
    res = _c("dnat P1 udp to 203.0.113.5 port 2222 -> 10.50.1.99 port 22\n")  # no udp rule allows it
    w = [d for d in res.sink.items if d.code == "W401"]
    assert w and "P1" in w[0].message
    res = _c("dnat P2 tcp to 203.0.113.5 port 2222 -> web port 22\n")
    n = [d for d in res.sink.items if d.code == "N401"]
    assert n and "allowed by R2" in n[0].message
    res = _c("dnat P3 tcp to 203.0.113.5 port 8443 -> web port 443\n")
    assert not [d for d in res.sink.items if d.code in ("W401", "N401")]


@pytest.mark.parametrize("line,code", [
    ("dnat P1 tcp to 203.0.113.0/24 port 80 -> web\n", "E016"),            # not one address
    ("dnat P1 tcp to 203.0.113.5 port 80-90 -> web port 80\n", "E016"),    # many ports cannot become one
    ("dnat P1 tcp to 203.0.113.5 port any -> web\n", "E016"),
    ("dnat P1 icmp to 203.0.113.5 port 80 -> web\n", "E016"),
    ("dnat P1 tcp to 203.0.113.5 port 80 in bad\"name -> web\n", "E016"),
    ("masquerade M1 from lan out this-name-is-too-long0\n", "E016"),
    ("masquerade R1 from lan out wan0\n", "E010"),                          # ID clash with a filter rule
    ("dnat P1 tcp to 203.0.113.5 port 80 -> web\ndnat P2 tcp to 203.0.113.5 port 80 -> web port 81\n", "E017"),
    ("dnat P1 tcp to 203.0.113.5 port 80 web\n", "E001"),                   # missing ->
    ("snat S1 from lan to 203.0.113.5\n", "E001"),                          # missing out
    ("snat S1 from lan out wan0 to 203.0.113.0/24\n", "E016"),             # not one address
    ("dnat P1 tcp to 203.0.113.5 port 80-90 -> web\ndnat P2 tcp to 203.0.113.5 port 85 -> web\n", "E017"),
    ("zone wan = eth0\nmasquerade M1 from lan out eth9\n", "E004"),        # zones in use: a typo cannot pass
])
def test_nat_errors(line, code):
    res = _c(line)
    assert not res.ok and code in [d.code for d in res.sink.items], res.sink.render()


DUAL = HEAD.replace("default deny", "default deny\nfamily dual").replace(
    "net web = 10.50.1.10", "net web = 10.50.1.10, fd00:50::10\nnet pub = 203.0.113.5, 2001:db8::5")


def codes(res):
    return [d.code for d in res.sink.items]


def test_one_line_covers_both_ip_versions():
    res = compile_text(DUAL + "dnat P1 tcp to pub port 8443 -> web port 443\nsnat S1 from any out wan0 to pub\n", "p.pol")
    assert res.ok, res.sink.render()
    assert "ip daddr 203.0.113.5" in res.nft and "dnat ip to 10.50.1.10:443" in res.nft
    assert "ip6 daddr 2001:db8::5" in res.nft and "dnat ip6 to [fd00:50::10]:443" in res.nft
    assert "snat ip to 203.0.113.5" in res.nft and "snat ip6 to 2001:db8::5" in res.nft
    assert read_nat(res.nft) == nat_tuples(res.policy) and selfcheck(res.policy, res.nft) == []
    pkt, n = translate(res.policy, Packet("2001:db8:9::1", "2001:db8::5", 8443))
    assert (n.nat_id, pkt.dst, pkt.dport) == ("P1", "fd00:50::10", 443)
    assert evaluate(res.policy, pkt).rule_id == "R1"


def test_a_missing_ip_version_is_noted():
    res = compile_text(DUAL + "dnat P1 tcp to pub port 8443 -> 10.50.1.10 port 443\n", "p.pol")
    assert res.ok and "N402" in codes(res) and "dnat ip6" not in res.nft


def test_snat_uses_the_fixed_address():
    res = _c("snat S1 from 10.20.0.7 out wan0 to 203.0.113.9\nmasquerade M1 from lan out wan0\n")
    pol = res.policy
    assert (source_nat_of(pol, Packet("10.20.0.7", "8.8.8.8", 80)).nat_id,
            source_nat_of(pol, Packet("10.20.0.8", "8.8.8.8", 80)).nat_id) == ("S1", "M1")
    assert str(source_nat_of(pol, Packet("10.20.0.7", "8.8.8.8", 80)).to) == "203.0.113.9"
    assert selfcheck(pol, res.nft.replace("snat ip to 203.0.113.9", "snat ip to 203.0.113.8"))


def test_the_first_source_nat_rule_wins_and_a_dead_one_is_a_warning():
    dead = _c("masquerade M1 from lan out wan0\nsnat S1 from 10.20.0.7 out wan0 to 203.0.113.9\n")
    assert "W403" in codes(dead) and "S1" in next(d.message for d in dead.sink.items if d.code == "W403")
    assert "W403" not in codes(_c("masquerade M1 from lan out wan0\nsnat S1 from lan out wan1 to 203.0.113.9\n"))


def test_a_port_range_keeps_its_numbers():
    res = _c("dnat P1 tcp to 203.0.113.5 port 8000-8010, 443 -> web\n")
    assert res.ok, res.sink.render()
    assert "dnat ip to 10.50.1.10 " in res.nft
    for port in (443, 8000, 8010):
        assert translate(res.policy, Packet("198.51.100.7", "203.0.113.5", port))[0].dport == port
    assert translate(res.policy, Packet("198.51.100.7", "203.0.113.5", 8011))[1] is None


def test_diff_lists_nat_changes_and_fail_on_change_counts_them(tmp_path):
    from polc.diff import nat_diff
    a, b = tmp_path / "a.pol", tmp_path / "b.pol"
    a.write_text(HEAD + "dnat P1 tcp to 203.0.113.5 port 8443 -> web port 443\n")
    b.write_text(HEAD + "dnat P1 tcp to 203.0.113.5 port 8443 -> 10.50.1.11 port 443\n")
    assert nat_diff(compile_file(str(a)).policy, compile_file(str(b)).policy)
    assert nat_diff(compile_file(str(a)).policy, compile_file(str(a)).policy) == []
    run = lambda x, y: subprocess.run([PY, "-m", "polc", "diff", str(x), str(y), "--fail-on-change"],
                                      capture_output=True, text=True, cwd=ROOT)
    assert run(a, a).returncode == 0
    r = run(a, b)
    assert r.returncode != 0 and "P1" in r.stdout


def test_query_answers_from_the_clients_side():
    from polc.query import search_nat
    pol = _c("dnat P1 tcp to 203.0.113.5 port 8443 -> web port 443\n").policy
    outside = dict(src="198.51.100.7", dst="203.0.113.5")
    assert search_nat(pol, "allow", ports="8443", **outside)
    assert not search_nat(pol, "allow", ports="8444", **outside)


def test_cli_eval_and_explain_apply_the_port_forward():
    r = subprocess.run([PY, "-m", "polc", "eval", str(EX), "--src", "192.0.2.9", "--dst", "203.0.113.5",
                        "--dport", "8443"], capture_output=True, text=True, cwd=ROOT)
    assert "=> allow (by R300) (port forward P1: forward hook sees tcp 192.0.2.9 -> 10.30.0.80:443)" in r.stdout
    r = subprocess.run([PY, "-m", "polc", "eval", str(EX), "--src", "10.20.0.9", "--dst", "198.51.100.10",
                        "--dport", "443"], capture_output=True, text=True, cwd=ROOT)
    assert "source masqueraded by M1 when it leaves eth0" in r.stdout
    r = subprocess.run([PY, "-m", "polc", "explain", str(EX), "--src", "192.0.2.9", "--dst", "203.0.113.5",
                        "--dport", "8443"], capture_output=True, text=True, cwd=ROOT)
    assert r.stdout.startswith("port forward P1")


def _netns_ok():
    return shutil.which("nft") and shutil.which("unshare") and \
        subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0


@pytest.mark.kernel
@pytest.mark.skipif(not _netns_ok(), reason="UNVERIFIED: needs unshare -n and nft")
def test_nft_accepts_and_verify_live_reads_nat(tmp_path):
    out = tmp_path / "n.nft"
    assert subprocess.run([PY, "-m", "polc", "compile", str(EX), "-o", str(out)], cwd=ROOT,
                          capture_output=True).returncode == 0
    script = (f"nft -f {out} && {PY} -m polc verify-live {EX} >/dev/null 2>&1; echo clean=$?; "
              "H=$(nft -a list chain inet polc_store_nat prerouting | grep polc:P1 | sed 's/.*# handle //'); "
              "nft replace rule inet polc_store_nat prerouting handle $H ip daddr 203.0.113.5 tcp dport 8443 "
              "counter dnat ip to 10.30.0.81:443 comment '\"polc:P1 store_nat.pol:22\"'; "
              f"{PY} -m polc verify-live {EX} 2>/dev/null | grep -c 'NAT rules in kernel'")
    r = subprocess.run(["unshare", "-n", "sh", "-c", script], capture_output=True, text=True, cwd=ROOT)
    assert r.stdout.split() == ["clean=0", "1"], r.stdout + r.stderr


@pytest.mark.kernel
@pytest.mark.skipif(not _netns_ok(), reason="UNVERIFIED: needs unshare -n and nft")
def test_nat_on_real_traffic(tmp_path):
    js = tmp_path / "fw.json"
    r = subprocess.run([PY, str(ROOT / "tools" / "refenv_forward.py"), str(FIX), "--json", str(js)],
                       capture_output=True, text=True, timeout=900, cwd=ROOT)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr
    rows = json.loads(js.read_text())["probes"]
    fwd = [x for x in rows if "dnat" in x and x["observed"][0] == "allow"]
    masq = [x for x in rows if "peer" in x and len(x["peer"]) > 2]
    plain = [x for x in rows if "peer" in x and len(x["peer"]) == 2]
    assert {x["dnat"][0] for x in fwd} == {"P1", "P2", "P3"}
    assert masq and all(x["peer"][1] == "172.31.1.1" for x in masq)       # gateway address
    assert plain and all(x["peer"][1] == x["src"] for x in plain)          # untouched source
    assert [x for x in rows if "dnat" in x and x["observed"][0] == "deny"]  # P2 from outside lan is denied
