import ipaddress
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from polc.compiler import compile_file, compile_text
from polc.evaluator import Packet, evaluate

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "examples" / "pos_payments.pol"
FIX = ROOT / "tests" / "fixtures"

HEADER = """policy t
direction forward
default deny
stateful yes
"""


def codes(res, severity=None):
    return [d.code for d in res.sink.items if severity is None or d.severity == severity]


def ok(text):
    res = compile_text(HEADER + text, "t.pol")
    assert res.ok, res.sink.render()
    return res


def err(text, code, line=None, col=None, header=HEADER):
    res = compile_text(header + text, "t.pol")
    assert not res.ok and res.nft is None
    hits = [d for d in res.sink.errors if d.code == code]
    assert hits, res.sink.render()
    if line is not None:
        assert hits[0].loc.line == line + header.count("\n"), res.sink.render()
    if col is not None:
        assert hits[0].loc.col == col, res.sink.render()
    assert hits[0].help, "every error must say how to fix it"
    return hits[0]


# ---------------------------------------------------------------- fixtures --

@pytest.fixture(scope="module")
def sample():
    res = compile_file(str(SAMPLE))
    assert res.ok, res.sink.render()
    return res


def test_allowed_payment_request(sample):
    d = evaluate(sample.policy, Packet("10.20.0.15", "10.50.1.10", 443))
    assert (d.action, d.rule_id) == ("allow", "R200")


def test_denied_destination(sample):
    d = evaluate(sample.policy, Packet("10.20.0.15", "8.8.8.8", 443))
    assert (d.action, d.rule_id) == ("deny", "default")
    d = evaluate(sample.policy, Packet("10.20.0.15", "10.50.1.11", 443))  # neighbour of payment host
    assert (d.action, d.rule_id) == ("deny", "default")


def test_denied_port(sample):
    for port in (80, 22, 442, 444, 8443):
        d = evaluate(sample.policy, Packet("10.20.0.15", "10.50.1.10", port))
        assert (d.action, d.rule_id) == ("deny", "default"), port


def test_non_tcp_gets_default(sample):
    d = evaluate(sample.policy, Packet("10.20.0.15", "10.50.1.10", 443, proto="udp"))
    assert d == evaluate(sample.policy, Packet("10.20.0.15", "10.50.1.10", 443, proto="udp"))
    assert (d.action, d.rule_id) == ("deny", "default")


def test_fully_shadowed_rule_detected():
    res = compile_file(str(FIX / "shadowed.pol"))
    assert res.ok  # warnings do not block by default
    w = {d.rule_id: d.code for d in res.sink.warnings if d.rule_id}
    assert w == {"R110": "W101", "R120": "W102"}
    assert res.facts["R110"]["status"] == "shadowed-redundant"
    assert res.facts["R120"]["status"] == "shadowed-conflict"
    # The evaluator agrees: register_7 is always decided by R100.
    d = evaluate(res.policy, Packet("10.20.0.7", "10.50.1.10", 443))
    assert d.rule_id == "R100"
    # Shadowed rules are still emitted (traceable) but flagged in the output.
    assert "polc:R110 shadowed.pol:13" in res.nft
    assert "# WARNING: shadowed-conflict" in res.nft


def test_strict_mode_blocks_shadowed_rules():
    res = compile_file(str(FIX / "shadowed.pol"), strict=True)
    assert res.nft is None


def test_partial_overlap_still_has_effect(sample):
    assert sample.facts["R200"]["status"] == "partial-overlap"
    assert sample.facts["R200"]["overlaps"] == ["R100"]
    assert "10.20.0.0/25" in sample.facts["R200"]["effective_region"]
    assert [d.code for d in sample.sink.items if d.rule_id == "R200"] == ["N201"]
    assert not sample.sink.warnings
    # Overlap region goes to R100, the rest still reaches R200.
    assert evaluate(sample.policy, Packet("10.20.0.200", "10.50.1.10", 443)).rule_id == "R100"
    assert evaluate(sample.policy, Packet("10.20.0.100", "10.50.1.10", 443)).rule_id == "R200"


# ------------------------------------------------------------ boundaries --

@pytest.mark.parametrize("ip,expected", [
    ("10.20.0.0", "R200"),      # network address of pos_devices, outside quarantine
    ("10.20.0.127", "R200"),    # last address before the quarantine /25
    ("10.20.0.128", "R100"),    # first quarantined address
    ("10.20.0.255", "R100"),    # broadcast address of the /24 (in quarantine)
    ("10.19.255.255", "default"),  # one below the /24
    ("10.20.1.0", "default"),      # one above the /24
])
def test_source_boundaries(sample, ip, expected):
    assert evaluate(sample.policy, Packet(ip, "10.50.1.10", 443)).rule_id == expected


@pytest.mark.parametrize("dst,expected", [
    ("10.50.1.10", "allow"), ("10.50.1.9", "deny"), ("10.50.1.11", "deny"),
])
def test_destination_host_boundaries(sample, dst, expected):
    assert evaluate(sample.policy, Packet("10.20.0.1", dst, 443)).action == expected


def test_extreme_addresses_and_ports():
    res = ok("rule A allow tcp from 0.0.0.0/0 to 255.255.255.255 port 1, 65535\n")
    p = res.policy
    assert evaluate(p, Packet("0.0.0.0", "255.255.255.255", 1)).rule_id == "A"
    assert evaluate(p, Packet("255.255.255.255", "255.255.255.255", 65535)).rule_id == "A"
    assert evaluate(p, Packet("1.2.3.4", "255.255.255.254", 1)).rule_id == "default"
    assert evaluate(p, Packet("1.2.3.4", "255.255.255.255", 2)).rule_id == "default"
    assert "ip saddr 0.0.0.0/0" in res.nft


def test_port_range_edges():
    p = ok("rule A allow tcp from any to any port 8443-8445\n").policy
    assert [evaluate(p, Packet("1.1.1.1", "2.2.2.2", x)).action for x in (8442, 8443, 8445, 8446)] == \
        ["deny", "allow", "allow", "deny"]


# -------------------------------------------------------------- ordering --

ORDER_A = """net lan = 10.0.0.0/8
net host = 10.1.2.3
rule DENY_HOST deny tcp from host to any port any
rule ALLOW_LAN allow tcp from lan to any port 443
"""


def test_first_match_wins_and_order_matters():
    a = ok(ORDER_A)
    swapped = "\n".join([ORDER_A.splitlines()[i] for i in (0, 1, 3, 2)]) + "\n"
    b = ok(swapped)
    pkt = Packet("10.1.2.3", "8.8.8.8", 443)
    assert evaluate(a.policy, pkt) .rule_id == "DENY_HOST"
    assert evaluate(b.policy, pkt).rule_id == "ALLOW_LAN"
    # Swapped order makes DENY_HOST unreachable for port 443 only: partial overlap, not shadow.
    assert b.facts["DENY_HOST"]["status"] == "partial-overlap"
    # Generated rules appear in policy order.
    ids = re.findall(r'comment "polc:(\S+) ', a.nft)
    assert ids[-2:] == ["DENY_HOST", "ALLOW_LAN"]
    ids = re.findall(r'comment "polc:(\S+) ', b.nft)
    assert ids[-2:] == ["ALLOW_LAN", "DENY_HOST"]


def test_shadow_by_union_of_earlier_rules():
    r = ok("""rule A allow tcp from 10.0.0.0/25 to any port 443
rule B allow tcp from 10.0.0.128/25 to any port 443
rule C allow tcp from 10.0.0.0/24 to any port 443
""")
    assert r.facts["C"]["status"] == "shadowed-redundant"
    assert set(r.facts["C"]["overlaps"]) == {"A", "B"}


def test_default_allow_policy():
    res = compile_text("policy t\ndirection forward\ndefault allow\nstateful no\n"
                       "rule X deny tcp from any to 10.9.9.9 port 22\n", "t.pol")
    assert res.ok
    assert "policy accept;" in res.nft and "ct state" not in res.nft
    assert evaluate(res.policy, Packet("1.1.1.1", "10.9.9.9", 22)).action == "deny"
    assert evaluate(res.policy, Packet("1.1.1.1", "10.9.9.9", 23)).action == "allow"


# ------------------------------------------------------------ validation --

def test_missing_default_is_error():
    e = err("", "E009", header="policy t\ndirection forward\n")
    assert "default" in e.message


def test_missing_direction_is_error():
    err("", "E009", header="policy t\ndefault deny\n")


def test_unsupported_direction():
    err("", "E008", header="policy t\ndirection prerouting\ndefault deny\n")


def test_unknown_name_with_suggestion_and_location():
    e = err("net pos = 10.0.0.0/24\nrule A allow tcp from poss to any port 443\n", "E004", line=2, col=23)
    assert "did you mean 'pos'" in e.help


def test_undefined_well_known_port_hint():
    e = err("rule A allow tcp from any to any port ssh\n", "E004")
    assert "port ssh = 22" in e.help


def test_host_bits_set():
    e = err("net n = 10.20.0.5/24\n", "E006", line=1, col=9)
    assert "10.20.0.0/24" in e.help


@pytest.mark.parametrize("cidr", ["10.0.0.256", "10.0.0.0/33", "10.0.0", "010.0.0.1"])
def test_invalid_cidr(cidr):
    err(f"net n = {cidr}\n", "E005")


@pytest.mark.parametrize("port,code", [("0", "E007"), ("65536", "E007"), ("90-80", "E007"), ("4x3", "E007")])
def test_invalid_ports(port, code):
    err(f"port p = {port}\n", code)


def test_duplicate_rule_id():
    e = err("rule A allow tcp from any to any port 1\nrule A deny tcp from any to any port 2\n", "E010", line=2)
    assert e.notes and e.notes[0][0].line == 1 + HEADER.count("\n")


def test_duplicate_name():
    err("net a = 10.0.0.0/8\nport a = 443\n", "E003", line=2)


def test_type_confusion():
    err("port https = 443\nrule A allow tcp from https to any port 443\n", "E004")
    err("net lan = 10.0.0.0/8\nrule A allow tcp from any to any port lan\n", "E004")


@pytest.mark.parametrize("text,code", [
    ("rule A allow dccp from any to any port 53\n", "E008"),
    ("rule A allow icmp from any to any port any\n", "E014"),
    ("rule A refuse tcp from any to any port 1\n", "E001"),
    ("net v6 = 2001:db8::/32\n", "E008"),
    ("rule A allow tcp from fe80::1 to any port 1\n", "E008"),
    ("log all\n", "E008"),
    ("dnat to 1.2.3.4\n", "E001"),
    ("include other.pol\n", "E021"),
    ("frobnicate\n", "E002"),
    ("rule A allow tcp from any to any\n", "E001"),        # port clause is mandatory
    ("rule A allow tcp from any, 10.0.0.0/8 to any port 1\n", "E001"),
    ("rule A allow tcp from 10.0.0.1 10.0.0.2 to any port 1\n", "E001"),
    ("rule 1A allow tcp from any to any port 1\n", "E011"),
    ("net Bad = 10.0.0.0/8\n", "E011"),
])
def test_unsupported_or_malformed_rejected_before_output(text, code):
    err(text, code)


def test_errors_are_all_reported_in_one_run():
    res = compile_file(str(FIX / "invalid.pol"))
    assert res.nft is None
    assert len(res.sink.errors) >= 14
    assert {"E001", "E002", "E004", "E005", "E006", "E007", "E008", "E010", "E011"} <= set(codes(res, "error"))


def test_unused_definition_warning():
    res = ok("net spare = 10.0.0.0/8\nrule A allow tcp from any to any port 1\n")
    assert "W103" in codes(res, "warning")


# ------------------------------------------------------------- generator --

def test_output_is_deterministic_and_traceable(sample):
    again = compile_file(str(SAMPLE))
    assert again.nft == sample.nft
    for r in sample.policy.rules:
        assert f'comment "polc:{r.rule_id} pos_payments.pol:{r.loc.line}"' in sample.nft
    assert "type filter hook forward priority filter; policy drop;" in sample.nft
    # Every policy rule is IPv4-scoped, so IPv6 falls to the default policy.
    for line in sample.nft.splitlines():
        if 'comment "polc:R' in line:
            assert line.strip().startswith("meta nfproto ipv4 ")


def test_golden_output(sample):
    golden = (ROOT / "examples" / "pos_payments.nft").read_text()
    assert sample.nft == golden, "regenerate with: python3 -m polc compile examples/pos_payments.pol -o examples/pos_payments.nft"


# --- differential check: re-read generated rules and compare to the evaluator ---

def _nft_model(text):
    default = "allow" if "policy accept;" in text else "deny"
    rules = []

    def parse_set(v):
        return [x.strip() for x in v.strip("{} ").split(",")]

    for line in text.splitlines():
        m = re.search(r'comment "polc:(\S+) ', line)
        if not m or "builtin" in m.group(1):
            continue
        sa = re.search(r"ip saddr (\{[^}]*\}|\S+)", line)
        da = re.search(r"ip daddr (\{[^}]*\}|\S+)", line)
        dp = re.search(r"tcp dport (\{[^}]*\}|\S+)", line)
        verdict = "allow" if " accept " in line else "deny"
        nets = lambda g: None if g is None else [ipaddress.IPv4Network(x) for x in parse_set(g.group(1))]
        ports = None
        if dp:
            ports = []
            for x in parse_set(dp.group(1)):
                lo, _, hi = x.partition("-")
                ports.append((int(lo), int(hi or lo)))
        rules.append((m.group(1), verdict, nets(sa), nets(da), ports))

    def run(src, dst, port):
        s, d = ipaddress.IPv4Address(src), ipaddress.IPv4Address(dst)
        for rid, v, sn, dn, ps in rules:
            if (sn is None or any(s in n for n in sn)) and (dn is None or any(d in n for n in dn)) \
                    and (ps is None or any(lo <= port <= hi for lo, hi in ps)):
                return v, rid
        return default, "default"
    return run


@pytest.mark.parametrize("path", [SAMPLE, FIX / "shadowed.pol"])
def test_generated_rules_match_reference_evaluator(path):
    res = compile_file(str(path))
    run = _nft_model(res.nft)
    srcs = ["10.20.0.0", "10.20.0.7", "10.20.0.127", "10.20.0.128", "10.20.0.255", "10.19.255.255",
            "10.20.1.0", "192.168.1.1"]
    dsts = ["10.50.1.9", "10.50.1.10", "10.50.1.11", "8.8.8.8"]
    for s in srcs:
        for d in dsts:
            for p in (1, 22, 442, 443, 444, 65535):
                ref = evaluate(res.policy, Packet(s, d, p))
                assert run(s, d, p) == (ref.action, ref.rule_id), (s, d, p)


# ------------------------------------------------------------------- CLI --

def _cli(*args, cwd=ROOT):
    return subprocess.run([sys.executable, "-m", "polc", *args], cwd=cwd, capture_output=True, text=True)


def test_cli_writes_nothing_on_error(tmp_path):
    out = tmp_path / "out.nft"
    r = _cli("compile", str(FIX / "invalid.pol"), "-o", str(out))
    assert r.returncode == 1
    assert not out.exists()
    assert "no ruleset produced" in r.stderr


def test_cli_eval():
    r = _cli("eval", str(SAMPLE), "--src", "10.20.0.15", "--dst", "10.50.1.10", "--dport", "443")
    assert r.returncode == 0 and "allow (by R200)" in r.stdout


def test_source_never_invokes_nft_loader():
    """The compiler must not shell out at all (offline, host firewall untouched). The only module that
    runs nft is polc/live.py (apply/verify-live/audit): it is imported lazily by those commands only,
    (polc/doctor.py runs `nft --version` and loads one table inside `unshare -n` to test the kernel)
    and refuses the host's initial network namespace unless --allow-host is given."""
    for f in (ROOT / "polc").glob("*.py"):
        if f.name == "live.py":
            src = f.read_text()
            assert "guard_host(allow_host)" in src and "os.system" not in src
            continue
        if f.name == "deploy.py":  # `polc install`: runs ssh to the machines the user names, never nft here
            src = f.read_text()
            assert '["nft"' not in src.replace('shlex.join(["nft", *args])', "") and "os.system" not in src
            continue
        if f.name == "doctor.py":  # only reads versions; its one nft change happens in a throwaway netns
            src = f.read_text()
            import re
            calls = re.findall(r'_run\(([^)]*)\)', src)
            assert all('"nft"' not in c or c.startswith('"nft", "--version"') or c.startswith('"unshare", "-n", "nft"')
                       for c in calls), calls
            assert "os.system" not in src
            continue
        src = f.read_text()
        assert "subprocess" not in src and "os.system" not in src, f
    cli = (ROOT / "polc" / "cli.py").read_text()
    assert all(f"\n{x}" not in cli for x in ("from .live", "from .deploy", "from . import live", "from . import deploy"))  # lazy import only


# ------------------------------------------------- nft syntax (check-only) --

def _nft_check_cmd():
    nft = shutil.which("nft")
    if not nft:
        return None
    if shutil.which("unshare") and subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0:
        return ["unshare", "-n", nft, "-c", "-f"]  # private, empty network namespace
    return None


@pytest.mark.parametrize("path", [SAMPLE, FIX / "shadowed.pol"])
def test_nft_check_only_validation(path, tmp_path):
    cmd = _nft_check_cmd()
    if cmd is None:
        pytest.skip("UNVERIFIED: nft or an isolated network namespace is not available")
    out = tmp_path / "out.nft"
    out.write_text(compile_file(str(path)).nft)
    r = subprocess.run(cmd + [str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
