"""Independent z3 cross-check (tools/z3_crosscheck.py) against polc's own analysis and evaluator.

z3 is optional: these tests are skipped when `z3-solver` is not installed.
"""
import datetime
import random
import subprocess
import sys
from pathlib import Path

import pytest

z3 = pytest.importorskip("z3")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import z3_crosscheck as zc  # noqa: E402

TODAY = datetime.date(2026, 12, 16)
POLICIES = sorted((ROOT / "examples").glob("*.pol")) + [ROOT / "tests/fixtures/shadowed.pol",
                                                          ROOT / "tests/fixtures/nat_refenv.pol"]


def check(path, **kw):
    return zc.crosscheck_text(Path(path).read_text(), str(path), today=kw.pop("today", TODAY), **kw)


@pytest.mark.parametrize("path", POLICIES, ids=lambda p: p.name)
def test_polc_and_z3_agree_on_shipped_policies(path):
    rep = check(path, samples=150)
    assert rep.disagreements == []
    assert rep.checks > 100


def test_z3_finds_the_known_shadowed_rules():
    rep = check(ROOT / "tests/fixtures/shadowed.pol", samples=20)
    assert {r: v["z3_status"] for r, v in rep.rules.items()} == {
        "R100": "effective", "R110": "shadowed-redundant", "R120": "shadowed-conflict"}
    assert rep.rules["R120"]["z3_deciders"] == ["R100"]
    icmp = check(ROOT / "examples/store_icmp.pol", samples=20)
    assert icmp.rules["R320"]["z3_status"] == "shadowed-conflict"
    assert icmp.rules["R320"]["z3_deciders"] == ["R100", "R310"]
    assert icmp.rules["R320"]["witnesses"] == []


def test_every_reachable_rule_and_the_default_have_a_witness():
    rep = check(ROOT / "examples/store_dualstack.pol", samples=0)
    deciders = {rid for rid, _, _ in rep.classes}
    assert deciders == {"R100", "R101", "R200", "R300", "R310", "R400", "R500", "default"}
    fams = {(rid, "fd00" in pk) for rid, _, pk in rep.classes if rid == "R200"}
    assert fams == {("R200", False), ("R200", True)}  # one IPv4 and one IPv6 witness


def test_expired_rule_is_absent_for_both():
    later = check(ROOT / "examples/store_gateway.pol", today=datetime.date(2027, 2, 1), samples=50)
    assert "R900" not in later.rules and later.disagreements == []
    before = check(ROOT / "examples/store_gateway.pol", samples=20)
    assert "R900" in before.rules


def _nft(path):
    from polc.compiler import compile_text
    return compile_text(Path(path).read_text(), str(path), today=TODAY).nft


def test_a_generator_bug_that_drops_a_port_match_is_caught():
    path = ROOT / "examples/pos_payments.pol"
    broken = _nft(path).replace("tcp dport 443 ", "")
    rep = zc.crosscheck_text(path.read_text(), str(path), today=TODAY, samples=100, nft_text=broken)
    assert any(d.startswith("witness") or d.startswith("sample") for d in rep.disagreements)


def test_a_generator_bug_that_drops_the_ipv6_copy_is_caught():
    path = ROOT / "examples/store_dualstack.pol"
    lines = _nft(path).splitlines()
    broken = "\n".join(ln for ln in lines if not ("polc:R200 " in ln and "nfproto ipv6" in ln))
    rep = zc.crosscheck_text(path.read_text(), str(path), today=TODAY, samples=100, nft_text=broken)
    assert rep.disagreements


def test_a_generator_bug_in_rule_order_is_caught():
    path = ROOT / "tests/fixtures/shadowed.pol"
    lines = _nft(path).splitlines()
    i = next(k for k, ln in enumerate(lines) if "polc:R100 " in ln)
    j = next(k for k, ln in enumerate(lines) if "polc:R120 " in ln)
    lines[i], lines[j] = lines[j], lines[i]
    rep = zc.crosscheck_text(path.read_text(), str(path), today=TODAY, samples=50, nft_text="\n".join(lines))
    assert any(d.startswith("emitted") for d in rep.disagreements)
    assert any(d.startswith("status") for d in rep.disagreements)


def test_missing_ct_state_vmap_is_caught():
    path = ROOT / "examples/pos_payments.pol"
    broken = "\n".join(ln for ln in _nft(path).splitlines() if "ct state vmap" not in ln)
    rep = zc.crosscheck_text(path.read_text(), str(path), today=TODAY, samples=10, nft_text=broken)
    assert any(d.startswith("stateful") for d in rep.disagreements)


@pytest.mark.parametrize("match", ["tcp sport 80", "ip ttl 5", 'iifname "eth*"', 'iifname != "eth0"'])
def test_nft_parser_refuses_what_it_does_not_model(match):
    with pytest.raises(zc.NftParseError):
        zc.parse_nft("table inet t {\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n"
                     f'\t\t{match} accept comment "polc:X a:1"\n\t}}\n}}\n')


def test_z3_decides_ct_states_and_other_protocols():
    model = zc.Model(zc.parse_nft(_nft(ROOT / "examples/pos_payments.pol")))
    pkt = {"fam": 4, "src": "10.20.0.5", "dst": "10.50.1.10", "proto": 6, "dport": 443, "itype": 0, "ct": "new"}
    assert model.decide(pkt) == ("R200", "allow")
    assert model.decide({**pkt, "ct": "invalid"}) == ("builtin:ct-state", "deny")
    assert model.decide({**pkt, "ct": "established", "src": "1.2.3.4"}) == ("builtin:ct-state", "allow")
    assert model.decide({**pkt, "proto": 132}) == ("default", "deny")
    assert model.decide({**pkt, "fam": 6, "src": "fd00::1", "dst": "fd00::2"}) == ("default", "deny")


# ---- random policies: z3 vs polc on policies nobody wrote by hand ----
NETS4 = ["10.0.0.0/16", "10.0.0.0/24", "10.0.0.0/25", "10.0.0.128/25", "10.0.0.7", "10.0.1.0/24",
         "10.0.0.0/23", "10.0.0.64/26", "10.0.2.0/24", "10.0.0.255"]
NETS6 = ["fd00::/48", "fd00::/64", "fd00::8000:0:0:0/65", "fd00:0:0:1::/64", "fd00::7", "fd00:0:0:2::/64"]
PORTS = ["any", "22", "443", "80-90", "85", "1-1024", "1024-65535", "53", "65535", "1"]
TYPES = ["any", "echo-request", "echo-reply", "destination-unreachable", "time-exceeded", "parameter-problem"]


def random_policy(seed: int) -> str:
    r = random.Random(seed)
    dual = r.random() < 0.5
    out = [f"policy fz{seed}", "direction forward", f"default {r.choice(['allow', 'deny'])}",
           f"stateful {r.choice(['yes', 'no'])}", f"family {'dual' if dual else 'ipv4'}"]
    if r.random() < 0.3:
        out.append("log_default yes")

    def addrs(fam):
        if r.random() < 0.25:
            return "any"
        pool = (NETS4 if 4 in fam else []) + (NETS6 if 6 in fam else [])
        return ", ".join(dict.fromkeys(r.choice(pool) for _ in range(r.randint(1, 5))))

    for i in range(r.randint(2, 9)):
        proto = r.choice(["tcp", "tcp", "udp", "icmp"])
        vals = list(dict.fromkeys(r.choice(TYPES if proto == "icmp" else PORTS) for _ in range(r.randint(1, 2))))
        m = ("type " if proto == "icmp" else "port ") + ("any" if "any" in vals else ", ".join(vals))
        fam = r.choice([(4,), (6,), (4, 6)]) if dual else (4,)
        extra = (" log" if r.random() < 0.2 else "") + \
                (" expires " + r.choice(["2026-01-01", "2027-06-30"]) if r.random() < 0.2 else "")
        out.append(f"rule R{i} {r.choice(['allow', 'deny'])} {proto} from {addrs(fam)} to {addrs(fam)} {m}{extra}")
    return "\n".join(out) + "\n"


def test_random_policies_agree():
    from polc.compiler import compile_text
    checked = 0
    for seed in range(60):
        text = random_policy(seed)
        if not compile_text(text, "fz.pol", today=TODAY).ok:
            continue  # e.g. E013: a random rule whose source and destination families never meet
        rep = zc.crosscheck_text(text, "fz.pol", today=TODAY, samples=40, seed=seed)
        assert rep.disagreements == [], (text, rep.disagreements[:5])
        checked += 1
    assert checked >= 30


def test_cli_reports_agreement():
    r = subprocess.run([sys.executable, str(ROOT / "tools/z3_crosscheck.py"), str(ROOT / "tests/fixtures/shadowed.pol"),
                        "--today", "2026-12-16", "--samples", "20"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "R120       z3 shadowed-conflict   polc shadowed-conflict" in r.stdout
    assert "0 disagreement(s)" in r.stdout


PORT0 = """policy port0
direction forward
default allow
stateful no
rule R1 deny udp from 10.0.0.0/24 to any port 1-65535
rule R2 deny udp from 10.0.0.7 to any port any
"""


def test_finding_port_any_includes_port_0_is_fixed():
    """Found by this cross-check (random policy seed 554): the analysis modelled `port any` as
    1-65535, so it reported R2 as shadowed (W101). The nft rule for R2 has no dport match, so the
    kernel (and polc's own evaluator) also match UDP/TCP destination port 0 with it. Fixed: the
    analysis universe is now 0-65535, so polc and z3 agree and no `[port-0]` case remains."""
    rep = zc.crosscheck_text(PORT0, "port0.pol", today=TODAY, samples=10)
    assert rep.equivalent  # the generated nft does what the policy says
    assert rep.rules["R2"]["polc_status"] == "partial-overlap"
    assert rep.rules["R2"]["z3_status"] == "partial-overlap"
    w = rep.rules["R2"]["witnesses"][0]
    assert w["dport"] == 0
    from polc.compiler import compile_text
    from polc.evaluator import evaluate
    pol = compile_text(PORT0, "port0.pol", today=TODAY).policy
    assert evaluate(pol, zc.to_polc_packet(w)).rule_id == "R2"  # polc's own evaluator agrees with z3
    assert rep.port0 == []
    assert rep.disagreements == []


def test_equivalence_proof_catches_dropped_ipv6_copy_with_a_counterexample():
    path = ROOT / "examples/store_dualstack.pol"
    broken = "\n".join(ln for ln in _nft(path).splitlines() if not ("polc:R200 " in ln and "nfproto ipv6" in ln))
    rep = zc.crosscheck_text(path.read_text(), str(path), today=TODAY, samples=0, nft_text=broken)
    assert rep.equivalent is False
    eq = [d for d in rep.disagreements if d.startswith("equivalence")]
    assert len(eq) == 1 and "the policy picks R200" in eq[0]
