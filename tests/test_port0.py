"""`port any` has no dport match in the generated nft, so it also decides TCP/UDP destination port 0.
The analysis universe for the port dimension is therefore 0-65535 (users still cannot write `port 0`)."""
import datetime
import sys
from pathlib import Path

import pytest

from polc.compiler import compile_text
from polc.diff import diff
from polc.evaluator import Packet, evaluate
from polc.ir import UNIVERSE_OF

HEADER = "policy p0\ndirection forward\ndefault deny\nstateful no\n"
ROOT = Path(__file__).resolve().parent.parent


def comp(body):
    res = compile_text(HEADER + body, "p0.pol")
    assert res.ok, res.sink.render()
    return res


def warn_codes(res, rule):
    return [d.code for d in res.sink.items if getattr(d, "rule_id", None) == rule]


@pytest.mark.parametrize("proto,first", [
    ("tcp", "1-65535"), ("udp", "1-65535"), ("tcp", "1-1000, 1001-65535"), ("udp", "1-1000, 1001-65535")])
def test_port_any_after_full_range_still_decides_port_0(proto, first):
    res = comp(f"rule A allow {proto} from any to any port {first}\nrule B deny {proto} from any to any port any\n")
    assert "W101" not in warn_codes(res, "B") and "W102" not in warn_codes(res, "B")
    f = res.facts["B"]
    assert f["status"] == "partial-overlap"
    assert f["overlaps"] == ["A"]
    assert f["effective_region"].endswith("port 0")  # B decides only port 0
    assert "port 0" in "".join(d.message for d in res.sink.items if d.code == "N201")


def test_port_any_then_full_range_is_still_shadowed():
    res = comp("rule A allow tcp from any to any port any\nrule B allow tcp from any to any port 1-65535\n")
    assert "W101" in warn_codes(res, "B")
    assert res.facts["B"]["status"] == "shadowed-redundant"


def test_universe_and_user_port_0_validation():
    assert UNIVERSE_OF["tcp"] == UNIVERSE_OF["udp"] == (0, 65535)
    res = compile_text(HEADER + "rule A allow tcp from any to any port 0\n", "p0.pol")
    assert not res.ok  # users still cannot write port 0


def test_evaluator_port_0_matches_port_any_only():
    pol = comp("rule A allow tcp from any to any port any\n").policy
    assert evaluate(pol, Packet("10.0.0.1", "10.0.0.2", 0, "tcp")).rule_id == "A"
    pol = comp("rule A allow tcp from any to any port 1-65535\n").policy
    assert evaluate(pol, Packet("10.0.0.1", "10.0.0.2", 0, "tcp")).rule_id != "A"
    assert evaluate(pol, Packet("10.0.0.1", "10.0.0.2", 1, "tcp")).rule_id == "A"


def test_diff_shows_port_0_only_change():
    old = comp("rule A allow tcp from any to any port 1-65535\n").policy
    new = comp("rule A allow tcp from any to any port any\n").policy
    changes = diff(old, new)
    assert len(changes) == 1
    c = changes[0]
    assert c.old == ("deny", "default") and c.new == ("allow", "A")
    assert c.example.dport == 0 and c.example.proto == "tcp"
    assert all(r[2] == (0, 0) for r in c.regions)


def test_selfcheck_probes_port_0_for_port_any():
    from polc.selfcheck import boundary_probes
    any_pol = comp("rule A allow tcp from any to any port any\n").policy
    rng_pol = comp("rule A allow tcp from any to any port 80\n").policy
    assert any(p.dport == 0 for p in boundary_probes(any_pol))
    assert not any(p.dport == 0 for p in boundary_probes(rng_pol))


def test_z3_crosscheck_reports_no_port0_disagreement():
    pytest.importorskip("z3")
    sys.path.insert(0, str(ROOT / "tools"))
    import z3_crosscheck as zc
    text = HEADER + "rule A allow tcp from any to any port 1-65535\nrule B deny tcp from any to any port any\n"
    rep = zc.crosscheck_text(text, "p0.pol", today=datetime.date(2026, 12, 16), samples=20)
    assert rep.equivalent
    assert rep.port0 == [] and rep.disagreements == []
    assert rep.rules["B"]["polc_status"] == rep.rules["B"]["z3_status"] == "partial-overlap"
