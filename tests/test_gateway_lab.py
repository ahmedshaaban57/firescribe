"""The gateway lab (lab/gateway) without any VM: its hand-written answers, its policies and its helper script."""
import importlib.util
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1] / "lab" / "gateway"
spec = importlib.util.spec_from_file_location("gateway_lab", LAB / "lab.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
sys.path.insert(0, str(LAB))
import natlab  # noqa: E402

from polc.compiler import compile_text  # noqa: E402


def test_policy_gives_the_hand_written_answers():
    predicted = lab.predict(lab.POLICY)
    assert {p[0]: predicted[p[0]][0] for p in lab.PROBES} == {p[0]: p[7] for p in lab.PROBES}


def test_every_policy_rule_is_exercised_by_a_probe():
    used = {rule for _, rule in lab.predict(lab.POLICY).values()}
    assert used == {"R100", "R101", "R102", "R200", "R300", "R400", "default"}


def test_the_mistake_blocks_what_the_real_policy_allows():
    assert lab.predict(lab.POLICY)["P1"][0] == "allow"
    assert lab.predict(lab.MISTAKE)["P1"][0] == "deny"


def test_vagrantfile_only_uses_private_cables():
    text = (LAB / "Vagrantfile").read_text(encoding="utf-8")
    networks = [x for x in text.splitlines() if '"private_network"' in x]
    assert len(networks) == 5 and all("virtualbox__intnet" in x for x in networks)
    ports = [x for x in text.splitlines() if "forwarded_port" in x]
    assert len(ports) == 4 and all('host_ip: "127.0.0.1"' in x for x in ports)
    assert "public_network" not in text and "synced_folder \".\", \"/vagrant\", disabled: true" in text


def test_nat_policies_compile_and_none_really_has_no_nat():
    for which, *files in natlab.SETS:
        for f in files:
            res = compile_text(natlab.policy_text(f, which), f)
            assert res.ok, res.sink.render()
            assert bool(res.policy.nat) == (which != "none")


def test_every_nat_rule_of_the_lab_is_checked_and_every_kind_is_there():
    ids = {n.nat_id for f in ("nat.pol", "redirect.pol") for n in compile_text(natlab.policy_text(f, "right"), f).policy.nat}
    assert ids == {"S1", "N1", "M1", "HAIR", "P1", "P2", "P3", "P4", "R80"}
    kinds = {c[1].split(",")[0] for c in natlab.CHECKS}
    assert kinds == {"masquerade", "snat", "dnat", "servers in turns", "netmap", "hairpin", "redirect"}


def test_nat_answers_are_compared_strictly():
    turns = next(c for c in natlab.CHECKS if c[0] == "B1")
    want = natlab.expected(turns, 0)
    assert natlab.matches(turns, 0, want) and natlab.matches(turns, 0, want[1:] + want[:1])
    assert not natlab.matches(turns, 0, want[:1] * 8) and not natlab.matches(turns, 0, sorted(want))
    masq = natlab.CHECKS[0]
    assert natlab.expected(masq, 0) == ["server|10.50.1.254|10.50.1.10|7443"]
    assert not natlab.matches(masq, 0, ["server|10.20.0.15|10.50.1.10|7443"]) and not natlab.matches(masq, 0, ["silent"])


def test_a_ping_is_not_mistaken_for_another_one_by_its_time():
    # from the first real run: the seconds of the IPv6 ping end in 6b 00 00 00 00, which contains the mark b00000
    seen = ["fd50::254 " + "c385326b00000000a9a6000000000000" + "0001" + "b10001" * 4,
            "10.50.1.254 " + "c385326b0000000082d0000000000000" + "0000" + "b00000" * 4]
    assert natlab.ping_callers(seen, "b00000") == {"10.50.1.254"}
    assert natlab.ping_callers(seen, "b10001") == {"fd50::254"}
