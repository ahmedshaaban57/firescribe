"""The gateway lab (lab/gateway) without any VM: its hand-written answers, its policies and its helper script."""
import importlib.util
from pathlib import Path

LAB = Path(__file__).resolve().parents[1] / "lab" / "gateway"
spec = importlib.util.spec_from_file_location("gateway_lab", LAB / "lab.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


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
    assert len(networks) == 4 and all("virtualbox__intnet" in x for x in networks)
    ports = [x for x in text.splitlines() if "forwarded_port" in x]
    assert len(ports) == 3 and all('host_ip: "127.0.0.1"' in x for x in ports)
    assert "public_network" not in text and "synced_folder \".\", \"/vagrant\", disabled: true" in text
