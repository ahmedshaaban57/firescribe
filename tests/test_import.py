"""`polc import`: Capirca/Aerleon policies -> polc, exact or refused (never silently changed)."""
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

pytest.importorskip("aerleon")
from polc.compiler import compile_text  # noqa: E402
from polc.importer import ImportError_, convert  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
IMP = ROOT / "upstream" / "import"
PY = ROOT / ".venv" / "bin" / "python"


def _pol(tmp_path, body, header="nftables inet forward"):
    d = tmp_path / "policies" / "pol"
    d.mkdir(parents=True)
    f = d / "t.pol"
    f.write_text(f'header {{\n  target:: {header}\n}}\n' + textwrap.dedent(body))
    return str(f), str(IMP / "def")


def test_scenario_policies_import_and_compile():
    for pol, defs in ((ROOT / "upstream/scenario/policies/pol/pos_forward.pol", ROOT / "upstream/scenario/def"),
                      (ROOT / "upstream/scenario6/policies/pol/dual_forward.pol", ROOT / "upstream/scenario6/def")):
        text, notes = convert(str(pol), str(defs))
        res = compile_text(text, "x.pol")
        assert res.ok, res.sink.render()


def test_store_import_translation_is_exact():
    text, notes = convert(str(IMP / "policies/pol/store_import.pol"), str(IMP / "def"), "store_import")
    res = compile_text(text, "x.pol")
    assert res.ok
    ids = [r.rule_id for r in res.policy.rules]
    assert ids == ["quarantine-block.tcp", "quarantine-block.udp", "quarantine-block.icmp", "pos-payments",
                   "pos-dns-ntp.udp", "pos-dns-ntp.tcp", "pos-printers", "monitoring-ping", "vendor-support",
                   "vendor-rest"]
    # source-exclude computed exactly: the test register is carved out of the quarantine block
    q = res.policy.rules[0].src
    import ipaddress
    assert not q.contains(ipaddress.ip_address("10.20.0.250"))
    assert q.contains(ipaddress.ip_address("10.20.0.249")) and q.contains(ipaddress.ip_address("10.20.0.128"))
    assert str(res.policy.rules[8].expires) == "2027-01-31"
    assert any("tcp-established" in n for n in notes)
    assert any("no protocol" in n for n in notes)


def test_behaviour_changing_fields_are_refused(tmp_path):
    with pytest.raises(ImportError_, match="source_port"):
        convert(str(IMP / "store_unsupported.pol"), str(IMP / "def"))


def test_accept_all_protocols_is_refused(tmp_path):
    pol, defs = _pol(tmp_path, """\
        term t1 {
          source-address:: POS_VLAN
          action:: accept
        }
        """)
    with pytest.raises(ImportError_, match="every protocol"):
        convert(pol, defs)


def test_reject_becomes_deny_with_a_note(tmp_path):
    pol, defs = _pol(tmp_path, """\
        term t1 {
          source-address:: VENDOR_NET
          protocol:: tcp
          action:: reject
        }
        """)
    text, notes = convert(pol, defs)
    assert "rule t1 deny" in text and any("reject imported as deny" in n for n in notes)


def test_cli_import_writes_nothing_when_refused(tmp_path):
    out = tmp_path / "x.pol"
    r = subprocess.run([sys.executable, "-m", "polc", "import", str(IMP / "store_unsupported.pol"),
                        "--defs", str(IMP / "def"), "-o", str(out)], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 1 and "source_port" in r.stderr and not out.exists()


def _fwd_ok():
    return all(shutil.which(x) for x in ("unshare", "nsenter", "nft")) and PY.exists() and \
        subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0


@pytest.mark.kernel
@pytest.mark.skipif(not _fwd_ok(), reason="UNVERIFIED: routed netns harness unavailable")
@pytest.mark.parametrize("raw", [None, "out-capirca-master/store_import.nft"])
def test_acceptance_imported_policy_equals_upstream_output_in_the_kernel(tmp_path, raw):
    """Same 22 connections through Capirca master's own ruleset and through polc's: the imported
    policy predicts both exactly."""
    imported = tmp_path / "store_import.pol"
    r = subprocess.run([sys.executable, "-m", "polc", "import", str(IMP / "policies/pol/store_import.pol"),
                        "--defs", str(IMP / "def"), "-o", str(imported), "--name", "store_import"],
                       capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stderr
    probes = [x for line in (IMP / "probes.txt").read_text().split() for x in ("--probe", line)]
    args = [str(PY), str(ROOT / "tools/refenv_forward.py"), str(imported), "--today", "2026-12-12"] + probes
    if raw:
        args += ["--raw-nft", str(IMP / raw)]
    r = subprocess.run(args, capture_output=True, text=True, timeout=240)
    assert r.returncode == 0 and "22 probes routed through the gateway, 0 mismatches" in r.stdout, r.stdout + r.stderr
