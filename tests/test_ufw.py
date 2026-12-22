"""ufw 0.36.2 (Ubuntu's firewall manager) on the zone task, run for real in throwaway namespaces.

These are upstream-comparison tests (docs/evidence/rea/FINDINGS.md F25-F28). They need ufw and iptables-nft
installed and skip otherwise; ufw only ever runs inside `unshare -m -n` with private copies of
/etc/ufw and /etc/default/ufw (upstream/zones/ufw/run.sh refuses the host namespace).
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ZONES = ROOT / "examples" / "store_zones.pol"
UFW = ROOT / "upstream" / "zones" / "ufw" / "run.sh"
PY = sys.executable

ok = shutil.which("ufw") and shutil.which("iptables") and shutil.which("unshare") and \
    subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0
pytestmark = [pytest.mark.kernel, pytest.mark.skipif(not ok, reason="UNVERIFIED: needs ufw, iptables-nft, netns")]


def _fwd(*args, timeout=900):
    return subprocess.run([PY, str(ROOT / "tools" / "refenv_forward.py"), str(ZONES), *args],
                          capture_output=True, text=True, timeout=timeout, cwd=ROOT)


def test_ufw_typo_drops_only_the_quarantine_rule_and_lets_the_device_through():
    r = _fwd("--setup-cmd", f"bash {UFW} typo", "--probe", "10.20.0.200,10.50.1.10,443",
             "--probe", "10.20.0.15,10.50.1.10,443")
    assert "ERROR: Bad source address" in r.stdout and "enable exit=0" in r.stdout
    assert "DIFF tcp     10.20.0.200 ->      10.50.1.10:443   predicted deny  by R100     observed allow" in r.stdout


def test_audit_names_the_flow_ufw_drops_and_the_kernel_agrees(tmp_path):
    js = tmp_path / "x.json"
    r = _fwd("--extra-cmd", f"UFW_SKIP=R400 bash {UFW}", "--probe", "10.20.0.15,10.20.0.40,631",
             "--probe", "10.20.0.15,10.50.1.10,443", "--json", str(js))
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr
    rows = {(x["src"], x["dport"]): x for x in json.loads(js.read_text())["probes"]}
    assert rows[("10.20.0.15", 631)]["polc"][0] == "allow"
    assert rows[("10.20.0.15", 631)]["observed"][0] == "deny"
    assert rows[("10.20.0.15", 631)]["predicted"] == ["deny", "ip filter chain FORWARD policy drop"]


def test_audit_reads_iptables_nft_conntrack_and_flags_ipv6_off(tmp_path):
    out = tmp_path / "z.nft"
    subprocess.run([PY, "-m", "polc", "compile", str(ZONES), "-o", str(out)], cwd=ROOT, capture_output=True)
    r = subprocess.run(["unshare", "-m", "-n", "--propagation", "private", "sh", "-c",
                        f"bash {UFW} >/dev/null; nft -f {out}; {PY} -m polc audit {ZONES} --json {tmp_path}/a.json"],
                       capture_output=True, text=True, cwd=ROOT, timeout=300)
    found = {(f["family"], f["code"]) for f in json.loads((tmp_path / "a.json").read_text())}
    assert ("ip", "N304") in found        # ct state via xt conntrack read from nft's text translation
    assert ("ip6", "W302") in found       # IPV6=no: ufw sets ip6 FORWARD policy DROP
