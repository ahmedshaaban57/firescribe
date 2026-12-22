"""Round 3: findings from OpenWrt firewall4 and Foomuuri (docs/evidence/rea/FINDINGS.md F14-F18).

Kernel tests run only inside `unshare -n` throwaway namespaces, never the host.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

import pytest

from polc import live
from polc.compiler import compile_file, compile_text

ROOT = Path(__file__).resolve().parent.parent
ZONES = ROOT / "examples" / "store_zones.pol"
PY = sys.executable


def _netns_ok():
    return shutil.which("nft") and shutil.which("unshare") and \
        subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0


# ---------------------------------------------------------------- analysis: name the rule that decides

def test_dead_rule_is_attributed_to_the_rule_that_matches_first():
    """R450 (deny) is covered by R100 (deny). R200 (allow) also overlaps R450 but never decides any of
    its traffic because R100 comes first. Before the fix polc said W102 "opposite action R200"."""
    res = compile_file(str(ZONES))
    w = [d for d in res.sink.items if d.rule_id == "R450" and d.code.startswith("W")]
    assert [d.code for d in w] == ["W101"]
    assert "R200" not in w[0].message
    assert res.facts["R450"]["overlaps"] == ["R100"]


def test_conflict_still_reported_when_the_opposite_rule_really_decides():
    src = textwrap.dedent("""\
        policy p
        direction forward
        default deny
        stateful yes
        net a = 10.0.0.0/24
        net b = 10.9.0.1
        rule A100 allow tcp from a to b port 443
        rule A200 deny  tcp from a to b port 443
        """)
    res = compile_text(src, "p.pol")
    assert [d.code for d in res.sink.items if d.rule_id == "A200"] == ["W102"]


def test_union_of_two_deciders_both_named():
    src = textwrap.dedent("""\
        policy p
        direction forward
        default deny
        stateful yes
        net lo = 10.0.0.0/25
        net hi = 10.0.0.128/25
        net all = 10.0.0.0/24
        net b = 10.9.0.1
        rule A100 deny  tcp from lo to b port 443
        rule A200 allow tcp from hi to b port 443
        rule A300 deny  tcp from all to b port 443
        """)
    res = compile_text(src, "p.pol")
    assert res.facts["A300"]["overlaps"] == ["A100", "A200"]
    assert [d.code for d in res.sink.items if d.rule_id == "A300"] == ["W102"]


# ---------------------------------------------------------------- fail closed on a typo (fw4 skips the rule)

def test_regression_typo_in_deny_rule_blocks_the_whole_build(tmp_path):
    """OpenWrt firewall4 3722ead drops a DENY rule with one mistyped address, exits 0 and loads the rest;
    in the kernel the quarantined register then reaches the payment API (REA ev_05e4c33a). polc must
    refuse the whole policy and write nothing."""
    bad = tmp_path / "store_zones.pol"
    bad.write_text(ZONES.read_text().replace("fd00:20::8000:0:0:0/65", "fd00:20::8000::/65"))
    out = tmp_path / "out.nft"
    r = subprocess.run([PY, "-m", "polc", "compile", str(bad), "-o", str(out)], capture_output=True, text=True,
                       cwd=ROOT)
    assert r.returncode == 1
    assert "store_zones.pol:" in r.stderr and "fd00:20::8000::/65" in r.stderr
    assert not out.exists()


# ---------------------------------------------------------------- host guard

def test_live_commands_refuse_the_initial_namespace(monkeypatch):
    monkeypatch.setattr(live, "in_initial_netns", lambda: True)
    with pytest.raises(live.LiveError, match="initial network namespace"):
        live.guard_host(False)
    live.guard_host(True)  # explicit opt-in is honoured


# ---------------------------------------------------------------- apply / verify / audit in the kernel

SCENARIO = r"""
set -u
P="{py} -m polc"
export POLC_STATE_DIR=$(mktemp -d)
mark() {{ echo "@@ $1=$2"; }}
$P apply {zones} --timeout 30 >/dev/null 2>&1; mark apply1 $?
$P confirm store_zones >/dev/null; mark confirm1 $?
nft list table inet polc_store_zones | sed 's/packets [0-9]* bytes [0-9]*//' > $POLC_STATE_DIR/v1.txt
sed 's/^rule R400 .*/rule R400 allow tcp from pos_devices to legacy_printer port ipp, 9100/' {zones} > $POLC_STATE_DIR/store_zones.pol
# 1. no confirmation: the detached watchdog restores v1, even though the apply process is long gone
(setsid $P apply $POLC_STATE_DIR/store_zones.pol --timeout 2 >/dev/null 2>&1); mark apply2 $?
mark v2_loaded $(nft list table inet polc_store_zones | grep -c 9100)
sleep 4
mark v2_after_timeout $(nft list table inet polc_store_zones | grep -c 9100)
nft list table inet polc_store_zones | sed 's/packets [0-9]* bytes [0-9]*//' | cmp -s - $POLC_STATE_DIR/v1.txt; mark same_as_v1 $?
# 2. a failing check command rolls back at once
$P apply $POLC_STATE_DIR/store_zones.pol --check-cmd false >/dev/null 2>&1; mark apply_check_fail $?
mark v2_after_check_fail $(nft list table inet polc_store_zones | grep -c 9100)
# 3. a passing check command confirms
$P apply $POLC_STATE_DIR/store_zones.pol --check-cmd true >/dev/null 2>&1; mark apply_check_ok $?
mark v2_after_check_ok $(nft list table inet polc_store_zones | grep -c 9100)
# 4. verify-live: clean, then a verdict flipped by hand (comment kept), then a rule added by hand
$P verify-live $POLC_STATE_DIR/store_zones.pol >/dev/null 2>&1; mark verify_clean $?
H=$(nft -a list table inet polc_store_zones | grep 'polc:R100' | head -1 | sed 's/.*# handle //')
nft replace rule inet polc_store_zones forward handle $H ip saddr 10.20.0.128/25 meta l4proto tcp counter accept comment '"polc:R100 store_zones.pol:22"'
$P verify-live $POLC_STATE_DIR/store_zones.pol 2>/dev/null | grep -q 'kernel table gives allow by R100'; mark flipped_reported $?
$P verify-live $POLC_STATE_DIR/store_zones.pol >/dev/null 2>&1; mark verify_flipped $?
# 5. audit: no other table, then a Docker-like table that drops on the same hook
$P audit {zones} >/dev/null 2>&1; mark audit_clean $?
nft add table ip other; nft add chain ip other fw '{{ type filter hook forward priority -1; policy accept; }}'
nft add rule ip other fw tcp dport 443 drop
$P audit {zones} --structural 2>/dev/null | grep -c W301 | sed 's/^/@@ audit_w301=/'
$P audit {zones} 2>/dev/null | grep -c 'W302: .*R200 allows, ip other chain fw handle' | sed 's/^/@@ audit_w302=/'
$P audit {zones} >/dev/null 2>&1; mark audit_rc $?
# 6. a policy that does not compile changes nothing
cp $POLC_STATE_DIR/store_zones.pol $POLC_STATE_DIR/broken.pol; echo 'rule R999 allow tcp from nowhere to any port any' >> $POLC_STATE_DIR/broken.pol
before=$(nft list ruleset | md5sum)
$P apply $POLC_STATE_DIR/broken.pol >/dev/null 2>&1; mark apply_broken $?
[ "$before" = "$(nft list ruleset | md5sum)" ]; mark unchanged_after_broken $?
"""


@pytest.mark.kernel
@pytest.mark.skipif(not _netns_ok(), reason="UNVERIFIED: needs unshare -n and nft")
def test_acceptance_apply_verify_rollback_audit_in_netns():
    import re

    def host():  # the host's own tables (e.g. a CI runner's Docker rules) keep counting: compare without counters
        out = subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True).stdout
        return re.sub(r"packets \d+ bytes \d+", "packets N bytes N", out)
    host_before = host()
    script = SCENARIO.format(py=PY, zones=ZONES)
    r = subprocess.run(["unshare", "-n", "bash", "-c", script], capture_output=True, text=True, timeout=180,
                       cwd=ROOT)
    got = dict(l[3:].split("=", 1) for l in r.stdout.splitlines() if l.startswith("@@ "))
    assert got == {
        "apply1": "0", "confirm1": "0",
        "apply2": "0", "v2_loaded": "1", "v2_after_timeout": "0", "same_as_v1": "0",
        "apply_check_fail": "5", "v2_after_check_fail": "0",
        "apply_check_ok": "0", "v2_after_check_ok": "1",
        "verify_clean": "0", "flipped_reported": "0", "verify_flipped": "1",
        "audit_clean": "0", "audit_w301": "1", "audit_w302": "1", "audit_rc": "3",
        "apply_broken": "1", "unchanged_after_broken": "0",
    }, r.stdout + r.stderr
    assert host() == host_before
