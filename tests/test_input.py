"""`direction input`: a policy for the machine itself (hook input)."""
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from polc.compiler import compile_file, compile_text
from polc.nftgen import LOCAL_BUILTINS

INPUT_BUILTINS = LOCAL_BUILTINS["input"]
from polc.selfcheck import selfcheck

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "examples" / "server_input.pol"
HEAD = "policy t\ndirection input\ndefault deny\nstateful yes\n"
SSH = "rule SSH allow tcp from 10.0.0.0/8 to self port 22\n"


def codes(text):
    res = compile_text(text, "t.pol")
    return res, [d.code for d in res.sink.items if d.severity != "note"]


def _netns():
    return all(map(shutil.which, ("unshare", "nsenter", "nft", "ip"))) and \
        subprocess.run(["unshare", "-m", "-n", "true"], capture_output=True).returncode == 0


needs_netns = pytest.mark.skipif(not _netns(), reason="UNVERIFIED: needs root, nft and network namespaces")


def test_example_compiles_to_an_input_chain():
    res = compile_file(str(SERVER))
    assert res.ok and not res.sink.warnings
    assert "\tchain input {\n\t\ttype filter hook input priority filter; policy drop;" in res.nft
    assert "chain forward" not in res.nft
    chain = [x.strip() for x in res.nft.split("chain input {")[1].splitlines() if "comment" in x]
    assert chain[:2] == list(INPUT_BUILTINS)      # before the ct rule and before every policy rule
    assert "daddr" not in "\n".join(chain)        # `to self` needs no address


def test_forward_output_has_no_input_rules():
    res = compile_file(str(ROOT / "examples" / "pos_payments.pol"))
    assert "loopback" not in res.nft and "ipv6-discovery" not in res.nft


@pytest.mark.parametrize("change", [
    lambda t: t.replace(INPUT_BUILTINS[0], ""),
    lambda t: t.replace(INPUT_BUILTINS[1], ""),
    lambda t: t.replace('iif "lo" counter', "counter"),            # would accept everything
    lambda t: t.replace("hook input", "hook forward"),
    lambda t: t.replace("policy drop;", "policy accept;"),
])
def test_selfcheck_rejects_a_damaged_input_chain(change):
    res = compile_text(HEAD + SSH, "t.pol")
    assert not selfcheck(res.policy, res.nft)
    broken = change(res.nft)
    assert broken != res.nft and selfcheck(res.policy, broken)


def test_self_is_only_for_input_destinations():
    for text, msg in ((HEAD + "rule A allow tcp from self to any port 22\n", "only be a destination"),
                      (HEAD.replace("input", "forward") + SSH, "needs `direction input`"),
                      (HEAD + "masquerade M from 10.0.0.0/8 out eth0\n" + SSH, "needs `direction forward`")):
        res, cs = codes(text)
        assert not res.ok and "E018" in cs and msg in res.sink.render()
    res, cs = codes(HEAD + "rule A allow tcp from any to self, 10.0.0.1 port 22\n")
    assert not res.ok and cs == ["E001"]


def test_warns_when_nobody_can_reach_ssh():
    web = "rule WEB allow tcp from any to self port 443\n"
    assert codes(HEAD + web)[1] == ["W402"]
    assert codes(HEAD + web + SSH)[1] == []
    assert codes(HEAD + "rule NO deny tcp from any to self port 22\n" + SSH)[1] == ["W102", "W402"]
    assert "W402" not in codes((HEAD + web).replace("default deny", "default allow"))[1]
    assert "W402" not in codes((HEAD + web).replace("input", "forward").replace("self", "any"))[1]


def test_diff_refuses_to_mix_directions(tmp_path):
    a, b = tmp_path / "a.pol", tmp_path / "b.pol"
    a.write_text(HEAD + SSH)
    b.write_text((HEAD + SSH).replace("input", "forward").replace("self", "any"))
    r = subprocess.run([sys.executable, "-m", "polc", "diff", str(a), str(b)], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 1 and "filter different traffic" in r.stderr


def test_z3_agrees_on_the_example():
    pytest.importorskip("z3")
    sys.path.insert(0, str(ROOT / "tools"))
    import z3_crosscheck as zc
    text = SERVER.read_text()
    rep = zc.crosscheck_text(text, "server_input.pol")
    assert rep.equivalent and not rep.disagreements
    nft = compile_text(text, "server_input.pol").nft
    bad = zc.crosscheck_text(text, "server_input.pol", nft_text=nft.replace(INPUT_BUILTINS[0], ""))
    assert any("loopback" in str(d) for d in bad.disagreements)


@needs_netns
@pytest.mark.kernel
def test_real_packets_to_the_machine_itself():
    pytest.importorskip("pyroute2")
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "refenv_forward.py"), str(SERVER)],
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr
    assert "0 mismatches" in r.stdout and "hook input" in r.stdout


LIVE = r'''
set -e
export POLC_STATE_DIR="$1"; cd "$2"
ip link set lo up
polc() { "$PY" -m polc "$@"; }
polc apply examples/server_input.pol --check-cmd true
polc verify-live examples/server_input.pol
# local programs still work: a TCP connection over loopback to a port no rule allows
"$PY" - <<'P'
import socket
s = socket.create_server(("127.0.0.1", 5432)); c = socket.create_connection(("127.0.0.1", 5432), 1); print("LOOPBACK-OK")
P
h=$(nft -a list chain inet polc_server input | grep 'polc:builtin loopback' | sed 's/.*handle //')
nft delete rule inet polc_server input handle "$h"
if polc verify-live examples/server_input.pol; then echo MISSED; else echo DRIFT-SEEN; fi
nft add table ip other; nft add chain ip other fw '{ type filter hook input priority -1; policy accept; }'
nft add rule ip other fw tcp dport 443 drop
polc audit examples/server_input.pol || true
'''


@needs_netns
@pytest.mark.kernel
def test_apply_verify_and_audit_on_the_input_hook(tmp_path):
    r = subprocess.run(["unshare", "-n", "bash", "-c", LIVE, "x", str(tmp_path), str(ROOT)],
                       capture_output=True, text=True, timeout=120, env={"PY": sys.executable, "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    out = r.stdout + r.stderr
    assert r.returncode == 0, out
    assert "live table matches the policy" in out and "LOOPBACK-OK" in out
    assert "DRIFT-SEEN" in out and "lacks polc's own loopback rule" in out
    assert "W302" in out and "443" in out
