"""M1 (docs/COMPETITOR_STUDY.md): well-known service names help users write definitions, never hide meaning."""
import subprocess
import sys

from polc.compiler import compile_text
from polc.services import SERVICES, definition, table_text

HEAD = "policy t\ndirection forward\ndefault deny\n"


def test_undefined_well_known_name_is_still_an_error_with_exact_definition_as_help():
    res = compile_text(HEAD + "rule R1 allow tcp from any to any port https\n", "t.pol")
    assert not res.ok
    out = res.sink.render()
    assert "E004" in out and "port https = 443" in out


def test_every_table_line_compiles_as_a_definition():
    body = "".join(definition(n) + "\n" for n in SERVICES)
    rules = "".join(f"rule R{i} allow tcp from any to 10.0.0.{i + 1} port {n}\n" for i, n in enumerate(SERVICES))
    res = compile_text(HEAD + "stateful yes\n" + body + rules, "t.pol")
    assert res.ok, res.sink.render()


def test_user_definition_wins_over_table():
    res = compile_text(HEAD + "stateful yes\nport https = 8443\nrule R1 allow tcp from any to any port https\n", "t.pol")
    assert res.ok and "8443" in res.nft


def test_polc_services_command_prints_pasteable_lines():
    out = subprocess.run([sys.executable, "-m", "polc", "services"], capture_output=True, text=True, check=True).stdout
    assert out == table_text() + "\n"
    assert "port ssh = 22" in out and "port dhcp = 67, 68" in out
