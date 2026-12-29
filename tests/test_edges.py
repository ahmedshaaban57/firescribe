"""Edges that no other test noticed when bugs were put in on purpose (tools/mutate.py). One test for each kind of miss."""
import datetime
import ipaddress
import subprocess
import sys
from pathlib import Path

import pytest

from polc import ir
from polc.compiler import compile_file, compile_text
from polc.diff import diff, option_diff, render
from polc.selfcheck import selfcheck

ROOT = Path(__file__).resolve().parents[1]
TODAY = datetime.date(2026, 12, 14)
HEAD = "policy t\ndirection forward\ndefault deny\n"
NAMES = "net a = 10.1.0.0/24\nnet b = 10.2.0.10\n"


def comp(body, head=HEAD):
    return compile_text(head + NAMES + body, "t.pol", today=TODAY)


def codes(r):
    return [d.code for d in r.sink.errors]


def test_icmp_numbers_are_those_of_the_standard():
    assert ir.ICMP_TYPES == {"echo-reply": 0, "destination-unreachable": 3, "echo-request": 8, "time-exceeded": 11, "parameter-problem": 12}


@pytest.mark.parametrize("change", [
    lambda t: "\n".join(x for x in t.splitlines() if "builtin log-default" not in x) + "\n",       # the log line is gone
    lambda t: t.replace("size 65535; flags dynamic", "size 65535; flags interval", 1),             # the counter set is another kind of set
    lambda t: t.replace("28799", "28800", 1) if "28799" in t else t.replace(':59"', ':58"', 1)])   # hours that end inside a minute
def test_selfcheck_notices(change):
    r = comp("timezone utc+2\nlog_default yes\ntime day = daily 04:00-10:00\nrule A allow tcp from a to b port 80 during day limit 5/minute each log\n")
    assert r.ok, r.sink.render()
    broken = change(r.nft)
    assert broken != r.nft
    assert not selfcheck(r.policy, r.nft) and selfcheck(r.policy, broken)


def test_the_family_of_an_icmp_line_is_the_family_of_its_type():
    r = compile_text("policy t\ndirection forward\ndefault deny\nfamily dual\nrule P allow icmp from any to any type echo-request\n", "t.pol")
    assert r.ok and not selfcheck(r.policy, r.nft)
    one = "\n".join(x for x in r.nft.splitlines() if "icmpv6 type" not in x)
    assert one != r.nft.rstrip("\n") and selfcheck(r.policy, one)       # IPv6 ping is no longer allowed


@pytest.mark.parametrize("n,ok", [(1, True), (65535, True), (0, False), (65536, False)])
def test_how_many_connections_a_rule_may_count(n, ok):
    assert comp(f"rule A allow tcp from a to b port 80 connections {n}\n").ok is ok


@pytest.mark.parametrize("zone,ok", [("utc", True), ("utc+14", True), ("utc-14", True), ("utc+14:30", False), ("utc+15", False), ("soon", False)])
def test_clocks_that_exist(zone, ok):
    assert (codes(comp(f"timezone {zone}\nrule A allow tcp from a to b port 80\n")) == []) is ok


def test_one_mistake_is_reported_once():
    assert len(codes(comp("net c = 10.1.0.0/99\nrule A allow tcp from c to b port 80\nrule B allow tcp from c to b port 81\n"))) == 1
    r = comp("rule A allow tcp from a to b port 80 expires tomorrow\nrule B allow tcp from a to b port 81\n")
    assert codes(r) == ["E012"] and r.nft is None


def test_an_unknown_port_after_the_arrow_is_reported():
    r = comp("dnat P tcp to 203.0.113.5 port 80 -> 10.2.0.10 port nowhere\nrule A allow tcp from any to b port any\n")
    assert codes(r) == ["E004"] and r.nft is None


def test_two_forwards_of_one_port_on_different_cards_do_not_meet():
    two = "dnat P tcp to 203.0.113.5 port 80 in {} -> 10.2.0.10\ndnat Q tcp to 203.0.113.5 port 80 in {} -> 10.2.0.11\nrule A allow tcp from any to any port 80\n"
    apart, same = comp(two.format("eth0", "eth1")), comp(two.format("eth0", "eth0"))
    assert apart.ok and "polc:Q " in apart.nft, apart.sink.render()
    assert codes(same) and "Q" in same.sink.render()


def test_a_missing_included_file_stops_the_policy(tmp_path):
    p = tmp_path / "p.pol"
    p.write_text(HEAD + NAMES + "include gone.pol\nrule A allow tcp from a to b port 80\n")
    r = compile_file(p)
    assert codes(r) == ["E021"] and r.nft is None and "gone.pol" in r.sink.render()


def test_the_report_of_a_change_counts_both_kinds():
    old = comp("rule A allow tcp from a to b port 80\n").policy
    new = comp("rule N allow tcp from a to b port 80\nrule C allow tcp from a to b port 81\n").policy
    text = render(diff(old, new), old, new)
    assert "reachability changes: 1\n" in text and "same decision, different responsible rule: 1" in text
    assert text.count("CHANGED") == 1 and text.count("RULE ") == 1


def test_messages_name_what_they_mean():
    dual = compile_text("policy t\ndirection forward\ndefault deny\nfamily dual\nrule A allow tcp from any to any port 80\nrule B allow tcp from any to any port any\n", "t.pol")
    text = dual.sink.render()
    assert "tcp src any -> dst any port 0-79" in text and "ipv6 tcp src any6 -> dst any6" in text
    wide = comp("rule W allow tcp from any to b port any\nrule S allow tcp from any to a port ssh\nport ssh = 22\n").sink.render()
    assert "opens every port, also SSH" in wide and "opens SSH to everyone" in wide


def test_a_packet_without_ports_is_written_without_one():
    out = subprocess.run([sys.executable, "-m", "polc", "explain", str(ROOT / "examples/store_router.pol"), "--src", "10.20.0.5", "--dst", "10.30.0.80",
                          "--proto", "esp", "--in", "lan", "--out", "dmz"], capture_output=True, text=True, cwd=ROOT)
    assert ":None" not in out.stdout + out.stderr and out.returncode in (0, 1)


def test_a_redirect_is_described_with_its_card():
    r = compile_text("policy t\ndirection input\ndefault deny\nrule A allow tcp from any to self port 8080\nredirect R tcp to self port 80 in eth0 -> port 8080\n", "t.pol")
    s = compile_text("policy t\ndirection input\ndefault deny\nrule A allow tcp from any to self port 8080\nredirect R tcp to self port 80 -> port 8080\n", "t.pol")
    assert "in eth0" in str(r.policy.nat[0]) and " in " not in str(s.policy.nat[0])


@pytest.mark.parametrize("body, says", [
    ("zone lan = eth1\nrule A allow tcp from lan, a to b port 80\n", "'lan' is a zone and 'a' is not"),
    ("zone lan = eth1\nrule A allow tcp from a, lan to b port 80\n", "'lan' is a zone and 'a' is not")])
def test_a_list_that_mixes_a_zone_and_addresses_names_both(body, says):
    r = comp(body)
    assert codes(r) == ["E019"] and says in r.sink.render()


def test_a_name_that_is_not_allowed_is_not_kept():
    r = comp("net tcp = 10.3.0.0/24\nrule A allow tcp from a to b port 80\n")
    assert codes(r) == ["E011"] and "W103" not in [d.code for d in r.sink.items]


def test_a_server_of_load_balancing_that_is_not_one_machine_is_refused():
    r = comp("dnat WEB tcp to 192.0.2.1 port 80 -> b, a\nrule A allow tcp from any to b port 80\n")
    assert not r.ok and r.nft is None


def test_everything_but_all_addresses_except_the_last():
    from polc.validate import _all_but
    top = ipaddress.ip_address("255.255.255.255")
    rest = tuple(ipaddress.summarize_address_range(ipaddress.ip_address("0.0.0.0"), top - 1))
    assert [str(n) for n in _all_but(rest) if n.version == 4] == ["255.255.255.255/32"]


def test_a_forward_through_a_zone_is_not_called_partly_blocked():
    """What is blocked towards other cards says nothing about a server that sits behind one card."""
    head = "zone wan = eth0\nzone dmz = eth2\n"
    r = comp(head + "dnat WEB tcp to 192.0.2.1 port 80 in wan -> b\nrule A allow tcp from wan to b in dmz port 80\nrule Z allow tcp from any to b port 443\n")
    assert r.ok, r.sink.render()
    assert not {"W401", "N401"} & {d.code for d in r.sink.items}, r.sink.render()


def test_selfcheck_reads_a_line_that_names_only_an_address():
    from polc.selfcheck import read_rules
    for word, fam in (("ip saddr 10.0.0.0/8", 4), ("ip6 saddr 2001:db8::/32", 6)):
        r = comp("rule A allow all from a to b\n")
        line = next(x for x in r.nft.splitlines() if "polc:A" in x and "accept" in x)
        text = r.nft.replace(line, f'\t\t{word} counter accept comment "polc:A t.pol:6"')
        assert read_rules(text)[1][0]["fams"] == {fam}, line


@pytest.mark.parametrize("target", ["any", "dmz"])
def test_a_port_forward_needs_one_address_not_anywhere_or_a_zone(target):
    r = comp(f"zone dmz = eth2\ndnat WEB tcp to 192.0.2.1 port 80 -> {target}\nrule A allow tcp from any to b port 80\n")
    assert codes(r) == ["E016"] and f"cannot be '{target}'" in r.sink.render()


def test_a_shared_count_over_both_ip_versions_is_mentioned():
    names = "net c = 10.1.0.0/24, 2001:db8:1::/64\nnet d = 10.2.0.9, 2001:db8:2::9\n"
    r = comp(names + "rule A allow tcp from c to d port 80 connections 5\n", HEAD + "family dual\n")
    assert r.ok, r.sink.render()
    assert "N502" in [d.code for d in r.sink.items]


@pytest.mark.parametrize("direction, to", [("forward", "b"), ("input", "self")])
def test_antispoof_compiles_and_a_changed_line_is_noticed(direction, to):
    r = comp(f"antispoof yes\ntimezone utc+2\nrule A allow tcp from a to {to} port 80\n", f"policy t\ndirection {direction}\ndefault deny\n")
    assert r.ok and "oif missing" in r.nft, r.sink.render()
    assert not selfcheck(r.policy, r.nft) and selfcheck(r.policy, r.nft.replace("oif missing", "oif exists"))


def test_the_file_says_which_clock_the_policy_uses():
    r = comp("timezone utc+2\ntime day = daily 09:00-10:00\nrule A allow tcp from a to b port 80 during day\n")
    assert "the policy's clock is UTC+2;" in r.nft


def test_selfcheck_notices_a_limit_that_counts_the_wrong_way():
    r = comp("rule A allow tcp from a to b port 80 limit 5/minute each\n")
    broken = r.nft.replace("limit rate over 5/minute", "limit rate 5/minute")
    assert broken != r.nft and not selfcheck(r.policy, r.nft) and selfcheck(r.policy, broken)


@pytest.mark.parametrize("family, said", [("dual", True), ("ipv4", False)])
def test_masquerade_from_anywhere_leaves_ipv6_alone_and_says_so(family, said):
    r = comp("zone wan = eth0\nmasquerade M from any out wan\nrule A allow tcp from a to b port 80\n", HEAD + f"family {family}\n")
    assert r.ok, r.sink.render()
    assert ("N402" in [d.code for d in r.sink.items]) is said
    line = next(x for x in r.nft.splitlines() if "polc:M " in x)
    assert "meta nfproto ipv4" in line and sum("polc:M " in x for x in r.nft.splitlines()) == 1


def test_netmap_with_in_is_refused():
    r = comp("zone lan = eth1\nzone wan = eth0\nnetmap N from a in lan out wan to 192.0.2.0/24\nrule A allow tcp from a to b port 80\n")
    assert codes(r) == ["E016"] and "without `in`" in r.sink.render()


@pytest.mark.parametrize("hours, unsure", [("mon 00:00-01:00", True), ("mon 10:00-11:00", False), ("daily 00:00-01:00", False)])
def test_hours_that_are_another_day_in_utc_are_mentioned(hours, unsure):
    r = comp(f"timezone utc+2\ntime t = {hours}\nrule A allow tcp from a to b port 80 during t\n")
    assert r.ok and ("N501" in [d.code for d in r.sink.items]) is unsure, r.sink.render()


def test_a_clock_time_that_does_not_exist_is_refused():
    from polc.evaluator import at_time
    p = comp("time t = daily 09:00-10:00\ntimezone utc+0\nrule A allow tcp from a to b port 80 during t\n").policy
    assert at_time(p, "mon 10:59")[0] == 659
    for bad in ("mon 10:60", "mon 24:00", "xyz 10:00", "10:00"):
        with pytest.raises(ValueError):
            at_time(p, bad)


def test_a_wrong_address_is_called_by_its_kind():
    assert "not a valid IPv4" in comp("net c = 10.1.0.300\nrule A allow tcp from c to b port 80\n").sink.render()
    assert "not a valid IPv6" in comp("net c = 2001:db8::zz\nrule A allow tcp from c to b port 80\n", HEAD + "family dual\n").sink.render()


def test_the_file_and_the_reports_say_it_in_the_right_words():
    r = comp("rule P allow icmp from a to b type echo-request\nrule L allow tcp from a to b port 80 limit 5/minute each\n")
    assert "allow icmp from a to b type echo-request" in r.nft and "(limit 5/minute each)" in r.nft
    from polc.evaluator import Packet, explain
    assert "MATCH -> allow (limit 5/minute each)" in "\n".join(explain(r.policy, Packet("10.1.0.5", "10.2.0.10", 80, "tcp")))
    zone = "zone lan = eth1\n"
    for direction, rule, word in (("input", "rule A allow tcp from a to lan port 80\n", "`to self`"), ("output", "rule A allow tcp from lan to b port 80\n", "`from self`")):
        assert word in comp(zone + rule, f"policy t\ndirection {direction}\ndefault deny\n").sink.render()
    old, new = (comp(f"rule A allow tcp from a to b port {n}\n").policy for n in (80, 81))
    text = render(diff(old, new), old, new)
    assert "traffic: tcp src 10.1.0.0/24 -> dst 10.2.0.10/32 port 81" in text
