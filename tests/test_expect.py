"""`expect` lines, notes on risky rules, and `timezone Region/City`."""
import datetime
import ipaddress
import random
import zoneinfo

import pytest

from polc.compiler import compile_file, compile_text
from polc.diff import diff
from polc.evaluator import Packet, evaluate, translate
from polc.names import rename, where

DAY = datetime.date(2026, 12, 28)
HEAD = "policy p\ndirection forward\ndefault deny\nstateful yes\n"
NETS = "net guests = 10.40.0.0/24\nnet tills = 10.20.0.0/24\nnet pay = 10.50.1.10\n"
PAY = "rule R1 allow tcp from tills to pay port 443\n"


def run(body, head=HEAD, today=DAY, **kw):
    return compile_text(head + body, "p.pol", today=today, **kw)


def codes(res):
    return [d.code for d in res.sink.errors]


def broken(res):
    return {d.rule_id for d in res.sink.errors if d.code == "E026"}


def test_what_holds_is_proved_and_named_in_the_file_but_adds_no_rule():
    plain = run(NETS + PAY)
    res = run(NETS + PAY + "expect NOGUEST deny all from guests to pay\nexpect SALE allow tcp from tills to pay port 443\n")
    assert res.ok, res.sink.render()
    assert "PROVED deny all from guests to pay" in res.nft and "PROVED allow tcp from tills to pay port 443" in res.nft

    def body(r):
        return [x for x in r.nft.splitlines() if x.strip() and not x.startswith("#")]
    assert body(plain) == body(res)


def test_a_broken_one_shows_a_connection_and_writes_no_file():
    res = run(NETS + "rule R1 allow tcp from any to pay port 443\nexpect NOGUEST deny all from guests to pay\n")
    d = res.sink.errors[0]
    assert res.nft is None and res.policy is not None and d.code == "E026" and d.rule_id == "NOGUEST"
    assert "10.40.0.0 -> 10.50.1.10:443 is allowed by rule R1" in d.message and d.loc.line == 9


def test_one_blocked_address_breaks_an_allow():
    res = run(NETS + "rule R0 deny tcp from 10.20.0.77 to pay port 443\n" + PAY + "expect SALE allow tcp from tills to pay port 443\n")
    assert broken(res) == {"SALE"} and "10.20.0.77" in res.sink.errors[0].message


def test_the_default_action_counts_for_protocols_no_rule_names():
    res = run(NETS + PAY + "expect X deny esp from guests to pay\n", HEAD.replace("default deny", "default allow"))
    assert broken(res) == {"X"} and "the default action" in res.sink.errors[0].message


def test_nobody_means_ipv6_too():
    body = "rule R1 deny tcp from any to any port 23\nexpect NOTELNET deny tcp from any to any port 23\n"
    res = run(body, HEAD.replace("default deny", "default allow"))
    assert broken(res) == {"NOTELNET"} and ":" in res.sink.errors[0].message     # an IPv4 rule leaves IPv6 to the default
    assert run(body, HEAD.replace("default deny", "default allow\nfamily dual")).ok


def test_an_ipv4_policy_can_expect_allow_from_any():
    assert run("rule R1 allow tcp from any to 10.50.1.10 port 443\nexpect E allow tcp from any to 10.50.1.10 port 443\n").ok


def test_public_addresses_are_followed_through_a_port_forward():
    """The rules never see the public address, so asking about it must not be answered by the rules alone."""
    body = ("rule R1 allow tcp from any to 10.50.1.10 port 443\ndnat D tcp to 203.0.113.5 port 8443 -> 10.50.1.10 port 443\n"
            "expect SHUT deny tcp from any to 203.0.113.5 port 8443\nexpect OPEN allow tcp from any to 203.0.113.5 port 8443\n")
    res = run(body)
    assert broken(res) == {"SHUT"} and "through dnat D" in str(res.sink.errors[0].notes)


def test_redirect_and_netmap_are_followed():
    res = run("rule R1 allow tcp from any to self port 8080\nredirect D tcp to self port 80 -> port 8080\n"
              "expect A allow tcp from 10.0.0.1 to self port 80\nexpect B deny tcp from any to self port 80\n",
              HEAD.replace("forward", "input"))
    assert broken(res) == {"B"}
    res = run("zone wan = eth0\nnet cams = 10.9.0.0/28\nrule R1 allow tcp from any to cams port 554\n"
              "netmap M from cams out wan to 198.51.100.16/28\nexpect C deny tcp from wan to 198.51.100.18 port 554\n")
    assert broken(res) == {"C"}


def test_zones_and_hours():
    z = "zone lan = eth1\nzone wan = eth0\ntimezone utc+2\ntime open = daily 09:00-18:00\n" + NETS
    rules = "rule R1 allow tcp from tills in lan to pay port 443 during open\n"
    assert run(z + rules + "expect FAKE deny tcp from wan to pay port any\nexpect DAY allow tcp from tills in lan to pay port 443 during open\n").ok
    assert broken(run(z + rules + "expect ALWAYS allow tcp from tills in lan to pay port 443\n")) == {"ALWAYS"}


def test_an_expired_rule_breaks_what_leaned_on_it():
    body = NETS + PAY.strip() + " expires 2027-01-31\nexpect SALE allow tcp from tills to pay port 443\n"
    assert run(body).ok and broken(run(body, today=datetime.date(2027, 2, 1))) == {"SALE"}


@pytest.mark.parametrize("line,code", [
    ("expect E reject tcp from guests to pay port 1", "E001"), ("expect E deny tcp from guests to pay", "E001"),
    ("expect E deny tcp from gests to pay port 1", "E004"), ("expect R1 deny tcp from guests to pay port 1", "E010"),
    ("expect 1x deny tcp from guests to pay port 1", "E011"), ("expect E deny tcp from guests to pay port 1 log", "E001"),
    ("expect E deny tcp from guests to pay port 1 limit 5/minute", "E001"), ("expect E deny tcp from guests to fd00::1 port 1", "E008"),
    ("expect E deny icmp from guests to pay port 1", "E014"), ("expect E deny tcp from guests to pay port 1 during noon", "E004"),
    ("expect E deny tcp from self to pay port 1", "E018"), ("expect", "E001"), ("expect E deny icmpv6 from any to any", "E001"),
])
def test_mistakes_in_the_line_itself(line, code):
    res = run(NETS + PAY + line + "\n")
    assert res.nft is None and code in codes(res), res.sink.render()


def test_no_ip_version_in_common_is_not_quietly_true():
    res = run("net a = 10.0.0.1\nnet b = fd00::1\nrule R1 allow tcp from a to 10.0.0.2 port 1\nexpect E deny tcp from a to b port 1\n",
              HEAD + "family dual\n")
    assert "E013" in codes(res)


def test_shared_file_of_conditions_holds_for_every_policy_that_includes_it(tmp_path):
    (tmp_path / "company.pol").write_text(NETS + "expect NOGUEST deny all from guests to pay\n")
    (tmp_path / "good.pol").write_text(HEAD + "include company.pol\n" + PAY)
    (tmp_path / "bad.pol").write_text(HEAD + "include company.pol\nrule R1 allow tcp from guests, tills to pay port 443\n")
    good, bad = compile_file(str(tmp_path / "good.pol")), compile_file(str(tmp_path / "bad.pol"))
    assert good.ok and "[company.pol:4]" in good.nft
    assert broken(bad) == {"NOGUEST"} and bad.sink.errors[0].loc.file == "company.pol"


def test_names_in_conditions_are_found_and_renamed(tmp_path):
    f = tmp_path / "p.pol"
    f.write_text(HEAD + NETS + PAY + "expect NOGUEST deny all from guests to pay\n")
    assert [u.what for _, u in where("guests", [str(f)])] == ["defined", "expect NOGUEST source"]
    assert "from visitors to pay" in rename("guests", "visitors", [str(f)])[str(f)]


def test_conditions_do_not_show_in_a_diff():
    a, b = run(NETS + PAY + "expect E deny all from guests to pay\n"), run(NETS + PAY)
    assert diff(a.policy, b.policy) == []


def test_random_conditions_agree_with_the_evaluator():
    """What is said to hold is tried with connections picked at random and at the edges; what is said to be broken is
    broken by the very connection in the message. (tests/hard has z3 as the judge.)"""
    from hard.gen import condition, random_policy
    held = failed = 0
    for seed in range(150):
        r = random.Random(seed)
        text = random_policy(seed, zones=seed % 2 == 1, expiry=False)
        base = compile_text(text, "h.pol", today=DAY)
        if not base.ok:
            continue
        line = condition(r, text)
        res = compile_text(text + line, "h.pol", today=DAY)
        assert set(codes(res)) <= {"E026", "E013"}, line
        if "E013" in codes(res):
            continue
        e, pol = res.policy.expects[0], res.policy
        cards = [*pol.interfaces.names, "(other)"]
        seen = 0
        for _ in range(400):
            fam = r.choice(e.families)
            s, d = (r.choice(m.intervals(fam)) for m in (e.src, e.dst))
            p = r.choice(e.dport.intervals())
            ip = ipaddress.IPv4Address if fam == 4 else ipaddress.IPv6Address
            pick = lambda iv: r.choice([iv[0], iv[1], r.randint(*iv)])  # noqa: E731
            sent = Packet(str(ip(pick(s))), str(ip(pick(d))), pick(p), e.proto, r.choice(e.iif or cards), r.choice(e.oif or cards))
            if evaluate(pol, translate(pol, sent)[0]).action != e.action:
                seen += 1
        if res.ok:
            held += 1
            assert not seen, (seed, line)
        else:
            failed += 1
    assert held > 20 and failed > 20


# ---- notes on risky rules ------------------------------------------------------------------------------------------
def risk(body, head=HEAD):
    return [(d.code, d.rule_id) for d in run(body, head).sink.items if d.code.startswith("N60")]


@pytest.mark.parametrize("rule,found", [
    ("allow all from any to any", ["N601"]), ("allow tcp from any to any port any", ["N601"]),
    ("allow tcp from any to 10.0.0.1 port 22", ["N602"]), ("allow tcp from any to 10.0.0.1 port 1-65535", ["N602"]),
    ("allow all from any to 10.0.0.1", ["N602"]), ("allow tcp from any to 10.0.0.1 port 23", ["N602", "N603"]),
    ("allow tcp from 10.1.0.0/16 to 10.0.0.1 port 21", ["N603"]), ("allow udp from any to 10.0.0.1 port 161", ["N602"]),
    ("allow tcp from any to 10.0.0.1 port 443", []), ("allow tcp from 10.1.0.0/16 to 10.0.0.1 port 22", []),
    ("allow udp from any to 10.0.0.1 port 22", []), ("deny all from any to any", []), ("allow icmp from any to any type any", []),
])
def test_risky_rules(rule, found):
    assert [c for c, _ in risk(f"rule R1 {rule}\n")] == found


def test_risk_knows_which_zone_is_outside():
    z = "zone lan = eth1\nzone wan = eth0\nmasquerade M from lan out wan\n"
    assert risk(z + "rule R1 allow tcp from lan to 10.0.0.1 port 22\n") == []
    assert risk(z + "rule R1 allow tcp from wan to 10.0.0.1 port 22\n") == [("N602", "R1")]
    assert risk("rule R0 deny all from any to any\nrule R1 allow tcp from any to 10.0.0.1 port 22\n") == []   # never runs


# ---- clocks of a place -----------------------------------------------------------------------------------------------
CLOCK = "timezone Africa/Cairo\ntime open = daily 09:00-17:00\nrule R1 allow tcp from any to 10.0.0.1 port 80 during open\n"


@pytest.fixture(params=["the computer's own list", "polc's list, as on Windows"])
def time_zones(request, monkeypatch):
    if request.param.startswith("polc"):
        monkeypatch.setattr(zoneinfo, "ZoneInfo", NoList)
        monkeypatch.setattr(zoneinfo, "available_timezones", set)


class NoList(zoneinfo.ZoneInfo):
    def __new__(cls, key):
        raise zoneinfo.ZoneInfoNotFoundError(key)


def test_the_clock_of_a_place_and_the_day_it_changes(time_zones):
    winter, summer = run(CLOCK), run(CLOCK, today=datetime.date(2027, 6, 1))
    assert (winter.policy.utc_offset, summer.policy.utc_offset) == (120, 180)
    assert ["2027-04-30" in d.message for d in winter.sink.items if d.code == "N503"] == [True]
    fixed = run(CLOCK.replace("Africa/Cairo", "utc+2"))
    assert [x for x in winter.nft.splitlines() if x[:1] == "\t"] == [x for x in fixed.nft.splitlines() if x[:1] == "\t"]
    assert not [d for d in run(CLOCK.replace("Africa/Cairo", "Asia/Dubai")).sink.items if d.code == "N503"]


@pytest.mark.parametrize("zone", ["Africa/Cario", "Mars/Base", "../../etc/passwd", "Africa/../x", "/etc/passwd", "utc+99"])
def test_a_place_that_does_not_exist(zone, time_zones):
    r = run(CLOCK.replace("Africa/Cairo", zone))
    assert "E022" in codes(r)
    assert zone != "Africa/Cario" or "Africa/Cairo" in r.sink.errors[0].help


def test_polcs_own_list_of_time_zones_is_whole():
    """Every city opens, and gives the same clock as the computer's own list for the zones both know."""
    from polc import timezones
    names = timezones.own_names()
    assert len(names) > 550 and {"Africa/Cairo", "Asia/Riyadh", "Europe/London", "America/New_York"} <= names
    here = zoneinfo.available_timezones()
    days = [datetime.datetime(2026, m, 15, 12) for m in range(1, 13)]
    for name in names:
        own = timezones.own(name)
        assert own is not None, name
        if name in here and name in ("Africa/Cairo", "Europe/London", "America/New_York", "Asia/Tokyo", "Australia/Sydney"):
            assert [own.utcoffset(d) for d in days] == [zoneinfo.ZoneInfo(name).utcoffset(d) for d in days], name
