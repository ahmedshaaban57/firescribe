"""Rules of other firewalls: what is converted decides exactly as the old rules do, and what is not is never hidden.

No device of any vendor was used. The oracle is written here from the vendors' documents: a small evaluator for each
rule list, that knows the random rules themselves and never sees the text or the converted policy.
"""
import ast
import ipaddress
import json
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

from polc.compiler import compile_text
from polc.evaluator import Packet, evaluate, undecided
from polc.importer import ImportError_
from polc.ir import OTHER_IF
from polc.iptables import convert as convert_iptables
from polc.vendors import CONVERTED, LEFT_OUT, UNSURE, convert, detect

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "examples" / "other-firewalls"
FILES = {"fortigate": "fortigate.conf", "paloalto": "paloalto.set", "huawei": "huawei.cfg", "asa": "asa.cfg"}


def load(made):
    res = compile_text(made.text, "x.pol")
    policy = res.policy or res.draft
    assert policy is not None, res.sink.render()
    return res, policy


def ask(policy, src, dst, port, proto="tcp", iif=None, oif=None):
    """"allow", "deny" or "unsure"."""
    known = dict(policy.zones)
    way = [None if not z else policy.interfaces.resolve(z) if z in known else OTHER_IF for z in (iif, oif)]
    p = Packet(src, dst, port, proto, *way)
    return "unsure" if undecided(policy, p) else evaluate(policy, p).action


# ---- one realistic file of each vendor --------------------------------------------------------------------------------
@pytest.mark.parametrize("vendor", FILES)
def test_fixture(vendor):
    text = (FIX / FILES[vendor]).read_text()
    assert detect(text) == vendor
    [made] = convert(text)
    res, policy = load(made)
    lan, wan = {"fortigate": ("lan", "wan1"), "asa": ("inside", "outside")}.get(vendor, ("trust", "untrust"))
    assert ask(policy, "10.20.0.66", "10.50.1.10", 443, iif=lan, oif=wan) == "deny"       # the broken till
    assert ask(policy, "10.20.0.5", "10.50.1.12", 443, iif=lan, oif=wan) == "allow"
    assert ask(policy, "10.20.0.5", "10.50.1.13", 22, iif=wan, oif=lan) == "deny"
    # something is not certain, so there is no firewall file, and every command that needs one refuses
    assert made.count(UNSURE) == 1 and not res.ok and res.policy is None and {d.code for d in res.sink.errors} == {"E024"}
    assert ask(policy, "10.20.0.5", "9.9.9.9", {"asa": 53, "huawei": 80}.get(vendor, 443), "udp" if vendor == "asa" else "tcp", lan, wan) == "unsure"
    # once a person decides it, it is an ordinary policy
    assert compile_text(re.sub(r"^rule \S+ maybe-.*\n", "", made.text, flags=re.M), "x.pol").ok


def test_the_two_other_ways_palo_alto_writes_its_configuration():
    braces = """
    zone { trust { network { layer3 [ e1 e2 ]; } } untrust { network { layer3 e3; } } }
    address { tills { ip-netmask 10.20.0.0/24; } }
    rulebase { security { rules {
      "Pay now" { from trust; to untrust; source tills; destination any; application any; service service-https; action allow; }
    } } }"""
    xml = """<?xml version="1.0"?><config version="10.1.0"><shared/><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
    <zone><entry name="trust"><network><layer3><member>e1</member><member>e2</member></layer3></network></entry>
    <entry name="untrust"><network><layer3><member>e3</member></layer3></network></entry></zone>
    <address><entry name="tills"><ip-netmask>10.20.0.0/24</ip-netmask></entry></address>
    <rulebase><security><rules><entry name="Pay now"><from><member>trust</member></from><to><member>untrust</member></to>
    <source><member>tills</member></source><destination><member>any</member></destination><application><member>any</member></application>
    <service><member>service-https</member></service><action>allow</action></entry></rules></security></rulebase></entry></vsys></entry></devices></config>"""
    a, b = (convert(x)[0] for x in (braces, xml))
    strip = [re.sub(r"#.*", "", x.text) for x in (a, b)]
    assert strip[0] == strip[1] and "allow tcp from tills in trust to untrust port 443" in strip[0]
    assert load(b)[0].ok
    with pytest.raises(ImportError_, match="entities"):
        convert('<!DOCTYPE c [<!ENTITY a "b">]><config>&a;</config>', "paloalto")


# ---- random rules against a separate evaluator --------------------------------------------------------------------------
HOSTS = ["10.1.0.5", "10.1.0.200", "10.1.1.9", "10.2.0.7", "192.0.2.33", "198.51.100.1"]
NETS = {"a": ("10.1.0.0", 24), "b": ("10.1.0.0", 16), "c": ("10.2.0.7", 32), "d": ("192.0.2.32", 27), "e": ("10.1.0.128", 25)}
RANGES = {"f": ("10.1.0.3", "10.1.0.250"), "g": ("10.1.1.9", "10.2.0.8")}
SVCS = {"web": ("tcp", [(80, 80), (443, 443)]), "high": ("tcp", [(1000, 2000)]), "dns": ("udp", [(53, 53)]), "mid": ("udp", [(500, 1500)])}
PORTS = [("tcp", 80), ("tcp", 443), ("tcp", 1500), ("udp", 53), ("udp", 1500), ("udp", 9)]
ZONES = ["red", "green", "blue"]


def member(ip, name):
    ip = ipaddress.ip_address(ip)
    if name in NETS:
        return ip in ipaddress.ip_network("%s/%d" % NETS[name])
    lo, hi = RANGES[name]
    return ipaddress.ip_address(lo) <= ip <= ipaddress.ip_address(hi)


def some(rng, names):
    return rng.sample(sorted(names), rng.randint(1, 2))


def random_rules(rng, negate, odd):
    out = []
    for i in range(rng.randint(3, 9)):
        r = {"id": i + 1, "allow": rng.random() < .6, "off": rng.random() < .1, "from": some(rng, ZONES), "to": some(rng, ZONES),
             "src": [] if rng.random() < .25 else some(rng, {**NETS, **RANGES}), "dst": [] if rng.random() < .35 else some(rng, {**NETS, **RANGES}),
             "svc": [] if rng.random() < .3 else some(rng, SVCS), "odd": rng.random() < odd}
        r["neg"] = bool(r["src"]) and negate and rng.random() < .25
        out.append(r)
    return out


def fits(r, zin, zout, src, dst, proto, port):
    if zin not in r["from"] or zout not in r["to"]:
        return False
    if r["src"] and any(member(src, n) for n in r["src"]) == r["neg"]:
        return False
    if r["dst"] and not any(member(dst, n) for n in r["dst"]):
        return False
    return not r["svc"] or any(proto == SVCS[s][0] and any(lo <= port <= hi for lo, hi in SVCS[s][1]) for s in r["svc"])


def oracle(rules, *conn, same_zone):
    """All answers the old firewall could give: an odd rule may fit or not, whatever its extra condition says."""
    could = set()
    for r in rules:
        if r["off"] or not fits(r, *conn):
            continue
        could.add("allow" if r["allow"] else "deny")
        if not r["odd"]:
            return could
    return could | {"allow" if same_zone and conn[0] == conn[1] else "deny"}


def mask(n):
    return str(ipaddress.ip_network(f"0.0.0.0/{n}").netmask)


def as_fortigate(rules, rng):
    L = ["config firewall address"]
    for n, (a, p) in NETS.items():
        L += [f'edit "{n}"', f"set subnet {a} {mask(p)}", "next"]
    for n, (a, b) in RANGES.items():
        L += [f'edit "{n}"', "set type iprange", f"set start-ip {a}", f"set end-ip {b}", "next"]
    L += ["end", "config firewall service custom"]
    for n, (p, ports) in SVCS.items():
        L += [f'edit "{n}"', f"set {p}-portrange " + " ".join(f"{lo}-{hi}" if lo != hi else str(lo) for lo, hi in ports), "next"]
    L += ["end", "config system zone"] + [x for z in ZONES for x in (f'edit "{z}"', f'set interface "{z}1" "{z}2"', "next")] + ["end", "config firewall policy"]
    for r in rules:
        def q(xs, empty):
            return " ".join(f'"{x}"' for x in xs or [empty])
        L += [f"edit {r['id']}", "set srcintf " + q(r["from"], ""), "set dstintf " + q(r["to"], ""), f"set action {'accept' if r['allow'] else 'deny'}",
              "set srcaddr " + q(r["src"], "all"), "set dstaddr " + q(r["dst"], "all"), 'set schedule "always"', "set service " + q(r["svc"], "ALL")]
        L += ["set srcaddr-negate enable"] * r["neg"] + ["set status disable"] * r["off"] + ['set groups "staff"'] * r["odd"] + ["next"]
    return "\n".join(L + ["end"])


def as_paloalto(rules, rng):
    L = [f"set zone {z} network layer3 [ {z}1 {z}2 ]" for z in ZONES] + [f"set address {n} ip-netmask {a}/{p}" for n, (a, p) in NETS.items()]
    L += [f"set address {n} ip-range {a}-{b}" for n, (a, b) in RANGES.items()]
    L += [f"set service {n} protocol {p} port {','.join(f'{lo}-{hi}' if lo != hi else str(lo) for lo, hi in ports)}" for n, (p, ports) in SVCS.items()]
    for r in rules:
        def q(xs):
            return f"[ {' '.join(xs)} ]" if len(xs) > 1 else xs[0] if xs else "any"
        app = "[ ssl web-browsing ]" if r["odd"] else "any"
        fields = [f"from {q(r['from'])}", f"to {q(r['to'])}", f"source {q(r['src'])}", f"destination {q(r['dst'])}", f"application {app}",
                  f"service {q(r['svc'])}", f"action {'allow' if r['allow'] else rng.choice(['deny', 'drop'])}"]
        fields += ["negate-source yes"] * r["neg"] + ["disabled yes"] * r["off"]
        base = f"set rulebase security rules r{r['id']} "
        L += [base + " ".join(fields)] if rng.random() < .5 else [base + f for f in fields]
    return "\n".join(L)


def as_huawei(rules, rng):
    L = []
    for z in ZONES:
        L += [f"firewall zone name {z}", " set priority 10", f" add interface GigabitEthernet0/0/{ZONES.index(z)}", "#"]
    for n, (a, p) in NETS.items():
        wild = str(ipaddress.ip_network(f"0.0.0.0/{p}").hostmask)
        L += [f"ip address-set {n} type object", " address 0 " + rng.choice([f"{a} mask {p}", f"{a} mask {mask(p)}", f"{a} {wild}"]), "#"]
    for n, (a, b) in RANGES.items():
        L += [f"ip address-set {n} type object", f" address 0 range {a} {b}", "#"]
    for n, (p, ports) in SVCS.items():
        L += [f"ip service-set {n} type object", f" service 0 protocol {p} source-port 0 to 65535 destination-port " +
              " ".join(f"{lo} to {hi}" if lo != hi else str(lo) for lo, hi in ports), "#"]
    L += ["security-policy"]
    for r in rules:
        L += [f" rule name r{r['id']}", "  source-zone " + " ".join(r["from"])] + [f"  destination-zone {z}" for z in r["to"]]
        L += [f"  source-address address-set {n}" for n in r["src"]] + [f"  destination-address address-set {n}" for n in r["dst"]]
        L += ["  service " + " ".join(r["svc"])] * bool(r["svc"]) + ["  user any"] + ["  application app Skype"] * r["odd"] + ["  disable"] * r["off"]
        L += [f"  action {'permit' if r['allow'] else 'deny'}"]
    return "\n".join(L + ["#", "return"])


@pytest.mark.parametrize("vendor, write, negate", [("fortigate", as_fortigate, True), ("paloalto", as_paloalto, True), ("huawei", as_huawei, False)])
def test_random_rules_decide_the_same(vendor, write, negate):
    rng, unsure, sure = random.Random(vendor), 0, 0
    for _ in range(100):
        rules = random_rules(rng, negate, odd=.15)
        text = write(rules, rng)
        assert detect(text) == vendor
        [made] = convert(text)
        _, policy = load(made)
        assert len(made.rules) == len(rules)                      # every old rule is accounted for
        for old, new in zip(rules, made.rules):
            assert new.status == (LEFT_OUT if old["off"] else UNSURE if old["odd"] else CONVERTED), (old, new)
        for _ in range(150):
            zin, zout, src, dst = rng.choice(ZONES), rng.choice(ZONES), rng.choice(HOSTS), rng.choice(HOSTS)
            proto, port = rng.choice(PORTS)
            want = oracle(rules, zin, zout, src, dst, proto, port, same_zone=vendor != "fortigate")
            got = ask(policy, src, dst, port, proto, zin, zout)
            assert got == ("unsure" if len(want) == 2 else want.pop()), (text, zin, zout, src, dst, proto, port, made.text)
            unsure, sure = unsure + (got == "unsure"), sure + (got != "unsure")
    assert unsure > 150 and sure > 5000


@pytest.mark.parametrize("world", [False, True])
def test_random_asa_lists_decide_the_same(world):
    """An access list on each card, a list for every card, and cards that only have a security level."""
    rng, level = random.Random(int(world)), {"red": 100, "green": 50, "blue": 0}

    def one(name, r):
        def addr(ns):
            if not ns:
                return "any"
            n = ns[0]
            return rng.choice([f"object {n}", f"{NETS[n][0]} {mask(NETS[n][1])}"]) if n in NETS else f"object {n}"
        proto, ports = SVCS[r["svc"][0]] if r["svc"] else ("ip", [])
        r["src"], r["dst"], r["svc"] = r["src"][:1], r["dst"][:1], r["svc"][:1]
        port = f" object-group {r['svc'][0]}" if ports else ""
        return (f"access-list {name} extended {'permit' if r['allow'] else 'deny'} {proto} {addr(r['src'])} {addr(r['dst'])}{port}" +
                " log" * (rng.random() < .3) + " time-range T" * r["odd"] + " inactive" * r["off"])
    for _ in range(60):
        lists = {z: random_rules(rng, False, .15) for z in ZONES if rng.random() < .6}
        everywhere = random_rules(rng, False, .15) if world or not lists else []
        L = [x for i, z in enumerate(ZONES) for x in (f"interface GigabitEthernet0/{i}", f" nameif {z}", f" security-level {level[z]}", "!")]
        for n, (a, p) in NETS.items():
            L += [f"object network {n}", f" subnet {a} {mask(p)}"]
        for n, (a, b) in RANGES.items():
            L += [f"object network {n}", f" range {a} {b}"]
        for n, (p, ports) in SVCS.items():
            L += [f"object-group service {n} {p}"] + [f" port-object range {lo} {hi}" if lo != hi else f" port-object eq {lo}" for lo, hi in ports]
        L += [one(f"L{z}", r) for z, rs in lists.items() for r in rs] + [one("ALL", r) for r in everywhere]
        L += [f"access-group L{z} in interface {z}" for z in lists] + ["access-group ALL global"] * bool(everywhere)
        [made] = convert("\n".join(L))
        _, policy = load(made)
        assert len(made.rules) == sum(map(len, lists.values())) + len(everywhere)
        for _ in range(150):
            zin, zout, src, dst = rng.choice(ZONES), rng.choice(ZONES), rng.choice(HOSTS), rng.choice(HOSTS)
            proto, port = rng.choice(PORTS)
            rules = [{**r, "from": [zin], "to": [zout]} for r in lists.get(zin, []) + everywhere]
            by_level = zin not in lists and not everywhere and level[zin] > level[zout]
            could = oracle(rules, zin, zout, src, dst, proto, port, same_zone=False) if rules else {"allow" if by_level else "deny"}
            got = ask(policy, src, dst, port, proto, zin, zout)
            assert got == ("unsure" if len(could) == 2 else could.pop()), ("\n".join(L), zin, zout, src, dst, proto, port, made.text)


# ---- text that another program wrote ---------------------------------------------------------------------------------
def test_configurations_generated_by_aerleon():
    """Aerleon turns one policy into Palo Alto XML and ASA lines. Read back, they must decide what the policy says."""
    pytest.importorskip("aerleon")
    from aerleon.lib import ciscoasa, naming, paloaltofw, policy as apolicy
    defs = naming.Naming(str(ROOT / "upstream/import/def"))
    body = """
term broken { source-address:: QUARANTINE
  protocol:: tcp udp
  action:: deny }
term payments { source-address:: POS_VLAN
  destination-address:: PAYMENT_GW
  destination-port:: HTTPS
  protocol:: tcp
  action:: accept }
term names { source-address:: POS_VLAN
  destination-address:: DNS_SRV
  destination-port:: DNS
  protocol:: udp
  action:: accept }
"""
    known = set(re.findall(r"^(\w+)\s*=", (ROOT / "upstream/import/def/NETWORK.net").read_text(), re.M))
    services = set(re.findall(r"^(\w+)\s*=", (ROOT / "upstream/import/def/SERVICES.svc").read_text(), re.M))
    nets = sorted(known)[:3]
    assert len(nets) == 3 and services
    svc = sorted(services)
    for a, b in zip(("QUARANTINE", "POS_VLAN", "PAYMENT_GW", "DNS_SRV"), (nets[0], nets[1], nets[2], nets[0])):
        body = re.sub(rf"\b{a}\b", b, body)
    tcp = next(s for s in svc if defs.GetServiceByProto(s, "tcp"))
    udp = next(s for s in svc if defs.GetServiceByProto(s, "udp"))
    body = body.replace(":: HTTPS", f":: {tcp}").replace(":: DNS\n", f":: {udp}\n").replace(" }", "\n}")

    def nets_of(n):
        return [ipaddress.ip_network(str(x)) for x in defs.GetNet(n)]

    def ports_of(s, p):
        return [tuple(int(y) for y in (x.split("-") * 2)[:2]) for x in defs.GetServiceByProto(s, p)]
    rules = [(nets[0], None, None, ("tcp", "udp"), "deny"), (nets[1], nets[2], tcp, ("tcp",), "allow"), (nets[1], nets[0], udp, ("udp",), "allow")]

    def says(src, dst, port, proto):
        for a, b, s, protos, act in rules:
            if proto in protos and any(ipaddress.ip_address(src) in n for n in nets_of(a) if n.version == 4) \
                    and (b is None or any(ipaddress.ip_address(dst) in n for n in nets_of(b) if n.version == 4)) \
                    and (s is None or any(lo <= port <= hi for lo, hi in ports_of(s, proto))):
                return act
        return "deny"
    asa = str(ciscoasa.CiscoASA(apolicy.ParsePolicy("header {\n  target:: ciscoasa shop\n}\n" + body, definitions=defs), 2))
    pan = str(paloaltofw.PaloAltoFW(apolicy.ParsePolicy("header {\n  target:: paloalto from-zone trust to-zone untrust inet\n}\n" +
                                                        body, definitions=defs), 2))
    ips = [str(n[k]) for name in nets for n in nets_of(name) if n.version == 4 for k in (0, -1)] + ["203.0.113.9"]
    ports = [p for s, pr in ((tcp, "tcp"), (udp, "udp")) for lo, hi in ports_of(s, pr) for p in (lo, hi)] + [9]
    for text, vendor, ways in ((asa, "asa", (None, None)), (pan, "paloalto", ("trust", "untrust"))):
        assert detect(text) == vendor, text
        [made] = convert(text)
        assert made.count(UNSURE) == 0, made.rules
        _, policy = load(made)
        for src in ips:
            for dst in ips:
                for port in ports:
                    for proto in ("tcp", "udp"):
                        assert ask(policy, src, dst, port, proto, *ways) == says(src, dst, port, proto), (vendor, src, dst, port, proto, made.text)


# ---- nothing odd is widened or dropped in silence -----------------------------------------------------------------------
def fgt(rule="", objects="", more=""):
    body = {"srcintf": '"lan"', "dstintf": '"wan"', "action": "accept", "srcaddr": '"all"', "dstaddr": '"all"', "schedule": '"always"', "service": '"HTTPS"'}
    for line in filter(None, rule.split("; ")):
        k, _, v = line.partition(" ")
        body[k] = v
    return f"{objects}\nconfig firewall policy\nedit 1\n" + "\n".join(f"set {k} {v}" for k, v in body.items()) + f"\nnext\nend\n{more}"


FQDN = 'config firewall address\nedit "x"\nset type fqdn\nset fqdn "a.example"\nnext\nedit "h"\nset subnet 10.0.0.1 255.255.255.255\nnext\nend'


@pytest.mark.parametrize("text, why", [
    (fgt('groups "staff"'), "user groups"), (fgt('schedule "night"'), "some hours"), (fgt("internet-service enable; internet-service-name \"Google-DNS\""), "internet services"),
    (fgt('service "Nobody-knows"'), "not defined"), (fgt('srcaddr "x"', FQDN), "domain name"), (fgt("some-new-option yes"), "some-new-option"),
    (fgt().replace("set srcaddr", "srcaddr"), "without set"),
    (fgt("service-negate enable"), "except the named"), (fgt("action ipsec"), "ipsec"), (fgt('dstaddr "gone"'), "not defined"),
    (fgt('dstaddr "web"', 'config firewall vip\nedit "web"\nset extip 203.0.113.5\nnext\nend'), "virtual IP"),
    (fgt('service "s"', 'config firewall service custom\nedit "s"\nset tcp-portrange 80:5000\nnext\nend'), "sender's port"),
    ("set rulebase security rules r from a to b source any destination any application any service any action allow source-user [ d\\bob ]", "users"),
    ("set rulebase security rules r from a to b source any destination any application any service application-default action allow", "usual ports"),
    ("set rulebase security rules r from a to b source US destination any application any service any action allow", "country"),
    ("set rulebase security rules r from a to b source any destination any application any service any action allow category gambling", "web site"),
    ("security-policy\n rule name r\n  time-range night\n  action permit\n", "some hours"),
    ("security-policy\n rule name r\n  source-address geo-location Egypt\n  action permit\n", "Egypt"),
    ("security-policy\n rule name r\n  brand-new thing\n  action permit\n", "brand-new"),
    ("access-list A extended permit tcp any any eq weird-name", "weird-name"), ("access-list A extended permit tcp any eq 5 any", "sender's port"),
    ("access-list A extended permit eigrp any any", "eigrp"), ("access-list A extended permit ip 10.0.0.0 255.0.255.0 any", "could not be read"),
    ("access-list A advanced permit tcp any any", "not known here"), ("access-list A extended permit ip any object-group G", "not defined"),
])
def test_what_cannot_be_said_is_marked(text, why):
    [made] = convert(text)
    assert [r.status for r in made.rules] == [UNSURE] and why in " ".join(made.rules[0].why), made.rules
    res, policy = load(made)
    assert not res.ok and " maybe-allow " in made.text and why.split()[0] in made.text
    names = [z for z, _ in policy.zones]
    ways = (names[0], names[1]) if len(names) > 1 else (None, None)
    assert "unsure" in {ask(policy, "10.0.0.1", "10.9.9.9", p, iif=ways[0], oif=ways[1]) for p in (80, 443)}
    assert not re.search(r"^rule \S+ allow \S+ from (any|lan|a) (?!to a )", made.text, re.M)


def test_known_part_of_a_mixed_list_stays_certain():
    [made] = convert(fgt('srcaddr "h" "x"', FQDN))
    _, policy = load(made)
    assert ask(policy, "10.0.0.1", "9.9.9.9", 443, iif="lan", oif="wan") == "allow"
    assert ask(policy, "10.0.0.2", "9.9.9.9", 443, iif="lan", oif="wan") == "unsure"
    assert ask(policy, "10.0.0.2", "9.9.9.9", 80, iif="lan", oif="wan") == "deny"


def test_a_maybe_rule_that_would_change_nothing_leaves_the_answer_certain():
    [made] = convert(fgt('groups "staff"').replace("next\nend\n", 'next\nedit 2\nset srcintf "lan"\nset dstintf "wan"\nset action accept\n'
                                                                       'set srcaddr "all"\nset dstaddr "all"\nset schedule "always"\nset service "ALL"\nnext\nend\n'))
    _, policy = load(made)
    assert ask(policy, "10.0.0.1", "9.9.9.9", 443, iif="lan", oif="wan") == "allow"


@pytest.mark.parametrize("cut, says", [
    (fgt()[:-6], "stops in the middle"), (fgt().replace('"all"', '"all', 1), "quotation mark"), ("config firewall policy\nend\n", "no rules here"),
    ("edit 1\nset srcintf \"lan\"\nnext\n", "not inside"), ("access-group A in interface x\naccess-list B extended permit ip any any", "not in this text"),
    ("set address a ip-netmask 10.0.0.1\nmove rulebase security rules r top", "changes a configuration"),
    ("set rulebase security rules a-rule-with-a-long-name from trust to untrust source 10.0.0.1\n0 action allow", "cut a long command in two"),
    ("#\n rule name r\n  action permit\nsecurity-policy\n", "stands under nothing"),
    ("<config><devices>", "not complete"), ("hello", "Known: Fortinet"), ("ip access-list extended X\n permit ip any any", "Cisco IOS"),
])
def test_a_text_that_is_cut_off_is_refused(cut, says):
    with pytest.raises(ImportError_, match=says):
        convert(cut)


def test_zone_types_of_palo_alto_and_its_default_rules():
    z = "set zone a network layer3 e1\nset zone b network layer3 e2\nset zone c network layer3 e3\n"
    tail = " source any destination any application any service any action {}"
    [made] = convert(z + "set rulebase security rules r rule-type interzone from [ a b ] to [ a b ]" + tail.format("allow") +
                     "\nset rulebase security rules s rule-type intrazone from c" + tail.format("drop"))
    _, p = load(made)
    got = {(i, o): ask(p, "10.0.0.1", "10.0.0.2", 80, iif=i, oif=o) for i in "abc" for o in "abc"}
    assert {k for k, v in got.items() if v == "allow"} == {("a", "b"), ("b", "a"), ("a", "a"), ("b", "b")}
    over = "\nset rulebase default-security-rules rules intrazone-default action deny\nset rulebase default-security-rules rules interzone-default action allow"
    [made] = convert(z + "set rulebase security rules r from a to b" + tail.format("drop") + over)
    _, p = load(made)
    assert [ask(p, "10.0.0.1", "10.0.0.2", 80, iif=i, oif=o) for i, o in ("ab", "aa", "bc")] == ["deny", "deny", "allow"]


def test_asa_out_list_makes_the_answer_uncertain():
    text = (FIX / "asa.cfg").read_text() + "access-list EXIT extended permit tcp any any eq 25\naccess-group EXIT out interface outside\n"
    _, p = load(convert(text)[0])
    assert ask(p, "10.20.0.5", "10.50.1.12", 443, iif="inside", oif="outside") == "unsure"
    assert ask(p, "10.20.0.5", "10.50.1.12", 443, iif="inside", oif="dmz") == "allow"
    assert ask(p, "10.20.0.66", "10.50.1.12", 443, iif="inside", oif="outside") == "deny"     # blocked either way


def test_an_ipv4_rule_never_opens_ipv6():
    six = fgt('srcaddr6 "all"; dstaddr6 "none6"', 'config firewall address6\nedit "none6"\nset ip6 2001:db8::1/128\nnext\nend')
    [made] = convert(six)
    _, p = load(made)
    assert ask(p, "2001:db8::9", "2001:db8::1", 443, iif="lan", oif="wan") == "allow"
    assert ask(p, "2001:db8::9", "2001:db8::2", 443, iif="lan", oif="wan") == "deny"
    assert ask(p, "10.0.0.1", "10.0.0.2", 443, iif="lan", oif="wan") == "allow"
    [made] = convert("access-list A extended permit icmp any any echo")
    _, p = load(made)
    assert ask(p, "10.0.0.1", "10.0.0.2", 8, "icmp") == "allow" and ask(p, "2001:db8::9", "2001:db8::1", 8, "icmp") == "deny"


def test_vdoms_become_policies_of_their_own():
    a = fgt().strip()
    made = convert("config vdom\nedit root\nnext\nedit shop\nnext\nend\nconfig global\nconfig system global\nset hostname x\nend\nend\n"
                   f"config vdom\nedit root\n{a}\nend\nconfig vdom\nedit shop\n{a}\nend\n")
    assert [x.title for x in made] == ["VDOM root", "VDOM shop"] and len({load(x)[1].name for x in made}) == 2


def test_names_are_safe_in_a_policy():
    names = ["any", "self", "إدارة", "a # b", "x" * 70, "Net A", "net-a", 'q\\"q']
    objs = "config firewall address\n" + "".join(f'edit "{n}"\nset subnet 10.0.{i}.0 255.255.255.0\nnext\n' for i, n in enumerate(names)) + "end"
    text = fgt("srcaddr " + " ".join(f'"{n}"' for n in names) + '; name "rule # 1 maybe; allow"', objs)
    made = convert(text)[0]
    res, p = load(made)
    assert res.ok and all(ask(p, f"10.0.{i}.9", "9.9.9.9", 443, iif="lan", oif="wan") == "allow" for i in range(len(names)))


# ---- found by reading published configurations (docs/HARD_TESTS_REPORT.md, run 8) ----------------------------------------
def test_huawei_passwords_and_indented_commands_do_not_disturb_the_rules():
    text = ('aaa\n manager-user admin\n  password cipher @%@%a"b\\c#@%@%\n#\nip service-set Web type object\n service 0 protocol tcp destination-port 80\n#\n'
            ' time-range worktime\n  period-range 08:00:00 to 18:00:00 working-day\n#\nsecurity-policy\n rule name r\n  source-zone trust\n'
            '  destination-zone untrust\n  service Web\n  service esp\n  action permit\n#\n')
    [made] = convert(text)
    assert [r.status for r in made.rules] == [CONVERTED], made.rules
    _, p = load(made)
    assert [ask(p, "10.0.0.1", "9.9.9.9", x, iif="trust", oif="untrust") for x in (80, 81)] == ["allow", "deny"]
    with pytest.raises(ImportError_, match="quotation mark"):
        convert(text.replace("name r", 'name "r'))


def test_a_rule_without_an_action_may_allow_or_block():
    for last in ("permit", "deny"):
        _, p = load(convert(f"security-policy\n default action {last}\n rule name r\n  source-zone trust\n  destination-zone untrust\n")[0])
        assert ask(p, "10.0.0.1", "9.9.9.9", 80, iif="trust", oif="untrust") == "unsure"


def test_asa_ports_after_a_group_of_protocols():
    text = ("object-group protocol TCPUDP\n protocol-object udp\n protocol-object tcp\nobject-group service Many tcp-udp\n port-object eq sip\n"
            "access-list A extended permit object-group TCPUDP any host 10.0.0.1 eq domain log\n"
            "access-list A extended permit object-group TCPUDP any host 10.0.0.2 object-group Many\n"
            "access-list A extended permit tcp any host UNKNOWN eq 25")
    [made] = convert(text)
    _, p = load(made)
    assert [r.status for r in made.rules] == [CONVERTED, CONVERTED, UNSURE]
    assert ask(p, "9.9.9.9", "10.0.0.1", 53, "udp") == ask(p, "9.9.9.9", "10.0.0.1", 53) == ask(p, "9.9.9.9", "10.0.0.2", 5060) == "allow"
    assert ask(p, "9.9.9.9", "10.0.0.1", 54) == "deny" and ask(p, "9.9.9.9", "10.0.0.9", 25) == "unsure"      # only port 25 is in doubt


def test_an_old_asa_says_nothing_about_ipv6():
    text = "ASA Version 8.2(5)\naccess-list A extended permit ip any any\nipv6 access-list B permit ip any any\naccess-group A in interface x\naccess-group B in interface x\n"
    [made] = convert(text)
    assert "family    dual" not in made.text and any("not converted: B" in n for n in made.notes)
    assert "family    dual" in convert(text.replace("8.2(5)", "9.1(5)").replace("ipv6 access-list B", "access-list B extended"))[0].text


def test_delete_lines_of_a_palo_alto_script_are_followed():
    r = "set rulebase security rules {} from a to b source any destination any application any service any action allow\n"
    [made] = convert(r.format("one") + r.format("two") + "delete rulebase security rules one\n")
    assert [x.name for x in made.rules] == ["two"]


# ---- command line and words --------------------------------------------------------------------------------------------
def polc(*args):
    return subprocess.run([sys.executable, "-m", "polc", *map(str, args)], capture_output=True, text=True, encoding="utf-8", cwd=ROOT)


def test_ping_of_ipv6_on_a_fortigate():
    """PING6 is one of the services every FortiGate has, so a text need not define it."""
    text = ('config firewall policy6\nedit 1\nset srcintf "a"\nset dstintf "b"\nset srcaddr "all"\nset dstaddr "all"\nset action accept\n'
            'set schedule "always"\nset service "PING6"\nnext\nend\n')
    made = convert(text)[0]
    p = compile_text(made.text).policy
    a, b = p.interfaces.resolve("a"), p.interfaces.resolve("b")
    ask = lambda src, dst, kind: evaluate(p, Packet(src, dst, kind, "icmp", a, b)).action
    assert ask("2001:db8::1", "2001:db8::2", 8) == "allow"
    assert ask("2001:db8::1", "2001:db8::2", 3) == "deny"
    assert ask("10.0.0.1", "10.0.0.2", 8) == "deny"


def test_command_line(tmp_path):
    out = tmp_path / "a.pol"
    r = polc("import-rules", FIX / "fortigate.conf", "-o", out)
    assert r.returncode == 0 and "5 rules read: 3 converted, 1 not sure, 1 left out" in r.stderr and "never compared with the real device" in r.stderr
    way = ("--src", "10.20.0.5", "--dst", "9.9.9.9", "--dport", "443", "--in", "lan", "--out", "wan1")
    assert "can't be sure: Updates" in polc("eval", out, *way).stdout and "can't be sure: Updates" in polc("explain", out, *way).stdout
    nft = tmp_path / "a.nft"
    r = polc("compile", out, "-o", nft)
    assert r.returncode == 1 and "E024" in r.stderr and not nft.exists()
    for cmd in (("diff", out, out), ("script", out), ("apply", out)):
        r = polc(*cmd)
        assert r.returncode != 0 and "E024" in r.stderr, cmd


def test_every_sentence_has_arabic():
    ar = json.loads((ROOT / "polc/gui/ar.json").read_text(encoding="utf-8"))

    def known(s):
        return s in ar["exact"] or any(re.search(p, s) for p, _ in ar["patterns"])
    said = set()
    for text in [*(t for t, _ in test_what_cannot_be_said_is_marked.pytestmark[0].args[1]), *((FIX / f).read_text() for f in FILES.values())]:
        for made in convert(text):
            said |= {w for r in made.rules for w in r.why} | set(made.notes)
    old = "*filter\n:INPUT DROP [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp --dport 22 -m limit --limit 6/min -j ACCEPT\n-A INPUT -p tcp --dport 23 -j REJECT\nCOMMIT\n"
    said |= set(convert_iptables(old, "INPUT", "x")[1])
    said |= {n for made in convert("ASA Version 8.2\nipv6 access-list B permit ip any any\naccess-list A permit ip any any") for n in made.notes}
    # and every fixed sentence in the source itself
    for f in (ROOT / "polc/vendors").glob("*.py"):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.match(r"(it|there (are|is)|its|this|the text|no traffic) [a-z ,'`]{8,}", n.value) \
                    and n.value[-1] not in " ('" and n.value != "it can never match":
                said.add(n.value)
    for text, _ in test_a_text_that_is_cut_off_is_refused.pytestmark[0].args[1]:
        with pytest.raises(ImportError_) as e:
            convert(text)
        said.add(str(e.value))
    assert len(said) > 60 and not {s for s in said if not known(s)}
