"""Random policy generator for the hard tests: overlap-heavy, edge ports, both families, ICMP.

Addresses and ports come from small pools that nest and touch, so random rules shadow, partly overlap and
sit next to each other far more often than real policies do. Deterministic per seed.
"""
import random

NETS4 = ["10.0.0.0/8", "10.1.0.0/16", "10.1.0.0/24", "10.1.0.0/25", "10.1.0.128/25", "10.1.0.1", "10.1.0.255",
         "10.1.1.0/24", "10.1.0.0/23", "10.1.0.64/26", "10.2.0.0/24", "192.168.0.0/30", "192.168.0.3", "172.16.0.0/12"]
NETS6 = ["fd00::/16", "fd00:1::/32", "fd00:1::/64", "fd00:1::8000:0:0:0/65", "fd00:1:0:1::/64", "fd00:1::1",
         "fd00:1::ffff:ffff:ffff:ffff", "fd00:2::/48", "2001:db8:5::/48"]
PORTS = ["any", "1", "2", "22", "443", "80-90", "85", "90-100", "1-1024", "1024-65535", "1025-65535", "53",
         "65534", "65535", "1-65535", "2-65535", "100-200", "150"]
TYPES = ["any", "echo-request", "echo-reply", "destination-unreachable", "time-exceeded", "parameter-problem"]


def random_policy(seed: int, *, stateful=None, families=("ipv4", "dual"), icmp=True, max_rules=12,
                  log=True, expiry=True, direction="forward", zones=False) -> str:
    r, local = random.Random(seed), direction == "input"
    fam_kw = r.choice(families)
    dual = fam_kw == "dual"
    st = stateful if stateful is not None else r.choice(["yes", "no"])
    out = [f"policy h{seed}", f"direction {direction}", f"default {r.choice(['allow', 'deny'])}",
           f"stateful {st}", f"family {fam_kw}"]
    if log and r.random() < 0.2:
        out.append("log_default yes")
    cards = {}  # zones=True draws extra random numbers; the policies of zones=False stay the same per seed
    if zones:
        pool = ["eth0", "eth1", "eth2", "eth3", "wlan0"]
        r.shuffle(pool)
        for k in range(r.randint(1, 3)):
            cards[f"z{k}"] = [pool.pop() for _ in range(r.choice([1, 1, 2]) if len(pool) > 2 else 1)]
            out.append(f"zone z{k} = {', '.join(cards[f'z{k}'])}")
    some_zones = lambda: ", ".join(r.sample(sorted(cards), r.randint(1, min(2, len(cards)))))

    def side(fam, to_self=False):
        """The addresses of one side of a rule, sometimes with zones."""
        if not cards or r.random() < 0.35 or (to_self and local):
            return addrs(fam, to_self)
        return some_zones() if r.random() < 0.5 else f"{addrs(fam)} in {some_zones()}"
    named = {}
    if r.random() < 0.5:  # some named nets/ports, sometimes reused across rules
        for k in range(r.randint(1, 3)):
            pool = NETS4 + (NETS6 if dual else [])
            named[f"n{k}"] = ", ".join(dict.fromkeys(r.choice(pool) for _ in range(r.randint(1, 4))))
            out.append(f"net n{k} = {named[f'n{k}']}")
        out.append(f"port p0 = {', '.join(dict.fromkeys(r.choice(PORTS[1:]) for _ in range(r.randint(1, 3))))}")

    def addrs(fam, to_self=False):
        x = r.random()
        if to_self and x < 0.5:
            return "self"
        if x < 0.2:
            return "any"
        if named and x < 0.4:
            return r.choice(sorted(named))
        pool = (NETS4 if 4 in fam else []) + (NETS6 if 6 in fam else [])
        return ", ".join(dict.fromkeys(r.choice(pool) for _ in range(r.randint(1, 4))))

    protos = ["tcp", "tcp", "udp"] + (["icmp"] if icmp else [])
    for i in range(r.randint(1, max_rules)):
        proto = r.choice(protos)
        if proto == "icmp":
            vals = list(dict.fromkeys(r.choice(TYPES) for _ in range(r.randint(1, 2))))
            m = "type " + ("any" if "any" in vals else ", ".join(vals))
        else:
            vals = list(dict.fromkeys(r.choice(PORTS + (["p0"] if named else [])) for _ in range(r.randint(1, 3))))
            m = "port " + ("any" if "any" in vals else ", ".join(vals))
        fam = r.choice([(4,), (6,), (4, 6)]) if dual else (4,)
        extra = (" log" if log and r.random() < 0.15 else "") + \
                (" expires " + r.choice(["2026-01-01", "2027-06-30"]) if expiry and r.random() < 0.1 else "")
        out.append(f"rule R{i} {r.choice(['allow', 'deny'])} {proto} from {side(fam)} to {side(fam, local)} {m}{extra}")
    if cards and not local:  # NAT, in both IP versions when the policy has both
        both = lambda a4, a6: f"{a4}, {a6}" if dual else a4
        out.append(f"net pub = {both('203.0.113.5', '2001:db8:5::5')}")
        out.append(f"net inner = {both('10.1.0.1', 'fd00:1::1')}")
        for k in range(r.randint(0, 3)):
            src = some_zones() if r.random() < 0.4 else addrs((4,)) if r.random() < 0.6 else f"{addrs((4,))} in {some_zones()}"
            kind = r.choice(["masquerade", "snat"])
            out.append(f"{kind} S{k} from {src} out {r.choice(sorted(cards))}" + (" to pub" if kind == "snat" else ""))
        for k, ports in enumerate(r.sample(["8443", "8000-8010", "53, 90-100"], r.randint(0, 3))):
            to = " port 443" if ports == "8443" else ""
            where = f" in {r.choice(sorted(cards))}" if r.random() < 0.6 else ""
            out.append(f"dnat D{k} {r.choice(['tcp', 'udp'])} to pub port {ports}{where} -> inner{to}")
    return "\n".join(out) + "\n"
