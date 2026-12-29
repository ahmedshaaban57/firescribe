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


def enriched_policy(seed: int, **kw) -> str:
    """random_policy() with the newer language on top: reject, not, during, limits, other protocols, ranges, groups,
    timezone, antispoof, clamp_mss and log_limit. The policies random_policy() makes stay the same per seed."""
    r, direction = random.Random(10_000_019 + seed), kw.get("direction", "forward")
    text = random_policy(seed, **{"stateful": "yes" if r.random() < 0.8 else "no", **kw,
                                  "direction": "forward" if direction == "output" else direction})
    if direction == "output":
        text = text.replace("direction forward", "direction output")
    stateful, zones = "stateful yes" in text, {x.split()[1] for x in text.splitlines() if x.startswith("zone ")}
    head = [f"timezone utc{r.choice(['', '+2', '-5', '+5:30', '+14', '-3:30'])}"]
    head += ["antispoof yes"] if direction != "output" and r.random() < 0.3 else []
    head += ["clamp_mss yes"] if direction == "forward" and r.random() < 0.3 else []
    head += [f"log_limit {r.choice([1, 10, 500])}"] if r.random() < 0.4 else []
    head += ["time t0 = " + r.choice(["mon-fri 08:00-18:00", "daily 22:00-06:00", "sat 10:00-14:00, sun 00:00-24:00"]),
             "time t1 = " + r.choice(["mon-fri 09:00-17:00, sat 09:00-12:00", "sun-thu 23:30-00:30", "daily 12:00-13:00",
                                      "daily 00:00-24:00", "wed 00:00-00:01"]),
             "net g0 = 10.1.0.20-10.1.0.40, 10.2.0.0/24", "net g1 = g0, 192.168.0.0-192.168.0.2",
             "port q0 = 80, 443", "port q1 = q0, 8000-8010"]
    out = []
    for line in text.splitlines():
        if not line.startswith("rule "):
            out.append(line)
            continue
        words = line.split(" ", 4)            # rule ID action proto "from ..."
        _, rid, action, proto, rest = words
        rest, _, expires = rest.partition(" expires ")
        opts = [f"expires {expires}"] if expires else []
        if rest.endswith(" log"):
            rest, opts = rest[:-4], opts + ["log"]
        kw_at = max(rest.find(" port "), rest.find(" type "))
        sides, match = rest[:kw_at], rest[kw_at:]
        src, dst = sides[5:].split(" to ", 1)
        if direction == "output":
            src = "self" if r.random() < 0.5 or any(z in src.replace(",", " ").split() for z in zones) else src
        if r.random() < 0.2:
            src = r.choice(["g0", "g1", "10.1.0.5-10.1.0.9"]) if direction != "output" else src

        def negate(side):
            return "not " + side if r.random() < 0.25 and side not in ("any", "self") and \
                not any(w in zones for w in side.split(" in ")[0].replace(",", " ").split()) else side
        if r.random() < 0.2:
            proto, match = r.choice(["all", "all", "esp", "gre", "vrrp", "sctp"]), ""
            match = " port q1" if proto == "sctp" else ""
        elif " port " in match and r.random() < 0.15:
            match = " port q0"
        if r.random() < 0.3:
            opts.append("during " + r.choice(["t0", "t1"]))
        if action == "deny" and r.random() < 0.5:
            action = "reject"
        elif action == "allow" and stateful:
            each = r.choice(["", " each"])
            opts += [f"limit {r.choice([1, 10, 300])}/{r.choice(['second', 'minute', 'hour', 'day'])}"
                     f"{r.choice(['', ' burst 20'])}{each}"] if r.random() < 0.25 else []
            opts += [f"connections {r.choice([1, 50])}{r.choice(['', ' each'])}"] if r.random() < 0.15 else []
        r.shuffle(opts)
        out.append(" ".join([f"rule {rid} {action} {proto} from {negate(src)} to {negate(dst)}{match}", *opts]))
    names, dual = [z for z in sorted(zones)], "family dual" in text
    if names and direction == "forward" and r.random() < 0.6:
        v6 = ", fd00:1:0:7::/64" if dual else ""
        out += [f"net office = 10.1.7.0/24{v6}", f"net office_out = 203.0.113.0/24{v6.replace('fd00:1:0:7', '2001:db8:7')}",
                f"netmap NM from office out {r.choice(names)} to office_out"]
    if direction == "forward" and r.random() < 0.6:
        v6 = ["", ""] if not dual else [", fd00:1::21", ", fd00:1::22"]
        out += [f"net srv1 = 10.1.0.21{v6[0]}", f"net srv2 = 10.1.0.22{v6[1]}", "net farm = srv1, srv2",
                f"rule FARM allow tcp from any to farm port {r.choice(['80, 443', 'any'])}",
                f"dnat LB tcp to 203.0.113.77{', 2001:db8:5::77' if dual else ''} port {r.choice(['443', '80, 443'])} -> srv1, srv2"] if not dual else \
               [f"net srv1 = 10.1.0.21{v6[0]}", f"net srv2 = 10.1.0.22{v6[1]}", "net farm = srv1, srv2", "net front = 203.0.113.77, 2001:db8:5::77",
                "rule FARM allow tcp from any to farm port any", "dnat LB tcp to front port 443 -> srv1, srv2 port 8443"]
    if direction == "input":
        for k, port in enumerate(r.sample(["80", "443"], r.randint(0, 2))):
            where = f" in {r.choice(names)}" if names and r.random() < 0.5 else ""
            to = r.choice(["self", "10.1.0.1"])
            out.append(f"redirect RD{k} {r.choice(['tcp', 'udp'])} to {to} port {port}{where} -> port {r.choice([8080, 22])}")
    return "\n".join(out[:5] + head + out[5:]) + "\n"


def condition(r: random.Random, text: str, action=None, word="expect") -> str:
    """One `expect` line about the kind of traffic this policy has: half of the time what one of its rules says."""
    rules = [x for x in text.splitlines() if x.startswith("rule ")]
    if rules and r.random() < 0.6:
        _, _, act, rest = r.choice(rules).split(" ", 3)
        rest = rest.removesuffix(" log")
        return f"{word} COND {action or act} {rest}\n"
    six = "family dual" in text and r.random() < 0.4
    pool = NETS6 if six else NETS4
    return (f"{word} COND {action or r.choice(['allow', 'deny', 'deny'])} {r.choice(['tcp', 'udp'])} from {r.choice(pool + ['any'])} "
            f"to {r.choice(pool)} port {r.choice(PORTS)}\n")
