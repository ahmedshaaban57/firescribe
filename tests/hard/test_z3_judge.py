"""z3 as an independent judge on thousands of random policies (IPv4/IPv6, TCP/UDP/ICMP, ranges, port 0 via
`port any`, overlapping and shadowed rules). z3 models the generated nft text, not polc's IR: every check
compares polc's analysis/evaluator with z3's reading of the actual output."""
import datetime
import multiprocessing as mp

import pytest
from conftest import env_int, write_result

z3 = pytest.importorskip("z3", reason="z3-solver not installed (pip install z3-solver)")
TODAY = datetime.date(2026, 12, 21)


def _one(job):
    seed, direction, zones = job
    import z3_crosscheck as zc
    from gen import random_policy
    from polc.compiler import compile_text
    text = random_policy(seed, direction=direction, zones=zones)
    res = compile_text(text, "h.pol", today=TODAY)
    if not res.ok:
        codes = sorted({d.code for d in res.sink.errors})
        return {"seed": seed, "compiled": False, "codes": codes}
    rep = zc.crosscheck_text(text, "h.pol", today=TODAY, samples=120, seed=seed)
    return {"seed": seed, "compiled": True, "checks": rep.checks, "agree": rep.agreements,
            "equivalent": rep.equivalent, "disagreements": rep.disagreements[:5],
            "rules": len(res.policy.rules), "v6": any(6 in r.families for r in res.policy.rules),
            "nat": len(res.policy.nat), "icmp": any(r.proto == "icmp" for r in res.policy.rules),
            "shadowed": sum(1 for v in rep.rules.values() if str(v.get("polc_status", "")).startswith("shadowed"))}


@pytest.mark.parametrize("direction,zones", [("forward", False), ("input", False), ("forward", True), ("input", True)])
def test_z3_judges_random_policies(direction, zones):
    n = env_int("POLC_HARD_N", 3000) // (1 if direction == "forward" and not zones else 3)
    with mp.Pool() as p:
        res = p.map(_one, [(i, direction, zones) for i in range(n)], chunksize=8)
    ok = [x for x in res if x["compiled"]]
    bad = [x for x in ok if x["disagreements"] or x["equivalent"] is not True]
    refused = {}
    for x in res:
        if not x["compiled"]:
            for c in x["codes"]:
                refused[c] = refused.get(c, 0) + 1
    summary = {"hook": direction, "zones_and_nat": zones, "policies": n, "compiled": len(ok), "refused": n - len(ok), "refused_by_code": refused,
               "checks": sum(x["checks"] for x in ok), "agree": sum(x["agree"] for x in ok),
               "equivalence_proved": sum(1 for x in ok if x["equivalent"] is True),
               "with_ipv6": sum(1 for x in ok if x["v6"]), "with_icmp": sum(1 for x in ok if x["icmp"]),
               "with_nat": sum(1 for x in ok if x["nat"]), "with_shadowed_rules": sum(1 for x in ok if x["shadowed"]), "failures": bad[:50]}
    write_result("z3" + ("_input" if direction == "input" else "") + ("_zones" if zones else ""), summary)
    assert not bad, f"{len(bad)} policies where z3 and polc disagree, first: {bad[:3]}"


def _options(seed):
    """Policies that use the rule options: reject, limits, opening hours, `not`, more protocols, `direction output`."""
    import z3_crosscheck as zc
    from gen import enriched_policy
    from polc.compiler import compile_text
    text = enriched_policy(seed, direction=("forward", "input", "output")[seed % 3], zones=seed % 4 == 0, max_rules=6)
    res = compile_text(text, "h.pol", today=TODAY)
    if not res.ok:
        return {"seed": seed, "compiled": False, "codes": sorted({d.code for d in res.sink.errors})}
    rep = zc.crosscheck_text(text, "h.pol", today=TODAY, samples=40, seed=seed)
    return {"seed": seed, "compiled": True, "checks": rep.checks, "agree": rep.agreements,
            "equivalent": rep.equivalent, "disagreements": rep.disagreements[:5]}


def test_z3_judges_rule_options():
    with mp.Pool() as p:
        res = p.map(_options, range(env_int("POLC_HARD_N", 3000) // 5), chunksize=4)
    ok = [x for x in res if x["compiled"]]
    bad = [x for x in ok if x["disagreements"] or x["equivalent"] is not True]
    write_result("z3_options", {"policies": len(res), "compiled": len(ok), "checks": sum(x["checks"] for x in ok),
                                "agree": sum(x["agree"] for x in ok),
                                "equivalence_proved": sum(x["equivalent"] is True for x in ok), "failures": bad[:20]})
    assert ok and not bad, bad[:3]


def _condition(seed):
    """One random `expect` line, judged without polc's analysis. The same words are compiled as a rule that stands first,
    so z3 reads from the nft text which packets they mean, and asks whether the rest of the chain answers any of them
    the other way."""
    import random

    import z3_crosscheck as zc
    from gen import condition, random_policy
    from polc.compiler import compile_text
    direction = ("forward", "input")[seed % 2]
    text = "\n".join(x for x in random_policy(seed, direction=direction, zones=seed % 3 == 0, families=("dual",), expiry=False).splitlines()
                     if x.split()[0] not in ("masquerade", "snat", "dnat")) + "\n"
    if not compile_text(text, "h.pol", today=TODAY).ok:
        return None
    said, as_rule = (condition(random.Random(seed), text, word=w) for w in ("expect", "rule"))
    res = compile_text(text + said, "h.pol", today=TODAY)
    codes = {d.code for d in res.sink.errors}
    if not codes <= {"E026"}:
        return None
    lines = text.splitlines()
    lines.insert(next((i for i, x in enumerate(lines) if x.startswith("rule ")), len(lines)), as_rule.strip())
    with_rule = compile_text("\n".join(lines) + "\n", "h.pol", today=TODAY)
    m = zc.Model(zc.parse_nft(with_rule.nft, direction), direction == "input")
    want, mine = said.split()[2], m.lines_of["COND"]
    rest = [k for k in range(len(m.terms)) if k not in mine]
    other = [z3.And(m.terms[k], *(z3.Not(m.terms[j]) for j in rest if j < k)) for k in rest
             if m.chain.rules[k].verdict is not None and zc.ACTION[m.chain.rules[k].verdict] != want]
    if zc.ACTION[m.chain.policy] != want:
        other.append(z3.And([z3.Not(m.terms[k]) for k in rest]))
    found = m.solve(m.ct == zc.CT["new"], z3.Or([m.conds[k] for k in mine]), z3.Or(other)) if other else None
    return {"seed": seed, "holds": found is None, "polc_holds": res.ok, "line": said.strip()}


def test_z3_judges_conditions():
    with mp.Pool() as p:
        res = [x for x in p.map(_condition, range(env_int("POLC_HARD_N", 3000)), chunksize=8) if x]
    bad = [x for x in res if x["holds"] != x["polc_holds"]]
    held = sum(x["holds"] for x in res)
    write_result("z3_conditions", {"conditions": len(res), "hold": held, "broken": len(res) - held, "failures": bad[:20]})
    assert not bad, bad[:5]
    assert held > len(res) // 20 and held < len(res)
