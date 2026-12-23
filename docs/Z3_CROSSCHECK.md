# Independent z3 cross-check

`tools/z3_crosscheck.py` answers polc's first-match questions a second, independent way with the
[z3](https://github.com/Z3Prover/z3) SMT solver and diffs the answers against polc's own output.

z3 is optional and used only by this tool and its tests. polc itself still has no dependencies.

```
pip install z3-solver            # about 30 MB wheel; cloud/CI or WSL only, not needed to run polc
python tools/z3_crosscheck.py examples/*.pol --today 2026-12-16
python tools/z3_crosscheck.py my.pol -v --json z3_report.json   # -v: one witness packet per class
python -m pytest tests/test_z3_crosscheck.py                     # skipped when z3 is missing
```

Exit status: 0 when everything agrees, 1 on any disagreement, 2 on a parse or compile error.

## What is independent

| | polc (under test) | z3 side |
|---|---|---|
| Input | `.pol` -> IR | the nft text polc generated, read by its own parser, plus the IR's rule *fields* for the equivalence proof |
| First match | `evaluator.py`, `fastmatch.py` | z3 terms over a symbolic packet |
| Shadowing / overlap | `analysis.py` box subtraction | one SAT query per (rule, earlier rule) |
| ICMP names | `ir.py` tables | own IANA tables |

The z3 side imports nothing from polc's matching, analysis or self-check code. It shares only the
parser/validator that builds the IR, which the equivalence proof uses as "what the policy says".

The symbolic packet is (nfproto, saddr, daddr, l4proto, dport, ICMP type, ct state) with every
field free, so it also covers classes polc's evaluator does not model directly: IPv6 in an
ipv4-only policy, other protocols, TCP/UDP port 0, established/related/invalid packets.

## Checks

| check | what has to agree |
|---|---|
| equivalence | **proof**, not sampling: for every new packet, the nft chain picks the same rule as the policy (IR, first match, default). On failure z3 prints a counterexample packet |
| emitted | rule IDs and order in the nft text = polc's non-expired rules; expired rules absent |
| status | polc `facts[rule].status` and the W101/W102/N201 it printed = z3's effective / partial-overlap / shadowed-redundant / shadowed-conflict |
| deciders | polc `facts[rule].overlaps` = the earlier rules z3 proves decide part of the rule's traffic |
| witness | z3 gives one packet per (rule, family) it can decide, plus default packets; `evaluate()` and `evaluate_many()` must name the same rule and action |
| sample | boundary (every prefix and port edge in the nft text, +-1) and random packets: polc vs z3 |
| stateful | the ct state vmap decides every established, related and invalid packet |

The tests also break the generated text on purpose (drop a port match, drop the IPv6 copy of a
rule, swap two rules, remove the ct state vmap) and check that the tool catches each one.

## Results (2026-12-16, base 5d1688a)

* All 9 example policies and the 2 fixtures: every check agrees, and equivalence is proved for each.
* A synthetic 100-rule policy with a 1000-prefix named set: all 1030 checks agree, about 60 s.
* 1000 random policies (dual-stack, ICMP, logs, expiry, named sets, stateful on/off; 968 compile,
  32 are rejected by polc with E013 because a random rule's source and destination families never
  meet): 173,159 of 173,163 checks agree. Equivalence is proved for all 968. Witness and sampled
  packets never disagree. The 4 disagreements are 3 rules in 2 policies (seeds 100 and 554), all
  the same cause, below.

### Finding: `port any` and destination port 0

polc's analysis models `port any` as 1-65535. The nft rule for `port any` has no dport match, so
the kernel also matches TCP/UDP destination port 0 with it, and so does polc's own `evaluate()`.
When an earlier rule covers a later one on ports 1-65535 only, polc's analysis is wrong in two ways:

* it reports the later rule as shadowed (W101/W102: "can never match"), but the rule still
  decides port-0 packets (`tests/test_z3_crosscheck.py::test_finding_port_any_includes_port_0_...`):

  ```
  rule R1 deny udp from 10.0.0.0/24 to any port 1-65535
  rule R2 deny udp from 10.0.0.7    to any port any      # polc: W101; z3: reachable for dport 0
  ```
* it leaves out an earlier `port any` rule from the list of rules that decide part of a later rule
  (N201 names too few rules).

The tool marks these disagreements `[port-0]`: they disappear when port 0 is excluded. The
generated rules were correct (equivalence holds), so this affected only diagnostics.

**Fixed:** the analysis universe for TCP/UDP ports is now 0-65535 (`UNIVERSE_OF` in `polc/ir.py`;
users still cannot write `port 0`). The tag logic stays in the tool and now reports 0 such cases
(`tests/test_port0.py`).

## Limits

* The forward chain is checked on the packet as the forward hook sees it (after dnat). The two NAT chains are
  checked on their own: z3 proves that each chain picks the same translation as the policy for every new packet
  (and that W403 names exactly the source NAT rules that never run). The kernel's port choice when two clients
  share an address is not modelled. nft statements polc does not emit make the parser stop with an error
  rather than guess.
* Shadowing needs one query per pair of rules, so cost grows with the square of the rule count
  (100 rules: about a minute). The equivalence proof is one query.
