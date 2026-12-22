# RESEARCH: policy-to-firewall compilers, what they get right and wrong

**User problem.** A retail engineer needs point-of-sale devices to reach the payment service, plus
DNS and NTP, while everything else is denied. They also need to see *why* any connection is
allowed or denied, and to know before deploying what a change will do.

Full REA evidence is in [`rea/FINDINGS.md`](../evidence/rea/FINDINGS.md) (F1–F13) and `rea/evidence/*.txt`. Rerun
it with `python3 rea/run_captures.py`. Everything marked **non-REA** comes from source code or
documentation.

## Candidates evaluated

| Product | What it is | Version evaluated | License | How it was evaluated |
|---|---|---|---|---|
| **nftables** (`nft`) | the target firewall and its CLI | 1.0.9-1ubuntu0.1 (Ubuntu 24.04), binaries checked with `dpkg --verify` | GPL-2.0 | REA process captures, plus loading rules into private netns |
| **Aerleon** | maintained fork of Capirca, multi-vendor ACL generator | 1.18.0, PyPI wheel sha256 `24d3c931…68c4f8`, and master `6035765` (2026-12-08) for the dual-stack task | Apache-2.0 | REA captures. Same scenario, forward hook, kernel probes |
| **Capirca** (Google) | the original multi-vendor ACL generator | 2.0.9 (latest on PyPI, wheel sha256 `cf333ac9…`) and master `b8f0ac4` | Apache-2.0 | REA captures. Same scenario, kernel probes |
| **Batfish** | network configuration analysis (`filterLineReachability`, `searchFilters`, `compareFilters`) | docs only ([ACL analysis](https://batfish.readthedocs.io/en/stable/notebooks/linked/analyzing-acls-and-firewall-rules.html)) | Apache-2.0 | **not run.** It needs a Docker service and there's no Docker daemon in this container. **Gap.** |
| **firewalld** | zone/service front end that generates nftables | not installable here (no package candidate) | GPL-2.0 | docs and issue leads only. **Gap.** |
| **OpenWrt firewall4** (round 3) | zone firewall that renders nftables from UCI config; default on OpenWrt routers | `3722ead` (2026-11-08) = shipped `PKG_SOURCE_VERSION` on openwrt main; run on ucode `3d8e325f` built here | ISC | REA captures, same zone task, forward-hook probes (F14-F16) |
| **Foomuuri** (round 3) | multizone nftables firewall, in Debian/Ubuntu/Fedora | release v0.34 (`923cd574`) | GPL-2.0 | REA captures, same zone task, forward-hook probes, `try-reload` recovery (F14-F17) |
| nftfw | nftables firewall manager driven by rule files | v1.0.0 (`325968d`, 2026-06-22) | MIT | source/docs only: host firewall (input), not a policy compiler for forwarded traffic |
| ngrok firewall_toolkit | Go library and tools to manage nftables sets/rules | v0.0.18 (`c1667a2`) | MIT | source only: a library for building firewalls, no policy language |
| nixos-nftables-firewall, voxpupuli puppet-nftables | config-management modules that generate nftables | `16d733d`; v7.7.0 (`e7c7aa5`) | MIT; Apache-2.0 | source only: need Nix / Puppet; templating without analysis |
| firewalld (round 4) | zone front end generating nftables | 2.1.1 (Ubuntu 24.04 package); upstream latest tag v2.5.2 | GPL-2.0 | **run** in a throwaway namespace with a private D-Bus: REA captures, same zone task, forward-hook probes (F23) |
| **ufw** (round 6) | Ubuntu's default firewall manager (iptables-nft backend) | 0.36.2 (Ubuntu 24.04 package), iptables 1.8.10 | GPL-3.0 | **run** in a throwaway namespace with private config: REA captures, same zone task, forward-hook probes, typo, logging, IPv6-off, and as the "other table" for `polc audit` (F25-F28) |
| ferm, Shorewall | iptables-era rule compilers | not evaluated | GPL | out of scope: they target iptables, not native nftables |

## What makes people switch, and whether it's verified

| Complaint | Product and versions | Fixed? | Evidence |
|---|---|---|---|
| A "port 443 only" rule actually allows **all TCP** | Capirca 2.0.9, IPv4 terms with a destination port only | Fixed in master by `e92d566` (2023-03-23), but **PyPI still ships 2.0.9** | **REA, reproduced.** Kernel probe allowed 80 and 22 (`ev_92ea0b49`, `ev_0e2e011f`). Root cause from source (non-REA): `and`/`or` in the port condition |
| No forward hook, so it can't filter a gateway | Capirca 2.0.9 | yes, in master and in Aerleon | **REA:** "forward is not a supported nftables hook" (`ev_a56e37b3`) |
| Dead rules aren't reported unless you opt in, and the opt-in still exits 0 | Capirca 2.0.9 (writes **no file**, exit 0) and Aerleon 1.18.0 (warns, writes the file, exit 0) | no | **REA:** `ev_0788a23e`, `ev_eb7a9936` |
| `nft -c` can't see dead rules or widened rules | nftables 1.0.9 | by design | **REA:** exit 0 and silent (`ev_17e49435`). It also accepted Capirca's widened output |
| `nft -o` (optimizer) **segfaults** | nftables 1.0.9, when two `ct state … counter <verdict>` rules sit next to each other | fixed in 1.1.0, commit `ac77f38` "optimize: clone counter before insertion into set element" ([1.1.0 changes](https://nftables.org/projects/nftables/files/changes-nftables-1.1.0.txt)) | **REA:** exit 139 (`ev_657a3861`) |
| `nft -o` fails on overlapping rules ("File exists") | nftables 1.0.9 | its merge into a vmap can't express first-match overlap | **REA:** `ev_d62bb90b` |
| Generated rules are duplicated | Aerleon 1.18.0, `mixed` (inet) target: each IPv4 term is emitted twice | no | **REA:** `ev_e0cfaba4` |
| A dual-stack term with no port makes **the whole ruleset fail to load** (`ip6 saddr … ip protocol tcp`, which nft rejects with "conflicting protocols") | Aerleon 1.18.0 and master `6035765` | no (no public issue found in a quick search) | **REA, reproduced:** `aclgen` exits 0 with no warning, then `nft -c` exits 1 (`ev_293ffb52`, `ev_c0974455`). Capirca master renders it correctly (`ev_c72899a6`) |
| A term silently loses its IPv6 half when one side is IPv4-only | Capirca master and Aerleon | n/a | **REA:** same captures, no message. polc reports N204 (`ev_a422c18a`) |
| You can't tell which source line made a rule | Capirca and Aerleon: per-term chains, with the comment on the chain or empty | n/a | **REA:** generated outputs above |
| Expired terms are silently skipped (a log line only) | Capirca and Aerleon `expiration::` | n/a | **non-REA:** source (`nftables.py`, "is expired and will not be rendered") |

| One typo in a DENY rule drops the **whole rule**, generation exits 0, and the kernel then allows the traffic | OpenWrt firewall4 `3722ead` | no | **REA, reproduced:** `ev_05e4c33a` (10.20.0.200→payment:443 allowed on the forward hook). Forum users ask the same question ([OpenWrt forum, 2025-06](https://forum.openwrt.org/t/is-the-firewall-broken-when-an-invalid-rule-is-included/235150?page=2)) |
| No unattended rollback: `try-reload` needs a human y/n; a SIGKILLed session keeps the change | Foomuuri 0.34 | n/a | **REA:** `ev_f337d79f`, `ev_c5c0e59b`. firewalld and fw4 have no rollback at all (docs) |
| "Allowed" traffic still dropped, or "blocked" ports still reachable, because another table also hooks forward | firewalld + Docker/libvirt | firewalld 2.3.0 adds `StrictForwardPorts` as a workaround; issue locked | **non-REA:** [firewalld #869](https://github.com/firewalld/firewalld/issues/869), [RH bug 1837129](https://bugzilla.redhat.com/show_bug.cgi?id=1837129) (CANTFIX), [Docker nftables docs](https://docs.docker.com/engine/network/firewall-nftables/). Kernel behaviour reproduced by `polc audit` test |
| A service macro opens more than its name suggests (`https` = tcp **and udp** 443) | Foomuuri 0.34 | by design, documented | **REA:** `ev_c75ba963` (udp/443 allowed) |

| A whole policy fails to generate because of one ICMP term with `icmp-type` | Aerleon 1.18.0 and master `6035765` (Capirca master OK) | no | **REA, reproduced:** `ev_5f203b20`, `ev_beeb4663` (TypeError, no output) |
| A rule with a typo is rejected on its own, and the rest of a provisioning script still loads | firewalld 2.1.1 | by design (one command per rule) | **REA:** `ev_7520c1fb` (quarantined register allowed in the kernel) |
| Same: a typo'd `ufw route deny` fails alone, `ufw enable` exits 0 | ufw 0.36.2 | by design (one command per rule) | **REA:** `ev_5a6ee5d4` (quarantined register allowed in the kernel) |
| Logs are rate limited (3/min after a burst of 10) and the prefix does not name the rule | ufw 0.36.2 | by design | **REA:** `ev_1598f7b1` |
| `IPV6=no` silently drops all forwarded IPv6 | ufw 0.36.2 | by design | **REA:** `ev_dd542b93`; `polc audit` reports it as W302 |

## Same task, same conditions

The task was the POS payments policy, in each product's own format. Each product generated its
ruleset, which was loaded on a **real forward hook**:
- client netns → gateway netns → server netns, all inside a private `unshare -m -n` namespace
- 8 identical TCP connections

| Product | Correct decisions (of 8) | Notes |
|---|---|---|
| **polc** | **8/8**, and it also names the deciding rule from kernel counters | one rule per policy rule, comment `polc:<ID> <file>:<line>` |
| Aerleon 1.18.0 | 8/8 | correct, but every rule appears twice and there is no per-rule attribution |
| Capirca master `b8f0ac4` | 8/8 | correct |
| Capirca 2.0.9 | forward not supported. Output hook: **6/8**, with 10.20.0.15→payment:80 and :22 **allowed** | the shipped release is unsafe for this task |

**Round 3, zone task (`examples/store_zones.pol`, 9 TCP/UDP probes, real forward hook):** polc **9/9** with the
deciding rule, OpenWrt firewall4 **9/9**, Foomuuri **8/9** (udp/443 allowed by its `https` macro). With one typo in the
quarantine rule: fw4 exits 0 and the quarantined register reaches the payment API; Foomuuri and polc refuse to build.

**Round 4:** firewalld 2.1.1 on the same zone task: **9/9** (`ev_f1e931bc`). Migration: a Capirca/Aerleon store
policy imported with `polc import` predicts Capirca master's and Aerleon's own rulesets on 22/22 kernel connections (F22).

**Where upstream is still better.**
- fw4 puts a counter and the rule's name on every rule out of the box, and both fw4 and Foomuuri handle NAT, zones by
  interface, logging and rate limits, which polc does not.
- Aerleon and Capirca generate for many vendors (Cisco, Juniper, iptables, cloud). polc targets only nftables.
- Batfish models whole networks, not just one filter.
- Aerleon and Capirca support ICMP, which polc rejects. polc now supports IPv6 (`family dual`), but this sandbox's kernel has no IPv6, so polc's IPv6 rules are checked by the evaluator, the self-check and `nft -c` only, not in the kernel.

## What we took, and what we built

| User task | Best upstream | What polc does | Proving test |
|---|---|---|---|
| Named objects and ordered terms in a reviewable text policy | Capirca and Aerleon | `net`/`port` names, ordered `rule`s with stable IDs, explicit `default` | `test_polc.py` (parser, validation) |
| Target a gateway (forward hook) | Aerleon, Capirca master | `inet` table with a `forward` chain, verified on the real forward hook | `test_acceptance_forward_hook_tcp_and_udp` |
| Find dead and conflicting rules | Batfish (`Blocking_Lines`, `Different_Action`, per docs) | Always on and exact over the *union* of earlier rules. W101 redundant, W102 opposite action, N201 partial overlap. `--strict` exits 1 | `test_shadow_by_union_of_earlier_rules`, `test_acceptance_strict_exit_code` |
| "Is there any flow that…" | Batfish `searchFilters` (docs) | `polc query`: exact, with the deciding rule and a checked example connection | `test_query_*` |
| What does this change do? | Batfish `compareFilters` (docs) | `polc diff`: exact changed regions, old and new responsible rule, `--fail-on-change` for CI, examples confirmed in the kernel | `test_diff_*`, `test_acceptance_kernel_diff_predictions` |
| Temporary exceptions | Capirca and Aerleon `expiration::` | `expires YYYY-MM-DD`. Notice 14 days ahead. An expired rule is dropped **loudly** (W105, listed in the header, shown by `diff`). `--today` makes builds reproducible | `test_expired_rule_is_dropped_loudly`, `test_expiry_diff_shows_what_will_close` |
| Generated output must mean what the policy says | none: Capirca 2.0.9 got it wrong and `nft -c` can't tell | **Self-check (E900):** polc re-reads its own output and compares it with the evaluator on boundary probes, and refuses output on any mismatch | `test_selfcheck_catches_dropped_port` (reproduces the Capirca bug class), `test_selfcheck_covers_udp` |
| Stay compatible with the distro's nft | none: nft 1.0.9 `-o` crashes | One `ct state vmap` rule instead of two counter rules. **Tradeoff:** one combined ct counter instead of one per state | `test_regression_nft_optimizer_does_not_crash_on_polc_output` |
| Dual-stack (IPv4 + IPv6) store network | Capirca master (correct), Aerleon (output nft rejects) | `family dual`: one nft rule per family with the same `polc:<ID>`, only `meta l4proto`, E013 for rules that mix families, N204 when a rule loses a family | `test_ipv6.py`, incl. `test_regression_no_ip_protocol_on_ipv6_lines` |
| Change a live firewall without locking yourself out | Foomuuri `try-reload` (atomic replace of its own table, timed revert) | `polc apply`: same atomic replace, **plus** kernel read-back verification, `--check-cmd` for unattended use, and a detached watchdog that survives SIGKILL; restored table verified identical | `test_acceptance_apply_verify_rollback_audit_in_netns`, REA F17 |
| Know whether another table overrides the policy | none (firewalld issue #869 is still argued) | `polc audit`: W301 for other base chains on the same hook that can drop; `verify-live` (E901) for hand edits or drift in polc's own table | same test, demo step 7f |
| Ping and ICMP errors | Aerleon, Capirca, fw4, Foomuuri | `icmp` rules with `type`, icmp + icmpv6 per family, analysis/diff/query/self-check aware | `tests/test_icmp.py` (13), kernel pings (F20) |
| Fail closed on a typo | Foomuuri, polc (fw4 does not) | unchanged: whole policy refused, nothing written | `test_regression_typo_in_deny_rule_blocks_the_whole_build` |
| Move an existing Capirca/Aerleon policy over | none (each tool has its own format) | `polc import`: parses with the upstream library, translates exactly or refuses with the term and field; the result is then analysed like any polc policy | `tests/test_import.py` (8, incl. kernel equivalence), REA F22 |
| Compile large policies quickly | Aerleon/Capirca (no self-check) | self-check kept, made 18x faster with a first-match index | `tests/test_fastmatch.py` |
| DNS and NTP for POS | all of them | `udp` rules, with an exact analysis that includes the protocol | `test_udp_*`, forward-hook UDP probes |

No upstream code is imported by polc. Capirca's master source is kept under `upstream/` with its
Apache-2.0 LICENSE, only for running comparisons.
