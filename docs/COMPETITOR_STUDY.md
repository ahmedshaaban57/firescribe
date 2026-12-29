# Competitor study

## Where FireScribe stands (checked again on 2026-12-28)

| Question | FireScribe | Against the others |
|---|---|---|
| Is the generated file proved to mean what was written? | On every compile, by a second reader; also judged by z3 and a real kernel in the tests | **Better.** We found no other tool here that documents this |
| Conditions that must stay true (`expect`) | Checked against every connection at each compile, in the page too | **Better** than the other nftables tools here. Batfish and the big managers check such things across many devices, which we do not |
| Rules that can never run | Exact, also when several rules together cover one | **Better** than FirewallFabrik (one rule at a time). **Equal** in kind to Cisco, AlgoSec, Tufin and FireMon, by their documents |
| A wrong name in a rule | No file, "did you mean" | **Better** than FirewallFabrik, whose rule then allows everyone (run for real) |
| Undo by itself after a bad load | Yes | **Equal** to FirewallFabrik, ferm, Shorewall and Foomuuri |
| Zones, NAT, limits, hours, both IP versions | Yes | **Equal** to FirewallFabrik, Foomuuri and matchstick for these jobs |
| Reading other makers' rules | FortiGate, Palo Alto, Huawei, ASA, iptables; what is unclear is marked "not sure" | **Behind** FireMon (120+ platforms by its maker's word), Tufin, AlgoSec and Batfish. NAT is not converted |
| Rules that no traffic uses | `polc hits` reads counters on one machine | **Behind** Palo Alto Policy Optimizer and the big managers, which look at months of logs and applications |
| Firewall output formats | nftables only | **Behind** Capirca, Aerleon and FirewallFabrik, **on purpose**: each output needs its own proof |
| Many devices, approvals, compliance reports, live changes | No | **Not competing, on purpose.** That is a different product |

**Run for real by us:** FirewallFabrik 3.8.0, Aerleon 1.19.0, Capirca 2.0.9, OpenWrt firewall4, Foomuuri 0.22, firewalld 2.1.1, ufw 0.36.2,
ferm 2.5.1. **Only read about:** Foomuuri 0.34, matchstick, Shorewall (source code), Batfish, OPNsense, Tufin, AlgoSec, FireMon, ManageEngine,
Palo Alto, Cisco. For those, "equal" and "behind" rest on what their makers write.

Sources, read on 2026-12-28: [FirewallFabrik changes](https://linuxfabrik.github.io/firewallfabrik/CHANGELOG/),
[Foomuuri manual](https://dyn.manpages.debian.org/unstable/foomuuri/foomuuri.8),
[matchstick](https://elee1766.github.io/matchstick/docs/), [Batfish](https://github.com/batfish/batfish),
[Tufin and AlgoSec, by Tufin](https://www.tufin.com/why-tufin/tufin-vs-algosec),
[a review of rule tools, with FireMon and ManageEngine](https://www.comparitech.com/net-admin/best-firewall-optimization-tools),
[Cisco rule analysis](https://docs.manage.security.cisco.com/cdfmc/c-about-inline-anomaly-detection.html),
[Palo Alto Policy Optimizer](https://docs.paloaltonetworks.com/content/techdocs/en_US/strata-cloud-manager/getting-started/configuration-scm/security-posture/policy-optimizer.html),
[OPNsense 26.7](https://docs.opnsense.org/releases/CE_26.7.html).

**FirewallFabrik 3.8.0, released the same day, run again:** the results of 3.7.5 below still hold. A name that does not exist still widens the rule to
everyone with exit code 0, a deny covered by two rules together still gets no warning, and its script still deletes other programs' nftables tables.
This time the widened rule was read in the generated file, not tried with a connection.

**What this comparison added to FireScribe:** `expect` conditions, notes on risky rules (N601 to N603), and clocks by city.

## The first study (2026-12-21)

Question for every tool: given "who may reach what on which port", does it produce a firewall that
does exactly that, tell you when a rule can never run, trace each kernel rule back to the policy, refuse
bad input instead of half-working, and let you back out of a bad change?

Sources: the earlier REA rounds (docs/evidence/rea/FINDINGS.md, F1-F29, real runs in throwaway network
namespaces), the source code of the open-source tools (read, never copied), and for closed products only
their public documentation. **Ideas only: no code from any tool was copied into polc.**

## How each tool was studied
| Tool | Version studied | License | How |
|---|---|---|---|
| Capirca | 2.0.9 (PyPI) + master b8f0ac4 | Apache-2.0 | source + real runs, kernel probes (F3-F5, F11, F22) |
| Aerleon | 1.18.0 (PyPI) + master 6035765 | Apache-2.0 | source + real runs (F6, F10, F12, F21) |
| OpenWrt firewall4 (fw4) | 3722ead | ISC | source + real render with its own test mocks, kernel probes (F14-F16) |
| Foomuuri | 0.34 (source) and 0.22 (Ubuntu package, installed tonight) | GPL-2.0 | source + real runs (F15-F17) |
| firewalld | 2.1.1 | GPL-2.0+ | real daemon in a private D-Bus + netns (F23) |
| ufw | 0.36.2 | GPL-3.0 | real runs (F25-F27) |
| ferm | 2.5.1 (Ubuntu, installed tonight) | GPL-2.0+ | source (/usr/sbin/ferm, Perl) + real `--noexec` runs tonight |
| Shorewall | 5.2.8 (Ubuntu, installed tonight) | GPL-2.0+ | source (/usr/share/shorewall, Perl/shell) |
| Firewall Builder | 5.3.7 (Ubuntu, installed tonight) | GPL-2.0+ | documentation + the shipped compiler binaries' behavior (fwb_ipt etc.); source not read tonight |
| Tufin SecureTrack/SecureChange, AlgoSec Firewall Analyzer, FireMon Security Manager, Check Point SmartConsole/Policy Optimizer, Palo Alto Panorama | current public docs | proprietary | **documented behavior only**, see "Closed tools" below |

## Comparison table
| Tool | What it does | Strengths | Weaknesses | Bugs or gaps found (evidence) | polc better | polc worse |
|---|---|---|---|---|---|---|
| Capirca | vendor-neutral policy (.pol + NETWORK/SERVICES defs) to many firewall formats incl. nftables | mature, many targets, naming defs, used at Google | nftables backend is young; no kernel-level verification; shadow check optional and only for some targets | 2.0.9 drops the destination-port match in the nft output, so the kernel allows more than the policy (F4); overlapping terms not reported by default (F3); single-stack loss silent (F12) | proves its own output (self-check, kernel harness, z3); warns on dead rules and lost families by default | far fewer output targets (nftables only) |
| Aerleon | Capirca fork with YAML policies and more tests | YAML, `--shade_check`, active project | shade warnings exit 0 and still write output (F6) | dual-stack output that nft refuses to load (F10); crash on ICMP `icmp-type` in nftables generation (F21) | refuses to write output on errors; dual-stack output loads and is kernel-checked | no YAML import yet (Future work) |
| fw4 (OpenWrt) | UCI zone config to one nft ruleset | zones, ct helpers, good defaults on routers | tied to OpenWrt (ucode, UCI) | one typo silently drops a DENY rule, the kernel then allows what should be blocked (F14); dead rules not reported (F15) | typo = error, no file; dead rules reported | no router integration |
| Foomuuri | zone-based nft firewall manager | readable zone config, atomic replace of its own table, `try-reload` with timer | no rule-level traceability; dead rules silent (F15) | IPv4-only destination quietly loses the IPv6 half (F15) | traceability to file:line; N204 for lost families | no dynamic DNS sets |
| firewalld | daemon with zones/services/rich rules over nftables | services library, runtime vs permanent, D-Bus API, desktop integration | no "this rule can never match" analysis; output hard to trace | typo in a rich rule: the other rules load and the denied flow is allowed (F23) | static analysis, traceability, fail-closed on typos | no daemon, no runtime API |
| ufw | simple host firewall CLI over iptables-nft | easiest UX ("ufw allow 22"), app profiles | logs rate limited and not traceable to a rule (F26); `IPV6=no` drops all forwarded IPv6 (F27) | the zone task works (158/158) but nothing says which rule decides (F25) | traceable logs (prefix polc:ID), first-match explanation | ufw is easier for one machine |
| ferm | Perl config language that generates iptables-restore input | variables, functions, `--interactive` apply with automatic rollback after a timeout | output is iptables (legacy by default), not nftables; no analysis | **tonight:** a DROP rule fully covered by an earlier ACCEPT is accepted silently, exit 0; a typo (`dprot`) is a clear error with exit 255 and no output | dead-rule warnings; nftables native | none on safety; ferm's language is more expressive (functions, loops) |
| Shorewall | zone/policy/rules files compiled to iptables (shorewall/shorewall6) | `shorewall check`, `shorewall try DIR TIMEOUT` (apply with automatic rollback), huge macro library | iptables only, two separate products for IPv4/IPv6, steep learning curve | no shadowing analysis anywhere in its compiler (no match for "shadow" in /usr/share/shorewall/Shorewall/*.pm) | dual-stack in one policy; dead-rule analysis | macro library |
| Firewall Builder | GUI object/rule editor with compilers to iptables, pf, ipfw, Cisco ASA/IOS, ProCurve | GUI, many targets, compilers **detect rule shadowing** and stop ("rule X shadows rule Y", fwb_ipt) | no nftables target; project largely inactive; GUI needed to edit the XML | shadowing check is an error that stops compilation, with no "partial overlap" detail | nftables, plain-text policies that diff well in git, kernel-verified output | more targets |
| Closed policy managers (Tufin, AlgoSec, FireMon, Check Point Policy Optimizer, Palo Alto Panorama) | audit and change management across many vendor firewalls | shadowed/redundant rule reports, risk and compliance checks, change workflows, path analysis across devices | expensive, closed, no Linux/nftables target in most; trials need sales contact | not testable here (docs only) | free, open, verifies output on the real kernel, works on a single Linux box | multi-vendor, multi-device topology, workflow/approvals, compliance reports |

### Added later: FirewallFabrik 3.7.5 (closest rival), run for real on 2026-12-22
[FirewallFabrik](https://linuxfabrik.github.io/firewallfabrik/user-guide/01%20-%20Introduction/) (GPL-2.0+, Python and
PySide6) continues Firewall Builder as a desktop program. We installed the PyPI package and ran its command-line
nftables compiler, `fwf-nft`, on the task of `examples/pos_payments.pol`. Its window was not tried.

| Test | FirewallFabrik | FireScribe |
|---|---|---|
| Same policy, 4 real connections through a gateway | 4 of 4 as intended | 4 of 4 |
| A deny rule fully covered by **one** earlier allow | warns, still writes the file | warns, still writes the file |
| A deny rule covered by **two** earlier allows together | no warning | W102, names both rules |
| A network name that does not exist, in the allow rule | prints "Unresolved rule element ref", exits 0, and writes the rule **without a source**, so it allows everyone. A real connection from an outside address got through | E004 with "did you mean", exits 1, writes nothing |
| Where a rule came from | comment lines above the rule in the file | rule name and policy line on the rule itself, visible in the running firewall |
| Undo if you lose access | yes, a timer in its script | yes, a timer that also survives a killed process |

Read the missing-name result fairly: our input file was written by hand. In its window you pick objects from a list,
so this typo is much harder to make there.

Shadow warnings, an nftables GUI and a rollback timer are not unique to FireScribe. What is different here: nothing to
install, a file that is refused when a name is wrong, dead rules found across several earlier rules, and a check of the
generated file's meaning on every compile. Input and outputs: docs/evidence/firewallfabrik/.

### Closing the feature gap with FirewallFabrik (2026-12-23)
We listed what FirewallFabrik can do from its documentation, its menus and its real output, then added what fits a tool
that writes and proves nftables policies. Its code is GPL, so none was copied.

**Added to FireScribe**

| FirewallFabrik has | FireScribe now |
|---|---|
| Reject | `reject` |
| Limits on new and open connections, per sender | `limit 6/minute each`, `connections 20 each` |
| Time objects | `time`, `timezone`, `during` |
| Negated addresses | `not X` |
| Address ranges, groups, tables from a file | `net` with ranges, other names and `file:` |
| Shared object library | `include` |
| NAT: whole-network mapping, sharing between servers, redirect to another port of the machine | `netmap`, `dnat ... -> web1, web2`, `redirect`. Servers take turns instead of being picked at random, and E025 refuses rules that treat them differently, so one answer holds for every turn |
| Other IP protocols | `sctp esp ah gre igmp ospf vrrp all` |
| Rules for outgoing traffic | `direction output` |
| Anti-spoofing, MSS clamping, limit on log lines | `antispoof`, `clamp_mss`, `log_limit` |
| Install over SSH with a rollback timer, on several machines | `polc install` |
| A script with start, stop, status and a test mode | `polc script` |
| Load at boot | `--at-boot` or `enable` |
| Find an object, replace it everywhere | `polc where`, `polc rename` |
| Import iptables-save | `polc import-iptables` |
| DNS names | `polc resolve`, which writes a list you can read before you load it |

Reading the rules of FortiGate, Palo Alto, Huawei USG and Cisco ASA (`polc import-rules`) came later the same day, from the makers' public
documentation and without a real device.

`polc hits` (rules that never decided anything) and `verify-live --on` (is that machine still running this policy?) are ours.

**Left out, with the reason**

| FirewallFabrik has | Why not here |
|---|---|
| iptables output | An older system. A second output needs its own proof, or our main promise is gone |
| Clusters, routing rules, network card setup | They configure the machine, they do not say who may reach what |
| Custom and raw rules, branches | Text we cannot read cannot be proved |
| Packet marks, traffic classes, queues | They choose a route or a speed, not access |
| MAC addresses | The sender can write any MAC address, and routers replace it |
| Source ports | The sender chooses its own source port, so a rule on it protects nothing |
| TCP flags, IP options, fragments | `stateful yes` already drops packets that belong to no connection; the rest is not covered |
| Bridge filtering, connection helpers (FTP, SIP), rules by local user | Special cases for few networks |
| DNS names looked up by the firewall itself | The rules would change without anyone reading them |
| NAT: sending traffic that passes through to a program on the gateway | It moves the traffic to another set of rules, so one policy could not say what happens to it |

**Found while comparing the two scripts (REA, F30 and F31)**

| Real run | FirewallFabrik 3.7.5 | FireScribe |
|---|---|---|
| Another program's table, such as Docker's, after loading | deleted (put back only if its test timer runs out) | left alone |
| The test load fails | exit code 0, as if it had worked | exit code 1 |

**What YARA added.** 28 text signatures were run over FirewallFabrik's generator and over FireScribe's output
([table](evidence/firewallfabrik/features.md)). FirewallFabrik matches 27. FireScribe matched 5 before this work, 17 after it, and 19 with the later kinds of NAT. One is
ours alone: the rule's name and line inside the kernel. YARA only says that the words exist, not that a feature works;
the kernel and z3 checks say that.

## Closed tools: license check
All five are licensed under end-user license agreements that, in the versions publicly described, forbid
reverse engineering, decompiling and disassembling. Their trials are also only available after contacting
sales or creating a vendor account. So they were studied from **documented behavior only**: no installer was
downloaded, nothing was analyzed. The vendor websites are outside this cloud machine's network allowlist, so
the statements above come from general public knowledge of their documentation and are marked unverified;

Tools studied from documentation only: Tufin SecureTrack/SecureChange, AlgoSec Firewall Analyzer, FireMon
Security Manager, Check Point SmartConsole (Policy Optimizer), Palo Alto Networks Panorama.

## Improvements for polc
| # | Improvement | Idea from | Class | Status |
|---|---|---|---|---|
| M1 | Built-in service names (`ssh`, `https`, `dns`, ...): `polc services` prints ready-to-paste definitions, an undefined well-known name's error gives the exact line, the GUI form adds it (names still must be defined in the policy) | firewalld services, Capirca SERVICES.svc, ufw app profiles, Shorewall macros | **must-have** (the GUI form and new users need it) | implemented, PR "Phase 3 / M1" |
| N1 | `direction input` (protect the machine itself, not only traffic through it) | ufw, firewalld, ferm, Shorewall | nice-to-have for v1 (polc's design target is a gateway) | done: `direction input` |
| N2 | `log_limit N/second` to cap log volume under attack (off by default, so existing exact log counts stay) | ufw's rate limiting (and its weakness: untraceable) | nice-to-have | done: `log_limit` |
| N3 | `--strict-shadow`: make only W101 (fully dead rule) an error, like Firewall Builder | Firewall Builder | nice-to-have (`--strict` already turns all warnings into errors) | not decided |
| N4 | More output targets (iptables-restore for old systems) | Capirca, ferm, Shorewall, Firewall Builder | nice-to-have | not decided |
| F1 | YAML import (Aerleon format); zones and fuller NAT were on this line and are done (2026-12-22) | fw4, Foomuuri, firewalld, Aerleon | Future work (README) | planned stage 2 |
| F2 | Multi-device topology and path analysis | closed policy managers, Batfish | Future work | |

## Independent oracles for the hard tests (phase 4)
Tools that run locally and can judge polc's output on the same policy:
- z3 (already used): equivalence of the nft text and the policy.
- The real kernel (cloud netns for IPv4; the QEMU VM with Ubuntu's kernel for IPv6).
- Aerleon 1.18.0 and Capirca 2.0.9: translate the same policy (via polc's export subset), load their nft
  output in the kernel, compare packet fates.
- ferm 2.5.1 and Shorewall: generate iptables rules for the same policy; with iptables-nft their rules land in
  nftables too, so the kernel can judge them side by side. Wired in phase 4 where the policy subset maps exactly.
- Batfish: needs its Docker image (well over 1 GB with Java) and a Docker daemon, which this machine does not
  have: WAITING FOR DOWNLOAD.
