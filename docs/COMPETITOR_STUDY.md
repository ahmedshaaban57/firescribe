# Competitor study (phase 3, 2026-12-21)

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
| Capirca | vendor-neutral policy (.pol + NETWORK/SERVICES defs) to many firewall formats incl. nftables | mature, many targets, naming defs, used at Google | nftables backend is young; no kernel-level verification; shadow check optional and only for some targets | 2.0.9 drops the destination-port match in the nft output, so the kernel allows more than the policy (F4); overlapping terms not reported by default (F3); single-stack loss silent (F12) | proves its own output (self-check, kernel harness, z3); warns on dead rules and lost families by default | far fewer output targets (nftables only); no SERVICES library |
| Aerleon | Capirca fork with YAML policies and more tests | YAML, `--shade_check`, active project | shade warnings exit 0 and still write output (F6) | dual-stack output that nft refuses to load (F10); crash on ICMP `icmp-type` in nftables generation (F21) | refuses to write output on errors; dual-stack output loads and is kernel-checked | no YAML import yet (Future work) |
| fw4 (OpenWrt) | UCI zone config to one nft ruleset | zones, ct helpers, good defaults on routers | tied to OpenWrt (ucode, UCI) | one typo silently drops a DENY rule, the kernel then allows what should be blocked (F14); dead rules not reported (F15) | typo = error, no file; dead rules reported | no zones (Future work), no router integration |
| Foomuuri | zone-based nft firewall manager | readable zone config, atomic replace of its own table, `try-reload` with timer | no rule-level traceability; dead rules silent (F15) | IPv4-only destination quietly loses the IPv6 half (F15) | traceability to file:line; N204 for lost families | no zones, no dynamic DNS sets |
| firewalld | daemon with zones/services/rich rules over nftables | services library, runtime vs permanent, D-Bus API, desktop integration | no "this rule can never match" analysis; output hard to trace | typo in a rich rule: the other rules load and the denied flow is allowed (F23) | static analysis, traceability, fail-closed on typos | no daemon, no runtime API, no services library (M1 below fixes the last) |
| ufw | simple host firewall CLI over iptables-nft | easiest UX ("ufw allow 22"), app profiles | logs rate limited and not traceable to a rule (F26); `IPV6=no` drops all forwarded IPv6 (F27) | the zone task works (158/158) but nothing says which rule decides (F25) | traceable logs (prefix polc:ID), first-match explanation | host (input) protection is ufw's main use; polc does forward only |
| ferm | Perl config language that generates iptables-restore input | variables, functions, `--interactive` apply with automatic rollback after a timeout | output is iptables (legacy by default), not nftables; no analysis | **tonight:** a DROP rule fully covered by an earlier ACCEPT is accepted silently, exit 0; a typo (`dprot`) is a clear error with exit 255 and no output | dead-rule warnings; nftables native | none on safety; ferm's language is more expressive (functions, loops) |
| Shorewall | zone/policy/rules files compiled to iptables (shorewall/shorewall6) | `shorewall check`, `shorewall try DIR TIMEOUT` (apply with automatic rollback), huge macro library | iptables only, two separate products for IPv4/IPv6, steep learning curve | no shadowing analysis anywhere in its compiler (no match for "shadow" in /usr/share/shorewall/Shorewall/*.pm) | dual-stack in one policy; dead-rule analysis | macros/services library, zones |
| Firewall Builder | GUI object/rule editor with compilers to iptables, pf, ipfw, Cisco ASA/IOS, ProCurve | GUI, many targets, compilers **detect rule shadowing** and stop ("rule X shadows rule Y", fwb_ipt) | no nftables target; project largely inactive; GUI needed to edit the XML | shadowing check is an error that stops compilation, with no "partial overlap" detail | nftables, plain-text policies that diff well in git, kernel-verified output | has a GUI (phase 6 adds one) and more targets |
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

FirewallFabrik has **more features**: iptables as well as nftables, many machines in one file, and its own install over
SSH. Shadow warnings, an nftables GUI and a rollback timer are therefore not unique to FireScribe. What is different here:
nothing to install, a file that is refused when a name is wrong, dead rules found across several earlier rules, and a
check of the generated file's meaning on every compile. Input and outputs: docs/evidence/firewallfabrik/.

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
| N2 | `log_limit N/second` to cap log volume under attack (off by default, so existing exact log counts stay) | ufw's rate limiting (and its weakness: untraceable) | nice-to-have | not decided |
| N3 | `--strict-shadow`: make only W101 (fully dead rule) an error, like Firewall Builder | Firewall Builder | nice-to-have (`--strict` already turns all warnings into errors) | not decided |
| N4 | More output targets (iptables-restore for old systems) | Capirca, ferm, Shorewall, Firewall Builder | nice-to-have | not decided |
| F1 | NAT beyond the current IPv4 basics, per-zone rules, YAML import (Aerleon format) | fw4, Foomuuri, firewalld, Aerleon | Future work (README) | planned stage 2 |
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
