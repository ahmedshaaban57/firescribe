# Hard tests report

Independent oracles judge what polc produces. Every number below is from a real run; raw JSON is in
docs/evidence/hard/. Run them yourself with `sudo .venv/bin/python -m pytest tests/hard --hard`
(sizes: see tests/hard/conftest.py). Nothing is skipped silently: a test that cannot run here is listed with
its reason.

## Run 1 (before fixes), 2026-12-21, cloud machine (kernel 6.18.44, nftables 1.0.9)

| Check | Oracle | Size | Result |
|---|---|---|---|
| Random policies vs z3 | z3 (z3-solver 5.5) SMT model of the **generated nft text** | 3000 policies (2676 compile; 324 refused with E013, see below), 1068 with IPv6, 1956 with ICMP, 555 with shadowed rules | **PASS**: 814,230 / 814,230 checks agree; equivalence (nft chain == policy for every new packet) proved for 2676 / 2676 |
| Real packets, IPv4 | Linux kernel 6.18 (forward hook, network namespaces) | 30 random stateful policies, 715 real TCP/UDP/ICMP packets | **PASS**: 715 / 715 fates and deciding rules match |
| Real packets, IPv6 | Linux kernel 6.8 (Ubuntu, in QEMU, tools/vmkernel.sh) | 6 random dual-stack policies, 140 IPv6 packets | **FAIL (test harness)**: 5 of 6 policies, 41 packets reported as mismatches; every one is an IPv6 ICMP echo the harness never sent (see root causes) |
| Differential vs Aerleon 1.18.0 | Aerleon's own nft + kernel | 20 random Aerleon-format policies, 400 packets through Aerleon's rules and 400 through polc's | **PASS**: 0 differences; both equal the policy on every packet |
| Differential vs Batfish | Batfish | - | **NOT RUN: WAITING FOR DOWNLOAD** (Docker image beyond the 1 GB budget, no Docker here) |
| Malformed and hostile policies | exit code, output file, `nft -c` | 1514 inputs (1500 mutations of the examples + 14 hostile files: NUL, BOM, CRLF, binary, 20,000-prefix line, 5000 rules, injection attempts in names/comments, cyclic names) | **PASS**: 1240 rejected correctly (no file, `error[Ennn]`, non-zero exit, no traceback); 274 compiled and `nft -c` accepted every one |
| apply/rollback under failure | Linux kernel | SIGKILL of `polc apply` at 20 points across a 1.5 s apply of a 1500-rule policy | **FAIL**: 12 / 20 restored; **8 / 20 left the new rules loaded for good** |

### Root causes
- **apply-kill (real bug, fixed in phase 5):** `polc apply` loaded the new table, then verified it, ran the
  audit, and only then started the watchdog that rolls back after the timeout. A kill during verify/audit (the
  8 failing points are exactly the second half of the run, 0.8-1.5 s) left the new table loaded and
  `pending.json` behind, with no process left to restore the old table. The next `polc apply` refused to run
  until a manual `polc rollback`, so nothing was silently lost, but the promise "a killed apply rolls back by
  itself" was false.
- **IPv6 kernel run (test-harness gap, fixed in phase 5):** the kernel harness could originate ICMP echo
  requests only over IPv4; for IPv6 it printed "unverified", which the comparison counted as a mismatch. So
  these 41 "mismatches" were packets never sent, not wrong rules. This had stayed hidden because no earlier run
  had a kernel with IPv6. The harness now sends real ICMPv6 echo requests (type 128) and waits for the reply
  (129). Re-running the two worst policies in the VM after the fix: 47 / 47 IPv6 packets match.
- **E013 refusals in the z3 run (not a bug):** the generator sometimes writes a rule whose source is IPv6-only
  and destination IPv4-only; polc correctly refuses it ("can never match: a connection uses one IP version end
  to end"). Counted, not hidden.

## Run 2 (after fixes)

Same sizes and seeds, after the two fixes (PRs #8 and #9) and the CI retry described below.

| Check | Result |
|---|---|
| z3, 3000 policies | **PASS** 814,230 / 814,230 checks; equivalence proved 2676 / 2676 |
| Kernel IPv4, 30 policies | **PASS** 715 / 715 packets |
| Kernel IPv6 (Ubuntu 6.8 in QEMU), 6 dual-stack policies | **PASS** 140 / 140 packets (run 1: 41 never sent) |
| Aerleon 1.18.0 differential, 20 policies | **PASS** 0 differences (400 + 400 packets) |
| Fuzzing, 1514 inputs | **PASS** 1240 rejected correctly, 274 compiled and accepted by `nft -c` |
| Kill `polc apply`, 20 points | **PASS** 20 / 20 restored (run 1: 12 / 20) |
| Batfish | NOT RUN: WAITING FOR DOWNLOAD |

Raw JSON: docs/evidence/hard/run2/.

## Run 3 (after the FireScribe page), 2026-12-21

Same sizes and seeds: z3 814,230 / 814,230 with 2676 / 2676 proved; kernel IPv4 715 / 715; Aerleon 0 differences;
fuzzing 1514 / 1514; kill `polc apply` 20 / 20 restored (18 of the 20 kills landed before it finished). Normal suite:
278 passed (13 of them in a second run, after the test machine got the tools they need). The IPv6 kernel run was
repeated on 2026-12-22 in the virtual machine: 6 policies, 140 / 140 packets. The nft files for all nine examples are
byte-identical to those of the release candidate.
Raw JSON: docs/evidence/hard/run3/.

## Run 4: `direction input`, 2026-12-22

The same generator writes input policies (destination `self` or an address of the machine), and the kernel test loads
the unmodified file on a machine that is itself the target.

| Judge | Size | Result |
|---|---|---|
| z3 | 1000 policies, 946 compiled, 54 refused (E013) | 284,216 / 284,216 agree, 946 / 946 proved equal |
| Kernel, IPv4 | 30 policies | 681 / 681 packets |
| Kernel, IPv6 (virtual machine) | 6 policies | 108 / 108 packets |

z3 also proves the two fixed rules (loopback and neighbour discovery) are exactly what the reference says.
Forward policies were run again on the same code (with the Arabic interface): z3 814,230 / 814,230 with 2676 / 2676
proved, kernel IPv4 0 mismatches, normal suite 296 passed, nine older examples byte-identical. Not repeated: Aerleon,
fuzzing and killing `polc apply`.
Raw JSON: docs/evidence/hard/run4/.

## Run 5: zones and NAT, 2026-12-22

The generator now also writes zones (rules on one zone, several zones, or addresses inside a zone) and, in forward
policies, masquerade, snat and port forwards. z3 reads the interface matches and both NAT chains from the generated
text. `tools/refenv_zones.py` builds one network namespace per interface plus one outside every zone, and compares
four things per packet: allowed or not, the deciding rule, the NAT rule, and the source address the server saw.

| Judge | Size | Result |
|---|---|---|
| z3, forward with zones | 1000 policies, 938 compiled (874 with NAT, 413 with IPv6), 62 refused (E013) | 381,266 / 381,266 agree, 938 / 938 proved equal |
| z3, input with zones | 1000 policies, 961 compiled, 39 refused (E013) | 291,291 / 291,291 agree, 961 / 961 proved equal |
| Kernel 6.18, random policies | 20 policies, 548 packets, 153 of them translated | 548 / 548 (IPv4 only: 205 IPv6 packets could not be sent on this kernel) |
| Kernel 6.8 in a virtual machine, two fixed policies | 280 packets, 106 of them IPv6 (48 IPv6 packets translated) | 280 / 280 |

Normal suite: 343 passed. One older test first failed because it used `iifname` as its example of something the z3
reader refuses; the reader understands it now, so the test uses other statements.

The older policies without zones were judged again on the new code with the same totals as before: 814,230 / 814,230
forward and 284,216 / 284,216 input. Not repeated: the random kernel run without zones, Aerleon, fuzzing and killing
`polc apply`.

Random zone policies were not run over IPv6 on a real kernel; the two fixed policies there use every NAT form in both
IP versions. Not tried: real network cards, hairpin NAT, and
a comparison with Aerleon on interface rules.
Raw JSON: docs/evidence/hard/run5/.

## Run 6: rule options, 2026-12-23

New in the generator (`enriched_policy`): `reject`, `limit`, `connections`, `during`, `not`, the added protocols and
`direction output`. z3 reads all of them from the generated text.

| Judge | Size | Result |
|---|---|---|
| z3, policies with the new options | 600 policies, 529 compiled | 71,843 / 71,843 agree, 529 / 529 proved equal |
| Kernel 6.18, real traffic per option (tools/refenv_options.py) | 22 checks | 22 / 22 (IPv4) |
| Kernel 6.8 in a virtual machine, the same with `--ipv6 --slow 5` | 22 checks | 22 / 22 (IPv6) |

z3 proves which connections reach a limited rule. It does not count: that the limit itself holds is what the kernel checks show.

The older judges were repeated at a smaller size on the new code: z3 175,213 / 175,213 over 600 policies with 545 / 545
compiled ones proved equal; kernel 143 / 143 forward, 127 / 127 input and 548 / 548 zone packets; Aerleon 0 differences over
8 policies; fuzzing 1514 / 1514; kill `polc apply` 6 / 6 restored. Normal suite: 414 passed, 5 skipped.
Raw JSON: docs/evidence/hard/run6/.

## Run 7: rules read from other firewalls, 2026-12-23

| Judge | Size | Result |
|---|---|---|
| A second reading of each format, written apart from the importer (tests/test_vendors.py) | about 63,000 random connections over 420 random FortiGate, Palo Alto, Huawei and ASA rule lists | every certain answer matches; the others are reported as "can't be sure" |
| Aerleon 1.18.0 as the writer | Palo Alto and ASA configurations it generated | read without a wrong decision |
| Kernel 6.18, the four samples in examples/other-firewalls with their one unsure rule decided | 380 connections, IPv4 | 380 / 380 fates and deciding rules match |

Limits: no real FortiGate, Palo Alto, Huawei or ASA was used. The second reading comes from the same public documents, so a
misread document would mislead both. 100 IPv6 connections were skipped because this kernel has no IPv6.
Raw JSON: docs/evidence/hard/run7/.

## Run 8: published configurations, 2026-12-24

206 files from public GitHub repositories (about 30 owners) that hold rules of one of the four firewalls: exports people published,
saved labs of Huawei's simulator, the makers' cloud templates, and factory settings. Many templates look alike. The files are
not copied here; [run8/result.json](evidence/hard/run8/result.json) lists them by number, without the owners' names.

| Check | Size | Result |
|---|---|---|
| Can it be read? | 206 files | 184 read: 702 rules converted, 340 "not sure", 132 left out. 22 refused with a reason, 11 of them because they hold no rules |
| A second reading, from the raw text, by code that shares nothing with the importer (run8/second_reading.py) | 172 files, 1,500 random TCP and UDP connections each, IPv4 | 235,789 connections where both are certain: 0 differences. In the rest at least one of the two says "not sure" |
| The same with ping and IPv6 added, and the 12 files that were skipped before | 184 files, 139 of them over IPv6 too, 1,500 random connections each | 247,268 connections where both are certain: 0 differences. 28,508 where at least one says "not sure" |
| Random rules with ping types and IPv6, made for this (run8/random_rules.py) | 120 rule lists of FortiGate, Huawei and ASA | 176,159 certain connections: 0 differences |

The files found faults that our own samples had not shown. All are fixed, with tests in tests/test_vendors.py:

- **The one difference in the comparison:** in a FortiGate text where a line lacked its `set`, the line was obeyed, so a rule allowed more than the device would.
- **56 Huawei files with rules were refused** because an encrypted password held a quotation mark.
- A rule without an action was only thought able to allow. It may also block, so the answer is now "can't be sure" both ways.
- `delete` lines of a Palo Alto script were ignored, and a command that the terminal had cut in two went unnoticed.
- An ASA older than 9.0 has separate lists for IPv6; its `any` was read as both. Ports after a group of protocols
  (`object-group TCPUDP ... eq domain`) were not read, and one unreadable address put the whole line in doubt.
- A policy of 17 rules took 19 seconds to check. It now takes 1.5; the result is the same.

Limits: a published text is not a device. Nobody saw what the real firewall answered. The published FortiGate files
hold no IPv6 rules, so IPv6 there was tried only on our own random rules. Traffic to the firewall itself was not compared.
The second reading was tested too: with a wrong ping type put into it on purpose, the comparison reports differences.

## Run 9: the remaining kinds of NAT, 2026-12-23

New: `netmap`, port forwards to several servers, `redirect`, and a public address used from inside (hairpin). The generator
writes the first three, and z3 reads them from the generated text.

| Judge | Size | Result |
|---|---|---|
| z3, policies with rule options and the new NAT | 600 policies, 505 compiled | 77,337 / 77,337 agree, 505 / 505 proved equal |
| Kernel 6.18, real traffic (tools/refenv_options.py) | 39 checks, 12 of them for the new NAT | 39 / 39 (IPv4) |
| Kernel 6.8 in a virtual machine, the same with `--ipv6 --slow 8` | 39 checks | 39 / 39 (IPv6) |
| Kernel 5.15 of Ubuntu 22.04 in a virtual machine, the same | 39 checks | 39 / 39 (IPv6) |
| nft 1.0.2 of Ubuntu 22.04: load every example and read it back with `verify-live` | 17 policies | 17 / 17 |

The older judges were repeated on the new code at a smaller size: z3 234,923 / 234,923 over 799 policies, with 732 / 732
compiled ones proved equal; kernel 548 / 548 zone packets over 20 policies. Not repeated: Aerleon, fuzzing, killing
`polc apply`, and the random kernel run without zones. Normal suite: 510 passed, 6 skipped.

Two disagreements came up while building this, both in the test tools. z3 gave ICMP packets a port of their own and called an
unchanged one "changed". And the hairpin check first passed without its masquerade, because this kernel's bridge showed
the machines' direct packets to the gateway's connection tracking; the check now turns that off, as a real switch behaves.

Not tried: `netmap`, server turns and `redirect` on real network cards, and a server that is down (polc does not detect it).

On 2026-12-28 every kind of NAT, hairpin included, ran between four separate virtual machines (Ubuntu 22.04, kernel 5.15,
nft 1.0.2): 32 / 32 checks over IPv4 and IPv6, and all 32 failed as they must without translation and with wrong
translation. The first run reported one failure, a mistake in the test's ping matching, not in polc. Physical network
cards are still untried. See [lab/gateway](../lab/gateway/README.md) and docs/evidence/gateway-lab/nat-result.txt.
Raw JSON: docs/evidence/hard/run9/.

## Run 10: everything again on the final code, 2026-12-29

The code now has `expect` conditions, risk notes and clocks by city. Every judge ran again at full size, with z3-solver
5.5.0.0, Aerleon 1.19.0 and pyroute2 0.9.8. Kernel 6.18 and nft 1.0.9, unless the table says otherwise.

| Judge | Size | Result |
|---|---|---|
| z3, random policies: forward, input, zones and NAT, rule options | 6600 policies, 6026 compiled; 479 refused with E013, and 95 in the options group, whose error codes were not recorded | 1,845,448 / 1,845,448 agree, 6026 / 6026 proved equal |
| z3, random `expect` conditions | 2548 conditions: 1824 hold, 724 are broken | 0 disagreements |
| Kernel, IPv4, random policies, forward and input | 60 policies, 1395 packets | 1395 / 1395 |
| Kernel, IPv4, random policies with zones and NAT | 20 policies, 548 packets, 153 of them translated | 548 / 548 |
| Kernel 6.8 in a virtual machine, IPv6, forward and input | 12 policies, 248 packets | 248 / 248 |
| Every rule option and kind of NAT with real traffic (tools/refenv_options.py) | 41 checks over IPv4, the same 41 over IPv6 | 82 / 82 |
| Aerleon 1.19.0 | 20 policies, 400 packets each way | 0 differences |
| Broken or hostile policy files | 1514 files; 244 compiled and `nft -c` accepted each one | all handled correctly |
| Broken or hostile requests to the page's server | 1760 requests: 1596 answered, 164 refused as malformed | no crash, and the server was still there |
| `polc apply` killed | 20 moments | old rules came back 20 times |
| Heavy traffic (tools/load_test.py) | 1,462,749 allowed and 397 forbidden connections at full speed, up to 1001 rules | 0 wrong |
| Every example with nft 1.0.9 and nft 1.1.6 | 15 policies each | 30 / 30 accepted |
| Every button of the page in Chromium (tests/browser/click.js) | 28 steps, in English and in Arabic | both pass |
| Normal suite, after the time zone fix for Windows | 660 tests | 659 passed, 1 skipped (it is for Windows) |
| The same suite on a real Windows laptop, Python 3.13 | 619 tests | 555 passed, 64 skipped (they need Linux, z3, aerleon or playwright) |

**Bugs put in on purpose** (tools/mutate.py): 269 one-word changes at random places. The tests caught 188 at first. The
other 81 were read one by one. 46 new test cases (tests/test_edges.py) now catch 32 of them; one of those, a test that
proved nothing, was found this way. Of the 49 that are left, most change the words of a message or comment, or a value that makes no
difference, such as which address an example shows. The quick set of tests judged them, without the kernel and browser tests.

**Found and fixed in this round**
- nft 1.1.6 prints `netmap` differently, so `verify-live` called a correct table wrong.
- A deeply nested request to the page's server closed the connection without an answer. It now gets a plain refusal.
- `import-iptables` converted one chain and did not say that another chain filters too.
- In the page: a saved condition could hold other values than the tested ones, and some help was in English on the Arabic page.

**One difference that was not one:** with a dead server behind a port forward over IPv6, the test expected silence and got
"unreachable", because the gateway gives up looking for the machine after about 3 seconds. The connection fails either way, and
the check now accepts both. It was run again alone.

| Rules | Time to compile and check | Memory | File |
|---|---|---|---|
| 1000 | 1.2 s | 53 MB | 0.3 MB |
| 5000 | 8.4 s | 121 MB | 1.5 MB |
| 20,000 | 101 s | 404 MB | 6.2 MB |

Raw JSON: docs/evidence/hard/run10/.

## Run 11: after the time zone fix, 2026-12-29

All 16 hard tests ran again on commit 05c5d13 (IPv6 in the VM as before): 16 passed, with the same counts as run 10. The 41
traffic checks of tools/refenv_options.py passed over IPv4 and IPv6. Raw JSON: docs/evidence/hard/run11/.

**OpenWrt 25.12.7** (kernel 6.12.122, nft 1.1.6), its own image in a virtual machine between a client, a web machine and a server:

| Check | Result |
|---|---|
| 11 kinds of traffic beside OpenWrt's own firewall, and again with it off | all as the policy says |
| 17 NAT checks over IPv4 and IPv6 | 34 / 34 |
| The 16 of them that depend on translation, without it and with wrong translation | 32 / 32 noticed both times |
| 16 example policies loaded for real | 14 as they are; `store_hours` without `connections 20 each`, `store_logged` without `log_group 7` |

OpenWrt's image has no `nft_connlimit` and no `nfnetlink_log`, so nft refuses those two files whole and loads nothing. Still a
virtual computer: no physical router, network card or vendor firewall was used. See [lab/openwrt](../lab/openwrt/README.md).

**The page on Windows:** tests/browser/click.js in Microsoft Edge 159 on a Windows laptop: all 28 steps, in English and in
Arabic. Its first run failed because Windows changes line ends in the clipboard; the test now allows for that.

### Found later by CI (GitHub runner, kernel 7.0 with IPv6)
The first CI run failed two normal kernel tests on GitHub's runner: one IPv6 TCP connection that the
firewall's allow rule had counted (so the rule let it through) got no reply within 0.5 s. Cause: the
first connection on a fresh IPv6 link can lose its reply to neighbour discovery. This is the test network, not
polc's rules: the deciding rule in the kernel was the predicted one. The harness now sends such a probe once more
(only when the kernel counter names the predicted *allow* rule, so a real drop can never pass as allowed),
records `retried` in its JSON, and prints every disagreement again at the end of its output.

