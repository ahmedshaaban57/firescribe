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
| Kernel 6.18, real traffic per option (tools/refenv_options.py) | 22 checks | 22 / 22 (IPv4 only) |

z3 proves which connections reach a limited rule. It does not count: that the limit itself holds is what the kernel checks show.

The older judges were repeated at a smaller size on the new code: z3 175,213 / 175,213 over 600 policies with 545 / 545
compiled ones proved equal; kernel 143 / 143 forward, 127 / 127 input and 548 / 548 zone packets; Aerleon 0 differences over
8 policies; fuzzing 1514 / 1514; kill `polc apply` 6 / 6 restored. Normal suite: 414 passed, 5 skipped. The new options
were not run over IPv6 on a real kernel.
Raw JSON: docs/evidence/hard/run6/.

### Found later by CI (GitHub runner, kernel 7.0 with IPv6)
The first CI run failed two normal kernel tests on GitHub's runner: one IPv6 TCP connection that the
firewall's allow rule had counted (so the rule let it through) got no reply within 0.5 s. Cause: the
first connection on a fresh IPv6 link can lose its reply to neighbour discovery. This is the test network, not
polc's rules: the deciding rule in the kernel was the predicted one. The harness now sends such a probe once more
(only when the kernel counter names the predicted *allow* rule, so a real drop can never pass as allowed),
records `retried` in its JSON, and prints every disagreement again at the end of its output.

