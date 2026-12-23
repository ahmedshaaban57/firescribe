# Upstream findings (REA 7.1.0)

Every finding below comes from a real REA MCP call (`capture_process_scenario`, REA 7.1.0,
called through `tools/rea_mcp.py`). Raw exchanges are in `rea/transcripts/`, readable summaries in
`rea/evidence/`, and `rea/run_captures.py` reruns them all. Anything not from REA is labelled
**non-REA evidence**.

## Pinned upstream artifacts

| Product | Artifact | Version / commit | License |
|---|---|---|---|
| nftables (`nft` + libnftables) | Ubuntu package, installed binaries | `nftables 1.0.9-1ubuntu0.1`. `/usr/sbin/nft` sha256 `3f1c2155…36d1c7`, `libnftables.so.1.1.0` sha256 `992de957…22bead3`. `dpkg --verify` shows all binaries match the package (only docs are missing) | GPL-2.0 |
| Capirca (Google ACL generator) | PyPI wheel `capirca-2.0.9-py3-none-any.whl` | 2.0.9 (latest on PyPI), wheel sha256 `cf333ac9…fe2a6f` | Apache-2.0 |
| Capirca | upstream git `google/capirca` | master `b8f0ac481ffb0c096b2b1f8ab95e17ccfc544e8e` (2026-12-11) | Apache-2.0 |

Linux kernel 6.18.44 (Firecracker VM). All nftables runs happen inside a private network namespace
created with `unshare -n`.

REA connection check: `tools/list` returned server `rea` 7.1.0 with 285 tools. A read-only
`search_guidance {"query":"process capture"}` returned `installed_rea_guidance` from package
`rea-agents@7.1.0` (bundle sha256 `9a338e50…`). Under 7.0.0, an earlier read-only call to
`inspect_elf_dependencies` on `/usr/sbin/nft` returned evidence `ev_1c2a25bd…`: nft needs
`libnftables.so.1` at symbol version `LIBNFTABLES_3`.

## F1 (nftables): does nft warn when a rule can never match?
- **Input:** polc output for `tests/fixtures/shadowed.pol`, where R110 and R120 are fully covered by R100. Run as `unshare -n nft -c -f out/shadowed.nft`.
- **REA:** evidence `ev_b3d41bed…`.
- **Observed:** exit 0. The terminal printed only `nft_exit=0`, with no warning of any kind.
- **What it shows:** nftables' own validation accepts unreachable rules silently. Syntax validation can't tell you a rule is dead.
- **Limits:** one nft version, and a check-only run. It says nothing about `nft -o` (optimize mode), which wasn't tested.

## F2 (nftables): when rules overlap, which one decides in the kernel?
- **Input:** polc's reference environment (`tools/refenv.py`). It loads the generated ruleset into a private netns, opens real TCP connections and reads per-rule counters.
- **REA:** evidence `ev_a59a38b8…`.
- **Observed:** 10.20.0.7→10.50.1.10:443 matched **R100**, the earliest rule, even though R110 and R120 also match. Port 80 fell to the chain policy (default deny). There were 0 mismatches with polc's evaluator.
- **What it shows:** first match in chain order wins, and the counters let polc name the responsible rule.
- **Limits:** the harness hooks `output` instead of `forward`, because the probes are local. The match expressions, their order, the ct rules and the chain policy are byte-identical. Forward-hook registration itself is only covered by `nft -c`.

## F3 (Capirca 2.0.9): are overlapping terms reported?
- **Input:** `upstream/capirca/policies/pol/shadow.pol`, the same three rules expressed as Capirca terms.
- **REA, default run:** evidence `ev_6ae93c0a…`. Exit 0, with no shading message. Each term becomes its own nft chain named after the term. Every rule has `comment ""`.
- **REA, `--shade_check` run:** evidence `ev_0788a23e…`. It printed `R110… is shaded by R100…`, `R120… is shaded by R100…` and `R120… is shaded by R110…` as a **W-level log**. The **exit code was 0** and **0 files were written**.
- **What it shows:** Capirca detects shading only when you opt in. When it does, it drops the output but still exits successfully, so a CI job wouldn't notice. It traces output by chain name and has no source line.
- **Limits:** one policy, one version. Shading is pairwise ("shaded by X"), not coverage by a union of terms. That last point is inferred from source and is non-REA.

## F4 (Capirca 2.0.9 vs master): does the generated ruleset enforce the term's destination port?
- **Input:** 2.0.9's output `out209/shadow.nft`, loaded into a private netns with `tools/nftprobe.py`, and probed with TCP to 10.50.1.10 on ports 443, 80 and 22.
- **REA, 2.0.9 output:** evidence `ev_6ae93c0a…` shows `ip protocol tcp` with **no `tcp dport 443`**. The kernel probe, evidence `ev_92ea0b49…`, allowed **443, 80 and 22**. The term meant to allow HTTPS only actually allows all TCP.
- **REA, master `b8f0ac4` output:** evidence `ev_07b7981c…` renders `tcp dport 443`. The kernel probe, evidence `ev_098fc2d3…`, allowed 443 and **denied** 80 and 22.
- **Explanation (non-REA, source):**
  - 2.0.9's `capirca/lib/nftables.py` emits a port statement for IPv4 only when `src_ports and dst_ports` are both set. The IPv6 branch uses `or`.
  - Commit `e92d566` (2023-03-23, after v2.0.9 was tagged on 2023-02-17) changed IPv4 to `or`. PyPI still serves 2.0.9.
  - `nft -c` accepts both outputs, so syntax validation can't catch this either.
- **Limits:** IPv4 with destination-port-only terms. Other Capirca targets weren't examined.

## Decisions taken from the findings

| Capability | Shown by | What polc does | Test that proves it |
|---|---|---|---|
| Report dead rules that nft accepts silently | F1 (nft silent), F3 (Capirca opt-in, pairwise) | Shadow analysis always runs. It is exact over the union of earlier rules and tells redundant (W101) apart from conflicting (W102). | `test_fully_shadowed_rule_detected`, `test_shadow_by_union_of_earlier_rules`, `test_acceptance_nft_accepts_what_polc_flags` |
| Fail loudly when no output is produced | F3 (exit 0 with no file) | `--strict` and errors both give exit code 1 and write no file. | `test_cli_writes_nothing_on_error`, `test_acceptance_strict_exit_code` |
| First-match semantics plus the responsible rule | F2 | The evaluator is first-match. `explain` and `diff` name the rule. The kernel check reads counters. | `test_first_match_wins_and_order_matters`, `test_acceptance_kernel_first_match` |
| Generated output must enforce exactly what the policy says | F4 (Capirca widened HTTPS to all TCP; nft -c can't see it) | Every compile re-reads its own nft output and checks it against the evaluator on boundary probes, refusing output on any mismatch (E900). The kernel check does the same against real nftables. | `test_selfcheck_catches_dropped_port`, `test_acceptance_kernel_port_enforced` |
| Trace output back to the source | F3 (chain names only, empty comments) | Each rule's comment is `polc:<ID> <file>:<line>`, and the header lists every rule. | `test_output_is_deterministic_and_traceable` |

Where the products disagree: Capirca 2.0.9 and master produce different reachability for the same
term. polc's behavior is the explicit one: a `port` clause is always enforced, and a test proves it
in the kernel.

## Second round (same task across products, plus nft's optimizer)

All of these come from REA 7.1.0 `capture_process_scenario`. Full text is in `rea/evidence/<name>.txt`.

- **F5, same POS task on the forward hook** (`upstream/scenario/`, 8 identical connections, client→gateway→server namespaces):
  - **polc:** 8/8, with the deciding rule named (`ev_a4222678`).
  - **Aerleon 1.18.0:** 8/8 (`ev_4874394d`), but its generated file has every IPv4 rule twice (`ev_e0cfaba4`).
  - **Capirca master:** 8/8 (`ev_6c5ad233`).
  - **Capirca 2.0.9:** rejects the forward hook (`ev_a56e37b3`). Its output-hook ruleset allowed :80 and :22 (`ev_0e2e011f`).
- **F6, Aerleon 1.18.0 `--shade_check`:** prints three "is shaded by" warnings, exits 0, and **still writes** the output file (`ev_eb7a9936`). Capirca 2.0.9 writes no file. Neither returns a failing exit code.
- **F7, `nft -c` on dead rules:** exit 0, silent. A re-run with the current polc output gave `ev_17e49435`.
- **F8, `nft -o` on nftables 1.0.9:**
  - The two-line repro `tests/fixtures/nft_o_crash.nft` gives **Segmentation fault, exit 139** (`ev_657a3861`). The first time it was observed, the input was polc 0.1.0's own output (`ev_73d68e54`).
  - The current polc output passes `nft -c -o` (`ev_0b470cbf`).
  - Fix (non-REA): upstream commit `ac77f38`, listed in the nftables 1.1.0 changelog.
- **F9, `nft -o` on overlapping rules:** "Could not process rule: File exists", exit 1 (`ev_d62bb90b`). The optimizer's vmap merge can't represent first-match overlap. polc's W101/W102 explain which rules overlap.

Decisions and tests for F5–F9 are in [`../RESEARCH.md`](../../research/RESEARCH.md).

## Third round: the dual-stack task (IPv4 + IPv6)

Same store task for every product, now with IPv6 prefixes. The polc version is `examples/store_dualstack.pol`. The Capirca/Aerleon version is `upstream/scenario6/` (R100 deny quarantined with no port, R200 HTTPS to payment, R400 IPP to an IPv4-only printer, `nftables mixed forward`). All captures are REA 7.1.0 `capture_process_scenario`, and `nft -c` ran under `unshare -n`.

- **F10: Aerleon emits a ruleset nft refuses to load.**
  - Aerleon 1.18.0 (the current PyPI release) renders the port-less mixed term R100 as `ip6 saddr fd00:20:0:0:8000::/65 ip protocol tcp drop`. `nft -c` rejects it with "conflicting protocols specified: ip6 vs. ip", exit 1, so **the whole ruleset fails to load**. `aclgen` exits 0 and prints no warning (`ev_293ffb52`).
  - Aerleon master `6035765` (2026-12-08) behaves the same (`ev_c0974455`).
  - Cause (non-REA, source reading): `PortsAndProtocols` returns both families' protocol statements for a `mixed` term, and they are crossed with both families' address lines.
  - A quick web search found no public issue for this. Treat that as "not found", not as "none exists".
  - Every rule is still duplicated (see F5).
- **F11: Capirca master renders the dual-stack task correctly.** It gives one line per family, and the output passes `nft -c` (`ev_c72899a6`).
- **F12: none of the upstreams says when a rule silently loses a family.** For R400, both Capirca and Aerleon emit only the IPv4 half because the printer has no IPv6 address, and neither says so (same captures). polc emits the same rules but reports N204, which names the single-stack side (`ev_a422c18a`).
- **F13: the dual-stack ruleset was checked on the forward hook, IPv4 only.** It loads unmodified, and the IPv4 probes agree 4/4, deciding rule included. The IPv6 probes are reported as **UNVERIFIED**, because this sandbox's kernel (6.18.44-fc) is built without IPv6: `socket(AF_INET6)` gives EAFNOSUPPORT and `/proc/sys/net/ipv6` is absent (`ev_c5371486`). IPv6 behaviour is covered by the evaluator, the self-check reader, and `nft -c` only.

Decisions:
- polc never uses `ip protocol`. Every rule uses `meta l4proto`, plus `meta nfproto` per family. Test: `test_regression_no_ip_protocol_on_ipv6_lines`, and `test_nft_check_dual` runs `nft -c` on the dual output.
- N204 is reported for single-family rules in a dual policy. Test: `test_single_family_rule_in_dual_policy_gets_a_note`.
- The harnesses skip IPv6 probes loudly instead of counting them as passed. Test: `test_kernel_dual_stack_ruleset_on_forward_hook`.

## Fourth round: zone firewalls (OpenWrt firewall4, Foomuuri) and recovery

**Connection check (2026-12-12 09:40 UTC):** `tools/rea_mcp.py list` returned server `rea` 7.1.0 with 285 tools
(`rea/transcripts/tools-list-2026-12-12-round3.json`). Every capture below is a real `capture_process_scenario`
call; summaries in `rea/evidence/<name>.txt`, rerun with `python3 rea/run_captures.py <name>`.

**Pinned artifacts.**
- OpenWrt **firewall4** `3722eadc088c` (2026-11-08), the exact `PKG_SOURCE_VERSION` of `package/network/config/firewall4`
  on openwrt/openwrt main; ISC (`PKG_LICENSE`). Rendered with fw4's own test mocks (`tests/lib/mocklib`) on **ucode**
  `jow-/ucode` master `3d8e325f` built here (`upstream/firewall4/COMMIT`). fw4's own suite: 52/54 pass; the 2 failures
  are flow-offload device-list tests unrelated to filtering.
- **Foomuuri** release **v0.34** (`923cd574`), GPL-2.0, run from source with `--set=etc_dir=...` (`upstream/foomuuri/COMMIT`).
- Task: `examples/store_zones.pol`, the dual-stack store gateway (quarantine deny, HTTPS to payments, DNS/NTP, IPv4-only
  printer, plus one dead rule R450), written in each product's own format under `upstream/zones/`.

## F14 (firewall4): one typo silently removes a DENY rule, and the kernel then allows what it should block
- **Input:** `upstream/zones/fw4-typo`: the quarantine rule R100 with one mistyped IPv6 prefix (`fd00:20::8000::/65`).
- **REA:** `ev_05e4c33a`. fw4 printed `Section @rule[0] (R100 quarantined) skipped due to invalid options`, **exit 0**,
  `R100_rules_in_output=0`, `nft -c` exit 0. On the real forward hook 10.20.0.200→payment:443 was **allowed**
  (predicted deny by R100).
- **Contrast:** Foomuuri fails closed with file and line (`ev_fea37913`, exit 1, no ruleset), and so does polc
  (`test_regression_typo_in_deny_rule_blocks_the_whole_build`).
- **Limits:** fw4 rendered through its test mocks, not on an OpenWrt device; `fw4 reload` on a router also runs `nft -f`,
  which would succeed because the skipped rule simply is not there.

## F15 (firewall4, Foomuuri): IPv4-only destination and dead rule
- **REA:** fw4 `ev_268025c1`, Foomuuri `ev_e28a75b6`. Both split dual-stack rules per family correctly; both drop the IPv6
  half of R400 with **no message** (fw4 stderr 0 lines; Foomuuri `ipv6_631_rules=0`). Neither reports dead R450.
  polc reports N204 and W101 (`ev_b486244b`).
- **Traceability:** fw4 comments every rule with its section name (`!fw4: R200 pos https`) and adds a counter: the best
  upstream here. Foomuuri output has `comments_in_output=0`.

## F16 (all three): same task on the real forward hook, 9 probes
- polc 9/9 with the deciding rule from counters (`ev_744d8f9a`), fw4 9/9 (`ev_49c3f064`), Foomuuri 8/9 (`ev_c75ba963`).
- Foomuuri's mismatch is udp/443 **allowed**: its `https` service is `tcp 443; udp 443` (`etc/default.services.conf:48`),
  documented behaviour, but more than "HTTPS to the payment API" asks for.

## F17 (Foomuuri vs polc): recovery when a change goes wrong
Same change (add port 9100) in a throwaway netns, three situations (`upstream/zones/foomuuri-tryreload/run.sh`,
`tools/apply_scenarios.sh`):

| Situation | Foomuuri 0.34 `try-reload` | polc `apply` |
|---|---|---|
| Nobody answers | reverts, exit 2 (`ev_bc39b280`) | watchdog restores; restored table verified identical (`ev_933ca268`) |
| Automation (no human) | only option is piping `yes`, which keeps the change unchecked, exit 0 (`ev_f337d79f`) | `--check-cmd`: failing check rolls back at once (exit 5), passing check confirms (`ev_6ce496cd`) |
| Operator process SIGKILLed while waiting | **change stays, no revert** (`ev_c5c0e59b`) | detached watchdog still restores (`ev_19b5c62a`) |

- **Why (source, non-REA):** Foomuuri's revert runs inside the waiting process (`command_try_reload`, `input_timeout`);
  it catches SIGHUP/SIGINT/SIGTERM, so an ordinary SSH hang-up does revert. SIGKILL, OOM-kill or a lost container can't
  be caught. polc's watchdog is a separate session (`start_new_session=True`).
- **Foomuuri's strength kept:** atomic `table ...; delete table ...;` replacement of only its own table, which polc also uses.

## F18 (nftables semantics, docs + kernel): another table can override polc's allow
- **Sources (non-REA):** Docker docs ("an accept rule is not final ... may be dropped by other base chains"),
  Red Hat bug 1837129 (firewalld direct-rule ACCEPT not honoured, CLOSED CANTFIX), firewalld issue #869
  (Docker-published ports bypass firewalld; locked, `StrictForwardPorts` workaround in 2.3.0).
- **Kernel:** `test_acceptance_apply_verify_rollback_audit_in_netns` and demo step 7f: a Docker-like `ip other` table with
  a `tcp dport 443 drop` rule on hook forward gives `W301`, exit 3, from `polc audit`.

## F19 (polc self-finding): dead rule misreported as a conflict
- While writing R450, polc said `W102 ... including R200 with the opposite action`, but R100 (deny) decides all of R450's
  traffic first, so R200 never applies. Fixed in `analysis.py`: only earlier rules that decide part of the rule's traffic
  (first match) are named. Tests: `test_dead_rule_is_attributed_to_the_rule_that_matches_first` and two companions.

## F20 (polc): ICMP on the real forward hook
- **REA:** `ev_e10b493d`: 6/6 probes (5 echo-request, 1 TCP) matched, with the deciding rule (R300, R310, R100, default).
- **Limits:** the harness can only originate echo-request; other ICMP types are checked by the evaluator, self-check and
  live reader only. IPv6 ICMP not kernel-checked (this kernel has no IPv6).

## Fifth round: migration, firewalld, scale (2026-12-12 evening)

## F21 (Aerleon 1.18.0 and master `6035765`): an ICMP term with `icmp-type` crashes nftables generation
- **Input:** `upstream/import/policies/pol/store_import.pol` (term `monitoring-ping`: `protocol:: icmp`, `icmp-type:: echo-request`).
- **REA:** 1.18.0 `ev_5f203b20`, master `ev_beeb4663`: `TypeError: can only concatenate str (not "list") to str`
  in `nftables.py` `PortsAndProtocols` (`f"icmp type{Add(icmp_type)}"` receives a list). **No output file** for the whole
  policy. Capirca master `b8f0ac4` renders it (`ev_8a1ba83b`, `icmp type echo-request`).
- **Limits:** nftables target only. A policy with `icmp` and no `icmp-type` renders fine (used for the Aerleon comparison below).

## F22 (polc import): does a migrated policy mean exactly what the upstream generator produced?
- `polc import` parses with the upstream library (Aerleon 1.18.0 here), translates exactly or refuses (`ev_d28d2f94`:
  `source_port` refused, nothing written). Notes for every non-1:1 step (no-protocol deny split into tcp/udp/icmp with the
  default covering the rest; `tcp-established` term not imported because polc is stateful; `source-exclude` computed exactly).
- **Kernel, 22 TCP/UDP/ICMP connections on the forward hook**, imported policy as the prediction:
  Capirca master's own ruleset 22/22 (`ev_52a3190d`), Aerleon 1.18.0's ruleset for the ICMP-any variant 22/22 (`ev_ddf1aa4d`),
  polc's ruleset 22/22 with deciding rules (`ev_0c3c045d`).

## F23 (firewalld 2.1.1): same zone task, run for real
- Ubuntu package, in a throwaway mount+net namespace with its own system D-Bus (`upstream/zones/firewalld/run.sh`):
  zones `pos`/`srv`, policy object `pos-srv` (target DROP), 10 rich rules ordered with `priority=`.
- **Forward hook:** 9/9 (`ev_f1e931bc`). Generation + `nft -c`: `ev_dfe0c574`. The dead R450 rich rule is accepted
  without comment (`R450-like rule present: 1`).
- **Typo in the quarantine rule (`ev_7520c1fb`):** `firewall-cmd` rejects that one rule (exit 105, `INVALID_ADDR`), but each
  rule is a separate command, so a provisioning script that carries on reloads the other 9; 10.20.0.200→payment:443 is
  then **allowed** in the kernel. Louder than fw4 (F14), still not all-or-nothing. polc refuses the whole policy.
- **Limits:** firewalld 2.1.1 (Ubuntu 24.04), not upstream 2.5.2. Ruleset dumped with `nft list ruleset` and reloaded in
  the harness namespace.

## F24 (polc): self-check at scale
- 1000-rule policy (`tools/gen_big_policy.py`): compile 12.9 s → 0.7 s after adding a first-match index
  (`polc/fastmatch.py`), byte-identical output; `tests/test_fastmatch.py` checks it against the plain scan on random
  policies and confirms a dropped port in rule H500 is still caught.

## Sixth round: ufw, semantic audit, logging, NAT (2026-12-14)

## F25 (ufw 0.36.2): same zone task, run for real
- Ubuntu package (iptables 1.8.10, nf_tables backend) in a throwaway mount+net namespace with private copies of
  `/etc/ufw` and `/etc/default/ufw` (`upstream/zones/ufw/run.sh`; IPv6 off because this kernel has none; ufw's
  sysctl file emptied). Seven `ufw route` rules in policy order (ufw is first-match in insertion order).
- **Forward hook: 158/158** probes agree with the policy (`ev_bdda9f4c`). Correct, but nothing reports that the
  R450 rule is dead, and no rule can be traced from a packet back to a source line.
- **Typo in the quarantine rule (`ev_5a6ee5d4`):** `ufw route deny ... from 10.20.0.128/2S` exits 1
  (`ERROR: Bad source address`), the script carries on, `ufw enable` exits 0 with 6 rules, and
  10.20.0.200→payment:443 is **allowed** in the kernel. Same class as fw4 (F14) and firewalld (F23).

## F26 (ufw 0.36.2): logging is rate limited and not traceable to a rule
- `ufw logging on` and `route deny log` (`ev_1598f7b1`): every LOG rule carries `-m limit --limit 3/min
  --limit-burst 10`, and the prefix is a fixed `[UFW BLOCK]` / `[UFW ALLOW]`. After 10 packets, at most 3 per minute
  are logged, so a quiet log does not mean no traffic, and a log line does not say which rule decided.
- polc's `log` is per rule with prefix `polc:<ID> <verdict>`; the kernel check counted exactly the expected lines on
  nflog (store_logged: R100 44, R101 44, R900 1, default 144 of 235 probes, `ev_2544ab5a`). Trade-off, stated: polc has **no** log rate limit yet; use
  `log_group` with ulogd2 for volume, and counters for exact numbers.

## F27 (ufw 0.36.2): `IPV6=no` drops all forwarded IPv6
- With `IPV6=no`, ufw still sets `ip6tables -P FORWARD DROP` (`ev_dd542b93`). A dual-stack polc policy loaded
  next to it allows IPv6 that ufw then drops. `polc audit` reports it as W302 with the exact flows
  (`fd00:20:: -> [fd00:50:1::10]:443 (polc R200 allows, ip6 filter chain FORWARD policy drop drops)`).
- **Limits:** IPv6 forwarding itself is not kernel-checked here (no IPv6 in this kernel); the ruleset is.

## F28 (polc audit): evaluating other tables, checked by real traffic
- `polc audit` now evaluates other base chains on the hook (polc/foreign.py) against the policy's probes plus one
  probe per overlap between a polc allow rule and a foreign rule. Unknown matches are explored both ways and
  decided when both give the same verdict; iptables-nft `xt conntrack`/`icmp` matches are read from nft's text
  translation (nft -j hides their arguments).
- Hand-written Docker-like table: W302 names `ip other chain sub handle 14`; real traffic through both tables
  158/158 agree with polc + audit (`ev_01a7978d`).
- ufw missing the printer rule (`ev_60069b09`): W302 `tcp 10.20.0.0 -> 10.20.0.40:631 (polc R400 allows, ip filter
  chain FORWARD policy drop drops)`; the kernel drops it too. With the complete ufw rule set: N304 (accepts all).

## F29 (polc NAT): port forwards and masquerade on the real forward hook
- `masquerade` and `dnat` generate `type nat` chains in polc's table; the forward rules see the internal
  destination. W401 flags a port forward that the policy denies for every source; N401 one open to some only.
- Kernel (`ev_d52e3933`, and 246/246 on the full sweep): every dnat probe reaches the predicted internal
  address and rule, denied forwards stay denied, and the server sees `172.31.1.1` (the gateway) exactly for
  masqueraded flows and the original source otherwise.
- **Limits:** IPv4 only; `in <ifname>` is not modelled by `eval` (assumed to match); `diff` does not compare NAT.

## F30 (FirewallFabrik 3.7.5): its script deletes every other nft table
- Run in an empty private network namespace that holds one other table, `ip docker_like`, a stand-in for Docker's
  (`ev_51d2d339`). After `try 2` only `ip fwf_filter` is left. The timer puts `docker_like` back when nobody confirms. After
  `start` it is gone for good.
- The same steps with the file from `polc script` (`ev_4d85595c`): `docker_like` stays in every state.
- **Decision:** `polc script` names only its own table. Tested in tests/test_deploy.py.

## F31 (FirewallFabrik 3.7.5): a failed `try` reports success
- The script's network cards were left out on purpose, so activation fails. It says so, puts the old rules back, and exits 0
  (`ev_6e62bd62`). A program that calls it cannot tell that the rules never loaded.
- `polc script` with rules nft refuses: says so, changes nothing, exits 1 (`ev_ad21573c`).
- **Limits of F30 and F31:** REA recorded the commands, their output and exit codes. It did not watch the network or the
  file system. The input file was written by hand and compiled with `fwf-nft`; the window was not used.
