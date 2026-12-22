# FireScribe reference (the `polc` command, policy language and design notes)

The short introduction is in the [README](../README.md). This page keeps the detailed reference.

## Overview

`polc` compiles a small declarative access policy (IPv4, or IPv4 plus IPv6 with `family dual`; TCP, UDP and ICMP) into an nftables ruleset you
review before you load it. It also covers per-rule logging and IPv4 NAT (masquerade, port forwards). Every generated rule traces back to its policy line. Before it writes
anything, polc checks the output against the policy. It also includes:
- `explain`, which says why a connection is allowed or denied
- `query`, which finds connections that match a question
- `diff`, an exact reachability diff that also works across expiry dates
- kernel harnesses that confirm predictions against real nftables, including the real **forward** hook, in throwaway network namespaces

Only `polc apply --allow-host` can change the host's firewall; every other command leaves it alone. The design comes from studying nftables, Aerleon and
Capirca with REA; see [RESEARCH.md](research/RESEARCH.md).

## Setup and launch

`pip install .` installs a `polc` command (pyproject.toml; no runtime dependencies; `pip install .[import]` adds
Aerleon for `polc import`). Or use `python3 -m polc` from the source tree.


You need Python 3.10 or newer. The compiler uses only the standard library.

```bash
./setup.sh        # project-local .venv (pytest, pyroute2, capirca) + tools/rea (REA 7.1.0, needs npm)
./demo.sh         # the whole workflow end to end; writes out/ and out/demo.log
.venv/bin/python -m pytest -q        # all normal tests (kernel tests skip with "UNVERIFIED" if no netns support)
```

Without the setup step, `python3 -m polc …` and `python3 -m pytest` still work. Only the kernel
tests and the REA tooling need `.venv` and `tools/rea`.

## Commands

```bash
python3 -m polc compile examples/pos_payments.pol -o out/pos_payments.nft [--strict] [--diagnostics-json d.json] [--set-threshold N]
python3 -m polc check   tests/fixtures/shadowed.pol [--strict]
python3 -m polc eval    examples/pos_payments.pol --src 10.20.0.15 --dst 10.50.1.10 --dport 443
python3 -m polc explain examples/pos_payments.pol --src 10.20.0.200 --dst 10.50.1.10 --dport 443
python3 -m polc diff    examples/pos_payments.pol examples/pos_payments_v2.pol [--json d.json] [--fail-on-change]
python3 -m polc query   examples/store_gateway.pol --src 10.20.0.0/24 --action allow [--proto udp] [--dport 53]
python3 -m polc eval    examples/store_dualstack.pol --src fd00:20::15 --dst fd00:50:1::10 --dport 443   # IPv6
python3 -m polc diff    examples/store_gateway.pol examples/store_gateway.pol --old-today 2027-01-31 --new-today 2027-02-01
.venv/bin/python tools/refenv_forward.py examples/store_gateway.pol --probe 10.20.0.15,10.30.0.53,53,udp   # real forward hook
.venv/bin/python tools/compare_upstream.py      # same task through Aerleon / Capirca, same probes
python3 -m polc import upstream/import/policies/pol/store_import.pol --defs upstream/import/def -o store.pol   # from Capirca/Aerleon (needs `pip install aerleon`)
python3 -m polc explain examples/store_icmp.pol --proto icmp --type echo-request --src 10.40.0.5 --dst 10.20.0.7
unshare -n nft -c -f out/pos_payments.nft                                   # syntax check only, private netns
.venv/bin/python tools/refenv.py examples/pos_payments.pol [--probe S,D,P] [--probes-from-diff d.json]
```

Live commands (round 3). `verify-live` and `audit` only read the kernel. `apply`, `confirm` and `rollback` change it,
so they refuse the host's initial network namespace unless you pass `--allow-host`:

```bash
polc apply POLICY [--timeout 60] [--check-cmd CMD]   # atomic replace of polc_<name>, read back from the kernel and
                                                     # verified, then auto-rollback unless `polc confirm <name>`
polc confirm NAME | polc rollback NAME
polc verify-live POLICY                              # does the loaded table still mean the policy? (E901 on drift)
polc audit POLICY [--json OUT] [--structural]       # evaluates other tables on the same hook against the policy:
                                                     # W302 = flows polc allows that another table drops (with handle),
                                                     # W303 = rules it cannot evaluate, N304 = accepts everything polc allows
polc doctor                                          # what works on this machine (Windows / WSL2 / Linux); changes nothing
```

On a Windows laptop: the offline commands run in PowerShell; everything that talks to nftables runs in WSL2.
See [docs/WINDOWS_WSL2.md](WINDOWS_WSL2.md).

### Logging and NAT (round 5)

```text
log_default yes                 # log what falls through to the default action
log_group   7                   # send logs to nflog group 7 (ulogd2, `tcpdump -i nflog:7`); default: kernel log
rule R100 deny tcp from quarantined_pos to any port any log      # prefix "polc:R100 drop "

masquerade M1 from pos_devices out eth0                          # source NAT to eth0's address
dnat P1 tcp to 203.0.113.5 port 8443 in eth0 -> dashboard port 443   # port forward
```

`log` never changes a decision (the self-check and `verify-live` also check which rules log). NAT is IPv4; the
forward rules are written with internal addresses (dnat runs before them, masquerade after). `eval` and
`explain` apply the port forward first; W401 warns about a port forward the policy denies for every source.
Both are checked on real traffic: `tools/refenv_forward.py` reads nflog and the source address the server saw.
See [examples/store_logged.pol](../examples/store_logged.pol) and [examples/store_nat.pol](../examples/store_nat.pol).

Exit codes:
- **0:** ok.
- **1:** errors, or warnings with `--strict`. No file is written.
- **3:** `diff --fail-on-change` found a reachability change, or `audit` found a chain that can override polc (W301).
- **4:** `apply`: the kernel's copy did not match the policy, so it was rolled back.
- **5:** `apply --check-cmd`: the check failed, so it was rolled back.

## Policy format (`.pol`)

```
policy    pos_payments          # -> table "inet polc_pos_payments"
direction forward               # forward: traffic through this machine; input: traffic to it (below)
default   deny                  # required; no implicit default
stateful  yes                   # optional (default yes): accept return traffic
family    ipv4                  # optional (default ipv4); `dual` also compiles IPv6 prefixes

net  pos_devices = 10.20.0.0/24             # named CIDRs, comma lists allowed (IPv6 needs `family dual`)
net  payment_svc = 10.50.1.10               # bare IP = /32
port https       = 443                      # TCP ports or LO-HI ranges

rule R200 allow tcp from pos_devices to payment_svc port https
rule R300 allow udp from pos_devices to store_infra port dns, ntp
rule R900 allow tcp from pos_devices to vendor_support port https expires 2027-01-31
rule R310 allow icmp from monitoring to pos_devices type echo-request   # ICMP + ICMPv6, one nft rule per family
```

* **ICMP** (round 3): `icmp` rules name types instead of ports: `echo-request`, `echo-reply`,
  `destination-unreachable`, `time-exceeded`, `parameter-problem` or `any`. With `family dual` polc emits
  `icmp type ...` for IPv4 and `icmpv6 type ...` for IPv6 under the same `polc:<ID>`. Replies and ICMP errors
  about allowed connections pass as conntrack `related` when `stateful yes`. Unknown types are E015;
  `port` on an ICMP rule (or `type` on TCP/UDP) is E014.

* `expires YYYY-MM-DD` is the last day a rule applies. polc posts a notice within 14 days of that
  date (N203). After it, the rule is **left out** with warning W105, listed as EXPIRED in the output
  header, and shown by `diff --old-today/--new-today`. `--today` pins the date so builds are
  reproducible.

* **Named sets.** An address list with 4 or more prefixes of one family (`--set-threshold N`; 0 turns
  it off) is emitted once as `set <name>_v4 { type ipv4_addr; flags interval; ... }` in the policy's
  table and referenced as `@<name>_v4`. Every rule that uses the list shares that set. Smaller lists
  stay inline, so the existing examples compile byte-for-byte as before. See `examples/partner_sets.pol`.
* Rules are ordered and the **first match wins**. Anything unmatched gets `default`.
* **Rule IDs** are yours and stay stable. They're unique and never renumbered. Each nft rule carries
  `comment "polc:<ID> <file>:<line>"`.
* **Rejected before any output is written** (E008): protocols other than TCP, UDP and ICMP, IPv6 without `family dual`, `reject`,
  directions other than `forward` and `input`, `limit`, `include`, raw tables and chains.
* Every error has a `file:line:col`, a caret, and a `help:` line that says how to fix it. All errors
  are reported in one run.

## Target: direction and hook (v1)

The output is `table inet polc_<name>` → `chain forward { type filter hook forward priority filter; policy <default>; }`.
That means traffic **routed through** the host, such as a store gateway. Every rule begins with
`meta nfproto ipv4`, so IPv6 falls to the default. With `family dual`, a rule becomes one nft rule
per IP family (`meta nfproto ipv4 ip saddr …` / `meta nfproto ipv6 ip6 saddr …`), both with the same
`polc:<ID>` comment; a rule whose addresses are all `any` stays one rule covering both. A rule whose
source and destination share no family is an error (E013); one that loses a family because one side
is single-stack gets note N204. polc never uses `ip protocol` (Aerleon's dual-stack output does, and
nft rejects it: `docs/evidence/rea/FINDINGS.md` F10). With `stateful yes`, one
`counter ct state vmap { invalid : drop, established : accept, related : accept }` rule comes first.
It's a single rule because nft 1.0.9's `-o` optimizer segfaults on the two-rule form (docs/research/RESEARCH.md).
The file replaces only its own table, atomically. `tools/refenv_forward.py` checks this on the real
forward hook: client netns → gateway netns (unmodified ruleset) → server netns.

### `direction input`: protect the machine itself

The chain becomes `input { type filter hook input priority filter; ... }` and the rules decide who may reach
the machine the file is loaded on. One policy has one direction; a gateway that also protects itself uses two
policies with different names, so two tables. Example: `examples/server_input.pol`.

* **`self`** is a reserved destination that means "this machine", whatever its addresses are. It adds no address
  match. A real address also works, for a machine with several. `self` as a source, or in a forward policy, is E018.
* **Two fixed rules** are added, because without them a default-deny machine breaks itself. They come right before the
  state rule and are listed as `builtin` in the output, and selfcheck fails if they are missing or changed:
  `iif lo accept` (programs on the machine talking to each other) and, with `family dual`, the IPv6
  neighbour discovery messages (types 133 to 136), without which IPv6 has no neighbours. No policy rule can block them.
* **W402** warns when a default-deny policy lets nobody reach TCP port 22, so you don't lock yourself out.
* DHCPv6 answers are not recognised as replies by every setup. A machine that gets its address that way needs its own
  rule: `rule R5 allow udp from fe80::/10 to self port 546`.
* `masquerade` and `dnat` belong to forward policies (E018). `diff` refuses to compare an input policy with a forward one.

## Analysis and safety checks

* **Shadowing (exact, over the union of earlier rules).**
  - W101: the rule is redundant.
  - W102: an earlier rule with the opposite action covers it, so the rule never takes effect.
  - N201: the rule partially overlaps earlier rules, and polc prints the exact region where it still applies.
  - W103: a definition is unused. W104: the policy has no rules.
* **Self-check (E900).** After generating, polc re-reads its own nft text with an independent reader
  and evaluates boundary probes both ways. Any mismatch blocks the output. This guards against the
  bug class where upstream Capirca 2.0.9 silently dropped port matches (see `docs/evidence/rea/FINDINGS.md`).
* **Kernel reference (`tools/refenv.py`).**
  - It re-executes itself under `unshare -n` and refuses to run unless the namespace has only `lo` and no tables.
  - It loads the ruleset with `hook forward` swapped to `hook output`, opens real TCP connections, and reads per-rule counters to find the deciding rule.
  - It then compares that rule with the evaluator.

## Upstream study (REA)

Upstream behavior was studied with REA 7.1.0. The install is pinned in `tools/rea/package.json`, and
`tools/rea_mcp.py` is a stdio MCP client. Findings, evidence IDs, decisions and tests are in
[`docs/evidence/rea/FINDINGS.md`](evidence/rea/FINDINGS.md). Rerun everything with `python3 tools/rea/run_captures.py`.

REA is also registered for Claude Code in two ways:
- project `.mcp.json` server `rea`, approved via `.claude/settings.local.json`
- `claude mcp add --scope local rea-local`, which `claude mcp list` shows as "Connected"

## Layout

```
polc/        compiler: parser, validate (AST->IR), ir, analysis, nftgen, selfcheck, evaluator, diff, query, cli
tests/       test_polc.py (milestone 1), test_features.py (selfcheck/diff/explain/acceptance), test_v2.py (UDP/expiry/query/forward), test_ipv6.py (dual-stack), fixtures/
examples/    pos_payments.pol (+ golden .nft), pos_payments_v2.pol (proposed change), store_gateway.pol (TCP+UDP+expiry), store_dualstack.pol (+ golden .nft, family dual)
tools/       refenv.py (output hook), refenv_forward.py (routed forward hook), nftprobe.py, compare_upstream.py,
             rea_mcp.py, rea/ (pinned REA)
docs/evidence/rea/  FINDINGS.md, evidence/ (capture summaries), transcripts/ (raw MCP exchanges); tools/rea/run_captures.py reruns them
upstream/    scenario/ and scenario6/ (same tasks in Capirca/Aerleon format), zones/, import/, capirca/ (our inputs for other tools and the files those tools generated from them)
```

Licenses: polc is original code and contains no code from other tools. See [DEPENDENCIES.md](DEPENDENCIES.md).
