# FireScribe reference (the `polc` command, policy language and design notes)

The short introduction is in the [README](../README.md). This page keeps the detailed reference.

## Overview

`polc` compiles a small declarative access policy (IPv4, or IPv4 plus IPv6 with `family dual`) into an nftables ruleset you
review before you load it. It also covers zones, limits, opening hours,
per-rule logging and NAT (masquerade, snat, port forwards). Every generated rule traces back to its policy line. Before it writes
anything, polc checks the output against the policy. It also includes:
- `explain`, which says why a connection is allowed or denied
- `query`, which finds connections that match a question
- `diff`, an exact reachability diff that also works across expiry dates
- kernel harnesses that confirm predictions against real nftables, including the real **forward** hook, in throwaway network namespaces

Only `polc apply`, `confirm` and `rollback` with `--allow-host` can change this machine's firewall, and only `polc install` changes other
machines. A script from `polc script` changes the machine where you run it. Every other command changes no firewall. The design comes from studying nftables, Aerleon and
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
polc hits POLICY [--unused] [--on USER@HOST]         # how often each rule decided, from the kernel's counters
polc doctor                                          # what works on this machine (Windows / WSL2 / Linux); changes nothing
```

On a Windows laptop: the offline commands run in PowerShell; everything that talks to nftables runs in WSL2.
See [docs/WINDOWS_WSL2.md](WINDOWS_WSL2.md).

### Other machines

```bash
polc install POLICY --to root@gw1 root@gw2 [--timeout 60] [--check-cmd CMD] [--at-boot] [--dry-run] [--ssh 'ssh -p 2222']
polc script  POLICY -o fw.sh          # the same thing as one file, for a machine you cannot reach over SSH
polc verify-live POLICY --on root@gw1 # does that machine still run this policy?
```

`install` uses the system's own `ssh` and needs only `sh`, `nft` and root on the other side, not polc or Python.

1. Every machine is asked first whether it answers and accepts the file. If one does not, nothing changes on any.
2. The machine starts a timer, then loads the rules.
3. polc opens a **new** connection to confirm. If the new rules block you, the confirmation never arrives and the timer
   puts the old rules back.

`--check-cmd` runs a command here after loading; a failure puts the old rules back. `--at-boot` also installs a
systemd service, so the rules return after a restart. The script understands `check`, `start`, `try [SEC]`, `confirm`,
`rollback`, `stop`, `status`, `enable` and `disable`, and touches no table but its own.

### Many policies and old rules

```bash
polc where  NAME *.pol                    # every place that defines or uses a name
polc rename OLD NEW *.pol                 # in all files at once; refused if any policy would then mean something else
polc resolve shop.example.com -o list.txt # look names up now and write the addresses to a file for `net x = file:list.txt`
polc resolve shop.example.com -o list.txt --check   # exit 3 if the list is out of date
iptables-save > old.txt; polc import-iptables old.txt --chain FORWARD -o shop.pol
```

`import-iptables` refuses a rule it cannot say exactly, with its line number, and never guesses.

### Rules of other firewalls

```bash
polc import-rules fortigate.conf -o shop.pol     # FortiGate, Palo Alto (XML, set or braces), Huawei USG, Cisco ASA
polc import-rules backup.xml --part 2            # a file with several rule lists (virtual firewalls)
polc explain shop.pol --src 10.20.0.5 --dst 9.9.9.9 --dport 443
```

The maker is found from the text; `--vendor` sets it. Samples: [examples/other-firewalls](../examples/other-firewalls).

* What the device does without a rule is written as visible rules or as `default`: Palo Alto allows traffic inside one zone,
  and an ASA interface without a list follows its security levels.
* **`maybe-allow` and `maybe-deny`** stand for an old rule that could not be said exactly: an application, a user, a domain name, a
  schedule, an unknown object. The rule covers at least the old rule's traffic, and its comment says why after `Not sure:`.
* While one is left, `eval`, `explain` and the page answer "can't be sure" for every connection it could change, and `compile`
  gives error E024 and no file. Change it to `allow`, `deny` or `reject`, check its boxes, and the policy is an ordinary one.
* Rules that are switched off are left out and listed. Address translation, security profiles and traffic to the device itself are
  not converted, and the report says so. A text that was cut off is refused.
* The formats come from public documentation. No real device of any of the four was used.

### Refusals, limits, hours and exceptions

```text
timezone utc+2                                   # or `timezone Africa/Cairo`; needed for hours: the kernel compares them in UTC
time open = sun-thu 09:00-23:00, fri-sat 13:00-01:00
net  managers = 10.20.1.10-10.20.1.19            # a range
net  staff    = tills, managers                  # a group of names
net  blocked  = file:blocked.txt                 # one address per line
include names.pol                                # net, port, zone, time and expect lines shared by several policies

rule ADMIN allow  tcp from managers to payment    port ssh limit 6/minute burst 3 each log
rule PAY   allow  tcp from tills    to payment    port 443 connections 20 each
rule STAFF allow  tcp from staff    to not inside port web during open
rule VPN   allow  esp from vpn_peer to payment
rule NOWEB reject tcp from staff    to any        port web
rule REST  deny   all from staff    to any        log
```

* **`reject`** blocks and tells the sender at once; `deny` stays silent. For reachability they are the same decision.
* **`limit N/second|minute|hour|day`** counts new connections, **`connections N`** counts open ones. `each` counts every
  sender separately. Above the limit the rule itself drops the connection, and later rules are not asked. Limits need an allow
  rule and `stateful yes` (E020). With `family dual`, IPv4 and IPv6 are counted apart (N502). `explain` and `query` answer for traffic
  below the limit.
* **`during NAME`** makes a rule apply only in those hours. `eval`, `explain` and `query` take `--at 'mon 09:00'`. `timezone Africa/Cairo` takes the
  clock of that place on the day you compile, and N503 tells the date when that clock changes: compile and load again that day. N501 says when a window falls on another day in UTC.
* **`not X`** is everyone except X (E023 where it cannot work).
* **Protocols:** `tcp`, `udp`, `sctp`, `icmp`, `esp`, `ah`, `gre`, `igmp`, `ospf`, `vrrp`, or `all`.
* **Files** must be in the policy's folder or below it (E021), so a policy cannot read the rest of the disk.
* **Settings:** `antispoof yes` drops packets whose sender address belongs behind another card. It looks at
  the traffic of this policy only, and sits in a chain of its own in front, because older kernels (5.15 in Ubuntu 22.04)
  refuse this check anywhere else; `clamp_mss yes` fits TCP to a link with smaller packets, such as PPPoE; `log_limit N` writes at most N log lines a second.

Examples: [store_hours.pol](../examples/store_hours.pol), [server_output.pol](../examples/server_output.pol) and
[shared/](../examples/shared). `tools/refenv_options.py [--ipv6]` checks these options with real traffic.

### Logging

```text
log_default yes                 # log what falls through to the default action
log_group   7                   # send logs to nflog group 7 (ulogd2, `tcpdump -i nflog:7`); default: kernel log
rule R100 deny tcp from quarantined_pos to any port any log      # prefix "polc:R100 drop "
```

`log` never changes a decision (the self-check and `verify-live` also check which rules log).
See [examples/store_logged.pol](../examples/store_logged.pol).

### Zones

```text
zone lan   = eth1, wlan0        # a name for the network cards of one part of the network
zone wan   = eth0
zone dmz   = eth2

rule R1 allow tcp from lan to wan            port 443     # any address, but only between these cards
rule R2 allow tcp from pos in lan to web in dmz port 443  # the address and the card must both fit
rule R3 deny  tcp from lan, guest to dmz     port 22      # a list of zones
```

An address is only what a packet claims. The card it arrives on is a fact, so `pos in lan` also stops someone on the
internet side who pretends to have a `pos` address. In nft a zone is `iifname` on the source side and `oifname` on the
destination side.

* An interface belongs to one zone. Rules never apply by themselves inside a zone: `lan` to `lan` needs a rule too.
* One list holds zones or addresses, not both (E019). A zone cannot sit inside another zone.
* In `direction input` a zone can only be the source, because the destination is this machine (E018).
* Interfaces outside every zone still exist: `any` includes them, and the analysis counts them (`(other)`).
* `eval` and `explain` need `--in ZONE_OR_CARD --out ZONE_OR_CARD` when the rules use zones; `query` accepts them.
* polc cannot know the real card names of the gateway. A name that does not exist there simply never matches, so check
  with `ip link`. Shadowing, `diff`, `query`, the self-check, `verify-live` and `audit` all take zones into account.

### NAT

```text
masquerade M1 from lan out wan                                 # share the gateway's own address
snat       S1 from pos in lan out wan to 203.0.113.6           # always leave with this fixed address
dnat       P1 tcp to public_ip port 8443 in wan -> web port 443  # open a public port
dnat       P2 tcp to public_ip port 50000-50010 in wan -> web    # several ports, each keeps its number
dnat       P3 tcp to public_ip port 443 in wan -> web1, web2     # servers that take turns
netmap     N1 from cameras out wan to 198.51.100.16/28         # a public address for every machine of a network
redirect   D1 tcp to self port 80 -> port 8080                 # `direction input`: another port of this machine
```

* **Rules use inside addresses.** dnat runs before the forward rules and masquerade/snat after them, so a port forward
  also needs an `allow` rule to the inside machine. W401 warns when no rule lets anyone through.
* **The first NAT rule that fits decides**, like the filter rules. W403 warns about a masquerade or snat that never runs.
* **IPv4 and IPv6** (`family dual`): a name with one address of each version gives both. If one side has only one
  version, N402 says which one is covered. `masquerade` from a zone or from `any` is IPv4 only, because IPv6 machines
  normally have public addresses of their own; name the IPv6 network in the source to masquerade it.
* Without zones, `out` and `in` take an interface name. Once a policy has zones they take a zone or one of its
  interfaces, so a typo is an error.
* `eval`, `explain` and `query` follow a port forward from the client's side. `diff` lists added, removed, changed and
  reordered NAT, and `--fail-on-change` counts it.
* **Several servers** get one connection each, in the order you list them, then it starts again. The rules must treat all
  of them alike (E025), so the answer never depends on whose turn it is. polc does not check whether a server is alive:
  one that is down still gets its share.
* **`netmap`** joins two networks of the same size: machine .3 inside is machine .3 of the public network, for every port
  and protocol, for connections from both sides. It acts on connections that cross the interface after `out`, so a machine
  inside cannot use the public addresses. The rules still decide what is allowed.
* **`redirect`** is for a program that listens on another port than visitors use. It needs `direction input` (E018), and
  the rule names the port the program listens on. `to self` means every address of the machine; name one address to
  redirect only that one. Programs on the machine itself still use the real port. Sending traffic that only passes
  through to a program on the gateway (a transparent proxy) is not covered.
* **A public address from inside your own network** (hairpin): leave out `in` in the port forward, and add a masquerade
  back into the same network: `masquerade HAIR from lan_net out lan`. Without it the server answers past the gateway and
  the connection fails. With it, the server sees the gateway's address for those connections.

See [examples/store_router.pol](../examples/store_router.pol), [examples/store_nat.pol](../examples/store_nat.pol),
[examples/office_nat.pol](../examples/office_nat.pol) and [examples/server_redirect.pol](../examples/server_redirect.pol).
`tools/refenv_zones.py POLICY` checks all of this on a real kernel, with one network namespace per interface.

Exit codes:
- **0:** ok.
- **1:** errors, or warnings with `--strict`. No file is written.
- **3:** `diff --fail-on-change` found a reachability or NAT change, or `audit` found a chain that can override polc (W301).
- **4:** `apply`: the kernel's copy did not match the policy, so it was rolled back.
- **5:** `apply --check-cmd`: the check failed, so it was rolled back.

## Policy format (`.pol`)

```
policy    pos_payments          # -> table "inet polc_pos_payments"
direction forward               # forward: through this machine; input: to it; output: from it (below)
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
* **Rejected before any output is written** (E008): IPv6 without `family dual`, protocols and directions
  not listed here, raw tables and chains.
* Every error has a `file:line:col`, a caret, and a `help:` line that says how to fix it. All errors
  are reported in one run.

### Conditions that must stay true (`expect`)

```
expect GUESTS-OUT  deny  all from guests      to store_all
expect POS-PAYS    allow tcp from pos_devices to payment_svc port https
expect NIGHT       deny  tcp from staff       to any port https during night
```

An `expect` line opens and blocks nothing. It is a promise about the whole policy, checked at every compile, `apply` and
page check against **every** connection it covers, not against samples.

* When one is broken, error **E026** names one real connection that breaks it and the rule that decides it, and no nft file
  is written. When all hold, the file lists them in its header as `PROVED`.
* It is written like a rule, with `allow` or `deny`, zones, `not`, `type` for ICMP and `during`. Options that make no sense
  for a promise (`log`, `limit`, `connections`, `expires`, `reject`) are refused.
* `deny` also counts a `reject` rule as blocked, and always covers IPv4 and IPv6. `allow` covers the IP versions of the policy.
* With port forwards, the addresses are the ones the **client** writes. The check follows
  where `dnat`, `netmap` and `redirect` send the connection, and judges the rules there.
* It speaks about **new** connections. A rule with a `limit` counts as allowed, because it is allowed below the limit.
  The fixed loopback and IPv6 neighbour lines of `input` and `output` policies are outside it.
* Files read with `include` may hold `expect` lines, so one file of company promises can be checked in every branch.

Example: [`examples/store_expect.pol`](../examples/store_expect.pol). Checked against z3: `tests/hard/test_z3_judge.py`.

### Notes on risky rules

Notes, not errors: the file is still made.

* **N601**: an allow rule lets everyone reach everything.
* **N602**: an allow rule opens a service that is normally private (remote desktop, SSH, databases, file sharing, ...) to everyone.
* **N603**: an allow rule carries FTP or Telnet, which send passwords as plain text.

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
* `masquerade`, `snat`, `dnat` and `netmap` belong to forward policies, `redirect` to input policies (E018). `diff` refuses to compare an input policy with a forward one.

### `direction output`: what the machine itself may open

`self` is the source, and the chain sits on the `output` hook. It stops a program that was broken into from calling
home. The loopback rule and, with `family dual`, neighbour discovery are added as for input. Example:
`examples/server_output.pol`.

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
tests/       test_polc.py (milestone 1), test_features.py (selfcheck/diff/explain/acceptance), test_v2.py (UDP/expiry/query/forward), test_ipv6.py (dual-stack), test_language.py (limits, hours, `not`...), test_deploy.py (script and install), fixtures/
examples/    pos_payments.pol (+ golden .nft), pos_payments_v2.pol (proposed change), store_gateway.pol (TCP+UDP+expiry), store_dualstack.pol (+ golden .nft, family dual), store_router.pol (zones and NAT)
tools/       refenv.py (output hook), refenv_forward.py (routed forward hook), refenv_zones.py (zones and NAT, one namespace per interface), refenv_options.py (limits, hours, refusals...),
             nftprobe.py, z3_crosscheck.py, compare_upstream.py,
             rea_mcp.py, rea/ (pinned REA)
docs/evidence/rea/  FINDINGS.md, evidence/ (capture summaries), transcripts/ (raw MCP exchanges); tools/rea/run_captures.py reruns them
upstream/    scenario/ and scenario6/ (same tasks in Capirca/Aerleon format), zones/, import/, capirca/ (our inputs for other tools and the files those tools generated from them)
```

Licenses: polc is original code and contains no code from other tools. See [DEPENDENCIES.md](DEPENDENCIES.md).
