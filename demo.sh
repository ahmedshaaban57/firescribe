#!/usr/bin/env bash
# End-to-end demo. polc itself is offline. The only nft commands are
# `list ruleset` (read-only snapshot) and rules loaded inside private,
# throwaway network namespaces (`unshare -n`). The host firewall is compared
# before and after.
set -uo pipefail
cd "$(dirname "$0")"
PY=python3; [ -x .venv/bin/python ] && PY=.venv/bin/python
mkdir -p out
snap() { command -v nft >/dev/null && nft list ruleset 2>&1 || echo "(nft not installed)"; }
mkdir -p out
snap > out/host-ruleset.before

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

step "1. Compile the sample policy (diagnostics on stderr)"
$PY -m polc compile examples/pos_payments.pol -o out/pos_payments.nft --diagnostics-json out/pos_payments.diagnostics.json 2> out/pos_payments.diagnostics.txt
echo "exit=$?"; cat out/pos_payments.diagnostics.txt
echo "--- generated rules, each traced to its policy line:"; grep 'polc:' out/pos_payments.nft

step "2. Representative flows (reference evaluator, with explanation)"
$PY -m polc explain examples/pos_payments.pol --src 10.20.0.15  --dst 10.50.1.10 --dport 443 2>/dev/null
$PY -m polc explain examples/pos_payments.pol --src 10.20.0.15  --dst 8.8.8.8    --dport 443 2>/dev/null
$PY -m polc explain examples/pos_payments.pol --src 10.20.0.15  --dst 10.50.1.10 --dport 80  2>/dev/null
$PY -m polc explain examples/pos_payments.pol --src 10.20.0.200 --dst 10.50.1.10 --dport 443 2>/dev/null

step "3. Shadowed rules are flagged; --strict refuses (exit 1, no file)"
$PY -m polc compile tests/fixtures/shadowed.pol -o out/shadowed.nft 2> out/shadowed.diagnostics.txt; echo "exit=$?"; grep -E 'warning' out/shadowed.diagnostics.txt
rm -f out/shadowed-strict.nft; $PY -m polc compile tests/fixtures/shadowed.pol --strict -o out/shadowed-strict.nft 2>/dev/null; echo "strict exit=$? (file written: $([ -e out/shadowed-strict.nft ] && echo yes || echo no))"

step "4. Invalid policy: all errors reported, nothing written"
rm -f out/invalid.nft; $PY -m polc compile tests/fixtures/invalid.pol -o out/invalid.nft 2> out/invalid.diagnostics.txt; echo "exit=$? (file written: $([ -e out/invalid.nft ] && echo yes || echo no))"; tail -1 out/invalid.diagnostics.txt

step "5. Change simulation: diff v1 -> v2"
$PY -m polc diff examples/pos_payments.pol examples/pos_payments_v2.pol --json out/diff-v1-v2.json | tee out/diff-v1-v2.txt

step "5b. Real store policy: TCP+UDP, temporary vendor rule with expiry"
$PY -m polc compile examples/store_gateway.pol --today 2027-01-20 -o out/store_gateway.nft 2> out/store_gateway.diagnostics.txt; echo "exit=$?"; grep -E "N203|summary" out/store_gateway.diagnostics.txt
echo "--- what can the POS VLAN reach? (polc query)"
$PY -m polc query examples/store_gateway.pol --today 2027-01-20 --src 10.20.0.0/24 --action allow 2>/dev/null
echo "--- and a quarantined register?"
$PY -m polc query examples/store_gateway.pol --today 2027-01-20 --src 10.20.0.200/32 --action allow 2>/dev/null
echo "--- why is NTP over TCP refused?"
$PY -m polc explain examples/store_gateway.pol --today 2027-01-20 --src 10.20.0.15 --dst 10.30.0.53 --dport 123 --proto tcp 2>/dev/null
echo "--- what closes when the vendor exception expires? (diff 2027-01-31 vs 2027-02-01)"
$PY -m polc compile examples/store_gateway.pol --today 2027-02-01 -o out/store_gateway_feb.nft 2>&1 | grep W105
$PY -m polc diff examples/store_gateway.pol examples/store_gateway.pol --old-today 2027-01-31 --new-today 2027-02-01 | sed '/^same decision/,$d'

step "5c. Dual-stack store (family dual): one nft rule per IP family, same polc:<ID>"
$PY -m polc compile examples/store_dualstack.pol -o out/store_dualstack.nft 2> out/store_dualstack.diagnostics.txt; echo "exit=$?"
grep 'polc:R200 ' out/store_dualstack.nft | sed 's/^[[:space:]]*//'
$PY -m polc eval examples/store_dualstack.pol --src fd00:20::15 --dst fd00:50:1::10 --dport 443 2>/dev/null
echo "--- the printer is IPv4-only, so an IPv6 register gets the default:"
$PY -m polc explain examples/store_dualstack.pol --src fd00:20::15 --dst fd00:20::40 --dport 631 2>/dev/null | grep -E "=>|R400"
echo "--- and an IPv4-only policy denies IPv6 traffic (nothing silently allowed):"
$PY -m polc eval examples/pos_payments.pol --src 2001:db8::15 --dst 2001:db8:1::10 --dport 443 2>/dev/null

step "6. Target firewall syntax validation (nft -c, private netns)"
if command -v nft >/dev/null && unshare -n true 2>/dev/null; then
  for f in out/pos_payments.nft out/shadowed.nft out/store_gateway.nft out/store_dualstack.nft; do
    unshare -n nft -c -f "$f" && echo "$f: nft -c OK ($(nft --version))" || echo "$f: nft -c FAILED"
  done
else echo "UNVERIFIED: nft or unshare not available"; fi

step "7. Kernel reference check (rules loaded ONLY in a throwaway netns)"
if [ -x .venv/bin/python ] && unshare -n true 2>/dev/null && .venv/bin/python -c 'import pyroute2' 2>/dev/null; then
  for p in pos_payments pos_payments_v2; do
    .venv/bin/python tools/refenv.py examples/$p.pol --probes-from-diff out/diff-v1-v2.json \
      --probe 10.20.0.15,10.50.1.10,443 --probe 10.20.0.15,8.8.8.8,443 --probe 10.20.0.15,10.50.1.10,80 \
      --json out/refenv-$p.json | tail -8
  done
else echo "UNVERIFIED: run ./setup.sh first (needs pyroute2 and unshare)"; fi

step "7b. Real forward hook: client netns -> gateway (unmodified ruleset) -> server netns"
if [ -x .venv/bin/python ] && command -v nsenter >/dev/null && unshare -n true 2>/dev/null; then
  .venv/bin/python tools/refenv_forward.py examples/store_gateway.pol --today 2027-01-20 \
    --probe 10.20.0.15,10.50.1.10,443 --probe 10.20.0.15,10.50.1.10,80 --probe 10.20.0.200,10.50.1.10,443 \
    --probe 10.20.0.15,10.30.0.53,53,udp --probe 10.20.0.15,10.30.0.53,123,udp --probe 10.20.0.15,10.30.0.53,123 \
    --probe 10.20.0.15,203.0.113.5,443 --probe 10.20.0.200,10.30.0.53,53,udp
  echo "--- dual-stack ruleset on the same forward hook (IPv6 probes need a kernel with IPv6):"
  .venv/bin/python tools/refenv_forward.py examples/store_dualstack.pol \
    --probe 10.20.0.15,10.50.1.10,443 --probe 10.20.0.15,10.20.0.40,631 --probe 192.0.2.1,198.51.100.1,23 \
    --probe fd00:20::15,fd00:50:1::10,443 --probe fd00:20::8000:0:0:1,fd00:50:1::10,443 | tail -3
else echo "UNVERIFIED: run ./setup.sh first"; fi

step "7c. Same task through upstream generators (Aerleon 1.18.0, Capirca master, Capirca 2.0.9)"
if [ -x .venv/bin/python ] && .venv/bin/python -c 'import aerleon, capirca' 2>/dev/null; then
  .venv/bin/python tools/compare_upstream.py
else echo "skipped: run ./setup.sh first"; fi

step "7d. Round 3: same zone task through OpenWrt firewall4 3722ead and Foomuuri 0.34 (real forward hook)"
if [ -x .venv/bin/python ] && command -v nsenter >/dev/null && unshare -n true 2>/dev/null; then
  ZP="--probe 10.20.0.15,10.50.1.10,443 --probe 10.20.0.15,10.50.1.10,80 --probe 10.20.0.200,10.50.1.10,443 --probe 10.20.0.15,10.30.0.53,53,udp --probe 10.20.0.15,10.30.0.53,123,udp --probe 10.20.0.15,10.20.0.40,631 --probe 10.20.0.15,10.30.0.53,22 --probe 10.20.1.5,10.50.1.10,443 --probe 10.20.0.15,10.50.1.10,443,udp"
  F=.cache/upstream/foomuuri;  # tools/fetch_upstream.sh
  W=$(mktemp -d); cp upstream/zones/foomuuri/foomuuri.conf $W/
  python3 $F/foomuuri --set=etc_dir=$W --set=share_dir=$F/etc --set=state_dir=$W --set=run_dir=$W check >/dev/null 2>&1
  if upstream/zones/fw4/render.sh upstream/zones/fw4 > out/fw4.nft 2>/dev/null; then fw4ok=1; else fw4ok=0; echo "fw4: ucode not runnable here (needs libjson-c5)"; fi
  for t in polc fw4 foomuuri; do
    case $t in polc) raw="";; fw4) [ $fw4ok = 1 ] || continue; raw="--raw-nft out/fw4.nft";; foomuuri) raw="--raw-nft $W/next.fw";; esac
    printf '%-9s ' "$t"; .venv/bin/python tools/refenv_forward.py examples/store_zones.pol $ZP $raw | tail -1 | cut -d'(' -f1
  done
  echo "(Foomuuri's 1 mismatch: its 'https' service also opens udp/443, which this policy does not intend)"
  echo "--- one typo in the quarantine DENY rule:"
  if [ $fw4ok = 1 ]; then
    upstream/zones/fw4/render.sh upstream/zones/fw4-typo > out/fw4-typo.nft 2> out/fw4-typo.err; echo "fw4: exit=$? $(head -2 out/fw4-typo.err | tr '\n' ' ')"
    printf 'fw4 in the kernel: '; .venv/bin/python tools/refenv_forward.py examples/store_zones.pol --probe 10.20.0.200,10.50.1.10,443 --raw-nft out/fw4-typo.nft | head -1
  fi
  sed 's#fd00:20::8000:0:0:0/65#fd00:20::8000::/65#' examples/store_zones.pol > $W/store_zones.pol
  $PY -m polc compile $W/store_zones.pol -o $W/x.nft 2>&1 | grep -E 'error|no ruleset'; echo "polc: exit=$? file written: $([ -e $W/x.nft ] && echo yes || echo no)"
else echo "UNVERIFIED: run ./setup.sh first"; fi

step "7e. Recovery: apply a change, then nobody confirms / automation / the operator's process is SIGKILLed"
if unshare -n true 2>/dev/null && [ -x .venv/bin/python ]; then
  for c in a b c; do
    echo "--- case $c: Foomuuri try-reload"; unshare -n upstream/zones/foomuuri-tryreload/run.sh $c 2>&1 | grep -E 'exit|9100 rules|Revert|killed'
    echo "--- case $c: polc apply";           unshare -n tools/apply_scenarios.sh $c 2>&1 | grep -E 'exit|9100 rules|last-result|killed'
  done
else echo "UNVERIFIED: needs unshare"; fi

step "7f. ICMP rules on the real forward hook, and another table that can override polc (audit)"
if [ -x .venv/bin/python ] && command -v nsenter >/dev/null && unshare -n true 2>/dev/null; then
  .venv/bin/python tools/refenv_forward.py examples/store_icmp.pol --probe 10.40.0.5,10.50.1.10,8,icmp \
    --probe 10.40.0.5,10.30.0.53,8,icmp --probe 10.20.0.15,10.30.0.53,8,icmp --probe 10.20.0.200,10.30.0.53,8,icmp
  unshare -n bash -c "export POLC_STATE_DIR=\$(mktemp -d); $PY -m polc apply examples/store_zones.pol --check-cmd true 2>/dev/null | tail -1;
    nft add table ip other; nft add chain ip other fw '{ type filter hook forward priority -1; policy accept; }'; nft add rule ip other fw tcp dport 443 drop;
    $PY -m polc audit examples/store_zones.pol 2>/dev/null; echo audit_exit=\$?"
else echo "UNVERIFIED: run ./setup.sh first"; fi

snap > out/host-ruleset.after
step "8. Host firewall"
if cmp -s out/host-ruleset.before out/host-ruleset.after; then echo "unchanged (nft list ruleset identical before/after)"
else echo "WARNING: host ruleset differs"; diff out/host-ruleset.before out/host-ruleset.after; fi
