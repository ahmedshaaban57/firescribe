#!/bin/bash
# firewalld 2.1.1 (Ubuntu package) in a throwaway mount+net namespace with its own system D-Bus.
# Builds the store_zones task with zones + a policy object + ordered rich rules, then dumps the
# resulting nftables ruleset. usage: unshare -m -n --propagation private run.sh OUT.nft [typo]
set -u
OUT=$1; TYPO=${2:-}
FC="/usr/bin/python3.12 /usr/bin/firewall-cmd"
mount -t tmpfs none /run; mkdir -p /run/dbus
T=$(mktemp -d); cp -a /etc/firewalld/. $T/; mount --bind $T /etc/firewalld
DBUS_PID=$(dbus-daemon --system --fork --nopidfile --print-pid)
/usr/bin/python3.12 /usr/sbin/firewalld --nofork --nopid > $T/firewalld.log 2>&1 & FWD_PID=$!
trap 'kill $FWD_PID $DBUS_PID 2>/dev/null; wait $FWD_PID 2>/dev/null' EXIT   # leave no daemons behind
for i in $(seq 1 60); do $FC --state >/dev/null 2>&1 && break; sleep 0.5; done
echo "firewalld $($FC --version) state=$($FC --state)"
r() { out=$($FC "$@" 2>&1); rc=$?; [ $rc = 0 ] || echo "firewall-cmd $* -> exit $rc: $out"; return $rc; }
r --permanent --new-zone=pos; r --permanent --new-zone=srv
r --permanent --zone=pos --add-interface=gw-c; r --permanent --zone=srv --add-interface=gw-s
r --permanent --new-policy=pos-srv
r --permanent --policy=pos-srv --add-ingress-zone=pos; r --permanent --policy=pos-srv --add-egress-zone=srv
r --permanent --policy=pos-srv --set-target=DROP
Q4=10.20.0.128/25; [ -n "$TYPO" ] && Q4=10.20.0.128/2S
rule() { r --permanent --policy=pos-srv --add-rich-rule="$1"; }
rule "rule priority=-100 family=ipv4 source address=$Q4 drop"                           # R100/R101
rule "rule priority=-100 family=ipv6 source address=fd00:20::8000:0:0:0/65 drop"
rule "rule priority=-90 family=ipv4 source address=10.20.0.0/24 destination address=10.50.1.10 port port=443 protocol=tcp accept"   # R200
rule "rule priority=-90 family=ipv6 source address=fd00:20::/64 destination address=fd00:50:1::10 port port=443 protocol=tcp accept"
for p in 53 123; do
rule "rule priority=-80 family=ipv4 source address=10.20.0.0/24 destination address=10.30.0.53 port port=$p protocol=udp accept"   # R300
rule "rule priority=-80 family=ipv6 source address=fd00:20::/64 destination address=fd00:30::53 port port=$p protocol=udp accept"
done
rule "rule priority=-70 family=ipv4 source address=10.20.0.0/24 destination address=10.20.0.40 port port=631 protocol=tcp accept"  # R400
rule "rule priority=-60 family=ipv4 source address=10.20.0.200 destination address=10.50.1.10 port port=443 protocol=tcp drop"   # R450 (dead)
r --reload; echo "reload exit=$?"
echo "rich rules in policy: $($FC --policy=pos-srv --list-rich-rules | wc -l)"
nft list ruleset > $OUT; echo "dumped $(grep -c . $OUT) lines; R450-like rule present: $(grep -c '10.20.0.200' $OUT)"
grep -iE "warn|error" $T/firewalld.log | head -5
