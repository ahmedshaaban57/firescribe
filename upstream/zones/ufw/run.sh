#!/bin/bash
# ufw 0.36.2 (Ubuntu package, iptables 1.8.10 nf_tables backend) on the store_zones task.
# Runs ONLY inside a throwaway mount+net namespace (refenv_forward --setup-cmd, or
# `unshare -m -n --propagation private run.sh`): /etc/ufw and /etc/default/ufw are private copies,
# IPv6 off (this kernel has none), ufw's sysctl file emptied so it changes nothing outside the netns.
# usage: run.sh [typo] [log]      typo: one character wrong in the quarantine rule (R100)
#                                  log:  `ufw logging on` and `route deny log` on the quarantine rule
#        UFW_SKIP=R400 run.sh      leave one rule out (an operator who forgot the printer rule)
set -u
TYPO=${1:-}; LOG=${2:-}
[ "$(stat -L -c %i /proc/self/ns/net)" != "$(stat -L -c %i /proc/1/ns/net 2>/dev/null)" ] || { echo "refusing: host netns"; exit 9; }
T=$(mktemp -d); cp -a /etc/ufw $T/etc-ufw; cp /etc/default/ufw $T/default-ufw
sed -i 's/^IPV6=.*/IPV6=no/; s|^IPT_SYSCTL=.*|IPT_SYSCTL=/dev/null|; s/^DEFAULT_FORWARD_POLICY=.*/DEFAULT_FORWARD_POLICY="DROP"/' $T/default-ufw
mount --bind $T/etc-ufw /etc/ufw; mount --bind $T/default-ufw /etc/default/ufw
echo "$(ufw --version | head -1); $(iptables --version)"
r() { out=$(ufw "$@" 2>&1); rc=$?; [ $rc = 0 ] || echo "ufw $* -> exit $rc: $out"; return $rc; }
Q4=10.20.0.128/25; [ -n "$TYPO" ] && Q4=10.20.0.128/2S
L=""; [ -n "$LOG" ] && L=log
# ufw evaluates route rules in insertion order, first match wins: same order as the polc policy
r route deny $L proto tcp from $Q4 to any                                           # R100
r route deny proto udp from 10.20.0.128/25 to any                                   # R101
r route allow proto tcp from 10.20.0.0/24 to 10.50.1.10 port 443                    # R200
r route allow proto udp from 10.20.0.0/24 to 10.30.0.53 port 53                     # R300
r route allow proto udp from 10.20.0.0/24 to 10.30.0.53 port 123
[ "${UFW_SKIP:-}" = R400 ] || r route allow proto tcp from 10.20.0.0/24 to 10.20.0.40 port 631   # R400
r route deny proto tcp from 10.20.0.200 to 10.50.1.10 port 443                      # R450 (dead)
[ -n "$LOG" ] && r logging on
r --force enable; echo "enable exit=$?"
echo "route rules: $(ufw status numbered | grep -c 'ALLOW FWD\|DENY FWD')"
ufw status numbered | grep FWD
echo "iptables rules in ufw-user-forward: $(iptables -S ufw-user-forward | grep -c -- '-A')"
[ -n "$LOG" ] && iptables -S | grep -E "LOG|limit" | head -6
exit 0
