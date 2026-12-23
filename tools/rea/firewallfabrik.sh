#!/bin/sh
# What the start and try commands of a firewall script do to a machine that already has another table (such as Docker's).
# Run by run_captures.py: firewallfabrik.sh SCRIPT, always in a private network namespace.
# FS_NO_CARDS=1 leaves out the network cards the FirewallFabrik script expects, so that its activation fails.
[ "$FS_INSIDE" ] || exec env FS_INSIDE=1 unshare -n sh "$0" "$@"
[ -z "$(nft list tables)" ] || { echo "not an empty namespace"; exit 1; }
[ "$FS_NO_CARDS" ] || for i in gw-c gw-s; do ip link add "$i" type veth peer name "$i-far"; ip link set "$i" up; done
[ "$FS_NO_CARDS" ] || { ip addr add 10.20.0.1/24 dev gw-c; ip addr add 10.50.1.1/24 dev gw-s; }
nft 'table ip docker_like { chain forward { type filter hook forward priority 0; }; }'
show() { echo "$1: $(nft list tables | tr '\n' ';')"; }
show "before"
sh "$1" try 2 >/dev/null 2>&1; echo "try exit $?"; show "after try"
sleep 4; show "nobody confirmed"
sh "$1" start >/dev/null 2>&1; echo "start exit $?"; show "after start"
