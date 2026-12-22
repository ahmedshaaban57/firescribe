#!/bin/bash
# Foomuuri try-reload (v0.34) in a throwaway netns: (a) no answer, (b) answer "yes" from a pipe,
# (c) the operator's process is killed with SIGKILL while the prompt waits.
# usage: run.sh a|b|c   (run under unshare -n; works on a copy in a temp dir)
set -u
F=$(cd "$(dirname "$0")/../../foomuuri" && pwd); W=$(mktemp -d); cp "$(dirname "$0")/foomuuri.conf.v1" $W/foomuuri.conf
FOO="python3 $F/foomuuri --set=etc_dir=$W --set=share_dir=$F/etc --set=state_dir=$W --set=run_dir=$W --set=try_reload_timeout=5"
$FOO start 2>&1 | grep -v dbus_zone; echo "v1 loaded: $(nft list table inet foomuuri | md5sum | cut -c1-12)"
sed -i 's/^  ntp saddr/  tcp 9100 saddr 10.20.0.0\/24 daddr 10.20.0.40\n  ntp saddr/' $W/foomuuri.conf   # v2 adds port 9100
case $1 in
 a) $FOO try-reload < /dev/null 2>&1 | grep -v dbus_zone; echo "try_reload_exit=${PIPESTATUS[0]}" ;;
 b) echo yes | $FOO try-reload 2>&1 | grep -v dbus_zone; echo "try_reload_exit=${PIPESTATUS[1]}" ;;
 c) mkfifo $W/tty; (sleep 30 > $W/tty &) ; setsid $FOO try-reload < $W/tty > $W/out 2>&1 & P=$!
    sleep 3; echo "9100 rules while waiting: $(nft list table inet foomuuri | grep -c 9100)"
    kill -9 -- -$P 2>/dev/null || kill -9 $P; echo "operator process killed (SIGKILL)"; sleep 8
    echo "--- try-reload output:"; grep -v dbus_zone $W/out ;;
esac
echo "9100 rules after: $(nft list table inet foomuuri | grep -c 9100)"
echo "now: $(nft list table inet foomuuri | md5sum | cut -c1-12)"
