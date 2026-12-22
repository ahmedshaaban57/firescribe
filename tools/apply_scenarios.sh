#!/bin/bash
# polc apply in a throwaway netns, same three situations as upstream/zones/foomuuri-tryreload/run.sh:
# (a) nobody confirms, (b) automation with a check command (fails, then passes), (c) the operator's
# process is killed with SIGKILL right after apply. usage: apply_scenarios.sh a|b|c  (under unshare -n)
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd); PY=${PY:-$ROOT/.venv/bin/python}; W=$(mktemp -d)
export POLC_STATE_DIR=$W/state
P="$PY -m polc"
cd "$ROOT"
$P apply examples/store_zones.pol --check-cmd true 2>/dev/null | tail -1
echo "v1 loaded: $(nft list table inet polc_store_zones | sed 's/packets [0-9]* bytes [0-9]*//' | md5sum | cut -c1-12)"
sed 's/^rule R400 .*/rule R400 allow tcp from pos_devices to legacy_printer port ipp, 9100/' examples/store_zones.pol > $W/store_zones.pol
case $1 in
 a) $P apply $W/store_zones.pol --timeout 5 2>/dev/null; echo "apply_exit=$?"
    echo "9100 rules while waiting: $(nft list table inet polc_store_zones | grep -c 9100)"; sleep 7 ;;
 b) $P apply $W/store_zones.pol --check-cmd false 2>/dev/null; echo "apply_with_failing_check_exit=$?"
    echo "9100 rules after failing check: $(nft list table inet polc_store_zones | grep -c 9100)"
    $P apply $W/store_zones.pol --check-cmd "$P verify-live $W/store_zones.pol" 2>/dev/null; echo "apply_with_passing_check_exit=$?" ;;
 c) setsid bash -c "$P apply $W/store_zones.pol --timeout 5 > $W/out 2>&1; sleep 30" & S=$!
    sleep 2; echo "9100 rules while waiting: $(nft list table inet polc_store_zones | grep -c 9100)"
    kill -9 -- -$S 2>/dev/null || kill -9 $S; echo "operator process killed (SIGKILL)"; sleep 7
    echo "--- apply output:"; cat $W/out ;;
esac
echo "9100 rules after: $(nft list table inet polc_store_zones | grep -c 9100)"
echo "now: $(nft list table inet polc_store_zones | sed 's/packets [0-9]* bytes [0-9]*//' | md5sum | cut -c1-12)"
[ -f $POLC_STATE_DIR/store_zones/last-result ] && echo "last-result: $(cat $POLC_STATE_DIR/store_zones/last-result)"
