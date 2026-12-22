#!/bin/sh
# Render a fw4 ruleset from files/uci/firewall.json with fw4's own test mocks (no OpenWrt needed).
# usage: render.sh CASE_DIR   (CASE_DIR contains files/uci/firewall.json)
set -e
HERE=$(cd "$(dirname "$0")" && pwd); FW4=${FW4_DIR:-$HERE/../../../.cache/upstream/firewall4}; UC=${UCODE_DIR:-$FW4/ucode-bin}  # tools/fetch_upstream.sh
CASE=$(cd "$1" && pwd)
cd "$FW4"
LD_LIBRARY_PATH=$UC "$UC/ucode" -S -T, -L"$UC" -L./lib -L./root/usr/share/ucode \
  -D MOCK_SEARCH_PATH="[\"$CASE/files\", \"./mocks\"]" -l mocklib -l fw4 - < "$HERE/print.uc"
