#!/usr/bin/env bash
# Download the pinned upstream sources that the comparison tools and REA captures run against.
#
# polc's repository keeps no copy of other projects' code. Tools that compare polc with unreleased
# upstream commits (tools/compare_upstream.py, tools/rea/run_captures.py, demo.sh step 7d,
# upstream/zones/fw4/render.sh) read them from .cache/upstream/ (git-ignored), filled by this script
# from each project's official GitHub repository at the exact commit that was studied.
# Released versions (capirca 2.0.9, aerleon 1.18.0) come from PyPI via requirements-dev.txt instead.
#
# Usage: tools/fetch_upstream.sh [capirca|aerleon|foomuuri|firewall4 ...]   (default: all)
set -euo pipefail
cd "$(dirname "$0")/.."
dest=${POLC_UPSTREAM_CACHE:-.cache/upstream}
declare -A REPO=(
  [capirca]="google/capirca b8f0ac481ffb0c096b2b1f8ab95e17ccfc544e8e Apache-2.0"
  [aerleon]="aerleon/aerleon 6035765c7f0803464f950065fbb4ad2d51171fe8 Apache-2.0"
  [foomuuri]="FoobarOy/foomuuri 923cd5748e4bb2f33945eadb77d0da8bf709125b GPL-2.0 (release v0.34)"
  [firewall4]="openwrt/firewall4 3722eadc088c3ab81389596ca9796112b436583a ISC"
)
names=("$@"); [ ${#names[@]} -gt 0 ] || names=(capirca aerleon foomuuri firewall4)
mkdir -p "$dest"
for n in "${names[@]}"; do
  read -r repo commit license <<<"${REPO[$n]:?unknown upstream $n}"
  if [ -f "$dest/$n/.polc-commit" ] && [ "$(cat "$dest/$n/.polc-commit")" = "$commit" ]; then echo "$n: already at $commit"; continue; fi
  tmp=$(mktemp -d)
  curl -fsSL "https://github.com/$repo/archive/$commit.tar.gz" -o "$tmp/src.tgz"
  rm -rf "$dest/$n"; mkdir -p "$dest/$n"
  tar -xzf "$tmp/src.tgz" -C "$dest/$n" --strip-components=1
  case $n in
    foomuuri)  # the script lives in src/; the comparison runs it from the repo root
      [ -f "$dest/$n/src/foomuuri" ] && cp "$dest/$n/src/foomuuri" "$dest/$n/foomuuri" ;;
    firewall4)  # render.sh uses fw4's own test mocks
      ln -sfn tests/lib "$dest/$n/lib"; ln -sfn tests/mocks "$dest/$n/mocks"
      echo "firewall4: also needs ucode binaries in $dest/$n/ucode-bin (build jow-/ucode; see upstream/zones/fw4/render.sh)" ;;
  esac
  echo "$commit" > "$dest/$n/.polc-commit"; rm -rf "$tmp"
  echo "$n: $repo@$commit ($license) -> $dest/$n"
done
