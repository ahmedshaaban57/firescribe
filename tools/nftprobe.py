#!/usr/bin/env python3
"""Load ANY nftables file into a private, throwaway netns and probe TCP flows.

Used to observe how third-party generated rulesets (e.g. Capirca output)
actually behave in the kernel. Same safety model as refenv.py: re-execs under
`unshare -n`, asserts the namespace is fresh, never touches the host firewall.

Usage: tools/nftprobe.py RULESET.nft SRC,DST,PORT [SRC,DST,PORT ...]
The ruleset's base chain must hook `output` (probes are locally generated).
"""
from __future__ import annotations

import subprocess
import sys

from refenv import Listeners, assert_fresh_netns, probe, reexec_in_private_netns, setup_addresses


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    path, flows = sys.argv[1], [tuple(x.split(",")) for x in sys.argv[2:]]
    flows = [(x[0], x[1], int(x[2]), x[3] if len(x) > 3 else "tcp") for x in flows]
    text = open(path).read()
    if "hook output" not in text:
        sys.exit("nftprobe: ruleset must use `hook output` for local probes")
    reexec_in_private_netns()
    assert_fresh_netns()
    setup_addresses({x[0] for x in flows} | {x[1] for x in flows})
    subprocess.run(["nft", "-f", path], check=True)  # private netns only (asserted above)
    lst = Listeners([p for _, _, p, pr in flows if pr == "tcp"], [(d, p) for _, d, p, pr in flows if pr == "udp"])
    try:
        for s, d, p, pr in flows:
            print(f"{pr} {s} -> {d}:{p} => {probe(s, d, p, 0.4, pr)}")
    finally:
        lst.close()


if __name__ == "__main__":
    main()
