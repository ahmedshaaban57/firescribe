#!/usr/bin/env python3
# Usage: python3 tools/gen_big_policy.py N_RULES OUT.pol
# Synthetic large policy: N rules; a 1000-prefix partner list and a 40-prefix store list shared by 3 rules.
import sys
n_rules = int(sys.argv[1]); out = sys.argv[2]
L = ["policy big", "direction forward", "default deny", "stateful yes", ""]
partners = [f"100.{64 + i // 125}.{(i % 125) * 2}.0/24" for i in range(1000)]  # non-adjacent: no collapsing
L.append("net partners = " + ", ".join(partners))
L.append("net stores = " + ", ".join(f"10.{i}.0.0/24" for i in range(1, 81, 2)))
L.append("net pos = 10.200.0.0/24")
for i in range(n_rules - 3):
    L.append(f"net h{i} = 172.16.{i // 250}.{i % 250 + 1}")
L.append("port https = 443")
L.append("rule P1 allow tcp from stores to partners port https")
L.append("rule P2 allow udp from stores to partners port 53")
L.append("rule P3 deny  tcp from partners to stores port any")
for i in range(n_rules - 3):
    L.append(f"rule H{i} allow tcp from pos to h{i} port {1000 + i}")
open(out, "w").write("\n".join(L) + "\n")
