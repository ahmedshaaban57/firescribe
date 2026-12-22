#!/usr/bin/env python3
"""Print evidence id, terminal text, exit and residual unknowns of a REA capture_process_scenario result."""
import json, sys
r = json.load(open(sys.argv[1]))
d = json.loads(r["result"]["content"][0]["text"])
nr = d["normalized_result"]
print("evidence_id:", d.get("evidence_id"))
print("command:", " ".join([nr["manifest"]["scenario"]["executable"]] + nr["manifest"]["scenario"]["arguments"]))
print("exit:", nr["exit"])
print("--- terminal output ---")
print("".join(f["data"] for f in nr["frames"]).replace("\r\n", "\n").rstrip())
print("--- filesystem effects ---")
for e in nr.get("filesystem_effects", []):
    print(json.dumps(e)[:300])
print("--- residual unknowns ---")
for u in nr["residual_unknowns"]:
    print(f"[{u['scope']}] {u['reason']}")
