#!/usr/bin/env python3
"""Minimal MCP stdio client: talk JSON-RPC to the REA MCP server (`rea mcp`).

Usage:
  rea_mcp.py list                       -> tools/list (names)
  rea_mcp.py call TOOL '{"arg": ...}'   -> tools/call, prints the raw result JSON
Records every request/response pair to docs/evidence/rea/transcripts/ for evidence.
"""
import json, os, subprocess, sys, time, pathlib

REA = os.environ.get("REA_BIN", str(pathlib.Path(__file__).resolve().parent / "rea" / "node_modules" / ".bin" / "rea"))
OUT = pathlib.Path(__file__).resolve().parent.parent / "docs" / "evidence" / "rea" / "transcripts"


def main():
    OUT.mkdir(exist_ok=True)
    p = subprocess.Popen([REA, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True, bufsize=1)
    log = []
    nid = [0]

    def rpc(method, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if not notify:
            nid[0] += 1
            msg["id"] = nid[0]
        p.stdin.write(json.dumps(msg) + "\n"); p.stdin.flush()
        log.append({"request": msg})
        if notify:
            return None
        while True:
            line = p.stdout.readline()
            if not line:
                raise SystemExit("server closed: " + p.stderr.read()[-2000:])
            resp = json.loads(line)
            if resp.get("id") == msg["id"]:
                log.append({"response": resp})
                return resp

    init = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "polc-rea-client", "version": "0.1"}})
    rpc("notifications/initialized", notify=True)
    if sys.argv[1] == "list":
        r = rpc("tools/list")
        tools = r["result"]["tools"]
        cursor = r["result"].get("nextCursor")
        while cursor:
            r = rpc("tools/list", {"cursor": cursor}); tools += r["result"]["tools"]; cursor = r["result"].get("nextCursor")
        print(json.dumps({"server": init["result"].get("serverInfo"), "tool_count": len(tools),
                          "tools": sorted(t["name"] for t in tools)}, indent=1))
        name = "tools-list"
    else:
        tool, args = sys.argv[2], json.loads(sys.argv[3])
        r = rpc("tools/call", {"name": tool, "arguments": args})
        print(json.dumps(r, indent=1))
        name = f"{tool}-{sys.argv[4] if len(sys.argv) > 4 else int(time.time())}"
    (OUT / f"{name}.json").write_text(json.dumps({"server": init["result"].get("serverInfo"), "exchange": log}, indent=1))
    p.stdin.close(); p.terminate()


main()
