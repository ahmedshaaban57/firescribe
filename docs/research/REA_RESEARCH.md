# REA_RESEARCH

Index of the REA-assisted upstream research. Detailed findings live in `rea/FINDINGS.md`;
the comparative write-up is `RESEARCH.md`.

## Setup
- REA: `rea-agents` 7.1.0, pinned in `tools/rea/package.json`, installed by `./setup.sh` (needs npm).
- Client: `python3 tools/rea_mcp.py list | call TOOL JSON NAME` (stdio MCP).
- Rerun every capture: `python3 rea/run_captures.py [names]`.
- Claude Code registration: `.mcp.json` server `rea` (project scope). Was also registered as
  `rea-local` in an earlier session's local scope; that does not carry over to a new environment.

## Where the evidence is
| Path | Contents |
|---|---|
| `rea/FINDINGS.md` | Findings F1–F13 with input, REA evidence id, observation, limits |
| `rea/evidence/*.txt` | Readable summary per capture |
| `rea/transcripts/*.json` | Raw MCP exchanges (3.2 MB; contain only sandbox paths, no secrets) |
| `upstream/` | Pinned upstream inputs/outputs (Capirca 2.0.9 + master b8f0ac4, Aerleon 1.18.0 + master 6035765, firewall4, foomuuri) |

## Headline findings (details and limits in rea/FINDINGS.md)
- nftables 1.0.9 accepts unreachable rules silently; first match in chain order wins; `nft -o` segfaults on some inputs.
- Capirca 2.0.9 drops the destination port (allows all TCP); fixed on master.
- Aerleon dual-stack port-less terms emit `ip6 saddr .. ip protocol`, which nft rejects (F10).
- Zone-based tools (fw4, foomuuri) were compared on a typo'd zone name scenario.

## Availability in the cloud
REA is an npm package; it works in any cloud environment with Node/npm and registry access
(`./setup.sh`). Status in the current cloud environment: see PROJECT_STATUS.md.
No REA capability has been found that needs the owner's Windows machine.
