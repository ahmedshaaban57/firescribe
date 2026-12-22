#!/usr/bin/env bash
# One-time setup. Everything is project-local: .venv (Python deps) and tools/rea (REA, optional).
set -euo pipefail
cd "$(dirname "$0")"
python3 -m venv .venv
.venv/bin/pip -q install -r requirements-dev.txt
if command -v npm >/dev/null; then (cd tools/rea && npm ci --no-audit --no-fund >/dev/null) && echo "REA $(jq -r .version tools/rea/node_modules/rea-agents/package.json) installed in tools/rea"; fi
echo "setup done. Try: ./demo.sh"
