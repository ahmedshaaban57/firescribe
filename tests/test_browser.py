"""Every screen and every button in a real browser, in English and Arabic: tests/browser/click.js (Node + Playwright).

Skipped, with the reason, where Node or its `playwright` package is missing. To install both once:
    npm install -g playwright && npx playwright install chromium
POLC_BROWSER=msedge (or chrome) uses the browser that is already on the computer; then the second half is not needed.
"""
import json
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
JS = ROOT / "tests/browser/click.js"


def _env():
    root = subprocess.run(["npm", "root", "-g"], capture_output=True, text=True, shell=sys.platform == "win32").stdout.strip() if shutil.which("npm") else ""
    return {**os.environ, "NODE_PATH": os.pathsep.join(x for x in (os.environ.get("NODE_PATH"), root) if x)}


def _missing():
    if not shutil.which("node"):
        return "Node is not installed"
    if subprocess.run(["node", "-e", "require('playwright')"], capture_output=True, env=_env()).returncode:
        return "the Node package playwright is not installed"
    return ""


@pytest.mark.parametrize("lang", ["en", "ar"])
def test_every_button_in_a_real_browser(lang):
    if _missing():
        pytest.skip("NOT CHECKED: " + _missing())
    from polc.gui import server
    srv = server.make_server(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = subprocess.run(["node", str(JS), f"http://127.0.0.1:{srv.server_address[1]}", lang], capture_output=True, text=True,
                           encoding="utf-8", env=_env(), timeout=300)
    finally:
        srv.shutdown()
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    assert json.loads(r.stdout)["steps"] >= 28
