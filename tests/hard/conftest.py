"""Hard tests (docs/HARD_TESTS_REPORT.md): slow, independent-oracle checks.

They run only with `pytest tests/hard --hard` (CI runs them on a schedule). Without --hard every test is
reported as skipped with the reason, never dropped silently. Each test writes a JSON summary to
$POLC_HARD_OUT (default out/hard/) that the report is built from. Sizes: POLC_HARD_N (z3 policies, default
3000), POLC_HARD_KERNEL_N (kernel policies, default 30), POLC_HARD_FUZZ_N (fuzz cases, default 1500),
POLC_HARD_DIFF_N (Aerleon differential policies, default 20), POLC_HARD_KILL_N (kill points, default 20).
"""
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
import sys  # noqa: E402
for _p in (ROOT, ROOT / "tools", Path(__file__).resolve().parent):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))


def pytest_collection_modifyitems(config, items):
    if config.getoption("--hard", default=False):
        return
    skip = pytest.mark.skip(reason="hard test: run with `pytest tests/hard --hard`")
    for it in items:
        if "tests/hard/" in str(it.fspath).replace(os.sep, "/"):
            it.add_marker(skip)


def env_int(name, default):
    return int(os.environ.get(name, default))


def write_result(name: str, data: dict):
    out = Path(os.environ.get("POLC_HARD_OUT", ROOT / "out" / "hard"))
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{name}.json").write_text(json.dumps(data, indent=1, default=str))


def netns_ok() -> bool:
    import shutil
    if not (shutil.which("unshare") and shutil.which("nft")):
        return False
    return (subprocess.run(["unshare", "-n", "nft", "list", "ruleset"], capture_output=True).returncode == 0
            and subprocess.run(["unshare", "-m", "-n", "true"], capture_output=True).returncode == 0)
