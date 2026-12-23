"""`pip install .` gives a working `polc` command (pyproject.toml, console script)."""
import os
import subprocess
import sys
import venv
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.slow
def test_pip_install_gives_a_polc_command(tmp_path):
    venv.create(tmp_path / "v", with_pip=True)
    bin_dir = tmp_path / "v" / ("Scripts" if os.name == "nt" else "bin")     # Windows names it Scripts
    py = bin_dir / "python"
    r = subprocess.run([str(py), "-m", "pip", "install", "-q", str(ROOT)], capture_output=True, text=True, timeout=300)
    if r.returncode and ("Could not find a version" in r.stderr or "NewConnectionError" in r.stderr):
        pytest.skip("UNVERIFIED: no package index reachable to fetch setuptools")
    assert r.returncode == 0, r.stderr
    exe = bin_dir / "polc"
    out = subprocess.run([str(exe), "compile", str(ROOT / "examples" / "pos_payments.pol")],
                         capture_output=True, text=True, cwd=tmp_path)
    ref = subprocess.run([sys.executable, "-m", "polc", "compile", str(ROOT / "examples" / "pos_payments.pol")],
                         capture_output=True, text=True, cwd=ROOT)
    assert out.returncode == 0 and out.stdout == ref.stdout  # same bytes as running from the source tree
