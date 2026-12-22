"""`polc doctor` reports what works here and never fails on a machine without nft."""
import subprocess
import sys
from pathlib import Path

from polc import doctor

ROOT = Path(__file__).resolve().parent.parent


def test_doctor_runs_and_reports_core():
    r = subprocess.run([sys.executable, "-m", "polc", "doctor"], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0
    assert "offline commands work" in r.stdout


def test_doctor_without_linux(monkeypatch):
    monkeypatch.setattr(doctor.sys, "platform", "win32")
    rows = doctor.checks()
    linux = [r for r in rows if r[0].startswith("Linux")][0]
    assert linux[1] is False and "WSL2" in linux[3]
    assert not any(r[0].startswith("nft") for r in rows)  # nothing nft-related is attempted
