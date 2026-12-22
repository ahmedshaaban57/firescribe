"""`polc doctor`: what works on this machine, and what to do about what does not.

Checks only; changes nothing. On Windows (or macOS) the offline commands work; everything that
talks to nftables needs Linux (on a Windows laptop: WSL2, see docs/WINDOWS_WSL2.md).
"""
from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
import sys


def _run(*cmd) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return p.returncode, (p.stdout + p.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


def checks() -> list[tuple[str, bool, str, str]]:
    """(what, ok, detail, fix) rows."""
    out = []
    py_ok = sys.version_info >= (3, 10)
    out.append(("python >= 3.10", py_ok, platform.python_version(), "install Python 3.10 or newer"))
    out.append(("offline commands (compile, check, eval, explain, query, diff)", py_ok,
                "standard library only", ""))
    try:
        import aerleon  # noqa: F401
        imp = True
    except ImportError:
        imp = False
    out.append(("polc import (Capirca/Aerleon)", imp, "aerleon installed" if imp else "aerleon missing",
                "pip install .[import]"))
    linux = sys.platform.startswith("linux")
    wsl = linux and "microsoft" in platform.release().lower()
    out.append(("Linux kernel (needed for nftables)", linux,
                f"{platform.system()} {platform.release()}" + (" (WSL2)" if wsl else ""),
                "on Windows use WSL2: docs/WINDOWS_WSL2.md" if sys.platform == "win32" else "run on Linux"))
    if not linux:
        return out
    nft = shutil.which("nft")
    rc, ver = _run("nft", "--version") if nft else (127, "")
    out.append(("nft (nftables CLI)", rc == 0, ver or "not found", "sudo apt install nftables"))
    root = os.geteuid() == 0
    out.append(("root (kernel tests, apply)", root, "uid 0" if root else f"uid {os.geteuid()}",
                "run kernel tests with sudo (they use throwaway network namespaces)"))
    rc, msg = _run("unshare", "-n", "true") if shutil.which("unshare") else (127, "unshare not found")
    out.append(("network namespaces (unshare -n)", rc == 0, "ok" if rc == 0 else msg[:80],
                "needs root (sudo) and util-linux"))
    if rc == 0 and nft:
        rc2, msg2 = _run("unshare", "-n", "nft", "add", "table", "inet", "polc_doctor")
        out.append(("nf_tables in the kernel", rc2 == 0, "loaded a table in a throwaway netns" if rc2 == 0 else msg2[:80],
                    "the kernel needs CONFIG_NF_TABLES (WSL2's kernel has it)"))
    try:
        socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).close()
        v6 = True
    except OSError:
        v6 = False
    out.append(("IPv6 in the kernel (family dual kernel checks)", v6, "available" if v6 else "EAFNOSUPPORT",
                "IPv6 probes are reported UNVERIFIED without it"))
    td = shutil.which("tcpdump")
    out.append(("tcpdump (nflog log-delivery check)", bool(td), td or "not found", "sudo apt install tcpdump"))
    try:
        import pyroute2  # noqa: F401
        pr = True
    except ImportError:
        pr = False
    out.append(("pyroute2 (kernel harnesses)", pr, "installed" if pr else "missing", "./setup.sh"))
    return out


def main() -> int:
    rows = checks()
    w = max(len(r[0]) for r in rows)
    for what, ok, detail, fix in rows:
        print(f"{'OK  ' if ok else 'NO  '} {what:<{w}}  {detail}" + ("" if ok or not fix else f"   -> {fix}"))
    core = rows[0][1]
    live = all(ok for what, ok, _, _ in rows if what.startswith(("nft ", "network namespaces", "nf_tables")))
    linux = any(w.startswith("Linux") and ok for w, ok, _, _ in rows)
    print("\npolc doctor: " + ("offline commands work" if core else "Python too old") + "; " +
          ("kernel checks and live commands can run here" if linux and live else
           "nftables commands (verify-live, audit, apply, kernel tests) need Linux with nft and root"))
    return 0 if core else 1
