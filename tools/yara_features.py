#!/usr/bin/env python3
"""Which nftables features does each generator write? YARA signatures over FirewallFabrik's installed package and over the
files FireScribe generates from its examples. It only reads files.

Usage: tools/yara_features.py FIREWALLFABRIK_PACKAGE_DIR [-o OUT.md]      (needs the `yara` command)
"""
import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from polc.compiler import compile_file  # noqa: E402
from polc.deploy import script  # noqa: E402

RULES = ROOT / "docs/evidence/firewallfabrik/features.yar"


def scan(folder) -> set[str]:
    p = subprocess.run(["yara", "-r", "-w", str(RULES), str(folder)], capture_output=True, text=True)
    if p.returncode:
        sys.exit(f"yara: {p.stderr}")
    return {ln.split()[0] for ln in p.stdout.splitlines()}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("package")
    ap.add_argument("-o", "--output")
    a = ap.parse_args()
    pkg = Path(a.package)
    theirs = set()
    for part in ("platforms/nftables", "platforms/linux", "resources/configlets"):   # not the iptables half
        if not (pkg / part).is_dir():
            sys.exit(f"{pkg / part} is not there; give the folder of the installed firewallfabrik package")
        theirs |= scan(pkg / part)
    with tempfile.TemporaryDirectory() as d:
        for f in sorted((ROOT / "examples").rglob("*.pol")):
            r = compile_file(str(f))
            if r.ok:
                Path(d, f.stem + ".sh").write_text(script(r))
        ours = scan(d)
    about = re.findall(r'^rule (\w+).*?about = "([^"]+)"', RULES.read_text(), re.M)
    out = ["| Feature | FirewallFabrik's generator | FireScribe's output |", "|---|---|---|"]
    out += [f"| {text} | {'yes' if name in theirs else 'no'} | {'yes' if name in ours else 'no'} |" for name, text in about]
    out.append(f"\n{len(about)} signatures: FirewallFabrik {len(theirs)}, FireScribe {len(ours)}.")
    text = "\n".join(out) + "\n"
    Path(a.output).write_text(text) if a.output else print(text)


if __name__ == "__main__":
    main()
