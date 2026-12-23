#!/usr/bin/env python3
"""Run every REA capture used as upstream evidence (REA 7.1.0, capture_process_scenario).

Each capture writes the raw MCP exchange to docs/evidence/rea/transcripts/<name>.json and a
human summary to docs/evidence/rea/evidence/<name>.txt. Nothing here touches the host
firewall: nftables runs only under `unshare -n`.
"""
import json, os, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Upstream sources are no longer kept in the repo; tools/fetch_upstream.sh downloads them (pinned) here.
UPC = Path(os.environ.get("POLC_UPSTREAM_CACHE", ROOT / ".cache" / "upstream"))
PY = str(ROOT / ".venv" / "bin" / "python")
ACLGEN = f"{PY} -m capirca.aclgen"  # not .venv/bin/aclgen: aerleon installs a script with the same name
CAP = ROOT / "upstream" / "capirca"
EV = ROOT / "docs" / "evidence" / "rea" / "evidence"; EV.mkdir(parents=True, exist_ok=True)
ACL_ARGS = "--base_directory=policies --definitions_directory=def --policy_file=policies/pol/shadow.pol --logtostderr=false"

CAPTURES = {
    # Q (nftables): does nft itself warn when a rule can never match?
    "nft-1.0.9-shadow-check": (str(ROOT),
        "python3 -m polc compile tests/fixtures/shadowed.pol -o out/shadowed.nft 2>/dev/null; "
        "unshare -n nft -c -f out/shadowed.nft; echo nft_exit=$?"),
    # Q (nftables): when rules overlap, which one decides in the real kernel?
    "nft-1.0.9-first-match": (str(ROOT),
        f"{PY} tools/refenv.py tests/fixtures/shadowed.pol "
        "--probe 10.20.0.7,10.50.1.10,443 --probe 10.20.0.8,10.50.1.10,443 --probe 10.20.0.7,10.50.1.10,80"),
    # Q (Capirca 2.0.9): overlapping terms -> warning? output traceable to terms?
    "capirca-2.0.9-default": (str(CAP),
        f"rm -rf out209 && mkdir out209 && {ACLGEN} {ACL_ARGS} --output_directory=out209; echo aclgen_exit=$?; cat out209/shadow.nft"),
    "capirca-2.0.9-shade-check": (str(CAP),
        f"rm -rf out209s && mkdir out209s && {ACLGEN} {ACL_ARGS} --output_directory=out209s --shade_check > shade.log 2>&1; echo aclgen_exit=$?; grep -v '^I1212' shade.log; echo files_written: $(ls out209s | wc -l)"),
    # Q (Capirca 2.0.9): does the generated nftables ruleset enforce the term's destination port?
    "capirca-2.0.9-kernel-probe": (str(CAP),
        f"{PY} {ROOT}/tools/nftprobe.py out209/shadow.nft 10.20.0.15,10.50.1.10,443 10.20.0.15,10.50.1.10,80 10.20.0.15,10.50.1.10,22"),
    # Same question against upstream master (pinned commit), which changed the port logic.
    "capirca-master-default": (str(CAP),
        f"rm -rf outmaster && mkdir outmaster && PYTHONPATH={UPC}/capirca {PY} -m capirca.aclgen {ACL_ARGS} --output_directory=outmaster; "
        "echo aclgen_exit=$?; cat outmaster/shadow.nft"),
    "capirca-master-kernel-probe": (str(CAP),
        f"{PY} {ROOT}/tools/nftprobe.py outmaster/shadow.nft 10.20.0.15,10.50.1.10,443 10.20.0.15,10.50.1.10,80 10.20.0.15,10.50.1.10,22"),
}

# ---- Same realistic task for every product: the POS payments policy (upstream/scenario) ----
SCN = ROOT / "upstream" / "scenario"
SARGS = "--base_directory=policies --definitions_directory=def --logtostderr=false"
PROBES = ["10.20.0.15,10.50.1.10,443", "10.20.0.15,10.50.1.10,80", "10.20.0.15,10.50.1.10,22",
          "10.20.0.15,8.8.8.8,443", "10.20.0.127,10.50.1.10,443", "10.20.0.128,10.50.1.10,443",
          "10.20.0.200,10.50.1.10,443", "10.20.1.0,10.50.1.10,443"]
PARGS = " ".join(f"--probe {p}" for p in PROBES)
FWD = f"{PY} {ROOT}/tools/refenv_forward.py {ROOT}/examples/pos_payments.pol {PARGS}"
# ---- FirewallFabrik 3.7.5 (FF: a venv with it; its input comes from docs/evidence/firewallfabrik/make_input.py) ----
FF = Path(os.environ.get("POLC_FF_VENV", "/root/ff/v"))
FFSH = "tools/rea/firewallfabrik.sh"
CAPTURES.update({
    # Q: what does its compiler run, read and write?
    "ff-3.7.5-generate": (str(ROOT),
        f"mkdir -p out && {FF}/bin/python -I docs/evidence/firewallfabrik/make_input.py ok > out/in.fwf && "
        f"{FF}/bin/fwf-nft -f out/in.fwf -d out gw; echo exit=$?; grep -c . out/gw.fw"),
    # Q: what does the script do to tables it did not make, and does the timer bring them back?
    "ff-3.7.5-script-other-tables": (str(ROOT), f"sh {FFSH} out/gw.fw"),
    "ff-polc-script-other-tables": (str(ROOT),
        f"python3 -m polc script examples/pos_payments.pol -o out/pos.sh 2>/dev/null; sh {FFSH} out/pos.sh"),
    # Q: when the activation fails, does `try` say so to the program that called it?
    "ff-3.7.5-try-fails": (str(ROOT), "unshare -n sh out/gw.fw try 2; echo try_exit=$?"),
    "ff-polc-try-fails": (str(ROOT), "sed s/hook.forward/hook.nowhere/ out/pos.sh > out/bad.sh; unshare -n sh out/bad.sh try 2; echo try_exit=$?"),
})

CAPTURES.update({
    "scenario-polc-forward": (str(ROOT), FWD),
    "scenario-aerleon-1.18.0-generate": (str(SCN),
        f"rm -rf out-aerleon && mkdir out-aerleon && {PY} -m aerleon.aclgen {SARGS} --output_directory=out-aerleon >/dev/null 2>&1; "
        "echo aclgen_exit=$?; cat out-aerleon/pos_forward.nft"),
    "scenario-aerleon-1.18.0-forward": (str(SCN), f"{FWD} --raw-nft out-aerleon/pos_forward.nft"),
    "scenario-capirca-master-generate": (str(SCN),
        f"rm -rf out-capirca-master && mkdir out-capirca-master && PYTHONPATH={UPC}/capirca {PY} -m capirca.aclgen {SARGS} "
        "--output_directory=out-capirca-master >/dev/null 2>&1; echo aclgen_exit=$?; cat out-capirca-master/pos_forward.nft"),
    "scenario-capirca-master-forward": (str(SCN), f"{FWD} --raw-nft out-capirca-master/pos_forward.nft"),
    "scenario-capirca-2.0.9-generate": (str(SCN),
        f"rm -rf out-capirca-209 && mkdir out-capirca-209 && {PY} -m capirca.aclgen {SARGS} --output_directory=out-capirca-209 2>&1 "
        "| grep -v '^I1212'; echo files: $(ls out-capirca-209); cat out-capirca-209/pos_output.nft"),
    "scenario-capirca-2.0.9-output-hook": (str(SCN),
        f"{PY} {ROOT}/tools/nftprobe.py out-capirca-209/pos_output.nft " + " ".join(PROBES)),
    # Shading / traceability with Aerleon on the shadow fixture
    "aerleon-1.18.0-shade-check": (str(CAP),
        f"rm -rf outaer && mkdir outaer && {PY} -m aerleon.aclgen {ACL_ARGS} --output_directory=outaer --shade_check > aer.log 2>&1; "
        "echo aclgen_exit=$?; grep -v '^I1212' aer.log; echo files_written: $(ls outaer | wc -l)"),
    # nftables' own optimizer: does `nft -o` notice the redundant / dead rules?
    "nft-1.0.9-optimize-crash-repro": (str(ROOT),
        "unshare -n nft -c -o -f tests/fixtures/nft_o_crash.nft; echo nft_exit=$?"),
    "nft-1.0.9-optimize-polc-sample": (str(ROOT),
        "python3 -m polc compile examples/pos_payments.pol -o out/pos_payments.nft 2>/dev/null; "
        "unshare -n nft -c -o -f out/pos_payments.nft; echo nft_exit=$?"),
    "nft-1.0.9-optimize-overlapping-rules": (str(ROOT),
        "python3 -m polc compile tests/fixtures/shadowed.pol -o out/shadowed.nft 2>/dev/null; "
        "unshare -n nft -c -o -f out/shadowed.nft; echo nft_exit=$?"),
})

# ---- Dual-stack task (IPv4 + IPv6) for every product: upstream/scenario6 vs examples/store_dualstack.pol ----
S6 = ROOT / "upstream" / "scenario6"
CAPTURES.update({
    # Q (Aerleon 1.18.0 / Capirca master): how is a term with dual-stack source and IPv4-only destination rendered,
    # and does the tool say that the IPv6 part of the source is not covered?
    "dual-aerleon-1.18.0-generate": (str(S6),
        f"rm -rf out-aerleon && mkdir out-aerleon && {PY} -m aerleon.aclgen {SARGS} --output_directory=out-aerleon > gen-aerleon.log 2>&1; "
        "echo aclgen_exit=$?; grep -ci 'warn' gen-aerleon.log | sed 's/^/warning_lines=/'; cat out-aerleon/dual_forward.nft; "
        "unshare -n nft -c -f out-aerleon/dual_forward.nft; echo nft_check_exit=$?"),
    # Same question against Aerleon master (pinned commit in tools/fetch_upstream.sh): is it fixed there?
    "dual-aerleon-master-generate": (str(S6),
        f"rm -rf out-aerleon-master && mkdir out-aerleon-master && PYTHONPATH={UPC}/aerleon {PY} -m aerleon.aclgen {SARGS} "
        "--output_directory=out-aerleon-master > gen-aerleon-master.log 2>&1; echo aclgen_exit=$?; "
        f"PYTHONPATH={UPC}/aerleon {PY} -c 'import aerleon.lib.nftables as m; print(\"module:\", m.__file__)'; "
        "grep -n 'ip6 saddr.*ip protocol' out-aerleon-master/dual_forward.nft; "
        "unshare -n nft -c -f out-aerleon-master/dual_forward.nft; echo nft_check_exit=$?"),
    "dual-capirca-master-generate": (str(S6),
        f"rm -rf out-capirca-master && mkdir out-capirca-master && PYTHONPATH={UPC}/capirca {PY} -m capirca.aclgen {SARGS} "
        "--output_directory=out-capirca-master > gen-capirca.log 2>&1; echo aclgen_exit=$?; "
        "grep -ci 'warn' gen-capirca.log | sed 's/^/warning_lines=/'; cat out-capirca-master/dual_forward.nft; "
        "unshare -n nft -c -f out-capirca-master/dual_forward.nft; echo nft_check_exit=$?"),
    "dual-polc-compile": (str(ROOT),
        f"{PY} -m polc compile examples/store_dualstack.pol -o out/store_dualstack.nft; echo polc_exit=$?; "
        "grep -E 'polc:R(100|200|400) ' out/store_dualstack.nft; unshare -n nft -c -f out/store_dualstack.nft; echo nft_check_exit=$?"),
    # Q (Linux kernel in this sandbox): can the dual-stack ruleset be verified on the forward hook, both families?
    "dual-polc-forward": (str(ROOT),
        f"{PY} tools/refenv_forward.py examples/store_dualstack.pol --probe 10.20.0.15,10.50.1.10,443 "
        "--probe 10.20.0.200,10.50.1.10,443 --probe 10.20.0.15,10.20.0.40,631 --probe 192.0.2.1,198.51.100.1,23 "
        "--probe fd00:20::15,fd00:50:1::10,443 --probe fd00:20::15,fd00:20::40,631"),
})

# ---- Zone-firewall task (round 3): OpenWrt firewall4 and Foomuuri vs examples/store_zones.pol ----
Z = ROOT / "upstream" / "zones"
FOO = f"python3 {UPC}/foomuuri/foomuuri"
ZP = ["10.20.0.15,10.50.1.10,443", "10.20.0.15,10.50.1.10,80", "10.20.0.200,10.50.1.10,443",
      "10.20.0.15,10.30.0.53,53,udp", "10.20.0.15,10.30.0.53,123,udp", "10.20.0.15,10.20.0.40,631",
      "10.20.0.15,10.30.0.53,22", "10.20.1.5,10.50.1.10,443", "10.20.0.15,10.50.1.10,443,udp"]
ZFWD = f"{PY} {ROOT}/tools/refenv_forward.py {ROOT}/examples/store_zones.pol " + " ".join(f"--probe {x}" for x in ZP)
def foo(d):
    return (f"{FOO} --set=etc_dir={d} --set=share_dir={UPC}/foomuuri/etc --set=state_dir={d} --set=run_dir={d} check")
CAPTURES.update({
    # Q (fw4): how are dual-stack rules, an IPv4-only destination and a dead rule rendered and reported?
    "zones-fw4-generate": (str(Z / "fw4"),
        "./render.sh . > fw4.nft 2> render.err; echo fw4_exit=$?; echo stderr_lines=$(wc -l < render.err); cat render.err; "
        "grep -n 'R[0-9]* ' fw4.nft | grep comment; unshare -n nft -c -f fw4.nft; echo nft_check_exit=$?"),
    # Q (fw4): what happens to a DENY rule with one mistyped address, and what reaches the kernel?
    "zones-fw4-typo-deny": (str(Z / "fw4"),
        "./render.sh ../fw4-typo > ../fw4-typo/fw4.nft 2> ../fw4-typo/render.err; echo fw4_exit=$?; cat ../fw4-typo/render.err; "
        "echo R100_rules_in_output=$(grep -c 'R100' ../fw4-typo/fw4.nft); unshare -n nft -c -f ../fw4-typo/fw4.nft; echo nft_check_exit=$?; "
        f"{PY} {ROOT}/tools/refenv_forward.py {ROOT}/examples/store_zones.pol --probe 10.20.0.200,10.50.1.10,443 "
        "--probe 10.20.0.15,10.50.1.10,443 --raw-nft ../fw4-typo/fw4.nft"),
    "zones-fw4-forward": (str(Z / "fw4"), f"{ZFWD} --raw-nft fw4.nft"),
    # Q (Foomuuri): same three questions, plus: does `check` fail closed on the same typo?
    "zones-foomuuri-check": (str(Z / "foomuuri"),
        f"{foo('.')} 2>&1; echo foomuuri_exit=$?; cp next.fw generated.fw; "  # not *.nft: foomuuri includes etc_dir/*.nft
        "awk '/chain pos-srv_[46] /{p=1;print;next} p&&/^\\t}/{p=0} p&&/saddr|^\\t\\tdrop/' generated.fw; "
        "echo ipv6_631_rules=$(awk '/chain pos-srv_6 /{p=1} p&&/^\\t}/{p=0} p&&/631/' generated.fw | wc -l); "
        "echo comments_in_output=$(grep -c comment generated.fw)"),
    "zones-foomuuri-typo-deny": (str(Z / "foomuuri-typo"), f"{foo('.')} 2>&1; echo foomuuri_exit=$?; ls"),
    "zones-foomuuri-forward": (str(Z / "foomuuri"), f"{ZFWD} --raw-nft generated.fw"),
    "zones-polc-compile": (str(ROOT),
        f"{PY} -m polc compile examples/store_zones.pol -o out/store_zones.nft; echo polc_exit=$?; "
        "unshare -n nft -c -f out/store_zones.nft; echo nft_check_exit=$?"),
    "zones-polc-forward": (str(ROOT), ZFWD),
})

# ---- Recovery (round 3): Foomuuri try-reload vs polc apply, same three situations, throwaway netns ----
for c, what in (("a", "no-answer"), ("b", "automation"), ("c", "operator-killed")):
    CAPTURES[f"recovery-foomuuri-{what}"] = (str(ROOT), f"unshare -n {ROOT}/upstream/zones/foomuuri-tryreload/run.sh {c}")
    CAPTURES[f"recovery-polc-{what}"] = (str(ROOT), f"unshare -n {ROOT}/tools/apply_scenarios.sh {c}")
CAPTURES["icmp-polc-forward"] = (str(ROOT),
    f"{PY} tools/refenv_forward.py examples/store_icmp.pol --probe 10.40.0.5,10.50.1.10,8,icmp "
    "--probe 10.40.0.5,10.30.0.53,8,icmp --probe 10.20.0.15,10.30.0.53,8,icmp --probe 10.20.0.200,10.30.0.53,8,icmp "
    "--probe 10.20.0.15,10.50.1.10,8,icmp --probe 10.20.0.15,10.50.1.10,443")

# ---- Migration (round 4): Capirca/Aerleon policy -> polc import, same policy through each generator ----
IMP = ROOT / "upstream" / "import"
IPROBES = " ".join(f"--probe {x}" for x in (IMP / "probes.txt").read_text().split())
IGEN = "--base_directory=policies --definitions_directory=def"
CAPTURES.update({
    # Q (Aerleon 1.18.0 and master): can it render an ICMP term with icmp-type for nftables?
    "import-aerleon-1.18.0-icmp-type": (str(IMP),
        f"rm -rf out-aerleon && mkdir out-aerleon && {PY} -m aerleon.aclgen {IGEN} --output_directory=out-aerleon 2>&1 "
        "| grep -E 'TypeError|line 2[0-9][0-9], in|done' | sort -u; echo files: $(ls out-aerleon)"),
    "import-aerleon-master-icmp-type": (str(IMP),
        f"rm -rf out-aerleon-master && mkdir out-aerleon-master && PYTHONPATH={UPC}/aerleon {PY} -m aerleon.aclgen "
        f"{IGEN} --output_directory=out-aerleon-master 2>&1 | grep -E 'TypeError|done' | sort -u; echo files: $(ls out-aerleon-master)"),
    "import-capirca-master-generate": (str(IMP),
        f"rm -rf out-capirca-master && mkdir out-capirca-master && PYTHONPATH={UPC}/capirca {PY} -m capirca.aclgen {IGEN} "
        "--output_directory=out-capirca-master >/dev/null 2>&1; echo aclgen_exit=$?; grep -c accept out-capirca-master/store_import.nft"),
    # Q (polc import): does the imported policy predict the upstream generator's ruleset in the kernel?
    "import-polc-convert": (str(ROOT),
        f"{PY} -m polc import upstream/import/policies/pol/store_import.pol --defs upstream/import/def "
        "-o upstream/import/store_import.polc.pol --name store_import 2>&1 | grep 'polc import'; echo exit=$?; "
        "grep '^rule' upstream/import/store_import.polc.pol"),
    "import-vs-capirca-master-forward": (str(ROOT),
        f"{PY} tools/refenv_forward.py upstream/import/store_import.polc.pol {IPROBES} --raw-nft upstream/import/out-capirca-master/store_import.nft"),
    "import-polc-forward": (str(ROOT), f"{PY} tools/refenv_forward.py upstream/import/store_import.polc.pol {IPROBES}"),
    "import-vs-aerleon-variant-forward": (str(ROOT),
        f"(cd upstream/import/variant && rm -rf out && mkdir out && {PY} -m aerleon.aclgen {IGEN} --output_directory=out >/dev/null 2>&1); "
        f"{PY} -m polc import upstream/import/variant/policies/pol/store_import_v.pol --defs upstream/import/variant/def "
        "-o upstream/import/variant/store_import_v.polc.pol --name store_import_v 2>/dev/null; "
        f"{PY} tools/refenv_forward.py upstream/import/variant/store_import_v.polc.pol {IPROBES} --raw-nft upstream/import/variant/out/store_import_v.nft"),
    "import-polc-refuses-source-port": (str(ROOT),
        f"rm -f /tmp/polc-import-x.pol; {PY} -m polc import upstream/import/store_unsupported.pol --defs upstream/import/def "
        "-o /tmp/polc-import-x.pol 2>&1 | grep -v absl; echo exit=$?; ls /tmp/polc-import-x.pol 2>&1"),
})

# ---- firewalld 2.1.1 (round 4): same zone task, private D-Bus in a throwaway mount+net namespace ----
FWD_RUN = f"unshare -m -n --propagation private {ROOT}/upstream/zones/firewalld/run.sh"
CAPTURES.update({
    "zones-firewalld-generate": (str(ROOT), f"{FWD_RUN} {ROOT}/upstream/zones/firewalld/firewalld.nft; "
        "unshare -n nft -c -f upstream/zones/firewalld/firewalld.nft; echo nft_check_exit=$?"),
    "zones-firewalld-forward": (str(ROOT), f"{ZFWD} --raw-nft upstream/zones/firewalld/firewalld.nft"),
    # Q: one typo in the quarantine rule inside a provisioning script: what reaches the kernel?
    "zones-firewalld-typo-deny": (str(ROOT), f"{FWD_RUN} {ROOT}/upstream/zones/firewalld/firewalld-typo.nft typo; "
        f"{PY} tools/refenv_forward.py examples/store_zones.pol --probe 10.20.0.200,10.50.1.10,443 "
        "--probe 10.20.0.15,10.50.1.10,443 --raw-nft upstream/zones/firewalld/firewalld-typo.nft"),
})

# ---- round 5: ufw 0.36.2 (Ubuntu's default firewall manager), semantic audit, logging, NAT ----
UFW = f"{ROOT}/upstream/zones/ufw/run.sh"
ZP = "examples/store_zones.pol"
CAPTURES.update({
    # Q: does ufw (route rules, iptables-nft backend) enforce the zone task on the real forward hook?
    "ufw-0.36.2-forward": (str(ROOT), f"{PY} tools/refenv_forward.py {ZP} --setup-cmd {UFW} 2>&1 | grep -v '^OK'"),
    # Q: one typo in the quarantine rule inside a provisioning script: what reaches the kernel?
    "ufw-0.36.2-typo-deny": (str(ROOT), f"{PY} tools/refenv_forward.py {ZP} --setup-cmd '{UFW} typo' "
        "--probe 10.20.0.200,10.50.1.10,443 --probe 10.20.0.15,10.50.1.10,443 --probe 10.20.0.200,10.50.1.11,22"),
    # Q: what does ufw logging produce: rate limit, traceability of the prefix to a rule?
    "ufw-0.36.2-logging": (str(ROOT), f"unshare -m -n --propagation private sh -c "
        f"'{UFW} \"\" log >/dev/null; iptables -S | grep -E \"LOG|limit\"; iptables -S ufw-user-forward | head -3'"),
    # Q: with IPV6=no, what does ufw do to forwarded IPv6, and can polc audit see it?
    "ufw-0.36.2-ipv6-off": (str(ROOT), f"{PY} -m polc compile {ZP} -o out/zones.nft 2>/dev/null; "
        f"unshare -m -n --propagation private sh -c '{UFW} >/dev/null; ip6tables -S | head -3; nft -f out/zones.nft; "
        f"{PY} -m polc audit {ZP}; echo audit_exit=$?'"),
    # Q: polc audit against ufw missing one rule, checked by real traffic through both tables
    "audit-polc-vs-ufw-missing-rule": (str(ROOT), f"{PY} tools/refenv_forward.py {ZP} "
        f"--extra-cmd 'UFW_SKIP=R400 {UFW}' --probe 10.20.0.15,10.20.0.40,631 --probe 10.20.0.15,10.50.1.10,443 "
        f"--probe 10.20.0.200,10.20.0.40,631; {PY} -m polc compile {ZP} -o out/zones.nft 2>/dev/null; "
        f"unshare -m -n --propagation private sh -c 'UFW_SKIP=R400 {UFW} >/dev/null; nft -f out/zones.nft; "
        f"{PY} -m polc audit {ZP} | grep \"ip filter\"'"),
    # polc's own new features on the real forward hook
    "audit-polc-foreign-table-forward": (str(ROOT), f"{PY} tools/refenv_forward.py {ZP} "
        "--extra-nft tests/fixtures/foreign_forward.nft 2>&1 | grep -v '^OK'"),
    "logging-polc-nflog-forward": (str(ROOT), f"{PY} tools/refenv_forward.py examples/store_logged.pol "
        "--today 2026-12-14 2>&1 | grep -v '^OK'"),
    "nat-polc-forward": (str(ROOT), f"{PY} tools/refenv_forward.py tests/fixtures/nat_refenv.pol "
        "--probe 10.20.0.15,10.50.1.10,443 --probe 192.0.2.9,10.50.1.10,443 --probe 10.20.0.15,10.50.1.20,5432 "
        "--probe 10.20.0.15,10.50.1.10,53,udp"),
})

only = set(sys.argv[1:])
for name, (cwd, cmd) in CAPTURES.items():
    if only and name not in only:
        continue
    req = {"executable": "/bin/sh", "arguments": ["-c", cmd], "working_directory": cwd,
           "timeout_ms": 600000, "idle_timeout_ms": 300000,
           "terminal": {"columns": 220, "rows": 80, "scrollback": 2000},
           "normalization": {"ports": False, "pids": True, "paths": False}}
    raw = subprocess.run([sys.executable, str(ROOT / "tools" / "rea_mcp.py"), "call",
                          "capture_process_scenario", json.dumps(req), name],
                         capture_output=True, text=True, timeout=900)
    tmp = EV / f"{name}.raw.json"; tmp.write_text(raw.stdout)
    summ = subprocess.run([sys.executable, str(ROOT / "tools" / "rea_summarize.py"), str(tmp)],
                          capture_output=True, text=True)
    tmp.unlink()
    (EV / f"{name}.txt").write_text(summ.stdout + summ.stderr)
    print(f"===== {name}\n{summ.stdout}{summ.stderr}")
