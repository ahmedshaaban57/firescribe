#!/usr/bin/env bash
# Run a command as root inside a throwaway QEMU VM that boots a stock Ubuntu kernel with IPv6.
#
# Why: some machines (e.g. the cloud sandbox, booted with ipv6.disable=1) have no IPv6 in their
# own kernel, so IPv6 kernel checks cannot run there. This boots a real distro kernel under QEMU
# (software emulation; KVM is used only if /dev/kvm exists) with the host filesystem shared
# read-only through virtme-ng, plus one writable output directory. The host firewall is never
# touched: rules are loaded only in the VM, and the harnesses still use private namespaces there.
#
# Needs (test-only, never runtime deps of polc): qemu-system-x86, virtme-ng, a kernel image and
# its modules under /lib/modules/<ver>.
#
# Usage: tools/vmkernel.sh OUTDIR 'command ...'
#   env: POLC_VM_KERNEL (default /opt/polc-vm/kroot/boot/vmlinuz-6.8.0-155-generic)
#        POLC_VM_QEMU (more options for QEMU, e.g. network cards; default none)
#        POLC_VNG (default: vng on PATH, else /opt/vng/bin/vng)
# The command runs in the repo root; its stdout/stderr go to OUTDIR/vm.log; exit code to OUTDIR/vm.rc.
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 OUTDIR 'command'" >&2; exit 2; }
out=$(realpath -m "$1"); cmd=$2
root=$(cd "$(dirname "$0")/.." && pwd)
kernel=${POLC_VM_KERNEL:-/opt/polc-vm/kroot/boot/vmlinuz-6.8.0-155-generic}
vng=${POLC_VNG:-$(command -v vng || echo /opt/vng/bin/vng)}
[ -x "$vng" ] || { echo "vmkernel: virtme-ng (vng) not found" >&2; exit 3; }
[ -f "$kernel" ] || { echo "vmkernel: kernel $kernel not found" >&2; exit 3; }
mkdir -p "$out"; rm -f "$out/vm.rc"
kvm=(--disable-kvm); [ -w /dev/kvm ] && kvm=()
inner="cd '$root' && modprobe -a nf_tables nft_ct nf_conntrack veth nf_nat 2>/dev/null; ($cmd) >'$out/vm.log' 2>&1; echo \$? >'$out/vm.rc'"
PATH="$(dirname "$vng"):$PATH" timeout "${POLC_VM_TIMEOUT:-3600}" "$vng" -r "$kernel" "${kvm[@]}" \
    --memory "${POLC_VM_MEM:-2G}" --cpus "${POLC_VM_CPUS:-4}" --rwdir "$out" ${POLC_VM_QEMU:+--qemu-opts="$POLC_VM_QEMU"} --exec "$inner" >/dev/null 2>&1 || true
[ -f "$out/vm.rc" ] || { echo "vmkernel: the VM did not report a result" >&2; exit 4; }
cat "$out/vm.log"
exit "$(cat "$out/vm.rc")"
