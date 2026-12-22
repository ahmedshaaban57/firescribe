# First real IPv6 kernel run (phase 1b, 2026-12-20)

## Result
`tools/refenv_forward.py examples/store_dualstack.pol`, inside `tools/vmkernel.sh` (QEMU, Ubuntu
kernel 6.8.0-155-generic with IPv6, nftables 1.0.9):

| Family | Probes | VERIFIED (kernel fate == policy) | Mismatches |
|---|---|---|---|
| IPv6 | 100 | **100** | 0 |
| IPv4 | 139 | 139 | 0 |
| skipped | 1 | - | IPv4 probe 0.0.0.1 -> 0.0.0.1 (same address on both ends cannot be routed; reported by the tool, as before) |

Each probe is a real TCP connection or UDP datagram from a client namespace to a server namespace,
routed through a gateway namespace that holds the unmodified polc ruleset on the forward hook. The
deciding rule is read from the kernel's per-rule counters and compared with polc's evaluator.
Raw output: `ipv6-kernel-store_dualstack.log`, `ipv6-kernel-store_dualstack.json`.

## Why the first attempt failed (root cause, fixed)
The first run in the VM crashed before sending any packet: `NetlinkError 99, Cannot assign
requested address` while adding the probe addresses. The probe list held `::1`: for an IPv6
region that allows every address, `polc.diff.example()` picked the lowest address, and `::1` is
the loopback address, which Linux refuses on any interface but `lo`. (IPv4's lowest pick, 0.0.0.1,
is accepted, so IPv4 runs never showed it.) Fix: `example()` now avoids `::/8` when the region
allows and prefers `2001:db8::1` (source) / `2001:db8:1::1` (destination). This also makes the
examples `polc diff` prints readable. Test: `tests/test_ipv6.py::test_diff_example_avoids_ipv6_loopback_and_special_block`.

A second attempt stopped on `2001:db8::1` being both a source and a destination, because the
harness already uses it as a default source; hence the separate destination address.

## How the VM works
The cloud machine boots with `ipv6.disable=1`, so its own kernel cannot run IPv6 tests.
`tools/vmkernel.sh OUTDIR 'cmd'` boots Ubuntu's stock kernel in QEMU (software emulation) through
virtme-ng, with the machine's files shared read-only and one writable output folder. Boot takes
about 5 s; this 239-probe run took 7 minutes because QEMU emulates the CPU. Nothing is loaded into
the host's firewall.

## Tests inside the VM
`tools/vmkernel.sh OUT '.venv/bin/python -m pytest tests/test_ipv6.py tests/test_port0.py'`: 49 passed
in 67 s, on the IPv6 kernel. (The full suite runs in about 5 minutes natively but would take hours
under software emulation, so only the IPv6 and port-0 files run in the VM.)
