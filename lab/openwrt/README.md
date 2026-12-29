# OpenWrt lab: a real router system

OpenWrt is the system many home and small-office routers run. Here its own image and kernel, from the project's Docker Hub
account, route between a client, a web machine and a server. FireScribe's file is made on the other side and loaded on the
router with `nft -f`, because OpenWrt has no Python.

```
python3 lab/openwrt/openwrt.py fetch /tmp/openwrt     # about 95 MB
python3 lab/openwrt/openwrt.py run /tmp/openwrt       # about 3 minutes without KVM
```

Linux only. It needs QEMU, Go, `ping`, and virtme-ng with the kernel described in [tools/vmkernel.sh](../../tools/vmkernel.sh). Both machines
are virtual, joined by two sockets inside that folder; nothing reaches your network or your firewall.

It checks four things:

1. eleven kinds of traffic with [lab.pol](../gateway/lab.pol), while OpenWrt's own firewall stays on;
2. the same with OpenWrt's own firewall off;
3. every policy in `examples/` really loads;
4. all address translation of [lab/gateway](../gateway/README.md), 17 checks over IPv4 and IPv6, and the same with no translation and with wrong translation, which must fail.

Last recorded run: [docs/evidence/openwrt-lab/result.txt](../../docs/evidence/openwrt-lab/result.txt).

**What OpenWrt's image lacks.** `connections N` needs the kernel module `nft_connlimit`, and `log_group` needs
`nfnetlink_log`. Without them nft refuses the whole file, so no half-loaded rules. Leave the option out, or add the module.

**Limits.** This is the real system on a virtual computer, not a physical router: no real network cards, no Wi-Fi, no
speed measurement, and only the x86 build. `polc apply`, with its automatic undo, needs Python on the router.
