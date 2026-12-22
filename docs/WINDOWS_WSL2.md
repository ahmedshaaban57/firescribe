# FireScribe on Windows, and Linux inside Windows (WSL2)

The Windows column was checked on Windows 11 with Python 3.13 on 2026-12-14.

## What works where

The WSL2 column is **not tested on WSL2 yet**: it is what the same commands do on Ubuntu 24.04.
Run `polc doctor` inside WSL2 to confirm.

| Task | Windows (PowerShell) | WSL2 (Linux) |
|---|---|---|
| `compile`, `check`, `eval`, `explain`, `query`, `diff` | yes: `py -m polc compile examples\store_gateway.pol -o out\sg.nft` (checked: exit 0) | yes |
| `import` (Capirca/Aerleon) | yes, after `py -m pip install .[import]` | yes |
| `nft -c` syntax check of the output | no (nftables is Linux only) | yes |
| `verify-live`, `audit`, `apply`/`confirm`/`rollback` | no | yes (root) |
| Kernel tests and `tools/refenv*.py` (real traffic through the forward hook) | no | yes (root; throwaway namespaces) |
| IPv6 kernel verification (`family dual`) | no | expected yes: the WSL2 kernel has IPv6, unlike the cloud sandbox |
| `polc doctor` (what works here) | yes | yes |

Run `py -m polc doctor` (Windows) or `python3 -m polc doctor` (WSL2) first: it lists each item as OK/NO with the fix.

## Step 1 (once): install WSL2

In an **Administrator** PowerShell, then restart Windows:

```powershell
wsl --install
```

If WSL reports `HCS_E_HYPERV_NOT_INSTALLED`, the hypervisor is switched off. Turn it on with
`bcdedit /set hypervisorlaunchtype auto` and restart. Undo with `bcdedit /set hypervisorlaunchtype off`; some
emulators and older VirtualBox versions ask for it to be off.

## Step 2 (once): set up polc inside WSL2

```bash
wsl                                    # opens Linux
sudo apt update && sudo apt install -y nftables python3-venv git tcpdump
git clone https://github.com/ahmedshaaban57/firescribe ~/polc
cd ~/polc && ./setup.sh                # .venv with pytest, pyroute2, capirca, aerleon
python3 -m polc doctor
```

Clone into the Linux home (`~/polc`), not under `/mnt/c/...`: the Windows file system drops executable bits and is
slow for many small files.

## Step 3: use it

```bash
python3 -m polc compile examples/store_nat.pol -o out/store_nat.nft
sudo unshare -n nft -c -f out/store_nat.nft          # syntax check in a throwaway namespace
sudo .venv/bin/python -m pytest -q                   # full suite incl. kernel tests (namespaces only)
sudo .venv/bin/python tools/refenv_forward.py examples/store_dualstack.pol   # first real IPv6 check
```

`apply`, `confirm` and `rollback` refuse the main network namespace unless you pass `--allow-host`. WSL2 is a
VM, so `--allow-host` there changes only the WSL2 VM's firewall, not Windows' firewall; still try them inside
`sudo unshare -n` first.
