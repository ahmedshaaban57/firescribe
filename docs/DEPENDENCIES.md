# Dependencies and their licenses

polc itself has **no runtime Python dependencies** (standard library only, Python >= 3.10).
polc is under the [MIT license](../LICENSE). This table lists everything polc or its tests use, with its license.

## Runtime
| Name | Needed for | License | How it is obtained |
|---|---|---|---|
| Python 3.10+ standard library | everything | PSF-2.0 | user installs Python |
| nftables (`nft`) | only the live commands (`apply`, `confirm`, `rollback`, `verify-live`, `audit`, `hits`) and kernel checks; not for `compile` | GPL-2.0 | Linux distro package |

`polc install` and the `--on` option run the system's own `ssh` program (OpenSSH, BSD). Nothing else needs it.

polc does not link to or import nftables; it writes text that `nft` reads, and runs the `nft` program.

## Development and tests only (requirements-dev.txt, pinned)
| Name | Version | Used for | License |
|---|---|---|---|
| pytest | 9.2.0 | test runner | MIT |
| pluggy, iniconfig, packaging, Pygments | (pytest deps) | test runner | MIT / MIT / Apache-2.0 OR BSD-2-Clause / BSD-2-Clause |
| pyroute2 | 0.9.7 | builds private network namespaces for kernel tests | GPL-2.0-or-later OR Apache-2.0 (dual) |
| capirca | 2.0.9 | upstream comparison, `polc import` tests | Apache-2.0 |
| aerleon | 1.18.0 | upstream comparison, `polc import` (optional extra) | Apache-2.0 |
| absl-py, ply, PyYAML, six, mock, typing_extensions | (capirca/aerleon deps) | | Apache-2.0 / BSD / MIT / MIT / BSD / PSF-2.0 |
| z3-solver | 5.5.0.0 | independent SMT cross-check (tools/z3_crosscheck.py) | MIT |

Optional extras declared in pyproject.toml: `import = ["aerleon"]`, `z3 = ["z3-solver"]`, `dev = ["pytest", "pyroute2"]`.
Note: `polc import` imports Aerleon at run time when the user asks for it; that is an optional extra, not a
dependency of `polc compile`.

## Research and test tools (not shipped, not imported by polc)
| Name | Used for | License | Source |
|---|---|---|---|
| rea-agents 7.1.0 (+192 npm packages in tools/rea/package-lock.json: 147 MIT, 16 ISC, 10 Apache-2.0, 7 BSD-3-Clause, the rest BSD/0BSD/BlueOak/MIT-or-WTFPL, one LGPL-2.0-with-WxWindows-exception, one LGPL-3.0+, one unlabelled) | REA captures of upstream tools | MIT (rea-agents) | npm registry; only the lock file is committed |
| QEMU (qemu-system-x86) | tools/vmkernel.sh: IPv6 kernel VM | GPL-2.0 | Ubuntu archive |
| Ubuntu kernel 6.8.0-155-generic | the kernel the VM boots | GPL-2.0 | Ubuntu archive |
| virtme-ng 1.42 | boots that kernel with the host files shared | GPL-2.0 | PyPI |
| Capirca master b8f0ac4, Aerleon master 6035765, Foomuuri v0.34, OpenWrt firewall4 3722ead | comparisons with unreleased upstream code | Apache-2.0, Apache-2.0, GPL-2.0, ISC | `tools/fetch_upstream.sh` from official GitHub; never committed |
| FirewallFabrik 3.7.5 | real-run comparison | GPL-2.0-or-later | PyPI, in its own venv; never committed |
| YARA (Ubuntu package) | text signatures for the FirewallFabrik feature list (tools/yara_features.py) | BSD-3-Clause | Ubuntu archive |
| firewalld 2.1.1, ufw 0.36.2 | real-firewall comparisons | GPL-2.0+, GPL-3.0 | Ubuntu archive |

## What this means for the MIT license
- Nothing GPL is linked into or shipped with polc; GPL tools are only run as separate programs during tests.
- pyroute2 is dual-licensed, so it does not constrain the choice either way.
