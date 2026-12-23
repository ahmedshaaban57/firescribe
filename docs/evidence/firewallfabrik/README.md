# FirewallFabrik 3.7.5 on the pos_payments task

- `make_input.py`: writes the input file (`python make_input.py ok > in.fwf`; `dead` puts the deny rule last).
- `ok.nft`: the table `fwf-nft -f in.fwf gw` wrote, taken out of its shell script.
- `typoallow.nft`: the same, after `pos_devices` was misspelled in the allow rule's source. The forward chain accepts
  `ip daddr 10.50.1.10 tcp dport 443` from any address.

Checked in private network namespaces on kernel 6.18:

```
sudo unshare -n python3 tools/refenv_forward.py examples/pos_payments.pol --raw-nft docs/evidence/firewallfabrik/ok.nft \
  --probe 10.20.0.15,10.50.1.10,443 --probe 10.20.0.200,10.50.1.10,443 --probe 10.20.0.15,10.50.1.10,80 --probe 10.20.0.15,10.50.1.11,443
4 probes, 0 mismatches

... --raw-nft docs/evidence/firewallfabrik/typoallow.nft --probe 10.40.0.5,10.50.1.10,443 --probe 10.20.0.15,10.50.1.10,443
DIFF tcp 10.40.0.5 -> 10.50.1.10:443   predicted deny by default, observed allow
```

## Features and the generated script (2026-12-23)

- `features.yar` holds 28 text signatures; `python3 tools/yara_features.py PATH_TO_FIREWALLFABRIK_PACKAGE` runs them and wrote `features.md`. A match means that
  the words are there, not that the feature works.
- `tools/rea/firewallfabrik.sh` shows what `try` and `start` do to another program's table: findings F30 and F31 in
  [FINDINGS.md](../rea/FINDINGS.md).
- The feature-by-feature result, with what was left out and why: [COMPETITOR_STUDY.md](../../COMPETITOR_STUDY.md).
