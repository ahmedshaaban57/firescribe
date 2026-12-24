<p align="center"><img src="polc/gui/logo.svg" width="84" alt=""></p>
<h1 align="center">FireScribe</h1>
<p align="center">Say who may reach what. Get Linux firewall rules that were checked to mean exactly that.</p>

![The rules page: networks on both sides, the rules in the middle in the order the gate reads them](docs/img/gui-rules.png)

FireScribe turns a short, readable policy ("card terminals may reach the payment server on HTTPS, everything else is
blocked") into an **nftables** rules file for a Linux gateway.

- **It checks its own work.** After writing the file, a separate reader reads it back and compares it with your
  policy. If they disagree on any probe, you get an error and no file.
- **It finds rules that can never run.** A dead "block" rule looks like protection and does nothing. FireScribe
  says which earlier rules cover it and offers a fix.
- **It knows zones and NAT.** Name the parts of your network (`lan`, `guest`, `wan`), share one address, open a
  public port. IPv4 and IPv6.
- **Every line has a source.** Each firewall rule carries the name and line of the policy rule it came from.
- **It knows limits and opening hours.** "At most 6 new SSH connections a minute from each address", "only 09:00 to
  23:00", "everyone except these", refuse politely or stay silent.
- **It reaches other machines.** `polc install` loads a policy over SSH. If the new rules lock you out, the machine
  puts its old rules back by itself.
- **It shows what is used.** `polc hits` lists the rules that never decided anything.
- **It speaks Arabic too.** One button turns the page into Arabic, right to left ([picture](docs/img/gui-arabic.png)).
- **Nothing to install** except Python 3.10 or newer. No other packages, no account, no internet connection.

## Start in three steps

1. Install [Python 3.10 or newer](https://www.python.org/downloads/). On Windows tick "Add python.exe to PATH".
2. Download this repository (green **Code** button, **Download ZIP**) and unzip it.
3. On Windows double-click **`START_POLC.bat`**. On Linux or macOS run `python3 -m polc gui`.

For a desktop icon on Windows, double-click `ADD_DESKTOP_ICON.bat` once.

Your browser opens the page. Press **New**, choose **Small shop**, and fix the mistake we left in it. The
[five-minute walk-through](how-to-use/README.md) shows how. &nbsp;|&nbsp; [الشرح بالعربي](how-to-use/README_AR.md)

## See it

| Follow one connection until a rule decides | See the whole policy as one table |
|---|---|
| ![A blocked connection stopping at the rule that decided](docs/img/gui-test.png) | ![Table of which network reaches which](docs/img/gui-access.png) |
| **A dead rule, explained, with a fix** | **Dark theme** |
| ![Warning on a rule that can never run](docs/img/gui-warning.png) | ![The rules page in the dark theme](docs/img/gui-dark.png) |

The page listens only on your own computer and cannot change a firewall. It makes the file; you load it.

## A policy is just text

```
policy    shop
direction forward
default   deny
stateful  yes

net terminals = 10.20.0.0/24
net payment   = 10.50.1.10
port https    = 443

rule R1 allow tcp from terminals to payment port https
```

```bash
python3 -m polc compile shop.pol -o shop.nft        # any error means no file
python3 -m polc explain shop.pol --src 10.20.0.15 --dst 10.50.1.10 --dport 443
python3 -m polc diff old.pol new.pol                # what does this change open or close?
sudo python3 -m polc apply shop.pol --allow-host    # Linux: load, verify, roll back unless confirmed
python3 -m polc install shop.pol --to root@gateway  # the same on another machine, over SSH
python3 -m polc import-iptables old-rules.txt       # turn the output of iptables-save into a policy
python3 -m polc import-rules fortigate.conf         # read the rules of a FortiGate, Palo Alto, Huawei USG or Cisco ASA
```

Limits, hours and exceptions are words at the end of a rule:

```
rule ADMIN allow  tcp from managers to payment    port ssh limit 6/minute burst 3 each log
rule STAFF allow  tcp from staff    to not inside port web during open
rule REST  reject tcp from staff    to any        port web
```

The whole policy: [examples/store_hours.pol](examples/store_hours.pol).

With zones, a rule also checks which network card the traffic uses, so a faked address is not enough:

```
zone lan = eth1
zone wan = eth0

rule OUT allow tcp from lan to wan port 443
masquerade SHARE from lan out wan
```

The full router, with a guest network and a web server: [examples/store_router.pol](examples/store_router.pol).

The command is called `polc`, short for policy compiler. Everything it can do: [docs/REFERENCE.md](docs/REFERENCE.md).

## How we know the rules are right

The hard tests use judges that share no code with FireScribe.

| Check | Judge | Result |
|---|---|---|
| 3000 random policies | z3 solver, reading the generated file | 814,230 of 814,230 checks agree; file and policy proved equal for all 2676 that compiled |
| 715 real IPv4 packets | Linux kernel | 715 match |
| 140 real IPv6 packets | Linux 6.8 kernel in a virtual machine | 140 match |
| 1000 random `input` policies | z3 solver | 284,216 of 284,216 checks agree; all 946 that compiled proved equal |
| 789 real packets to a protected machine, IPv4 and IPv6 | Linux kernel | 789 match |
| 2000 random policies with zones, 874 of them with NAT | z3 solver | 672,557 of 672,557 checks agree; all 1899 that compiled proved equal, NAT included |
| 828 real packets between zones | Linux kernel, one virtual network per card; 106 packets are IPv6, in a virtual machine | 828 match, including the NAT rule used and the sender address the server saw |
| 600 random policies with refusals, limits, hours, `not`, more protocols and `direction output` | z3 solver | 71,843 of 71,843 checks agree; all 529 that compiled proved equal |
| 22 checks of the same options with real traffic, once over IPv4 and once over IPv6 | Linux kernel; IPv6 in a virtual machine | 44 of 44 match |
| 63,000 random connections against random FortiGate, Palo Alto, Huawei and ASA rules | a second reading of each format, written apart from the importer (no real device) | every certain answer matches; the rest are marked "can't be sure" |
| 184 published FortiGate, Palo Alto, Huawei and ASA configurations | a second reading of the raw text, in separate code (no real device) | 247,268 connections (TCP, UDP, ping, IPv4 and IPv6) where both are certain: 0 differences, after fixing the faults the files revealed |
| 20 random policies, 400 packets each way | Aerleon 1.18.0, another policy compiler | 0 differences |
| 1514 broken or hostile files | exit code, output, `nft -c` | all handled correctly |
| 11 kinds of traffic between two separate machines, before and after loading the rules | a gateway VM between a client VM and a server VM ([lab](lab/gateway/README.md)) | 11 of 11 got through without rules, 11 of 11 follow the policy with them |
| `apply` killed at 20 moments | Linux kernel | old rules came back 20 times |

These tests found two real bugs in FireScribe itself, both fixed. Causes and raw data:
[docs/HARD_TESTS_REPORT.md](docs/HARD_TESTS_REPORT.md).

To run the tests yourself: `pip install -r requirements-dev.txt`, then `python3 -m pytest`. Tests that need the
Linux kernel need root and are skipped, with a reason, where they cannot run.

## What is missing

- Loading rules needs **Linux** with nftables. Windows and macOS can write, check and explain policies.
- One policy covers one direction: traffic **through** a gateway (`forward`), **to** the machine itself (`input`) or
  **from** it (`output`). A machine that needs two directions gets two policies.
- The output is nftables only, not iptables or other firewalls.
- Rules of Fortinet, Palo Alto, Huawei and Cisco ASA are read from the makers' public documentation and were never compared
  with a real device. Their address translation, applications, users and web filters are marked, not converted.
- Source ports, MAC addresses and packet marking are left out on purpose; the comparison says why.
- Servers behind one port forward take turns, but nobody checks whether a server is alive.
- It has not been used in a real company network, and Batfish has not been used as a judge.
- [FirewallFabrik](https://linuxfabrik.github.io/firewallfabrik/) still does some things FireScribe does not, such as
  clusters and iptables output. The [comparison](docs/COMPETITOR_STUDY.md) lists every one.

Options for each, in Arabic:
[docs/WHATS_MISSING_AR.md](docs/WHATS_MISSING_AR.md).

## Read more

- [how-to-use](how-to-use/README.md): the guide, in English and Arabic
- [how-we-made-it](how-we-made-it/README.md): every concept, tool and step behind the project, in simple Egyptian Arabic
- [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md): test tools and their licenses
- [docs/evidence](docs/evidence): recorded runs behind the claims above

The code was written with an AI assistant (Claude) under the owner's direction.

## License

[MIT](LICENSE). You may use, change and share it, as long as the license text stays with it.
