# How to use FireScribe

[النسخة العربية](README_AR.md)

## What it does

You say who may reach what. FireScribe writes the nftables rules file for a Linux gateway, checks that the file
means what you said, and warns you about rules that can never run.

## How it works

1. It reads your policy and checks names, addresses and ports.
2. It looks for dead rules and overlaps.
3. It writes the nftables file.
4. It reads that file back and compares it with the policy. If they differ, you get an error and no file.

The full explanation, in Arabic, is in [how-we-made-it](../how-we-made-it/README.md).

## Start it

**Windows**
1. Install Python 3.10 or newer from [python.org](https://www.python.org/downloads/) and tick "Add python.exe to PATH".
2. Double-click `START_POLC.bat` in the project folder. Your browser opens by itself.
3. Keep the black window open while you work. Closing it stops FireScribe.
4. For an icon on the desktop, double-click `ADD_DESKTOP_ICON.bat` once. From then on, the icon starts FireScribe.

Starting it a second time opens the page that is already running. After an update, start it again: the new version
takes the place of the old one, and your policy is still on the page. If you move the project folder, run
`ADD_DESKTOP_ICON.bat` again.

The page keeps your work in this browser only. Press **Save policy** for a copy you can keep.

**Linux or macOS**

```
python3 -m polc gui
```

Everything runs on your computer. Nothing is sent anywhere.

## Your first five minutes

1. Press **New** and choose **Small shop**. It contains one deliberate mistake.
2. Look at the drawing. R1 allows the card terminals. R2, below it, should block one broken terminal, and it has a warning.
3. Open **Test a connection** and try `10.20.0.66` to `10.50.1.10` on port `443`. It is allowed, although R2 says no.
4. The gate reads from the top. R1 already matched, so R2 was never read.
5. Go back to **Rules** and drag R2 above R1. The warning disappears.
6. Test the same connection again. Now it is blocked.
7. Open **Firewall file** and press **Download nft**.

![Rules page](../docs/img/gui-rules.png)

## The pages

| Page | Use it to |
|---|---|
| Rules | Add, edit and order rules, as a drawing or as text. Name networks and services. |
| Who reaches what | See the whole policy as one table |
| Test a connection | Follow one connection until a rule decides |
| Compare versions | See what a change opens or closes |
| Firewall file | Read and download the result, with the source of every line |
| Learn the words | Look up a term |

The **العربية** button at the top switches the page to Arabic, and **English** switches it back. Names and policy text
stay exactly as you wrote them.

![Testing a connection](../docs/img/gui-test.png)

## Protect the machine itself

`direction forward` is for a gateway: traffic passes through it. To protect a single server, choose **New**, then
**Protect one server**. The policy says `direction input`, and `self` means "this machine":

```
rule R20 allow tcp from admins to self port ssh
```

FireScribe warns you if nobody could reach SSH, so you don't lock yourself out.

## A router with zones

If the gateway has several network cards, choose **New**, then **Router with zones**. A zone names one or more cards:

```
zone lan   = eth1
zone guest = wlan0
zone wan   = eth0

rule OUT allow tcp from lan, guest to wan port 443
```

- `ip link` on the Linux machine lists the real card names. Change them in the **Zones** panel.
- `from pos in lan` means this address **and** arriving through this zone, so a faked address is not enough.
- **Test a connection** then also asks where the connection comes in and goes out.

![The router example: zones on both sides, address translation below the rules](../docs/img/gui-router.png)

## Address translation (NAT)

**Add address translation** offers three choices:

| You want | It writes |
|---|---|
| Many machines share the router's address | `masquerade SHARE from lan out wan` |
| Machines leave with one fixed address | `snat FIXED from pos out wan to 203.0.113.6` |
| A public port reaches a machine inside | `dnat SITE tcp to public_ip port 443 in wan -> web_server` |

The third also needs a rule that allows the connection to the inside machine. FireScribe warns you if it is missing.

## Limits, opening hours and exceptions

Press **New** and choose **Opening hours and limits** to see them all in one policy. On a rule, **More options** holds
them:

| You want | It writes |
|---|---|
| Block, and say so at once | `reject` instead of `deny` |
| At most 6 new connections a minute from each machine | `limit 6/minute each` |
| At most 20 open connections from each machine | `connections 20 each` |
| Only while the shop is open | `during open`, with `time open = daily 09:00-23:00` |
| Everyone except one group | `from not guests` |

Hours need your time zone, for example `timezone utc+2`. When clocks change for summer, change it and make the file again.
**Test a connection** then also asks for the day and time.

![A policy with opening hours, limits and a refusal](../docs/img/gui-options.png)

## Start from an old firewall

On the old machine run `iptables-save > old.txt`. Open that file in the page, or run
`python3 -m polc import-iptables old.txt -o shop.pol`. A rule that cannot be converted exactly is refused with its line number.

## Command line

```
python3 -m polc check   examples/pos_payments.pol
python3 -m polc compile examples/pos_payments.pol -o shop.nft
python3 -m polc explain examples/pos_payments.pol --src 10.20.0.15 --dst 10.50.1.10 --dport 443
python3 -m polc diff    examples/pos_payments.pol examples/pos_payments_v2.pol
```

On Windows write `py` instead of `python3`. All commands and the policy language: [docs/REFERENCE.md](../docs/REFERENCE.md).

## Load the rules on a Linux gateway

Try it on a test machine first. `apply` puts the old rules back after 60 seconds unless you confirm, so a
mistake cannot lock you out for good.

```
sudo python3 -m polc apply shop.pol --allow-host
```

Check from another window that you can still reach the machine, then confirm with the policy's name:

```
sudo python3 -m polc confirm shop --allow-host
```

Loaded rules are lost at reboot. To keep them, use `--at-boot` below, or include the file from your system's nftables
configuration (usually `/etc/nftables.conf`).

## Load the rules on another machine

```
python3 -m polc install shop.pol --to root@gateway --dry-run
python3 -m polc install shop.pol --to root@gateway --at-boot
```

The first line only checks. The second loads the rules, and they return after a restart. The other machine needs
nftables and SSH, not Python. If the new rules lock you out, it puts the old ones back after 60 seconds.

Later, see which rules nobody uses:

```
python3 -m polc hits shop.pol --unused --on root@gateway
```

## If something goes wrong

| Problem | Fix |
|---|---|
| "needs Python 3.10 or newer" | Install Python with "Add to PATH" ticked, then start again |
| The browser did not open | Copy the address from the black window |
| The icon does nothing, or its picture is blank | The folder was moved. Double-click `ADD_DESKTOP_ICON.bat` in its new place |
| The page stopped answering | The black window was closed. Start it again |
| The download button is off | The policy has an error. Fix it first |
| An allowed connection is still blocked on the gateway | Another firewall table may block it: `sudo python3 -m polc audit shop.pol` |
