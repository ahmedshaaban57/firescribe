# Gateway lab: three real machines

A client, a Linux gateway and a server, each its own VirtualBox VM. The only way from the client to the server is
through the gateway, and FireScribe's rules are loaded only there. The computer that runs the lab keeps its own
firewall untouched.

```
client 10.20.0.15, 10.20.0.200 (quarantined) --- 10.20.0.254 gateway 10.50.1.254 --- 10.50.1.10 server
```

You need VirtualBox, Vagrant, Python 3.10+ and the `bento/ubuntu-22.04` image (about 0.8 GB). `up` never downloads it
unless you add `--download`. The first `up` prepares one machine at a time and needs about 1.2 GB of free memory; the three disks take about 8 GB.

```
python lab/gateway/lab.py up
python lab/gateway/lab.py test
python lab/gateway/lab.py stop
python lab/gateway/lab.py delete
```

`test` sends 11 kinds of traffic without rules (all must get through), loads `lab.pol` with `polc apply` and
`polc confirm`, sends the same traffic again and compares it with the policy. For the lab's TCP and UDP services it also
reads the receiver's log. Then it loads `mistake.pol` without confirming and checks that the old rules come back.

Edit `lab.pol` and run `test` again to see the gateway follow. Last recorded run:
[docs/evidence/gateway-lab/result.txt](../../docs/evidence/gateway-lab/result.txt). Explained from zero, in Arabic:
[how-we-make/09-gateway-lab.md](../../how-we-make/09-gateway-lab.md).

## Address translation (NAT)

```
python lab/gateway/lab.py up --nat
python lab/gateway/lab.py nat
```

This adds a fourth machine, `web`, beside the client (about 0.4 GB more memory). `nat` sends traffic over IPv4 and IPv6
through every kind of translation: masquerade, snat, dnat (TCP, UDP, port range), servers that take turns, netmap in both
directions, hairpin and redirect. The machine that receives a connection answers with its name, the address the caller had
and the address and port it was reached on, and that is compared with answers written by hand in `natlab.py`. The same
traffic then runs without translation and with `nat-wrong.pol` and `redirect-wrong.pol`; there every check must come out
wrong. It takes about 75 seconds. Last recorded run:
[docs/evidence/gateway-lab/nat-result.txt](../../docs/evidence/gateway-lab/nat-result.txt).

Limits: virtual machines on one computer, not physical network cards or a firewall appliance. `test` is IPv4 only. No
load test, and no test of a server that is down.
