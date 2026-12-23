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
[how-we-made-it/09-gateway-lab.md](../../how-we-made-it/09-gateway-lab.md).

Limits: virtual machines on one computer, IPv4 only, one policy, no load test.
