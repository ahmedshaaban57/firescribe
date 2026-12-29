"""Starter policies shown by the GUI's "New policy" window. tests/test_gui.py compiles every one."""

TEMPLATES = [
    {"id": "shop", "title": "Small shop",
     "about": "Card terminals reach the payment server. One broken terminal is blocked. "
              "Contains one deliberate mistake for you to fix.",
     "text": """\
# A shop: card terminals may reach the payment server, a broken terminal is blocked.
policy    shop
direction forward
default   deny
stateful  yes

net terminals   = 10.20.0.0/24
net broken      = 10.20.0.66
net payment     = 10.50.1.10
port https      = 443

rule R1 allow tcp from terminals to payment port https
rule R2 deny  tcp from broken    to payment port https
"""},
    {"id": "office", "title": "Office with guest Wi-Fi",
     "about": "Staff use the file server and printers. Guests get the internet and nothing inside, and two conditions make sure it stays so.",
     "text": """\
# An office: staff reach internal services, guests only reach the internet.
policy    office
direction forward
default   deny
stateful  yes

net staff       = 10.10.0.0/24
net guests      = 10.90.0.0/24
net file_server = 10.10.50.10
net printers    = 10.10.60.0/28
net internal    = 10.0.0.0/8
net dns_server  = 10.10.50.53

port web   = 80, 443
port smb   = 445
port ipp   = 631
port dns   = 53

rule DNS1    allow udp from staff, guests to dns_server  port dns
rule FILES   allow tcp from staff         to file_server port smb
rule PRINT   allow tcp from staff         to printers    port ipp
rule GUEST-X deny  tcp from guests        to internal    port any
rule WEB     allow tcp from staff, guests to any         port web

# Conditions: checked after every change. They open and block nothing.
expect GUESTS-OUT  deny  all from guests to file_server, printers
expect STAFF-FILES allow tcp from staff  to file_server port smb
"""},
    {"id": "home", "title": "Home with cameras",
     "about": "Cameras can only talk to the recorder. The admin laptop can ping and manage them.",
     "text": """\
# A home network: cameras are isolated, only the recorder and the admin laptop reach them.
policy    home
direction forward
default   deny
stateful  yes

net family   = 192.168.1.0/24
net admin    = 192.168.1.10
net cameras  = 192.168.50.0/24
net recorder = 192.168.60.5

port rtsp  = 554
port web   = 80, 443

rule CAM1 allow tcp  from recorder to cameras  port rtsp
rule CAM2 allow tcp  from admin    to cameras  port web
rule CAM3 allow icmp from admin    to cameras  type echo-request
rule CAM4 deny  tcp  from cameras  to any      port any log
rule VIEW allow tcp  from family   to recorder port web
rule NET1 allow tcp  from family   to any      port web
"""},
    {"id": "server", "title": "Protect one server",
     "about": "Rules for the machine itself: a public web site, and SSH only from the admin network.",
     "text": """\
# One Linux server. `self` is the machine that runs this firewall.
policy    server
direction input
default   deny
stateful  yes

net admins = 10.40.0.0/24
port web   = 80, 443
port ssh   = 22

rule SSH  allow tcp  from admins to self port ssh
rule PING allow icmp from admins to self type echo-request
rule WEB  allow tcp  from any    to self port web
"""},
    {"id": "dual", "title": "IPv4 and IPv6 together",
     "about": "The same shop with both kinds of addresses, and time and name services over UDP.",
     "text": """\
# Dual-stack: every network can hold IPv4 and IPv6 addresses.
policy    shop_dual
direction forward
default   deny
stateful  yes
family    dual

net terminals = 10.20.0.0/24, fd00:20::/64
net payment   = 10.50.1.10, fd00:50:1::10
net infra     = 10.30.0.53, fd00:30::53

port https = 443
port dns   = 53
port ntp   = 123

rule R100 allow tcp from terminals to payment port https
rule R200 allow udp from terminals to infra   port dns, ntp
"""},
    {"id": "router", "title": "Router with zones",
     "about": "Home or shop router: the inside and the guests share one internet address, and a public port leads to a web server.",
     "text": """\
# A router. A zone is a name for the network cards of one part of the network.
policy    router
direction forward
default   deny
stateful  yes

zone lan   = eth1
zone guest = wlan0
zone dmz   = eth2
zone wan   = eth0

net web_server = 10.30.0.80
net public_ip  = 203.0.113.5
port web       = 80, 443
port https     = 443

rule OUT  allow tcp from lan, guest to wan               port web
rule WEB1 allow tcp from lan        to web_server in dmz port web
rule WEB2 allow tcp from wan        to web_server in dmz port https

masquerade SHARE from lan, guest out wan
dnat       SITE  tcp to public_ip port 443 in wan -> web_server
"""},
    {"id": "hours", "title": "Opening hours and limits",
     "about": "Staff browse only while the shop is open, SSH is slowed down against password guessing, and staff get a quick refusal instead of a wait.",
     "text": """\
# Rules that depend on the time and on how many connections are made.
policy    opening_hours
direction forward
default   deny
stateful  yes
timezone  utc+2
antispoof yes

net staff    = 10.20.0.10-10.20.0.60
net admins   = 10.20.0.5
net payment  = 10.50.1.10
net inside   = 10.0.0.0/8
port web     = 80, 443
port ssh     = 22

time open = sun-thu 09:00-23:00, sat 10:00-16:00

rule PAY   allow  tcp from staff  to payment    port 443 connections 20 each
rule BROWSE allow tcp from staff  to not inside port web during open
rule ADMIN allow  tcp from admins to payment    port ssh limit 6/minute each log
rule SORRY reject tcp from staff  to any        port web
"""},
    {"id": "blank", "title": "Empty policy",
     "about": "Everything is blocked until you add a rule.",
     "text": """\
policy    my_policy
direction forward
default   deny
stateful  yes
"""},
]
