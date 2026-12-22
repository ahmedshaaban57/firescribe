# Same task as examples/pos_payments.pol, plus a dead deny rule, as a FirewallFabrik data file.
import sys, yaml
dead = "dead" in sys.argv
net = lambda n,a,m: {"type":"Network","name":n,"inet_addr_mask":{"address":a,"netmask":m}}
L="Library:User/"
objs=[net("pos_devices","10.20.0.0","255.255.255.0"),net("quarantined","10.20.0.128","255.255.255.128"),
      {"type":"IPv4","name":"payment","inet_addr_mask":{"address":"10.50.1.10","netmask":"255.255.255.255"}}]
svc={"type":"TCPService","name":"https443","src_range_start":0,"src_range_end":0,"dst_range_start":443,"dst_range_end":443}
Q,P,S,H=[L+x for x in("Network:quarantined","Network:pos_devices","IPv4:payment","TCPService:https443")]
def r(name,act,src,dst=None,srv=None):
    d={"type":"PolicyRule","comment":name,"action":act,"direction":"Both","src":[src] if src else []}
    if dst: d["dst"]=[dst]
    if srv: d["srv"]=[srv]
    if not d["src"]: d.pop("src")
    return d
deny=r("R100 quarantined","Deny",Q); allow=r("R200 payments","Accept",P,S,H)
rules=([allow,r("R100 quarantined","Deny",Q,S,H)] if dead else [deny,allow])+[r("default","Deny",None)]
fw={"type":"Firewall","name":"gw","data":{"platform":"nftables","host_OS":"linux24","version":""},"options":{"firewall_is_part_of_any_and_networks":True,"check_shading":True,"ip_forward":"1"},
 "interfaces":[{"name":"gw-c","addresses":[{"type":"IPv4","name":"gw-c:ip","inet_addr_mask":{"address":"10.20.0.1","netmask":"255.255.255.0"}}]},
               {"name":"gw-s","addresses":[{"type":"IPv4","name":"gw-s:ip","inet_addr_mask":{"address":"10.50.1.1","netmask":"255.255.255.0"}}]}],
 "rule_sets":[{"type":"Policy","name":"Policy","ipv4":True,"top":True,"rules":rules}]}
print(yaml.safe_dump({"libraries":[{"name":"User","children":objs+[svc,fw]}]},sort_keys=False))
