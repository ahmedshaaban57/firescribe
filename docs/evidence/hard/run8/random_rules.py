"""Random made-up rule sets with ping types and IPv6, compared by the same second reading."""
import random,sys,collections,re
import second_reading as J
r=random.Random(5)
v4=lambda:f'10.{r.randint(0,3)}.{r.randint(0,2)}.0'; h4=lambda:v4()[:-1]+str(r.randint(1,9))
v6=lambda:f'2001:db8:{r.randint(0,3):x}::'; h6=lambda:v6()+str(r.randint(1,9))
def forti():
    o=['#config-version=FGT60F-7.2.0','config firewall address']
    for i in range(5): o+=[f'edit "a{i}"',f'set subnet {v4()} 255.255.255.0','next'] if i%2 else [f'edit "a{i}"','set type iprange',f'set start-ip 10.1.1.{i+1}',f'set end-ip 10.1.2.{i+9}','next']
    o+=['end','config firewall address6']
    for i in range(5): o+=[f'edit "s{i}"',f'set ip6 {v6()}/{r.choice([32,48,64])}' if i%2 else f'set ip6 {h6()}/128','next']
    o+=['edit "s5"','set type iprange','set start-ip 2001:db8:1::1','set end-ip 2001:db8:2::5','next','end','config firewall addrgrp6','edit "g6"','set member "s0" "s1" "s5"','next','end','config firewall service custom']
    for i,(p,t) in enumerate([('ICMP',8),('ICMP',0),('ICMP6',128),('ICMP6',129),('ICMP6',1),('ICMP',3),('ICMP',13)]): o+=[f'edit "c{i}"',f'set protocol {p}',f'set icmptype {t}','next']
    o+=['edit "t1"','set tcp-portrange 80-90 443','next','end']; sv=[f'"c{i}"' for i in range(7)]+['"t1"','"PING"','"PING6"','"ALL_ICMP"','"ALL_ICMP6"','"ALL"','"HTTPS"']
    mix=r.random()<.5
    def pol(i,k):
        z=['"lan"','"wan"','"dmz"','"any"']; q=[f'edit {i}',f'set srcintf {r.choice(z)}',f'set dstintf {r.choice(z)}']
        a=lambda:r.choice(['"all"',*[f'"a{j}"' for j in range(5)]]); b=lambda:r.choice(['"all"','"g6"',*[f'"s{j}"' for j in range(6)]])
        if k==6: q+=[f'set srcaddr {b()}',f'set dstaddr {b()}']
        else:
            q+=[f'set srcaddr {a()}',f'set dstaddr {a()}']
            if mix: q+=[f'set srcaddr6 {b()}',f'set dstaddr6 {b()}']
        return q+(['set action accept'] if r.random()<.6 else ['set action deny'])+['set schedule "always"','set service '+' '.join(r.sample(sv,r.randint(1,2))),'next']
    o+=['config firewall policy']+[x for i in range(1,8) for x in pol(i,4)]+['end']
    if not mix: o+=['config firewall policy6']+[x for i in range(1,8) for x in pol(i,6)]+['end']
    return o
def asa():
    o=['ASA Version 9.12(3)']
    for i,z in enumerate(['inside','dmz','outside']): o+=[f'interface GigabitEthernet0/{i}',f' nameif {z}',f' security-level {[100,50,0][i]}','!']
    o+=['object network n6',f' subnet {v6()}/48','object network h6',f' host {h6()}','object-group network g',' network-object object n6',f' network-object host {h4()}',f' network-object {v6()}/64']
    a=lambda:r.choice(['any','any4','any6','object n6','object h6','object-group g',f'host {h4()}',f'host {h6()}',f'{v6()}/48',f'{v4()} 255.255.255.0'])
    def line(n):
        p=r.choice(['icmp','icmp6','icmp','icmp6','tcp','ip']); t={'icmp':['',' echo',' echo-reply',' unreachable',' time-exceeded',' 8',' 0'],'icmp6':['',' echo',' echo-reply',' 128',' 129',' unreachable'],'tcp':[' eq https',' range 80 90'],'ip':['']}[p]
        return f'access-list {n} extended {r.choice(["permit","permit","deny"])} {p} {a()} {a()}{r.choice(t)}'
    for z in('inside','outside'): o+=[line('acl_'+z) for _ in range(8)]
    return o+['access-group acl_inside in interface inside','access-group acl_outside in interface outside']
def hua():
    o=['!Software Version V500R005C10','#','firewall zone trust',' add interface GigabitEthernet1/0/1','#','firewall zone untrust',' add interface GigabitEthernet1/0/2','#','ip address-set A type object',f' address 0 {v6()} 48',f' address 1 {v4()} mask 24','#','ip service-set S type object',f' service 0 protocol icmp icmp-type {r.choice([8,0,3])}',' service 1 protocol tcp destination-port 443','#','security-policy']
    a=lambda:r.choice(['address-set A',f'{v6()} 48',f'{h6()} 128',f'{v4()} mask 255.255.255.0','any'])
    for i in range(8):
        o+=[f' rule name r{i}']+([f'  source-zone {r.choice(["trust","untrust"])}'] if r.random()<.6 else [])+([f'  source-address {a()}'] if r.random()<.6 else [])+([f'  destination-address {a()}'] if r.random()<.6 else [])
        o+=([f'  service {r.choice(["icmp","icmpv6","S","https","ssh"])}'] if r.random()<.7 else [])+[f'  action {r.choice(["permit","deny"])}']
    return o+['#']
if __name__=='__main__':
    from multiprocessing import Pool
    R=[]
    for v,g in(('fortigate',forti),('asa',asa),('huawei',hua)):
        for i in range(40):
            f=f'../gen/{v}{i}.txt'; open('/home/user/pub/'+f,'w').write('\n'.join(g())+'\n'); R.append(dict(file=f,vendor=v,tables=[1]))
    tot=collections.defaultdict(collections.Counter)
    with Pool(4) as P:
        for f,v,st,C,bad in P.imap(J.run,R):
            tot[v]['file '+st[:60]]+=1; tot[v]+=C
            for b in bad[:1]: print(f,b)
    for v,c in tot.items(): print(v,dict(c))
