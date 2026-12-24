"""A second reading of public configurations, written apart from polc/vendors: raw text -> rules -> first match."""
import sys,re,json,random,ipaddress as ip,collections,os,xml.etree.ElementTree as ET
sys.path.insert(0,'/home/user/nftables-policy-compiler')
from polc import vendors; from polc.compiler import compile_text; from polc.evaluator import Packet,evaluate,undecided
from polc.ir import OTHER_IF
A=lambda x:int(ip.ip_address(x))
ANY=[(0,2**32-1)]; M=None   # None in a set = holds something unknown
def net(t):
    if '-' in t: a,b=t.split('-'); return (A(a),A(b))
    n=ip.ip_network(t,strict=False)
    if n.version==6: raise ValueError
    return (int(n[0]),int(n[-1]))
def tri(items,x):      # items: list of (lo,hi) or None -> True/False/None
    if any(i and i[0]<=x<=i[1] for i in items): return True
    return None if None in items else False
def tand(*v): return False if False in v else None if None in v else True
def tnot(v): return None if v is None else not v
def svc(items,proto,port):   # items (proto|'all', lo, hi) | None
    if any(i and i[0] in('all',proto) and (i[0]=='all' or i[1]<=port<=i[2]) for i in items): return True
    return None if None in items else False
def decide(rules,default,pk):
    may=set()
    for f,act in rules:
        m=f(*pk)
        if m is True: may.add(act); return may
        if m is None: may.add(act)
    may.add(default); return may
# --- FortiGate
def forti(t):
    lines=[re.findall(r'"((?:[^"\\]|\\.)*)"|(\S+)',l) for l in t.replace('\r','').split('\n')]; lines=[[a or b for a,b in l] for l in lines]
    st=[]; T=collections.defaultdict(dict); 
    for l in lines:
        if not l: continue
        if l[0]=='config': st.append([' '.join(l[1:]),None])
        elif l[0]=='edit' and st: st[-1][1]=l[1]; len(st)==1 and T[st[0][0]].setdefault(l[1],{}) 
        elif l[0]=='end' and st: st.pop()
        elif l[0]=='set' and len(st)==1 and st[0][1] is not None: T[st[0][0]][st[0][1]][l[1]]=l[2:]
    if 'vdom' in T or any(k.startswith('vdom') for k in T): return None
    ad,gr,cu,sg=T['firewall address'],T['firewall addrgrp'],T['firewall service custom'],T['firewall service group']
    def addr(n):
        if n in gr: return [x for m in gr[n].get('member',[]) for x in addr(m)] if 'exclude' not in gr[n] or gr[n]['exclude']==['disable'] else [None]
        if n in ad:
            d=ad[n]
            if 'fqdn' in d or d.get('type',['ipmask'])[0] not in('ipmask','iprange','subnet'): return [None]
            if 'start-ip' in d: return [(A(d['start-ip'][0]),A(d['end-ip'][0]))]
            s=d.get('subnet',['0.0.0.0','0.0.0.0']); return [net('/'.join(s))]
        return ANY if n=='all' else [None]
    W={'ALL':[('all',0,0)],'HTTP':[('tcp',80,80)],'HTTPS':[('tcp',443,443)],'SSH':[('tcp',22,22)],'DNS':[('tcp',53,53),('udp',53,53)],'PING':[],'RDP':[('tcp',3389,3389)]}
    def sv(n):
        if n in sg: return [x for m in sg[n]['member'] for x in sv(m)]
        if n in cu:
            d=cu[n]; o=[]
            if d.get('protocol',['TCP/UDP/SCTP'])[0]=='IP': 
                k=d.get('protocol-number',['0'])[0]; return [('all',0,0)] if k=='0' else [None] if k in('6','17') else []
            if d.get('protocol',['x'])[0].startswith('ICMP'): return []
            for p in('tcp','udp'):
                for r in d.get(p+'-portrange',[]):
                    q=r.split(':'); a=(q[0].split('-')*2)[:2]; o.append((p,int(a[0]),int(a[1])) if len(q)==1 or q[1] in('1-65535','0-65535') else None)
            return o
        return W.get(n,[None])
    out=[]
    for d in T['firewall policy'].values():
        if d.get('status')==['disable']: continue
        s=[x for n in d.get('srcaddr',[]) for x in addr(n)];q=[x for n in d.get('dstaddr',[]) for x in addr(n)];v=[x for n in d.get('service',[]) for x in sv(n)]
        odd=None if d.get('schedule',['always'])!=['always'] or d.get('internet-service')==['enable'] or d.get('internet-service-src')==['enable'] or 'groups' in d or 'users' in d or not s or not q else True
        ns,nd=d.get('srcaddr-negate')==['enable'],d.get('dstaddr-negate')==['enable']
        def f(zi,zo,a,b,pr,po,d=d,s=s,q=q,v=v,odd=odd,ns=ns,nd=nd):
            z=lambda k,x:'any' in d[k] or x in d[k]
            r,w=tri(s,a),tri(q,b); return tand(z('srcintf',zi),z('dstintf',zo),tnot(r) if ns else r,tnot(w) if nd else w,svc(v,pr,po),odd)
        out.append((f,'allow' if d.get('action') in(['accept'],['ipsec']) else 'deny'))
    zs={z for d in T['firewall policy'].values() for k in('srcintf','dstintf') for z in d.get(k,[]) if z!='any'}
    same={z for z,d in T['system zone'].items() if d.get('intrazone')==['allow']}
    return out,'deny',zs,same
# --- Palo Alto XML
def pan(t):
    if not t.lstrip().startswith('<'): return None
    r=ET.fromstring(t.strip()); vs=r.findall('.//vsys/entry')
    vs=[v for v in vs if v.find('rulebase/security/rules/entry') is not None]
    if len(vs)!=1 or r.find('.//device-group') is not None: return None
    v=vs[0]; sh=r.find('shared'); mem=lambda e,p:[m.text for m in e.findall(p+'/member')]
    def ob(k,n):
        for p in(v,sh):
            if p is not None:
                for e in p.findall(k+'/entry'):
                    if e.get('name')==n: return e
    def addr(n):
        if n=='any': return ANY
        e=ob('address',n)
        if e is not None:
            x=e.findtext('ip-netmask') or e.findtext('ip-range'); 
            try: return [net(x)] if x else [None]
            except ValueError: return []
        e=ob('address-group',n)
        if e is not None: return [x for m in mem(e,'static') for x in addr(m)] or [None]
        try: return [net(n)]
        except ValueError: return [] if ':' in n else [None]
    def sv(n):
        if n=='any': return [('all',0,0)]
        e=ob('service',n)
        if e is not None:
            o=[]
            for p in('tcp','udp'):
                x=e.findtext(f'protocol/{p}/port')
                if x: o+=[(p,*[int(i) for i in (q.split('-')*2)[:2]]) if not e.findtext(f'protocol/{p}/source-port') else None for q in x.split(',')]
            return o
        e=ob('service-group',n)
        if e is not None: return [x for m in mem(e,'members') for x in sv(m)]
        return {'service-http':[('tcp',80,80),('tcp',8080,8080)],'service-https':[('tcp',443,443)]}.get(n,[None])
    out=[]; zs={e.get('name') for e in v.findall('zone/entry')}
    for e in v.findall('rulebase/security/rules/entry'):
        if e.findtext('disabled')=='yes': continue
        s=[x for n in mem(e,'source') for x in addr(n)];q=[x for n in mem(e,'destination') for x in addr(n)];w=[x for n in mem(e,'service') for x in sv(n)]
        odd=None if set(mem(e,'application'))!={'any'} or set(mem(e,'source-user'))-{'any'} or set(mem(e,'category'))-{'any'} or set(mem(e,'hip-profiles'))-{'any'} or e.find('schedule') is not None else True
        F,To=mem(e,'from'),mem(e,'to'); zs|=set(F)|set(To); k=e.findtext('rule-type') or 'universal'; N=[e.findtext('negate-'+x)=='yes' for x in('source','destination')]
        def f(zi,zo,a,b,pr,po,F=F,To=To,s=s,q=q,w=w,odd=odd,k=k,N=N):
            r,y=tri(s,a),tri(q,b)
            return tand('any' in F or zi in F,(k=='intrazone' and zi==zo) or (k!='intrazone' and ('any' in To or zo in To)),k!='interzone' or zi!=zo,tnot(r) if N[0] else r,tnot(y) if N[1] else y,svc(w,pr,po),odd)
        out.append((f,'allow' if e.findtext('action')=='allow' else 'deny'))
    D={e.get('name'):e.findtext('action') for e in r.findall('.//default-security-rules/rules/entry')}
    ac=lambda n,x:'allow' if (D.get(n) or x)=='allow' else 'deny'
    out.append((lambda zi,zo,*_:zi==zo,ac('intrazone-default','allow'))); zs.discard('any')
    return out,ac('interzone-default','deny'),zs,set()
# --- Huawei
def hua(t):
    secs=re.split(r'(?m)^#.*$',t.replace('\r','')); AD,SV,R,zs,dflt={}, {}, [], set(),'deny'
    for s in secs:
        L=[l.split() for l in s.split('\n') if l.strip()]
        i=0
        while i<len(L):
            l=L[i]
            if l[:2] in(['ip','address-set'],['ip','service-set']):
                j=i+1;b=[]
                while j<len(L) and L[j][0] in('address','service','description'): b.append(L[j][1:]);j+=1
                (AD if l[1]=='address-set' else SV)[l[2]]=[x for x in b]; i=j;continue
            if l[:2]==['firewall','zone']: zs.add(l[-1] if l[2]!='name' else l[3])
            if l[0]=='security-policy':
                for m in L[i+1:]:
                    if m[:2]==['rule','name']: R.append([' '.join(m[2:]),[]])
                    elif m[:2]==['default','action']: dflt='allow' if m[2]=='permit' else 'deny'
                    elif R: R[-1][1].append(m)
                break
            i+=1
    if not R: return None
    def one(w):
        if w[0]=='any': return ANY
        if w[0]=='address-set': return aset(w[1])
        if w[0]=='range': return [(A(w[1]),A(w[2]))]
        if ':' in w[0]: return []
        if len(w)==1: return [net(w[0])]
        x=w[2] if w[1]=='mask' else w[1]
        if x.isdigit(): return [net(w[0]+'/'+x)]
        m=A(x); m=m if w[1]=='mask' else m^0xffffffff; return [(A(w[0])&m,A(w[0])&m|(m^0xffffffff))]
    def aset(n):
        if n not in AD: return [None]
        return [x for w in AD[n] if w[0].isdigit() for x in one(w[1:])]
    def ser(w):
        if w[0]=='service-set': return sset(w[1])
        if w[1] not in('tcp','udp'): return []
        if 'destination-port' not in w: return [(w[1],0,65535)]
        d=w[w.index('destination-port')+1:]; d=d[:d.index('source-port')] if 'source-port' in d else d; o=[]
        while d:
            if d[1:2]==['to']: o.append((w[1],int(d[0]),int(d[2])));d=d[3:]
            else: o.append((w[1],int(d[0]),int(d[0])));d=d[1:]
        return o
    K={'http':('tcp',80),'https':('tcp',443),'ssh':('tcp',22),'telnet':('tcp',23),'ftp':('tcp',21),'icmp':None,'gre':None,'esp':None,'ah':None,'ospf':None}
    def sset(n):
        if n in SV: return [x for w in SV[n] if w[0].isdigit() for x in ser(w[1:])]
        if n=='any': return [('all',0,0)]
        if n in K: return [(K[n][0],K[n][1],K[n][1])] if K[n] else []
        return [None]
    out=[]
    for n,b in R:
        if ['disable'] in b: continue
        g=lambda k:[m[1:] for m in b if m[0]==k]
        s=[x for w in g('source-address') for x in one(w)] if g('source-address') else ANY
        q=[x for w in g('destination-address') for x in one(w)] if g('destination-address') else ANY
        v=[x for w in g('service') for y in ([w] if w[0]=='protocol' else w) for x in (ser(w) if w[0]=='protocol' else sset(y))] if g('service') else [('all',0,0)]
        F=[z for w in g('source-zone') for z in w] or ['any'];To=[z for w in g('destination-zone') for z in w] or ['any']; act=g('action')
        known={'source-zone','destination-zone','source-address','destination-address','service','action','description','profile','policy','session','traffic','tag'}
        odd=None if not act or any(m[0] not in known and m[1:]!=['any'] for m in b) else True
        f=lambda zi,zo,a,c,pr,po,F=F,To=To,s=s,q=q,v=v,odd=odd:tand('any' in F or zi in F,'any' in To or zo in To,tri(s,a),tri(q,c),svc(v,pr,po),odd)
        zs|=set(F)|set(To); out.append((f,'allow' if act and act[0][0]=='permit' else 'deny'))
    out.append((lambda zi,zo,*_:zi==zo,'allow')); zs-={'any','local'}
    return out,dflt,zs,set()
# --- ASA (what it cannot follow exactly is "unknown")
PN=dict(www=80,https=443,ssh=22,smtp=25,domain=53,ftp=21,telnet=23,pop3=110,imap4=143,ldap=389,ldaps=636,ntp=123,syslog=514,snmp=161,sqlnet=1521,sip=5060,rtsp=554,isakmp=500,tftp=69,http=80)
PN['ftp-data']=20;PN['netbios-ssn']=139;PN['netbios-ns']=137;PN['netbios-dgm']=138;PN['citrix-ica']=1494;PN['h323']=1720;PN['lotusnotes']=1352;PN['pptp']=1723
def asa(t):
    NM,O,G,I,AC,BD={}, {}, {}, {}, collections.defaultdict(list),{}; cur=None; same=set(); order=[]
    for raw in t.replace('\r','').split('\n'):
        l=raw.split()
        if not l or l[0][0] in'!:': continue
        if raw[0]==' ' and l[0] not in('object-group','access-list'):
            if cur is not None: cur.append(l)
            continue
        cur=None
        if l[0]=='name' and len(l)>2: NM[l[2]]=l[1]
        elif l[0]=='object': cur=O.setdefault((l[1],l[2]),[])
        elif l[0]=='object-group': cur=[l[1:]]; cur=G.setdefault(l[2],cur)
        elif l[0]=='interface': cur=I.setdefault(l[1],[])
        elif l[0]=='access-list': AC[l[1]].append(l[2:])
        elif l[0]=='access-group':
            if 'out' in l[2:3] or 'control-plane' in l: return None
            if l[1] in AC: BD[l[-1] if l[2]!='global' else '*']=l[1]
            else: return None
        elif l[0]=='same-security-traffic': same.add(l[-1])
    if not BD: return None
    def ad(w):
        try:
            if w[0] in('any','any4'): return ANY,w[1:]
            if w[0]=='any6': return [],w[1:]
            if w[0]=='host': return [net(NM.get(w[1],w[1]))] if ':' not in w[1] else [],w[2:]
            if w[0]=='object': return ob(w[1]),w[2:]
            if w[0]=='object-group': return gr(w[1]),w[2:]
            if w[0]=='interface': return [None],w[2:]
            if '/' in w[0]: return ([] if ':' in w[0] else [net(w[0])]),w[1:]
            return [net(NM.get(w[0],w[0])+'/'+w[1])],w[2:]
        except ValueError: return [None],w[2:]
    def ob(n):
        for l in O.get(('network',n),[]):
            if l[0] in('host','subnet','range'):
                if l[0]=='range':
                    try:return [(A(l[1]),A(l[2]))]
                    except ValueError:return [None]
                return ad(l if l[0]=='host' else l[1:])[0]
        return [None]
    def gr(n):
        if n not in G or G[n][0][0]!='network': return [None]
        o=[]
        for l in G[n][1:]:
            if l[0]=='network-object': o+=ad(l[1:])[0]
            elif l[0]=='group-object': o+=gr(l[1])
        return o
    P=lambda x:int(x) if x.isdigit() else PN[x]
    def pt(w):
        if w[0]=='eq': return [(P(w[1]),)*2],w[2:]
        if w[0]=='range': return [(P(w[1]),P(w[2]))],w[3:]
        if w[0]=='gt': return [(P(w[1])+1,65535)],w[2:]
        if w[0]=='lt': return [(0,P(w[1])-1)],w[2:]
        raise KeyError
    def pg(n):
        o=[]
        for l in G[n][1:]:
            if l[0]=='port-object': o+=pt(l[1:])[0]
            elif l[0]=='group-object': o+=pg(l[1])
        return o
    def sw(w):
        ps=['tcp','udp'] if w[0]=='tcp-udp' else [w[0]]
        if w[0]=='object':
            b=[l for l in O.get(('service',w[1]),[]) if l[0]=='service']; return sw(b[0][1:]) if b else [None]
        if ps[0]=='ip': return [('all',0,0)]
        if ps[0] not in('tcp','udp'): return []
        w=w[1:]
        if w[:1]==['source']: return [None]
        if w[:1]==['destination']: w=w[1:]
        r=pt(w)[0] if w else [(0,65535)]; return [(p,*x) for p in ps for x in r]
    def sg(n):
        o=[]
        for l in G[n][1:]:
            if l[0]=='service-object': o+=sw(l[1:])
            elif l[0]=='protocol-object': o+=[('all',0,0)] if l[1]=='ip' else [(l[1],0,65535)] if l[1] in('tcp','udp') else []
            elif l[0]=='group-object': o+=sg(l[1])
        return o
    def rule(w):
        if w[0]=='line': w=w[2:]
        if w[0]=='extended': w=w[1:]
        if w[0]=='remark' or w[-1]=='inactive': return None
        act='allow' if w[0]=='permit' else 'deny'; w=w[1:]
        try:
            if w[0]=='object-group': v=sg(w[1]);w=w[2:]
            elif w[0]=='object': v=sw(w[:2]);w=w[2:]
            else: v=sw(w[:1]);w=w[1:]
            odd=True; isp=lambda w:w[:1]==['object-group'] and w[1] in G and G[w[1]][0][0]=='service'
            s,w=ad(w)
            if w[0] in('eq','range','gt','lt','neq') : odd=None; w=pt(w)[1]
            elif isp(w): odd=None;w=w[2:]
            q,w=ad(w)
            if v and w and w[0] in('eq','range','gt','lt'): r,w=pt(w); v=[(x[0],*y) for x in v if x for y in r]
            elif v and isp(w): r=pg(w[1]);w=w[2:]; v=[(x[0],*y) for x in v if x for y in r]
            if 'time-range' in w: odd=None
            return (lambda zi,zo,a,b,pr,po:tand(tri(s,a),tri(q,b),svc(v,pr,po),odd)),act
        except (KeyError,IndexError): return (lambda *a:None),act
    R={z:[x for x in map(rule,AC[n]) if x] for z,n in BD.items()}
    lv={}
    for b in I.values():
        d={l[0]:l[-1] for l in b}
        if 'nameif' in d and ['shutdown'] not in b: lv[d['nameif']]=int(d.get('security-level','100' if d['nameif']=='inside' else '0'))
    out=[]
    for z,rs in R.items():
        if z=='*': continue
        out+=[((lambda zi,*k,f=f,z=z:f(zi,*k) if zi==z else False),a) for f,a in rs]
        if '*' not in R: out.append(((lambda zi,*k,z=z:zi==z),'deny'))
    out+=R.get('*',[])
    if '*' not in R:
        out.append((lambda zi,zo,*k:zi in lv and zo in lv and zi!=zo and (lv[zi]>lv[zo] or (lv[zi]==lv[zo] and 'inter-interface' in same)) or (zi==zo and zi in lv and 'intra-interface' in same),'allow'))
    return out,'deny',set(lv)|set(R)-{'*'},set()
J={'fortigate':forti,'paloalto':pan,'huawei':hua,'asa':asa}
def run(rec):
    f=rec['file']; t=open('/home/user/pub/'+f,'rb').read().decode('utf-8','replace'); C=collections.Counter(); bad=[]
    if len(rec['tables'])!=1: return f,rec['vendor'],'tables',C,bad
    try: j=J[rec['vendor']](t)
    except Exception as e: return f,rec['vendor'],'judge failed '+repr(e)[:80],C,bad
    if j is None: return f,rec['vendor'],'judge skips',C,bad
    rules,dflt,zs,same=j; made=vendors.convert(t)[0]; r=compile_text(made.text); p=r.policy or r.draft
    if p is None: return f,rec['vendor'],'NO POLICY',C,bad
    zn={}
    for m in re.finditer(r'(?m)^zone (\S+) = [^#\n]*(?:# (.*))?$',made.text): zn[(m[2] or m[1]).strip()]=m[1]
    rng=random.Random(f); nums=sorted({A(x)+d for x in re.findall(r'\b\d+\.\d+\.\d+\.\d+\b',t) if all(int(q)<256 and (q=='0' or q[0]!='0') for q in x.split('.')) for d in(-1,0,1) if 0<=A(x)+d<2**32}) or [167772161]
    ports=sorted({int(x) for x in re.findall(r'\b\d{2,5}\b',t) if 0<int(x)<65536}|{80,443,22,53,25}); zl=sorted(zs)or['?']
    nets=[iv for r_ in p.rules for s in(r_.src,r_.dst) for iv in s.intervals(4)][:20000]
    def host(): 
        if nets and rng.random()<.6: a,b=rng.choice(nets); return rng.choice([a,b,rng.randint(a,b)])
        return rng.choice(nums)
    rp=[(x.lo,x.hi) if hasattr(x,'lo') else x for r_ in p.rules if r_.proto in('tcp','udp') for x in r_.dport.intervals()]
    n=0
    while n<1500:
        n+=1; zi,zo=rng.choice(zl),rng.choice(zl); a,b=host(),host(); pr=rng.choice(['tcp','tcp','udp']); po=rng.choice(rng.choice(rp)) if rp and rng.random()<.5 else rng.choice(ports)
        if po==0: continue
        if zi==zo and zi in same: continue
        want=decide(rules,dflt,(zi,zo,a,b,pr,po))
        way=[p.interfaces.resolve(zn[z]) if z in zn else OTHER_IF for z in(zi,zo)]
        pk=Packet(str(ip.ip_address(a)),str(ip.ip_address(b)),po,pr,*way); got='unsure' if undecided(p,pk) else evaluate(p,pk).action
        got='deny' if got=='reject' else got
        k='both unsure' if got=='unsure' and len(want)>1 else 'polc unsure' if got=='unsure' else 'judge unsure' if len(want)>1 else 'agree '+got if want=={got} else 'WRONG'
        C[k]+=1
        if k=='WRONG' and len(bad)<3: bad.append((zi,zo,str(ip.ip_address(a)),str(ip.ip_address(b)),pr,po,'want',want,'got',got,evaluate(p,pk).rule_id if hasattr(evaluate(p,pk),'rule_id') else ''))
    return f,rec['vendor'],'ok',C,bad
if __name__=='__main__':
    from multiprocessing import Pool
    R=[r for r in json.load(open('/tmp/pub.json')) if r.get('tables')]
    tot=collections.defaultdict(collections.Counter)
    with Pool(4) as P:
        for f,v,st,C,bad in P.imap_unordered(run,R):
            tot[v]['file '+re.sub(r'failed.*','failed',st)]+=1; tot[v]+=C
            if bad or st not in('ok','tables'): print(f[:90],st,dict(C),*bad,sep='\n   ')
    for v,c in tot.items(): print(v,dict(c))
