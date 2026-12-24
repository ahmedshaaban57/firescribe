import sys,os,re,time,json,hashlib,collections,traceback
sys.path.insert(0,'/home/user/nftables-policy-compiler')
from multiprocessing import Pool
from polc import vendors
from polc.importer import ImportError_
from polc.compiler import compile_text
ROOT='/home/user/pub'
WANT=re.compile(r"config firewall policy|set rulebase security|<security>\s*<rules>|^security-policy|^access-group ",re.M)
def files():
    seen=set()
    for d,ds,fs in os.walk(ROOT):
        ds[:]=[x for x in ds if x!='.git']
        for f in fs:
            p=os.path.join(d,f)
            if os.path.islink(p) or os.path.getsize(p)>8e6 or f.endswith(('.md','.py','.js','.rb','.html','.pcapng','.zip','.png','.yaml','.json','.java')): continue
            b=open(p,'rb').read()
            if b'\0' in b[:4000]: continue
            t=b.decode('utf-8','replace')
            if not WANT.search(t): continue
            h=hashlib.md5(b).digest()
            if h in seen: continue
            seen.add(h); yield p
def one(p):
    t=open(p,'rb').read().decode('utf-8','replace'); r={'file':p[len(ROOT)+1:],'size':len(t)}
    s=time.time()
    try:
        r['vendor']=vendors.detect(t); im=vendors.convert(t)
    except ImportError_ as e: r['refused']=str(e)[:300]; return r
    except Exception as e: r['crash']=traceback.format_exc()[-600:]; return r
    r['t']=round(time.time()-s,2); r['tables']=[]
    for x in im:
        s=time.time()
        try:
            c=compile_text(x.text); errs=[d for d in c.sink.errors if str(d.code).startswith('E')]
            codes=collections.Counter(d.code for d in errs)
        except Exception as e: r['crash']=traceback.format_exc()[-600:]; return r
        r['tables'].append(dict(title=x.title,n={k:x.count(k) for k in ('converted','unsure','left out')},why=[(q.status,w) for q in x.rules for w in q.why],codes=codes,other=[str(d.message)[:200] for d in errs if d.code!='E024'][:3],notes=x.notes,ct=round(time.time()-s,2)))
    return r
if __name__=='__main__':
    fs=sorted(files()); spy=[f for f in fs if "SpyL1nk" in f]; fs=[f for f in fs if f not in spy[12:]]
    with Pool(4) as p: out=p.map(one,fs,chunksize=2)
    json.dump(out,open('/tmp/pub.json','w'),default=dict)
    v=collections.Counter((r.get('vendor'),'crash' if 'crash' in r else 'refused' if 'refused' in r else 'ok') for r in out)
    print(v)
    for r in out:
        if 'crash' in r: print('CRASH',r['file'],r['crash'][-300:])
    print(*collections.Counter((r['vendor'],r['refused'][:170]) for r in out if 'refused' in r).most_common(25),sep='\n')
    tot=collections.Counter()
    why=collections.Counter(); oth=collections.Counter()
    for r in out:
        for t in r.get('tables',[]):
            for k,n in t['n'].items(): tot[r['vendor'],k]+=n
            for s,w in t['why']: why[r['vendor'],s,re.sub(r"'[^']*'|\d+","#",w)[:150]]+=1
            for o in t['other']: oth[o]+=1
            if max(r['t'],t['ct'])>5: print('slow',r['file'],r['t'],t['ct'])
    print(tot); print('OTHER ERRORS',*oth.most_common(15),sep='\n')
    print(*why.most_common(90),sep='\n')
