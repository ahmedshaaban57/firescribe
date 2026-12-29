import re,subprocess,os
bad=0
for f in subprocess.check_output("git ls-files -co --exclude-standard '*.md'",shell=True,text=True).split():
    if f.startswith('docs/evidence/') and 'FINDINGS' not in f: continue
    s=re.sub(r'```.*?```','',open(f).read(),flags=re.S)
    for m in re.findall(r'\]\(([^)\s]+)\)|src="([^"]+)"',s):
        u=(m[0] or m[1]).split('#')[0]
        if not u or u.startswith('http'): continue
        if not os.path.exists(os.path.join(os.path.dirname(f),u.replace('%20',' '))): print(f,u); bad+=1
    for u in re.findall(r'(?<![\w/])((?:docs|tools|polc|tests|examples|windows)/[\w./-]+\.(?:md|py|sh|pol|ps1))',s):
        if not os.path.exists(u) and not f.startswith('docs/history'): print('text',f,u)
print('bad',bad)
