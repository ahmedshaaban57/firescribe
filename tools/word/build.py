"""Makes the Word files of how-to-use and how-we-make. Needs pandoc and `pip install python-docx`.

In an empty folder:  python3 REPO/tools/word/build.py REPO
"""
import glob
import os
import re
import subprocess
import sys
from docx import Document

from rtl import unwrap
from docx.shared import Pt,RGBColor,Cm
from docx.oxml.ns import qn
from docx.oxml import OxmlElement as E
AR=re.compile('[\u0600-\u06ff]')
W=qn
def child(p,tag,first=False,**a):
    e=p.find(W(tag))
    if e is None:
        e=E(tag); p.insert(0,e) if first else p.append(e)
    for k,v in a.items(): e.set(W('w:'+k),str(v))
    return e
PORD=['pStyle','keepNext','keepLines','pageBreakBefore','framePr','widowControl','numPr','suppressLineNumbers','pBdr','shd','tabs','suppressAutoHyphens','kinsoku','wordWrap','overflowPunct','topLinePunct','autoSpaceDE','autoSpaceDN','bidi','adjustRightInd','snapToGrid','spacing','ind','contextualSpacing','mirrorIndents','suppressOverlap','jc','textDirection','textAlignment','textboxTightWrap','outlineLvl','divId','cnfStyle','rPr','sectPr','pPrChange']
RORD=['rStyle','rFonts','b','bCs','i','iCs','caps','smallCaps','strike','dstrike','outline','shadow','emboss','imprint','noProof','snapToGrid','vanish','webHidden','color','spacing','w','kern','position','sz','szCs','highlight','u','effect','bdr','shd','fitText','vertAlign','rtl','cs','em','lang','eastAsianLayout','specVanish','oMath']
TORD=['tblStyle','tblpPr','tblOverlap','bidiVisual','tblStyleRowBandSize','tblStyleColBandSize','tblW','jc','tblCellSpacing','tblInd','tblBorders','shd','tblLayout','tblCellMar','tblLook','tblCaption','tblDescription']
def order(e,o):
    k=sorted(list(e),key=lambda c:o.index(c.tag.split('}')[1]) if c.tag.split('}')[1] in o else 99)
    for c in k: e.remove(c)
    for c in k: e.append(c)
def build(title,sub,srcs,out,base,rtl=True,toc='المحتويات'):
    t=[]
    for f in srcs:
        s=unwrap(open(f,encoding='utf-8').read()); f=os.path.basename(f)
        s=re.sub(r'\[([^\]]+)\]\((?!http)[^)]*\.md[^)]*\)',lambda m:(NAMES if rtl else {'النسخة العربية':''}).get(m[1],m[1]),s)
        s=re.sub(r'`?\b([01]\d-[a-z-]+\.md)`?',lambda m:(NAMES if rtl else {'النسخة العربية':''}).get(m[1],m[1]),s)
        s=s.replace(' — ','، ')
        s=re.sub(r'(?<![\w])ملف (\d)',r'فصل \1',s)
        if f.endswith('01-concepts.md'): s=re.sub(r'^(#+) ',lambda m:'#'*(len(m[1])+1)+' ' if m[1]!='#' else '# ',s,flags=re.M).replace('\n# الجزء','\n## الجزء')
        t.append(s)
    md='\n\n'.join(t)
    open('t.md','w').write(md)
    subprocess.run(['pandoc','t.md','-f','markdown-smart-tex_math_dollars-citations-implicit_figures+lists_without_preceding_blankline'+('+hard_line_breaks' if rtl else '')+'-auto_identifiers','--resource-path',base,'--highlight-style=monochrome','-o','t.docx'],check=True)
    d=Document('t.docx'); os.remove('t.md'); os.remove('t.docx')
    sec=d.sections[0]; sec.page_width=Cm(21); sec.page_height=Cm(29.7)
    for m in('left_margin','right_margin','top_margin','bottom_margin'): setattr(sec,m,Cm(2.2))
    sec.header_distance=sec.footer_distance=Cm(1.2); sec.gutter=0
    z=d.settings.element.find(W('w:zoom'))
    if z is not None: d.settings.element.remove(z)
    e=E('w:bidi'); sp=sec._sectPr
    if not rtl: e.set(W('w:val'),'0')
    k=[c for c in sp if c.tag in(W('w:rtlGutter'),W('w:docGrid'))]
    k[0].addprevious(e) if k else sp.append(e)
    sizes={'Heading 1':20,'Heading 2':15,'Heading 3':12.5,'Title':30,'Subtitle':14}
    for st in d.styles:
        if st.type not in(1,2): continue
        r=st.element.get_or_add_rPr(); mono=st.name in('Source Code','Verbatim Char')
        f=child(r,'w:rFonts',ascii='Consolas' if mono else 'Arial',hAnsi='Consolas' if mono else 'Arial',cs='Consolas' if mono else 'Arial')
        for a in('asciiTheme','hAnsiTheme','cstheme','eastAsiaTheme'): f.attrib.pop(W('w:'+a),None)
        z=9 if st.name=='Source Code' else 10 if mono else sizes.get(st.name) or (11.5 if st.name in('Normal','Body Text','First Paragraph','Compact','Block Text') else None)
        if z: child(r,'w:sz',val=int(z*2)); child(r,'w:szCs',val=int(z*2))
        if st.name in sizes:
            child(r,'w:b'); child(r,'w:bCs'); child(r,'w:color',val='B03A0E' if st.name in('Heading 1','Title') else '2B2622')
            for a in('themeColor','themeShade','themeTint'): r.find(W('w:color')).attrib.pop(W('w:'+a),None)
        order(r,RORD)
        if st.type==1 and st.name.startswith('Heading'):
            st.paragraph_format.space_before=Pt({'Heading 1':0}.get(st.name,14)); st.paragraph_format.space_after=Pt(6); st.paragraph_format.keep_with_next=True
    # cover + toc
    first=d.element.body[0]
    from docx.text.paragraph import Paragraph
    def ins(text,style):
        p=E('w:p'); first.addprevious(p); q=Paragraph(p,d._body); q.style=d.styles[style]
        if text: q.add_run(text)
        return q
    ins(title,'Title'); ins(sub,'Subtitle')
    paras=list(d.element.body.iter(W('w:p')))
    h1=[Paragraph(p,d._body) for p in paras if Paragraph(p,d._body).style.name=='Heading 1']
    if len(h1)>1:
        x=ins(toc,'Subtitle')
        for i,h in enumerate(h1):
            n='sec%d'%i; bs=E('w:bookmarkStart'); bs.set(W('w:id'),str(900+i)); bs.set(W('w:name'),n); be=E('w:bookmarkEnd'); be.set(W('w:id'),str(900+i))
            h._p.insert(1 if h._p.pPr is not None else 0,bs); h._p.append(be)
            l=ins('','Body Text'); hy=E('w:hyperlink'); hy.set(W('w:anchor'),n); l._p.append(hy); r=l.add_run(h.text); r.font.color.rgb=RGBColor(0xB0,0x3A,0x0E); hy.append(r._r)
        for h in h1: h.paragraph_format.page_break_before=True
    for p in d.element.body.iter(W('w:p')):
        q=Paragraph(p,d._body); code=q.style.name=='Source Code'; pp=p.get_or_add_pPr()
        if code:
            child(pp,'w:bidi',val='0'); child(pp,'w:jc',val='left'); child(pp,'w:shd',val='clear',color='auto',fill='F4EFEA')
            b=len(AR.findall(q.text))
        elif rtl: child(pp,'w:bidi')
        order(pp,PORD)
        for r in p.iter(W('w:r')):
            tx=''.join(x.text or '' for x in r.iter(W('w:t')))
            rp=r.get_or_add_rPr()
            ts=list(r.iter(W('w:t')))
            if rtl and not code and ts and re.search('[A-Za-z0-9]',tx) and not AR.search(tx) and rp.find(W('w:rStyle')) is not None:
                if not tx[0].isalnum(): ts[0].text='\u200e'+ts[0].text
                if not tx[-1].isalnum(): ts[-1].text+='\u200e'   # keeps `--at-boot` and `.pol` in one piece
                for x in ts: x.set('{http://www.w3.org/XML/1998/namespace}space','preserve')
            if code:
                if AR.search(tx): child(rp,'w:rFonts',ascii='Courier New',hAnsi='Courier New',cs='Courier New')
            elif AR.search(tx) or rtl and not re.search('[A-Za-z0-9]',tx): child(rp,'w:rtl')
            if rp.find(W('w:b')) is not None: child(rp,'w:bCs')
            order(rp,RORD)
    for tb in d.tables:
        pr=tb._tbl.tblPr
        if rtl: child(pr,'w:bidiVisual')
        b=child(pr,'w:tblBorders')
        for s in('top','left','bottom','right','insideH','insideV'):
            child(b,'w:'+s,val='single',sz='4',space='0',color='D9CFC6')
        m=child(pr,'w:tblCellMar')
        for s in('top','left','bottom','right'): child(m,'w:'+s,w='80',type='dxa')
        n=len(tb.columns); tot=9400
        L=[max([len(c.text) for c in col.cells]+[4]) for col in tb.columns]; L=[min(max(x,9),60) for x in L]; ws=[int(tot*x/sum(L)) for x in L]
        child(pr,'w:tblW',w=str(sum(ws)),type='dxa'); child(pr,'w:tblLayout',type='fixed'); order(pr,TORD)
        for g,w in zip(tb._tbl.tblGrid.findall(W('w:gridCol')),ws): g.set(W('w:w'),str(w))
        for i,row in enumerate(tb.rows):
            tp=row._tr.get_or_add_trPr(); child(tp,'w:cantSplit')
            for c,w in zip(row.cells,ws):
                tc=c._tc.get_or_add_tcPr(); child(tc,'w:tcW',first=True,w=str(w),type='dxa')
                if i==0:
                    child(tc,'w:shd',val='clear',color='auto',fill='F6E3D7')
                    for p in c.paragraphs:
                        for r in p.runs: r.bold=True; child(r._r.rPr,'w:bCs'); order(r._r.rPr,RORD)
    for s in d.inline_shapes:
        k=Cm(16.3)/s.width; s.height=int(s.height*k); s.width=Cm(16.3)
    fp=sec.footer.paragraphs[0]; fp.alignment=1
    r=fp.add_run()
    for ty,tx in(('begin',None),(None,'PAGE'),('end',None)):
        if ty: e=E('w:fldChar'); e.set(W('w:fldCharType'),ty)
        else: e=E('w:instrText'); e.text=tx
        r._r.append(e)
    SO=['name','aliases','basedOn','next','link','autoRedefine','hidden','uiPriority','semiHidden','unhideWhenUsed','qFormat','locked','personal','personalCompose','personalReply','rsid','pPr','rPr','tblPr','trPr','tcPr','tblStylePr']
    TC=['cnfStyle','tcW','gridSpan','hMerge','vMerge','tcBorders','shd','noWrap','tcMar','textDirection','tcFitText','vAlign','hideMark']
    for e in d.styles.element.iter():
        n=e.tag.split('}')[1]
        if n in('rPr','pPr','tcPr','style','tblPr'): e.text=None
        o={'rPr':RORD,'pPr':PORD,'tcPr':TC,'tblPr':TORD,'style':SO}.get(n)
        if o: order(e,o)
    num=d.part.numbering_part.element
    for x in num.iter(W('w:nsid')): x.set(W('w:val'),x.get(W('w:val')).zfill(8))
    for x in num.iter(W('w:tmpl')): x.set(W('w:val'),x.get(W('w:val')).zfill(8))
    st=d.settings.element
    for x in list(st):
        if x.tag.split('}')[1] not in('compat','defaultTabStop','themeFontLang','decimalSymbol','listSeparator'): st.remove(x)
    for e in d.styles.element.iter():
        if e.tail and e.tail.strip(): e.tail=None
        if e.text and e.text.strip(): e.text=None
    d.core_properties.title=title; d.core_properties.author='FireScribe'
    d.save(out); print(out)
NAMES={'01-concepts.md':'فصل المفاهيم','02-inside.md':'فصل رحلة القاعدة','03-tools.md':'فصل الأدوات','04-rea.md':'فصل REA','05-story.md':'فصل القصة','06-testing.md':'فصل الاختبارات','07-github.md':'فصل GitHub','08-questions.md':'فصل الأسئلة','09-gateway-lab.md':'فصل الـ gateway الحقيقي','10-competitors.md':'فصل المنافسين','11-limits.md':'فصل الحدود','12-glossary.md':'القاموس','English version':'','how-to-use':'ملف طريقة الاستخدام','how-we-make':'ملف إزاي عملناه'}
if __name__=='__main__':
    R=os.path.abspath(sys.argv[1]); G=R+'/how-we-make/'; U=R+'/how-to-use'
    build('FireScribe: إزاي عملناه','كل مفهوم وأداة وخطوة، من الصفر، عشان تقدر تجاوب أي سؤال',[G+'README.md']+sorted(glob.glob(G+'[01]*.md')),'FireScribe-how-we-make.docx',G)
    build('FireScribe: إزاي تستخدمه','بيعمل إيه، بيشتغل إزاي، وتستخدمه خطوة خطوة',[U+'/README_AR.md'],'FireScribe-how-to-use-arabic.docx',U)
    build('FireScribe: how to use it','What it does, how it works, and every step',[U+'/README.md'],'FireScribe-how-to-use-english.docx',U,rtl=False,toc='Contents')
