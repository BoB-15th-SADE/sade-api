"""Independent checks, additional breakdowns and a second source-name control."""
import csv, json, re, importlib, sys
from collections import Counter,defaultdict
from pathlib import Path
from statistics import mean
from tree_sitter import Language, Parser
import evaluate as ev

def parser(lang):
    m=importlib.import_module('tree_sitter_'+lang)
    fn={'php':'language_php','typescript':'language_typescript'}.get(lang,'language')
    return Parser(Language(getattr(m,fn)()))
def check(jobs):
    parsers={l:parser(l) for l in ev.LANGS}
    errors=[]
    for o in jobs:
        P=parsers[o['language']]
        if not any(a[2]=='core' for a in o['probes']):continue
        for f,code in o['files'].items():
            if not f.endswith(('.java','.kt','.py','.js','.ts','.php')): continue
            tree=P.parse(code.encode())
            if tree.root_node.has_error:errors.append((o['case'],o['language'],f))
    return errors
def audit(jobs,rows,raw):
    errors=check(jobs)
    print('parse errors',errors)
    assert not errors
    index=defaultdict(list)
    for r in rows:index[r['suite'],r['language'],r['case']].append(r)
    pairs=defaultdict(dict)
    groups=defaultdict(list)
    control=[]
    for o,a in zip(jobs,raw,strict=True):
        assert ev.sha(o['original'])==a['original_hash']
        key=o['suite'],o['language'],o['case']
        if key not in index:continue
        assert ev.sha(o['files'])==a['adapted_hash']
        assert len(a['adapted_apis'])==1
        assert all(t['taint']['status']=='not_analyzed' for t in a['original_apis'])
        old=a['adapted_apis'][0]['taint']
        # Same flow, independent synthetic field name. No rule edits or case-dependent tuning.
        phone=ev.scan({p:re.sub(r'\bemail\b','phone',text) for p,text in o['files'].items()})
        assert len(phone)==1
        phone=phone[0]['taint']
        def targets(t,field):
            return sorted({(h['sink']['file'],h['sink']['line']) for h in t['findings'] if h['source']['field']==field and h['sink']['kind']=='log'})
        equivalent=targets(old,'email')==targets(phone,'phone') and old['status']==phone['status']
        control.append(dict(suite=key[0],language=key[1],case=key[2],same=int(equivalent),email_status=old['status'],phone_status=phone['status'],email_sites=str(targets(old,'email')),phone_sites=str(targets(phone,'phone'))))
        name_status=name_count=''
        if o['suite']=='SBM':
            ordinary=ev.scan({p:t.replace('req.getParameter("email")','req.getParameter("name")') for p,t in o['files'].items()})
            assert len(ordinary)==1
            name_status=ordinary[0]['taint']['status']
            name_count=len(ordinary[0]['taint']['findings'])
        control[-1].update(name_status=name_status,name_findings=name_count)
        if o['suite']=='DFB':
            (r,)=index[key]
            m=json.loads(Path(o['source']).with_name('case.json').read_text())
            assert (m['polarity']=='positive')==bool(int(r['expected']))
            pair=pairs[key[1],r['category']]
            assert m['polarity'] not in pair
            pair[m['polarity']]=r
            for dim in m['semantic_dimensions']: groups[key[1],'dimension',dim].append(r)
            if m['polarity']=='negative':groups[key[1],'negative_mechanism',m['negative_mechanism']].append(r)
    print('name-invariance',Counter(c['same'] for c in control))
    ev.writecsv('controls',control)
    table=[]
    for (lang,cat),pair in sorted(pairs.items()):
        a,b=pair['positive'],pair['negative']
        table.append(dict(language=lang,category=cat,positive=a['result'],negative=b['result'],pair='U' if 'U' in (a['result'],b['result']) else 'pass' if a['result']=='TP' and b['result']=='TN' else 'fail'))
    assert len(table)==210
    print('pair',Counter(t['pair'] for t in table))
    ev.writecsv('pairs',table)
    def rate(k,n):return round(100*k/n,2) if n else None
    out=[]
    for (lang,kind,label),rr in sorted(groups.items()):
        c=Counter(a['result'] for a in rr)
        out.append(dict(language=lang,kind=kind,label=label,n=len(rr),**{k:c[k] for k in ('TP','FP','FN','TN','U')},
           tpr_pct=rate(c['TP'],c['TP']+c['FN']),fpr_pct=rate(c['FP'],c['FP']+c['TN'])))
    ev.writecsv('dimensions',out)
    macro=[]
    for l in ev.LANGS:
        rr=[r for r in out if r['language']==l and r['kind']=='dimension']
        vals=lambda k:[r[k] for r in rr if r[k]!=None]
        macro.append(dict(language=l,dimensions=len(rr),scored_TPR_dimensions=len(vals('tpr_pct')),scored_FPR_dimensions=len(vals('fpr_pct')),
            macro_TPR_pct=round(mean(vals('tpr_pct')),2),macro_FPR_pct=round(mean(vals('fpr_pct')),2)))
    ev.writecsv('macro',macro)
    ev.verify()
