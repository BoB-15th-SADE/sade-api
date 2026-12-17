"""Reproduce the SADE snapshot evaluation. Only static scan_snapshot is invoked on input sources."""
import os, sys, json, re, csv, subprocess, hashlib, tempfile, platform
from collections import defaultdict, Counter
from pathlib import Path
ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
os.environ.update(TMPDIR=str(Path(tempfile.gettempdir()).resolve()), SADE_LANG_PYTHON="1")
tempfile.tempdir = os.environ['TMPDIR']
SADE = Path(os.getenv("SADE_ROOT", ROOT.parent.parent / 'sade-api')).resolve()
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
import sade_code_worker.scan as scanmodule
assert Path(scanmodule.__file__).resolve().is_relative_to(SADE)
DFB = Path('sources/dfb')
SBM = Path('sources/sbm')
REV = {DFB:'ba5ce6b8ca214d5c8dae8a4a605d2a5ec4e2b69e',SBM:'6a5a72488ea830d99f9464fc1f0562c4f864214b',SADE:'16d4a7e5db24db1bbd1f12a0e50962ee135a2a6e'}
LANGS = 'java kotlin python javascript typescript php'.split()
POM = '<project><modelVersion>4.0.0</modelVersion><groupId>bench</groupId><artifactId>bench</artifactId><version>1</version></project>'
def git(p,*args):
    return subprocess.check_output(['git','-C',str(p),*args],text=True).strip()
def verify():
    digests=json.loads(Path('inputs.json').read_text())
    for rel,digest in digests.items():
        assert hashlib.sha256(Path(rel).read_bytes()).hexdigest()==digest,rel
    for p,v in REV.items():
        if p!=SADE and not (p/'.git').exists(): continue
        assert git(p,'rev-parse','HEAD')==v, f'Expected {v} in {p}'
        assert not git(p,'status','--porcelain','--',*(['apps/code-worker','libs/sade-common'] if p==SADE else ['cases/taint'] if p==DFB else ['src'])),p
def sha(files):
    return hashlib.sha256(json.dumps(files,sort_keys=True).encode()).hexdigest()
def scan(files):
    php=frozenset(n for n in files if n.endswith(('.php','composer.json')))
    snapshot=SourceSnapshot("eval/fixture","https://github.com/eval/fixture",sha(files)[:40],None,dict(files),php_paths=php)
    a=scan_snapshot(snapshot,"eval")
    return [dict(path=x['path'],method=x['method'],taint=x['code'].get('privacy_taint')) for x in a['code_inventory.json']['apis']]
def replace_one(s,pattern,repl):
    t,n=re.subn(pattern,repl,s,flags=re.M)
    assert n==1, (pattern,n,s)
    return t
def adapt(lang,src,name):
    # Derive boundary replacements from source declarations, never from polarity.
    typ='Int' if 'dfb_source(): Int' in src else 'String'
    num=bool(re.search(r'DFB-SOURCE:[^\n]*\n\s*return \d',src))
    param={'java':'int email','kotlin':'email: '+typ,'javascript':'email','typescript':'email: '+('number' if num else 'string'),'python':'email','php':'$email'}[lang]
    value='$email' if lang=='php' else 'email'
    log={'java':'System.out.println(', 'kotlin':'benchLog.info("{}", ', 'javascript':'console.log(', 'typescript':'console.log(', 'python':'print(', 'php':'error_log('}[lang]
    t=src
    # Keep the stubs uncalled. Remove references to marker comments only for boundary replacement.
    lines=[]
    for line in t.splitlines():
        if 'DFB-SINK:' not in line and 'DFB-SOURCE:' not in line:
            if re.match(r'^\s*explicitNegativeUntrustedInput\(\);',line):
                line=line.replace('explicitNegativeUntrustedInput();','int unusedSource = explicitNegativeUntrustedInput();')
            line=re.sub(r'\b(dfb_source|directUntrustedInput|explicitNegativeUntrustedInput)\(\)',value,line)
            line=re.sub(r'\b(dfb_sink|recordDirect|recordExplicitNegative)\(',lambda m:log,line)
        lines.append(line)
    t='\n'.join(lines)+'\n'
    assert len(re.findall(r'\bemail\b',t))==1, name
    # When the source lives in a helper, pass the handler input to that helper.
    if t.index('email') < t.index(' run('):
        helper=re.findall(r'\b(capture|makeHandler|makeReporter|make_reporter|outerTainted|outer_tainted)\(\)',t)
        assert len(helper)==2 and helper[0]==helper[1],(name,helper)
        h=helper[0]+'('
        t=t.replace(h+')',h+param+')',1).replace(h+')',h+value+')',1)
    if lang=='java':
        t=replace_one(t,r'^package (.*);',r'package \1;\nimport org.springframework.web.bind.annotation.*;')
        t=replace_one(t,r'^final class ', '@RestController\nclass ')
        t=replace_one(t,r'    static void run\(([^)]*)\)',lambda m:'    @GetMapping("/bench")\n    public void run(@RequestParam int email'+(', @RequestParam '+m[1] if m[1] else '')+')')
        files={'pom.xml':POM,'src/main/java/dataflowbench/taint/'+name:t}
    elif lang=='kotlin':
        t=replace_one(t,r'^package (.*)',r'package \1\nimport org.springframework.web.bind.annotation.*\nimport org.slf4j.LoggerFactory\nprivate val benchLog = LoggerFactory.getLogger("eval")')
        t=replace_one(t,r'^object (\w+) \{',r'@RestController\nclass \1 {\n    private val benchLog = LoggerFactory.getLogger("eval")')
        t=replace_one(t,r'    fun run\(([^)]*)\)',lambda m:'    @GetMapping("/bench")\n    fun run(@RequestParam '+param+(', @RequestParam '+m[1] if m[1] else '')+')')
        files={'pom.xml':POM,'src/main/kotlin/dataflowbench/'+name:t}
    elif lang=='python':
        t='from fastapi import FastAPI\napp = FastAPI()\n'+t
        t=replace_one(t,r'^def run\(([^)]*)\):',lambda m:'@app.get("/bench")\ndef run(email: '+('int' if num else 'str')+(', overwrite: bool' if m[1] else '')+'):')
        files={'requirements.txt':'fastapi\nuvicorn\n','main.py':t}
    elif lang in ('typescript','javascript'):
        ts=lang=='typescript'
        t="const express = require('express');\nconst app = express();\napp.use(express.json());\n"+t
        t=replace_one(t,r'^function run\(([^)]*)\)(?:: void)? \{', lambda m:
            "app.post('/bench', (req"+(': any' if ts else '')+", res"+(': any' if ts else '')+") => {\n  const email = req.body.email;"+('\n  const overwrite = req.query.overwrite === "true";' if m[1] else ''))
        assert t.rstrip().endswith('}')
        t=t.rstrip() + ');\napp.listen(3000);\n'
        files={'package.json':'{"name":"bench","dependencies":{"express":"4"}}','src/app.'+('ts' if ts else 'js'):t}
    else:
        t=t.replace('<?php','<?php\nnamespace App\\Http\\Controllers;\nuse Illuminate\\Http\\Request;')
        t=replace_one(t,r'^function run\(([^)]*)\): void\s*\{',lambda m:
          'class C {\npublic function run(Request $request): void {\n    $email = $request->input("email");'+('\n    $overwrite = $request->boolean("overwrite");' if m[1] else ''))+'}\n'
        t=t.replace("'step'",r"__NAMESPACE__ . '\\step'")
        files={'composer.json':'{"name":"eval/bench","require":{"laravel/framework":"^11"}}',
         'bootstrap/app.php':"<?php\nreturn Application::configure(basePath: dirname(__DIR__))->withRouting(api: __DIR__.'/../routes/api.php')->create();\n",
         'routes/api.php':"<?php\nuse App\\Http\\Controllers\\C;\nRoute::get('/bench', [C::class, 'run']);\n",
         'app/Http/Controllers/C.php':t}
    f=next(f for f in files if files[f]==t)
    sites=[(f,i) for i,x in enumerate(t.splitlines(),1) if log in x]
    assert sites and len(sites)==sum(bool(re.search(r'\b(dfb_sink|recordDirect|recordExplicitNegative)\(',x)) and 'DFB-SINK:' not in x for x in src.splitlines())
    return files,sites
def dfb():
    for l in LANGS:
        for path in sorted((DFB/'cases/taint'/l).glob('*/case.json')):
            meta=json.loads(path.read_text())
            if meta['score_tier']!='core':continue
            assert meta['model_profile']=='benchmark-controlled'
            assert len(meta['expected_flows'])+len(meta['expected_nonflows'])==1
            assert len(meta['fixture_files'])==1
            name=meta['fixture_files'][0]
            code=(path.parent/name).read_text()
            files,sites=adapt(l,code,name)
            yield dict(suite='DFB',language=l,case=path.parent.name,category=meta['template_id'].removeprefix('dfb-template-'),source=str(path.parent/name),original={name:code},files=files,probes=[(sites,bool(meta['expected_flows']),'core')])
def sbm():
    base=SBM/'src/securibench/micro'
    for p in sorted(base.glob('*/*.java')):
        if p.stem=='Collections11b':continue
        src=[p]+([p.with_name('Collections11b.java')] if p.stem=='Collections11' else [])
        original={str(q.relative_to(SBM)):q.read_text() for q in src+[base/'BasicTestCase.java',base/'MicroTestCase.java']}
        pat=r'\breq\.getParameter\((?:FIELD_NAME|"name")\)'
        files={'pom.xml':POM}
        probes=[]
        for old,t in original.items():
            f='src/main/java/'+old.removeprefix('src/')
            if old==str(p.relative_to(SBM)):
                t=t.replace('public class '+p.stem+' ', '@org.springframework.web.bind.annotation.RestController public class '+p.stem+' ')
                t=t.replace('protected void doGet(', '@org.springframework.web.bind.annotation.GetMapping("/bench") public void doGet(')
            t=re.sub(pat, 'req.getParameter("email")',t)
            t=t.replace("writer.println(","System.out.println(")
            assert len(t.splitlines())==len(original[old].splitlines())
            files[f]=t
            for i,line in enumerate(original[old].splitlines(),1):
                a=re.search(r'/\*\s*(BAD|OK)\s*\*/',line)
                if not a:continue
                why=('sanitizer' if p.parent.name=='sanitizers' else
                     'other_sink' if 'writer.println(' not in line else
                     'other_input' if not re.search(pat,p.read_text()) else 'core')
                probes.append(([(f,i)],a[1]=='BAD',why))
        yield dict(suite='SBM',language='java',case=p.stem,category=p.parent.name,source=str(p),original=original,files=files,probes=probes)
def writecsv(name,rows):
    with open(name+'.csv','w',encoding='utf-8-sig',newline='') as out:
        w=csv.DictWriter(out,fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)
def measure():
    verify()
    jobs=list(dfb())+list(sbm())
    assert len(jobs)==542
    data=[]; skipped=[]; raw=[]
    for i,x in enumerate(jobs):
        if i%70==0: print('scanning',i,x['suite'],x['language'],flush=True)
        info={k:x[k] for k in ('suite','language','category','case','source')}
        orig=scan(x['original'])
        included=[z for z in x['probes'] if z[2]=='core']
        for sites,v,reason in x['probes'] or [([],None,'no_label')]:
            if reason!='core':
                skipped.append(dict(**info,sites=str(sites),label=v,reason=reason))
        apis=scan(x['files']) if included else []
        head=dict(**info,original_hash=sha(x['original']),adapted_hash=sha(x['files']) if included else None,
                  original_apis=orig,adapted_apis=apis)
        raw.append(head)
        if not included:continue
        route='/api/bench' if x['language']=='php' else '/bench'
        matched=[a for a in apis if a['method']==('POST' if x['language'] in ('javascript','typescript') else 'GET') and a['path']==route]
        assert len(matched)<=1
        t=matched[0]['taint'] if matched else None
        status=t['status'] if t else ('missing_api' if not matched else 'missing_taint')
        findings=t['findings'] if t else []
        pred={(q['sink']['file'],q['sink']['line']) for q in findings if q['source']['field']=='email' and 'email' in q['source']['types'] and q['sink']['kind']=='log'}
        assert not (pred-{pos for s,_,_ in included for pos in s}),(info,pred,included)
        for sites,v,_ in included:
            detected=bool(pred.intersection(sites))
            result=('TP' if v else 'FP') if detected else ('FN' if v else 'TN')
            if status!='complete': result='U'
            data.append(dict(**info,sites='|'.join(f'{f}:{n}' for f,n in sites),expected=int(v),reported=int(detected),result=result,
                    status=status,reasons='|'.join(t.get('unresolved',[])) if t else ''))
    verify()
    writecsv('results',data)
    writecsv('excluded',skipped)
    Path('scans.json').write_text(json.dumps(dict(revisions={'sade':REV[SADE],'dfb':REV[DFB],'sbm':REV[SBM]},python=platform.python_version(),cases=raw),indent=2))
    print('Original APIs:',Counter((x['suite'],len(x['original_apis'])) for x in raw),'excluded',Counter(x['reason'] for x in skipped))
    assert len(data)==560 and len(skipped)==49
    metrics(data)
    from audit import audit
    audit(jobs,data,raw)
def metrics(data):
    groups=defaultdict(list)
    for a in data:
        k=a['suite']
        for g in ['all','category/'+a['category'],'status/'+a['status'],'language/'+a['language']]:
            groups[(k,g)].append(a)
    rows=[]
    for (suite,g),aa in sorted(groups.items()):
        c=Counter(a['result'] for a in aa)
        tp,fp,fn,tn,u=[c[x] for x in ('TP','FP','FN','TN','U')]
        ratio=lambda n,d: round(100*n/d,2) if d else None
        stats=dict(suite=suite,group=g,n=len(aa),TP=tp,FP=fp,FN=fn,TN=tn,U=u,
           precision_pct=ratio(tp,tp+fp),recall_pct=ratio(tp,tp+fn),f1_pct=ratio(2*tp,2*tp+fp+fn),
           positive_total=sum(int(a['expected']) for a in aa),positive_detected=sum(int(a['expected'])*int(a['reported']) for a in aa),
           negative_alerts=sum((1-int(a['expected']))*int(a['reported']) for a in aa),complete=sum(a['status']=='complete' for a in aa),partial=sum(a['status']=='partial' for a in aa),
           correct_confirmed_pct=ratio(tp+tn,len(aa)))
        rows.append(stats)
        if g=='all' or g.startswith(('language/','status/')):print(*stats.values())
    writecsv('summary',rows)
if __name__=='__main__':measure()
