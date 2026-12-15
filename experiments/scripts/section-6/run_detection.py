import argparse, csv, getpass, hashlib, json, os, re, shutil, signal, socket, subprocess, sys, time
from pathlib import Path
from playwright.sync_api import sync_playwright
ROOT=Path(os.environ["CYBERDOME_EXPERIMENT_ROOT"]).expanduser().resolve()
REPO=Path(__file__).resolve().parents[3]
BASE=ROOT/'section-7/baseline/runtime-data'
OUT=ROOT/'section-6/scenario-3-extension'
DATA=REPO/'data'
PORTS=(5000,8001,8002,8003,8004)
HASH='5efdc92ffab443627ebd81476ce1f46a7889705603a0d318bbebc262667d9e9c'
URL='http://localhost:5000'
def dump(p,x):
    p.write_text(json.dumps(x,indent=2))
def listening(p):
    with socket.socket() as s:
        s.settimeout(.3); return s.connect_ex(('127.0.0.1',p))==0
def check_idle():
    if any(map(listening,PORTS)): raise RuntimeError('CyberDome ports occupied')
def wait_ports(ports,proc):
    for _ in range(120):
        if proc.poll() is not None: raise RuntimeError('Service exited')
        if all(map(listening,ports)): return
        time.sleep(.5)
    raise RuntimeError('Startup timeout')
def stop(proc):
    if proc is None: return
    try: os.killpg(proc.pid,signal.SIGINT)
    except ProcessLookupError: pass
    try: proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid,signal.SIGTERM); proc.wait(timeout=10)
def rows(p):
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]
def run(name,rpm,username,password,pilot=False):
    check_idle()
    if hashlib.sha256((BASE/'risk_profiles.json').read_bytes()).hexdigest()!=HASH: raise RuntimeError('Baseline hash mismatch')
    cfg=REPO/'policyConfiguration.yml'
    if not re.search(r'^riskMode:\s*adaptive\s*$',cfg.read_text(),re.M): raise RuntimeError('Expected adaptive mode')
    d=OUT/('pilots' if pilot else 'runs')/name; d.mkdir(parents=True,exist_ok=False)
    shutil.copytree(DATA,d/'previous-runtime-data'); shutil.copy2(cfg,d/'policyConfiguration.yml')
    shutil.copytree(BASE,DATA,dirs_exist_ok=True)
    subprocess.run(['diff','-qr',str(BASE),str(DATA)],check=True)
    env=os.environ.copy(); env.pop('CYBERDOME_LAB_MODE',None); env.pop('CYBERDOME_TEST_COUNTRY',None); env['PYTHON_BIN']=sys.executable; env['CYBERDOME_AUTHZ_METRICS']=str(d/'authorization_latency.csv')
    engines=web=None; records=[]; error=None; started=None
    try:
        with (d/'engines.log').open('w') as el,(d/'web.log').open('w') as wl:
            engines=subprocess.Popen(['bash','scripts/runAll.sh'],cwd=REPO,env=env,stdout=el,stderr=subprocess.STDOUT,start_new_session=True)
            wait_ports((8001,8002,8003),engines)
            web=subprocess.Popen(['bash','scripts/runWebUI.sh'],cwd=REPO,env=env,stdout=wl,stderr=subprocess.STDOUT,start_new_session=True)
            wait_ports((5000,),web)
            with sync_playwright() as p:
                browser=p.webkit.launch(headless=False)
                context=browser.new_context(); page=context.new_page(); page.goto(URL+'/login'); page.locator('#username').fill(username); page.locator('#password').fill(password); page.locator('#kc-login').click(); page.wait_for_url(URL+'/home',timeout=30000)
                if not re.search(r'\bbob\b',page.locator('#username').inner_text(),re.I) or 'researcher' not in page.locator('#userRole').inner_text().lower(): raise RuntimeError('Unexpected identity')
                # API requests share browser cookies, but never follow authentication redirects.
                def request(phase,i):
                    t=time.monotonic(); r=context.request.get(URL+'/resource-1',max_redirects=0,timeout=15000,headers={'Cache-Control':'no-store'}); h=r.headers
                    row={'phase':phase,'number':i,'offset_s':None if started is None else t-started,'status':r.status,'id':h.get('x-cyberdome-request-id'),'decision':h.get('x-cyberdome-decision'),'policy':h.get('x-cyberdome-policy'),'risk':h.get('x-cyberdome-risk'),'step_up':h.get('x-cyberdome-step-up'),'latency_ms':(time.monotonic()-t)*1000}; records.append(row); dump(d/'client.json',records); r.dispose(); return row
                for i in range(10):
                    r=request('warmup',i+1)
                    if r['status']!=200 or r['decision']!='ALLOW': raise RuntimeError('Unexpected warmup outcome')
                started=time.monotonic()
                for i in range(rpm):
                    slot=started+i*60/rpm; time.sleep(max(0,slot-time.monotonic()))
                    if time.monotonic()>=slot+60/rpm: raise RuntimeError('Missed scheduling slot')
                    r=request('measured',i+1)
                    if r['decision'] in ('STEP_UP','STEP_UP_REQUIRED','DENY') or r['status'] in (302,303,307,308,401,403):
                        # Stop rather than bypass or repeatedly challenge authentication.
                        break
                    if r['status']!=200 or r['decision']!='ALLOW': raise RuntimeError('Unexpected response')
                browser.close()
    except Exception as e:
        error=type(e).__name__
    finally:
        try: stop(web)
        finally: stop(engines)
        deadline = time.monotonic() + 30
        while any(map(listening, PORTS)):
            if time.monotonic() >= deadline:
                raise RuntimeError('Shutdown timeout')
            time.sleep(0.5)
        check_idle()
        shutil.copytree(DATA,d/'final-runtime-data')
        dump(d/'client.json',records)
    dump(d/'metadata.json',{'run':name,'target_rpm':rpm,'baseline_sha256':HASH,'error':error,'pilot':pilot,'transport':'Playwright APIRequestContext, sequential, no redirects','warmup':10})
    result=analyze(d); print(json.dumps(result,indent=2),flush=True)
    if error or not result['verified'] or not result['complete']: raise RuntimeError('Run incomplete or unverified; inspect archived evidence before continuing')
def analyze(d):
    m=json.loads((d/'metadata.json').read_text()); c=json.loads((d/'client.json').read_text()); f=d/'final-runtime-data'
    def index(file,key,filter_fn=lambda x:True):
        old=rows(BASE/file); new=rows(f/file)
        if new[:len(old)]!=old: raise RuntimeError('Log baseline prefix changed')
        out={}
        for x in new[len(old):]:
            if filter_fn(x) and x.get(key) is not None:
                k=str(x[key]);
                if k in out: raise RuntimeError('Duplicate request ID')
                out[k]=x
        return out
    a=index('access_requests.jsonl','ID'); r=index('risk_events.jsonl','request_id'); u=index('audit.log','request_id',lambda x:x.get('decided_by')=='Policy Engine')
    measured=[x for x in c if x['phase']=='measured']; ids=[str(x['id']) for x in c]; verified=len(ids)==len(set(ids)) and set(ids)==set(a)==set(r)==set(u)
    scores=[r[str(x['id'])]['risk'] for x in measured if str(x['id']) in r]; n=len(scores); detected=sum(s>=.3 for s in scores)
    result={'run':m['run'],'target_rpm':m['target_rpm'],'attempted':len(measured),'scored':n,'detected':detected,'detection_pct':100*detected/n if n else None,'max_risk':max(scores,default=None),'mean_risk':sum(scores)/n if n else None,'verified':verified,'complete':verified and n==m['target_rpm'] and not m['error'],'error':m['error']}
    dump(d/'analysis.json',result); return result
if __name__=='__main__':
    p=argparse.ArgumentParser(); g=p.add_mutually_exclusive_group(required=True); g.add_argument('--pilot',action='store_true'); g.add_argument('--all',action='store_true'); g.add_argument('--analyze',action='store_true'); args=p.parse_args()
    if args.analyze:
        results=[analyze(d) for d in sorted((OUT/'runs').iterdir()) if (d/'metadata.json').exists()]; print(json.dumps(results,indent=2))
        if results:
            with (OUT/'analysis/results.csv').open('x') as f:
                w=csv.DictWriter(f,fieldnames=list(results[0])); w.writeheader(); w.writerows(results)
    else:
        if args.all:
            pilot=OUT/'pilots/B-detection-pilot-01/analysis.json'
            if not pilot.exists() or not json.loads(pilot.read_text())['complete']: raise SystemExit('Verified complete pilot required')
        username=input('Keycloak username: ').strip(); password=getpass.getpass('Keycloak password: ')
        if args.pilot: run('B-detection-pilot-01',20,username,password,True)
        else:
            for rep,rates in [(1,[20,100,200]),(2,[200,100,20])]:
                for rpm in rates:
                    name = f'B-detection-{rpm}-{rep:02}'
                    existing = OUT / 'runs' / name
                    if existing.exists():
                        result = analyze(existing)
                        if result['verified'] and result['complete']:
                            print(f'Skipping verified run: {name}')
                            continue
                        raise RuntimeError(f'Incomplete existing run: {name}')
                    run(name,rpm,username,password)
