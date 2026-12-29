"""Public-only mirror. No credentials to the origin and no signing private keys."""
import base64, hashlib, hmac, json, os, re, subprocess, tempfile, time
from pathlib import Path
from urllib.request import Request, build_opener, HTTPRedirectHandler

SITE = 'https://fox-hub-widgets.krenovikin.chatgpt.site'
ROOT = Path(__file__).resolve().parent
REPO = 'krenovikin-crypto/FoxHub-downloads'
MAX = 48 * 1024 * 1024
FIELDS = {'id','target','kind','version','sha256','bytes','filename','review_ref'}
GUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,80}')
HEX = re.compile('[0-9a-f]{64}')
AUTO_EXPIRY = 1829692800
BLOCKED = {'ad9e61bc20601f285cabd6ce3bb498a29194df600d23de868dd2c6e34167e1e5','0b670c249d0a8c39b424945ae868ea2f5d1ced0aa1c34254713e2baf9f3a4561','fced857fb2ba76416e52142548f1d54eaa94151f3a28f724d4d435359aea1a94'}

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def read(path, limit):
    if path not in ('/api/catalog','/api/release-policy-v2') and not re.fullmatch('/download/'+GUID.pattern,path):
        raise ValueError('Not a public endpoint')
    request = Request(SITE+path, headers={'User-Agent':'FoxHub public mirror','Accept':'*/*'})
    with build_opener(NoRedirect()).open(request, timeout=90) as response:
        data = response.read(limit+1)
    if len(data)>limit:
        raise ValueError('Public response too large')
    return data

def strict(raw):
    def pairs(xs):
        result={}
        for k,v in xs:
            if k in result: raise ValueError('Duplicate JSON field')
            result[k]=v
        return result
    return json.loads(raw, object_pairs_hook=pairs)

def verify(key, payload, sig):
    if key.get('exponent')!=65537 or not re.fullmatch('[89abcdef][0-9a-f]{766}[13579bdf]',key.get('modulus','')) or len(sig)!=384:
        return False
    n=int(key['modulus'],16)
    if int.from_bytes(sig,'big')>=n: return False
    suffix=bytes.fromhex('3031300d060960864801650304020105000420')+hashlib.sha256(payload).digest()
    encoded=b'\x00\x01'+b'\xff'*(384-len(suffix)-3)+b'\x00'+suffix
    return hmac.compare_digest(pow(int.from_bytes(sig,'big'),65537,n).to_bytes(384,'big'),encoded)

def valid_row(r):
    return (isinstance(r,dict) and set(r)==FIELDS and all(isinstance(r[k],str) for k in FIELDS-{'bytes'})
            and GUID.fullmatch(r['id']) and ID.fullmatch(r['target']) and r['kind'] in ('install','update')
            and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,40}',r['version'])
            and HEX.fullmatch(r['sha256']) and r['sha256'] not in BLOCKED and type(r['bytes']) is int
            and 4<=r['bytes']<=MAX and 1<=len(r['filename'])<=180
            and not re.search(r'[\\/\x00-\x1f]',r['filename']) and re.search(r'\.(msi|zip|html|exe)$',r['filename'],re.I)
            and 1<=len(r['review_ref'].strip())<=len(r['review_ref'])<=300
            and (r['target']!='hub' or (r['kind']=='install' and r['filename'].lower().endswith('.msi') and re.fullmatch(r'\d{1,3}\.\d{1,3}\.\d{1,5}',r['version']))))

def verified(raw, now=None):
    wrapper=strict(raw)
    if set(wrapper)!={'payload','signature'}: raise ValueError('Invalid policy envelope')
    payload=base64.b64decode(wrapper['payload'],validate=True)
    sig=base64.b64decode(wrapper['signature'],validate=True)
    root=verify(strict((ROOT/'public-release-key.json').read_bytes()),payload,sig)
    auto=verify(strict((ROOT/'automatic-release-key.json').read_bytes()),payload,sig)
    if not(root or auto): raise ValueError('Untrusted policy signature')
    p=strict(payload)
    now=int(time.time()) if now is None else now
    if (set(p)!={'schema','product','channel','sequence','issued_at','expires_at','releases'} or p['schema']!=1
        or p['product']!='Fox Hub' or p['channel']!='public'
        or any(type(p[k]) is not int for k in ('sequence','issued_at','expires_at'))
        or not 1<=p['sequence']<=2**53-1 or not p['issued_at']<=now+300 or not now<p['expires_at']
        or not 0<p['expires_at']-p['issued_at']<=30*86400
        or (not root and (p['sequence']<5 or p['expires_at']>AUTO_EXPIRY))
        or not isinstance(p['releases'],list) or len(p['releases'])>500 or not all(valid_row(r) for r in p['releases'])
        or len({r['id'] for r in p['releases']})!=len(p['releases'])):
        raise ValueError('Only valid current public policies are accepted')
    return p,hashlib.sha256(payload).hexdigest()

def select(catalog, policy):
    if not isinstance(catalog.get('widgets'),list) or not isinstance(catalog.get('releases'),list):
        raise ValueError('Invalid public catalog')
    widgets={w['id']:w for w in catalog['widgets'] if isinstance(w,dict) and ID.fullmatch(str(w.get('id','')))}
    approved={r['id']:r for r in policy['releases']}
    rows=[]; seen=set(); used=set()
    for r in catalog['releases']:
        if not isinstance(r,dict) or 'privateWidget' in r or r.get('id') not in approved: continue
        a=approved[r['id']]
        if any(r.get(k)!=a[k] for k in FIELDS-{'review_ref'}) or r.get('url')!='/download/'+a['id']:
            raise ValueError('Published release differs from signed policy')
        wid=r.get('widgetId')
        if (wid not in widgets and not (wid=='hub' and a['target']=='hub')) or a['id'] in seen: raise ValueError('Duplicate or missing public widget')
        seen.add(a['id'])
        if wid in widgets: used.add(wid)
        rows.append({**{k:a[k] for k in FIELDS-{'review_ref'}},'widgetId':wid,'label':str(r.get('label',widgets.get(wid,{}).get('name',wid)))[:180],'url':r['url']})
    # Deliberately omit admin status, source links, unpublished and personal widgets.
    return {'widgets':[{k:str(widgets[wid].get(k,''))[:1000] for k in ('id','name','desc','category')} for wid in sorted(used)],'releases':rows}

def asset_name(r): return r['id']+Path(r['filename']).suffix.lower()

def stage(directory, raw, catalog, policy):
    selected=select(catalog,policy)
    if not selected['releases']: raise ValueError('No currently published approved files')
    for r in selected['releases']:
        data=read(r['url'],r['bytes'])
        if len(data)!=r['bytes'] or hashlib.sha256(data).hexdigest()!=r['sha256']:
            raise ValueError('Package hash/length mismatch: '+r['id'])
        (directory/asset_name(r)).write_bytes(data)
        print('Verified',r['target'],r['version'],r['kind'],flush=True)
    (directory/'catalog.json').write_text(json.dumps(selected,ensure_ascii=False,separators=(',',':')),encoding='utf-8')
    (directory/'release-policy.json').write_bytes(raw)
    # Reject publication if newly withdrawn or changed during downloads.
    latest=read('/api/release-policy-v2',512*1024)
    if verified(latest)[1]!=verified(raw)[1] or select(strict(read('/api/catalog',3*1024*1024)),policy)!=selected:
        raise ValueError('Origin catalog changed during sync; retry in next run')
    return selected

def gh(*args,check=True):
    return subprocess.run(['gh',*args,'--repo',REPO],capture_output=True,text=True,check=check)

def main():
    raw=read('/api/release-policy-v2',512*1024)
    policy,digest=verified(raw)
    tag='public-'+str(policy['sequence'])+'-'+digest[:16]
    if os.environ.get('FOX_MIRROR_VALIDATE_ONLY')=='1':
        with tempfile.TemporaryDirectory() as tmp:
            stage(Path(tmp),raw,strict(read('/api/catalog',3*1024*1024)),policy)
        return
    if os.environ.get('GITHUB_REPOSITORY')!=REPO: raise ValueError('Wrong mirror repository')
    current=gh('release','view','--json','tagName,isDraft',check=False)
    if current.returncode==0:
        l=strict(current.stdout);match=re.fullmatch(r'public-(\d+)-([0-9a-f]{16})',l['tagName'])
        if not match or int(match[1])>policy['sequence'] or (int(match[1])==policy['sequence'] and l['tagName']!=tag):
            raise ValueError('Refusing to roll back or replace a publication')
        if l['tagName']==tag and not l['isDraft']:
            print('Current signed catalog already mirrored');return
    elif 'release not found' not in current.stderr.lower() and 'http 404' not in current.stderr.lower():
        raise RuntimeError('Cannot establish current release: '+current.stderr[:300])
    with tempfile.TemporaryDirectory() as tmp:
        directory=Path(tmp)
        selected=stage(directory,raw,strict(read('/api/catalog',3*1024*1024)),policy)
        notes=directory/'notes.md'
        notes.write_text('Automatically mirrored from the signed public Fox Hub catalog.\n\n'+'\n'.join('- '+r['label']+' '+r['version']+' ('+r['kind']+'): '+asset_name(r) for r in selected['releases']),encoding='utf-8')
        assets=[str(p) for p in directory.iterdir() if p!=notes]
        existing=gh('release','view',tag,'--json','isDraft',check=False)
        if existing.returncode==0:
            if not strict(existing.stdout)['isDraft']: raise ValueError('Existing publication is immutable')
            gh('release','upload',tag,*assets,'--clobber')
        else:
            gh('release','create',tag,*assets,'--draft','--target',os.environ['GITHUB_SHA'],'--title','Fox Hub public catalog '+str(policy['sequence']),'--notes-file',str(notes))
        # Verify the draft contains exactly the expected assets before making it latest.
        draft=strict(gh('release','view',tag,'--json','isDraft,assets').stdout)
        expected={Path(p).name:Path(p).stat().st_size for p in assets}
        if not draft['isDraft'] or {a['name']:a['size'] for a in draft['assets']}!=expected:
            raise ValueError('Incomplete release assets')
        if verified(read('/api/release-policy-v2',512*1024))[1]!=digest:
            raise ValueError('Origin changed before publishing; leave as draft')
        gh('release','edit',tag,'--draft=false','--latest')
        print('Published',tag,len(selected['releases']),'packages')

if __name__=='__main__': main()
