#!/usr/bin/env python3
"""Publish an exact already-signed artifact. Does not read or use signing keys."""
import base64,datetime,hashlib,importlib.util,json,os,subprocess,time,urllib.request
from pathlib import Path
REPO='JMosh89/Walkcraft-Descargas';TAG='v0.9.42';ROOT='release-data/v0.9.42';ASSET='Walkcraft-Android-0.9.42-Normal.apk'
spec=importlib.util.spec_from_file_location('delta272','delta.py');D=importlib.util.module_from_spec(spec);spec.loader.exec_module(D)
phase='initialization';result={'status':'FAILED','tag':TAG,'repository':REPO}
def gh(args,check=True):
 p=subprocess.run(['gh',*args],capture_output=True,text=True)
 if check and p.returncode:raise RuntimeError('GitHub operation failed: '+p.stderr.strip()[:800])
 return p
def api(path):return json.loads(gh(['api',path]).stdout)
def main_json(path):
 entry=api('repos/'+REPO+'/contents/'+path+'?ref=main')
 return json.loads(base64.b64decode(entry['content']))
def require_current_candidate(start):
 live=main_json(ROOT+'/start.json')
 if live!=start or live.get('publish') is not True:raise RuntimeError('The current candidate is not authorized to publish')
 feed=main_json('latest.json')
 if (feed.get('channel'),feed.get('versionCode'),feed.get('sha256'))!=('normal',72,'abf45f1870137450725eddbb701b417237ef24fae5151fca2f4762b6efe0abeb'):
  raise RuntimeError('The current public channel has changed')
def mutate(method,path,data):
 Path('request.json').write_text(json.dumps(data));return json.loads(gh(['api','--method',method,path,'--input','request.json']).stdout)
def download(url,path):
 with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'Walkcraft-release-verifier/0.9.42'}),timeout=120) as src,open(path,'wb') as target:
  if src.status!=200:raise RuntimeError('Download did not return200')
  for block in iter(lambda:src.read(1048576),b''):target.write(block)
def record(data):
 name=ROOT+'/result.json';p=gh(['api','repos/'+REPO+'/contents/'+name],False);body={'message':'Record verified Walkcraft 0.9.42 publication','content':base64.b64encode((json.dumps(data,indent=2)+'\n').encode()).decode(),'branch':'main'}
 if p.returncode==0:body['sha']=json.loads(p.stdout)['sha']
 mutate('PUT','repos/'+REPO+'/contents/'+name,body)
try:
 start=json.loads(Path('start.json').read_text());patch=D.read_patch('patch.b64')
 if start.get('publish') is not True:raise RuntimeError('Publication not requested')
 if os.environ.get('GITHUB_REPOSITORY')!=REPO or start['tag']!=TAG or start['output']!=patch['output']:raise RuntimeError('Release identity mismatch')
 if hashlib.sha256(Path('patch.b64').read_text().strip().encode()).hexdigest()!=start['patch_sha256']:raise RuntimeError('Patch transfer mismatch')
 phase='tested-artifact'
 if not Path('qa-passed.json').is_file():raise RuntimeError('Falta la prueba Android de esta ejecución')
 if json.loads(Path('qa-passed.json').read_text())['sha256'] != start['output']['sha256']:raise RuntimeError('Tested APK mismatch')
 if D.sha_file(ASSET)!=start['output']['sha256']:raise RuntimeError('Artifact hash mismatch')
 require_current_candidate(start)
 notes=Path('notes.md').read_text();marker='APK SHA-256: '+start['output']['sha256'];body=notes+'\n\n'+marker+'\n'
 phase='draft-creation';endpoint='repos/'+REPO+'/releases/tags/'+TAG;releases=api('repos/'+REPO+'/releases?per_page=100');existing=next((r for r in releases if r['tag_name']==TAG),None);p=gh(['api',endpoint],False)
 if existing is not None or p.returncode==0:
  release=existing if existing is not None else json.loads(p.stdout)
  if marker not in release.get('body',''):raise RuntimeError('Existing release belongs to different artifact; refusing overwrite')
 elif 'HTTP 404' in p.stderr:
  release=mutate('POST','repos/'+REPO+'/releases',{'tag_name':TAG,'target_commitish':os.environ['GITHUB_SHA'],'name':'Walkcraft 0.9.42 — Comida del Taller','body':body,'draft':True,'prerelease':False})
 else:raise RuntimeError('Unable to inspect destination release')
 phase='asset-upload';matches=[a for a in release['assets'] if a['name']==ASSET]
 if len(matches)>1:raise RuntimeError('Duplicate matching release assets')
 if not matches:
  if not release['draft']:raise RuntimeError('Refusing to modify an already published release without its expected APK')
  gh(['release','upload',TAG,ASSET,'--repo',REPO])
 phase='authenticated-download-verification';Path('verify').mkdir(exist_ok=True);gh(['release','download',TAG,'--pattern',ASSET,'--dir','verify','--repo',REPO,'--clobber'])
 if D.sha_file(Path('verify')/ASSET)!=start['output']['sha256']:raise RuntimeError('Uploaded APK differs from local signed artifact')
 phase='publication';endpoint='repos/'+REPO+'/releases/'+str(release['id']);release=api(endpoint)
 if release['draft']:
  require_current_candidate(start)
  release=mutate('PATCH','repos/'+REPO+'/releases/'+str(release['id']),{'draft':False,'prerelease':False,'make_latest':'true'})
 phase='public-anonymous-download-verification';release=api(endpoint);asset=next(a for a in release['assets'] if a['name']==ASSET);url=asset['browser_download_url']
 expected_url='https://github.com/'+REPO+'/releases/download/'+TAG+'/'+ASSET
 if release['draft'] or release['prerelease'] or url!=expected_url or asset['state']!='uploaded' or asset['size']!=start['output']['size']:
  raise RuntimeError('Public APK metadata mismatch')
 for attempt in range(3):
  try:
   download(url,'public.apk')
   if Path('public.apk').stat().st_size!=start['output']['size'] or D.sha_file('public.apk')!=start['output']['sha256']:
    raise RuntimeError('Public download hash or size mismatch')
   break
  except Exception:
   if attempt==2:raise
   time.sleep(3*(attempt+1))
 result={'status':'PUBLIC_DOWNLOAD_VERIFIED','repository':REPO,'tag':TAG,'release_id':release['id'],'release_url':release['html_url'],'asset_id':asset['id'],'asset_url':url,'sha256':D.sha_file('public.apk'),'size_bytes':Path('public.apk').stat().st_size,'anonymous_download_verified':True,'source_commit':os.environ['GITHUB_SHA'],'published_at':release['published_at'],'verified_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'feed_modified':False,'signing_key_used':False}
except Exception as e:
 result.update(phase=phase,error=str(e)[:1000]);raise
finally:
 try:record(result)
 finally:print(json.dumps(result,sort_keys=True))

