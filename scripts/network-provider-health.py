#!/usr/bin/env python3
# Infrastructure-only monitor; never used as a tunnel receipt.
import concurrent.futures,json,os,pathlib,subprocess,tempfile,time
SIZE=1048576
BASE='https://ams.speedtest.clouvider.net/backend/'
URLS={'cf_down':'https://speed.cloudflare.com/__down?bytes=1048576','cf_up':'https://speed.cloudflare.com/__up','ls_down':BASE+'garbage.php?ckSize=1','ls_up':BASE+'empty.php'}
def check(item):
 k,u=item;up=k.endswith('_up');args=['/usr/bin/curl','-q','--noproxy','*','--proto','=https','--silent','--show-error','--max-time','15','--max-filesize','2097152','-o','/dev/null','-w','%{json}\n%header{cf-meta-upload-bytes}']
 if up:args+=['--data-binary','@-']
 try:
  r=subprocess.run(args+[u],input=os.urandom(SIZE) if up else None,capture_output=True,timeout=17,env={'PATH':'/usr/bin:/usr/sbin'});raw,_,ack=r.stdout.partition(b'\n');d=json.loads(raw);size=d.get('size_upload' if up else 'size_download');ok=r.returncode==0 and d.get('ssl_verify_result')==0 and d.get('http_code')==200 and size==SIZE
  if k=='cf_up':ok=ok and ack.strip()==str(SIZE).encode()
  return k,{'ok':ok,'http':d.get('http_code'),'bytes':size,'receipt':ack.strip().decode('ascii','ignore') if k=='cf_up' else None}
 except Exception:return k,{'ok':False,'error':'probe_failed'}
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as p: result=dict(p.map(check,URLS.items()))
path=pathlib.Path('/var/lib/config-repair/network-provider-health.json');previous=path.read_text() if path.exists() else '';fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.provider-health-');os.close(fd);pathlib.Path(tmp).write_text(json.dumps({'checked':int(time.time()),'providers':result}));os.replace(tmp,path);print(json.dumps(result))

# Only reschedule affected ordinary jobs on a confirmed recovery; never grant health.
import sqlite3
try:
 old=json.loads(previous) if previous else {}
 recovered=[k for k,v in result.items() if v.get('ok') and old.get('providers',{}).get(k,{}).get('ok') is False]
 if recovered:
  with sqlite3.connect('/var/lib/config-repair/panel.db',timeout=10) as db:
   for k in recovered:
    db.execute("UPDATE conversion_jobs SET next_run=0 WHERE token='' AND hash IN (SELECT hash FROM conversion_evidence WHERE json_extract(metadata,'$.checks.network_bytes_"+k+"')='0') AND hash IN (SELECT m.raw_hash FROM memberships m JOIN artifacts a ON a.id=m.artifact_id JOIN sources s ON s.id=m.source_id WHERE s.enabled=1 AND a.expires>?)",(int(time.time()*1000),))
except (OSError,ValueError,sqlite3.Error) as e:print('recovery scheduling failed:',type(e).__name__)
