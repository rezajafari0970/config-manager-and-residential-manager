#!/usr/bin/env python3
"""Finite same-stream measurements. No redirects, ads, clicks or IP forwarding.
The error-page IP is a report by the authenticated Ads TLS peer, not a signed
Google diagnostic contract. The second HTTP authority is recorded separately.
"""
import functools,hashlib,ipaddress,json,pathlib,re,struct,sys,time,uuid
def target_registry(values=None):
 if values is None:
  values=json.loads((pathlib.Path(__file__).resolve().parents[1]/'internal/egress/targets.json').read_text())
 if not isinstance(values,list) or not 1<=len(values)<=32:raise ValueError('target_registry_invalid')
 seen=set()
 for t in values:
  if not isinstance(t,dict) or not re.fullmatch(r'[a-z0-9.-]{1,253}',t.get('domain','')) or t['domain'] in seen or t.get('role') not in ('ads','control') or t.get('driver') not in ('google-peer','cloudflare-trace','ipify','https-reachability'):raise ValueError('target_registry_invalid')
  if t.get('when_ads_family',0) not in (0,6) or t.get('when_ads_family') and (t['role']!='control' or t.get('required')):raise ValueError('conditional_control_invalid')
  seen.add(t['domain'])
 return values
try:DEFAULT_TARGETS=target_registry()
except FileNotFoundError:DEFAULT_TARGETS=[]
DOMAINS=[t['domain'] for t in DEFAULT_TARGETS if t['role']=='ads']
CONTROLS=[t['domain'] for t in DEFAULT_TARGETS if t['role']=='control']
@functools.cache
def tls_context():
 # The supervisor imports the registry but never opens these TLS streams.
 import ssl
 context=ssl.create_default_context();context.set_alpn_protocols(['http/1.1'])
 return context
def digest(b):return hashlib.sha256(b).hexdigest()
def now():return int(time.time()*1000)
def authority(cert,name):
 for typ,value in cert.get('subjectAltName',[]):
  if typ=='DNS' and (value==name or value.startswith('*.') and name.count('.')==value.count('.') and name.endswith(value[1:])):return True
 return False
async def read_response(reader,close,head=False):
 header=await reader.readuntil(b'\r\n\r\n')
 if len(header)>32768:raise ValueError('header_limit')
 lines=header.decode('iso-8859-1').split('\r\n');status=int(lines[0].split()[1]);h={}
 for line in lines[1:]:
  if ':' in line:
   k,v=line.split(':',1);k=k.lower()
   if k in h and k in ('content-length','transfer-encoding','connection','location'):raise ValueError('duplicate_header')
   h[k]=v.strip()
 body=b''
 if head or status in (204,304):pass
 elif 100<=status<200:raise ValueError('interim_response')
 elif 'transfer-encoding' in h:
  if h['transfer-encoding'].lower()!='chunked' or 'content-length' in h:raise ValueError('ambiguous_framing')
  while True:
   line=await reader.readline()
   if len(line)>128:raise ValueError('chunk_limit')
   n=int(line.split(b';')[0],16)
   if n<0 or len(body)+n>65536:raise ValueError('body_limit')
   if n==0:
    trailers=0
    while True:
     line=await reader.readline();trailers+=len(line)
     if trailers>4096 or not line:raise ValueError('trailers_limit')
     if line==b'\r\n':break
    break
   body+=await reader.readexactly(n)
   if await reader.readexactly(2)!=b'\r\n':raise ValueError('chunk_framing')
 elif 'content-length' in h:
  n=int(h['content-length'])
  if not 0<=n<=65536:raise ValueError('body_limit')
  body=await reader.readexactly(n)
 elif close:
  while True:
   b=await reader.read(min(8192,65537-len(body)))
   if not b:break
   body+=b
   if len(body)>65536:raise ValueError('body_limit')
 else:raise ValueError('persistent_framing_missing')
 return status,h,body
def socks_target(domain,control_ipv4=None):
 if domain=='one.one.one.one':return b'\x04'+ipaddress.ip_address('2606:4700:4700::1111').packed
 host=domain.encode('ascii');return b'\x03'+bytes([len(host)])+host
async def measure(domain,variant,wave,timeout,control_ipv4=None,target=None):
 import asyncio,ssl
 target=target or next((t for t in DEFAULT_TARGETS if t['domain']==domain),None)
 if target is None:raise ValueError('target_driver_missing')
 context=tls_context()
 nonce=uuid.uuid4().hex;writer=None
 row=dict(domain=domain,variant=variant,wave=wave,at=now(),transport='tcp',nonce=nonce,connection=nonce,ip='',family=0,tls=False,same_stream=False,echo=False,actual_ads=False,code='unavailable',certificate='',response='',first_status=0,echo_status=0,diagnostic_authority=False,request_bytes=0,response_bytes=0,response_complete=False)
 try:
  async with asyncio.timeout(timeout):
   reader,writer=await asyncio.open_connection('127.0.0.1',10808,limit=32769)
   writer.write(b'\x05\x01\x00');await writer.drain()
   if await reader.readexactly(2)!=b'\x05\x00':raise ValueError('socks_greeting')
   address=socks_target(domain,control_ipv4);writer.write(b'\x05\x01\x00'+address+struct.pack('!H',443));await writer.drain()
   version,rep,_,typ=await reader.readexactly(4)
   if version!=5 or rep:raise ValueError('socks_connect')
   n={1:4,4:16}.get(typ)
   if typ==3:n=(await reader.readexactly(1))[0]
   if n is None:raise ValueError('socks_address')
   await reader.readexactly(n+2)
   await writer.start_tls(context,server_hostname=domain,ssl_handshake_timeout=timeout)
   tls=writer.get_extra_info('ssl_object');row.update(tls=True,certificate=digest(tls.getpeercert(binary_form=True)))
   async def get(host,path,close,method="GET"):
    request=(method+' '+path+' HTTP/1.1\r\nHost: '+host+'\r\nUser-Agent: Shen-Egress-Audit/3\r\nCache-Control: no-cache\r\nAccept-Encoding: identity\r\nConnection: '+('close' if close else 'keep-alive')+'\r\n\r\n').encode()
    writer.write(request);await writer.drain();row['request_bytes']+=len(request)
    result=await read_response(reader,close,method=="HEAD");row['response_bytes']+=len(result[2]);return result
   driver=target['driver']
   if driver=='google-peer':
    status,h,b=await get(domain,'/robots.txt',False);row.update(first_status=status,actual_ads=target['role']=='ads')
    if not 200<=status<500:raise ValueError('target_http_status')
    if h.get('connection','').lower()=='close':raise ValueError('ads_connection_closed')
    echo_host=domain if target.get('when_ads_family') else 'www.google.com'
    row['diagnostic_authority']=authority(tls.getpeercert(),echo_host)
    status,h,b=await get(echo_host,'/sorry/index?shen_probe='+nonce,True);row['echo_status']=status
    values=re.findall(rb'IP address:\s*([^<\s]+)',b)
    if len(values)!=1 or nonce.encode() not in b:raise ValueError('ads_echo_unavailable')
    value=values[0].decode('ascii');row['code']='ads_peer_reported' if target['role']=='ads' else 'google_control_peer_reported'
   elif driver in ('cloudflare-trace','ipify'):
    path=('/cdn-cgi/trace?shen_probe=' if driver=='cloudflare-trace' else '/?format=json&shen_probe=')+nonce
    status,h,b=await get(domain,path,True);row['first_status']=status
    if status!=200:raise ValueError('control_http_status')
    if driver=='cloudflare-trace':
     fields=dict(x.split('=',1) for x in b.decode().splitlines() if '=' in x)
     if fields.get('h')!=domain:raise ValueError('control_authority')
     value=fields['ip']
    else:value=json.loads(b)['ip']
    row['code']='control_echo'
   else:
    status,h,b=await get(domain,'/',True,'HEAD')
    row.update(first_status=status,same_stream=True,response=digest(b),response_complete=True,code='reachable_no_source')
    return row
   ip=ipaddress.ip_address(value)
   if not ip.is_global or ip.is_multicast or ip.is_reserved:raise ValueError('nonpublic_echo')
   if target.get('when_ads_family') and ip.version!=target['when_ads_family']:raise ValueError('control_family_mismatch')
   row.update(ip=str(ip),family=ip.version,same_stream=True,echo=True,response=digest(b),response_complete=True)
 except (TimeoutError,asyncio.TimeoutError):row['code']='connection_timeout'
 except ssl.SSLCertVerificationError:row['code']='tls_verification_failed'
 except ValueError as e:row['code']=str(e) if re.fullmatch('[a-z_]{1,48}',str(e)) else 'invalid_response'
 except Exception:row['code']='connection_failed'
 finally:
  if writer:writer.close()
 return row

def needs_pair_recovery(groups,required):
 # Scheduling hint only: Go remains the sole classification authority. An echo
 # alone is insufficient when Ads and its stable comparison use different IP
 # families. Repeat the whole paired set, never just the missing Ads endpoint.
 buckets={t['domain']:[r for g in groups for r in g if r['domain']==t['domain'] and r.get('echo')] for t in required}
 if any(len({r['wave'] for r in buckets[t['domain']]})<2 for t in required if t['role']=='ads'):return True
 controls=[t for t in required if t['role']=='control']
 for t in required:
  if t['role']!='ads':continue
  for a in buckets[t['domain']]:
   paired=set();shared=False
   for c in controls:
    rows=[r for r in buckets[c['domain']] if r.get('family')==a.get('family')]
    same=[r for r in rows if r['wave']==a['wave']]
    if any(r.get('ip') and r['ip']==a.get('ip') for r in same):shared=True
    if same and len({r.get('ip') for r in rows})==1 and len({r['wave'] for r in rows})>=2:paired.add(c['group'])
   if not shared and ('google-search' not in paired or len(paired)<2):return True
 return False
def missing_family_controls(samples,targets,conditional):
 # Additional comparison samples belong to this TCP variant and wave only.
 # A shared source already explains that observation without a second group.
 ads_domains={t['domain'] for t in targets if t['role']=='ads'}
 groups={t['domain']:t['group'] for t in targets if t['role']=='control' and t['driver']!='https-reachability'}
 result=[]
 for family in {t['when_ads_family'] for t in conditional}:
  rows=[r for r in samples if r.get('family')==family and r.get('echo') and r.get('tls') and r.get('same_stream') and r.get('ip')]
  ads={r['ip'] for r in rows if r.get('actual_ads') and r['domain'] in ads_domains}
  compared=[r for r in rows if r['domain'] in groups and not r.get('actual_ads')]
  if not ads.difference(r['ip'] for r in compared):continue
  present={groups[r['domain']] for r in compared}
  for t in conditional:
   if t['when_ads_family']!=family:continue
   google=t['group']=='google-search'
   if (google and 'google-search' not in present) or (not google and not present.difference({'google-search'})):
    result.append(t)
    present.add(t['group'])
 return result
async def session(req):
 import asyncio
 registry=target_registry(req.get('targets'));limit=asyncio.Semaphore(12)
 tls_context()  # Load trust roots before starting any observation deadlines.
 targets=[t for t in registry if not t.get('when_ads_family')]
 conditional=[t for t in registry if t.get('when_ads_family')]
 async def run(t,n):
  timeout=req.get('timeout',3)
  if n==start:timeout=req.get('first_timeout',timeout)
  async with limit:return await measure(t['domain'],req['variant'],n,timeout,req.get('control_ipv4'),t)
 async def wave(n,selected,delay=0):
  await asyncio.sleep(delay)
  rows=await asyncio.gather(*(run(t,n) for t in selected))
  missing=missing_family_controls(rows,selected,conditional)
  if missing:rows.extend(await asyncio.gather(*(run(t,n) for t in missing)))
  return rows
 start=req.get('start_wave',1);waves=req.get('waves',3)
 if not 1<=waves<=3:raise ValueError('wave_limit')
 if req.get('adaptive') and waves==3:
  if req.get('sequential'):
   groups=[await wave(start,targets),await wave(start+1,targets)]
  else:
   groups=list(await asyncio.gather(wave(start,targets),wave(start+1,targets,.15)))
  # Repeating an unsupported source observation cannot reveal an IP. Retain
  # both completed reachability observations and report their limited scope.
  required=[t for t in targets if t.get('required')]
  # Recovery must remeasure the comparison destinations in the SAME wave.
  # Repeating only a failed Ads request leaves its recovered observation unpaired.
  # Reachability-only destinations cannot supply source evidence by retrying.
  if needs_pair_recovery(groups,required+conditional):groups.append(await wave(start+2,required))
 elif req.get('sequential'):
  groups=[]
  for i in range(waves):groups.append(await wave(start+i,targets))
 else:groups=await asyncio.gather(*(wave(start+i,targets,i*.15) for i in range(waves)))
 return [row for rows in groups for row in rows]
if __name__=='__main__':
 import asyncio
 print(json.dumps(asyncio.run(session(json.load(sys.stdin)))))
