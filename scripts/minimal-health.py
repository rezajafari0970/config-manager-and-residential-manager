#!/usr/bin/env python3
"""Exact-byte bounded 64 KiB bidirectional health proof over the existing SOCKS core."""
import concurrent.futures,ipaddress,json,os,pathlib,subprocess,sys,tempfile,time
VERSION='minimal_health_v1'
SIZE=65536

def transfer(url,timeout,payload=None,size=SIZE,detail=False):
    args=['/usr/bin/curl','--noproxy','','--proxy','socks5h://127.0.0.1:10808',
          '--silent','--show-error','--connect-timeout',str(min(timeout,8)),
          '--max-time',str(timeout),'--max-filesize',str(size*2),'--output','/dev/null',
          '--write-out','%{json}\n%header{cf-meta-upload-bytes}','--header','Cache-Control: no-cache']
    if payload is not None:
        args+=['--header','Content-Type: application/octet-stream','--data-binary','@'+str(payload)]
    args.append(url)
    try:
        r=subprocess.run(args,capture_output=True,timeout=timeout+2,env={'PATH':'/usr/bin:/usr/sbin'})
        raw,_,ack=r.stdout.partition(b"\n")
        data=json.loads(raw)
        receipt=ack.strip().decode("ascii",errors="ignore")
        cf_upload=payload is not None and url.startswith("https://speed.cloudflare.com/")
        field='size_upload' if payload is not None else 'size_download'
        ok=r.returncode==0 and data.get('ssl_verify_result')==0 and data.get('http_code')==200 and data.get(field)==size
        if cf_upload:ok=ok and receipt==str(size)
        proof=f"{int(data.get('http_code',0))}-{int(float(data.get('time_total',0))*1000)}-{int(data.get(field,0))}-{r.returncode}-{int(data.get('ssl_verify_result')==0)}"
        proof += "-ack" if cf_upload and receipt==str(size) else "-noack"
        return (ok,proof) if detail else ok
    except (OSError,ValueError,subprocess.SubprocessError):
        return (False,"error") if detail else False

# Independent HTTPS witnesses. The response belongs to the exact running
# SOCKS tunnel, not the host's default network or a public Ads path.
EXIT_WITNESSES={
 'ipify':'https://api.ipify.org?format=json',
 'amazon':'https://checkip.amazonaws.com/',
 'ifconfig':'https://ifconfig.co/ip'}

def exit_witness(name,folder,timeout,wave=0,dual_stack=False):
    url='https://api64.ipify.org?format=json' if dual_stack and name=='ipify' and wave==1 else EXIT_WITNESSES[name]
    dest=pathlib.Path(folder)/('exit-'+name+'-'+str(wave))
    args=['/usr/bin/curl','-q','--proto','=https','--noproxy','','--proxy','socks5h://127.0.0.1:10808',
          '--silent','--show-error','--connect-timeout','3','--max-time',str(min(7,timeout)),
          '--max-filesize','128','--output',str(dest),'--write-out','%{json}',
          '--header','Cache-Control: no-store',url]
    try:
        r=subprocess.run(args,capture_output=True,timeout=min(7,timeout)+1,env={'PATH':'/usr/bin:/usr/sbin'})
        if r.returncode!=0:return None
        meta=json.loads(r.stdout)
        body=dest.read_bytes()
        if meta.get('ssl_verify_result')!=0 or int(meta.get('http_code',0))!=200 or not 0<len(body)<=128 or int(meta.get('size_download',-1))!=len(body):return None
        value=json.loads(body).get('ip') if name=='ipify' else body.decode('ascii').strip()
        ip=ipaddress.ip_address(value)
        if not ip.is_global:return None
        return {'provider':name,'ip':ip.compressed,'wave':wave}
    except (OSError,ValueError,TypeError,UnicodeError,subprocess.SubprocessError):return None

def exit_proof(pool,folder,timeout):
    # A second wave is performed only when destinations reveal different IPs.
    futures=[pool.submit(exit_witness,name,folder,min(7,timeout)) for name in EXIT_WITNESSES]
    observations=[v for v in (f.result() for f in futures) if v]
    if len({x['ip'] for x in observations})>1:
        primary={row['provider']:ipaddress.ip_address(row['ip']) for row in observations}
        v4=primary.get('ipify')
        v6=primary.get('ifconfig')
        # When two providers already agree on IPv4, let ipify's existing
        # retry corroborate an independent IPv6 observation if the tunnel can.
        corroborate_ipv6=(isinstance(v4,ipaddress.IPv4Address) and not v4.is_multicast and v4==primary.get('amazon')
                          and isinstance(v6,ipaddress.IPv6Address) and v6.ipv4_mapped is None
                          and v6.is_global and not v6.is_multicast)
        second=[]
        for name in EXIT_WITNESSES:
            options={'dual_stack':True} if name=='ipify' and corroborate_ipv6 else {}
            second.append(pool.submit(exit_witness,name,folder,min(7,timeout),1,**options))
        observations.extend(v for v in (f.result() for f in second) if v)
    # Receipt evidence only accepts ASCII-safe codes of <=80 characters.
    # Each witness therefore occupies one bounded value; no JSON or secrets
    # are serialized into the shared conversion receipt.
    result={'network_exit_version':'v4','network_exit_status':'observed' if len({x['provider'] for x in observations})>=2 else 'insufficient'}
    for row in observations:
        ip=ipaddress.ip_address(row['ip'])
        result['network_exit_'+row['provider']+'_'+str(row['wave'])]=('v4' if ip.version==4 else 'v6')+ip.packed.hex()
    return result

ROUTES={
 'instagram':('https://www.instagram.com/','https://www.instagram.com/accounts/login/'),
 'telegram':('https://telegram.org/','https://web.telegram.org/'),
 'google':('https://www.google.com/generate_204','https://connectivitycheck.gstatic.com/generate_204'),
 'twitter':('https://x.com/','https://twitter.com/')}

def route_check(name,urls,timeout):
    # No redirect following: only an actual verified response from the chosen host counts.
    # Two bounded attempts share a single wall-clock budget.
    deadline=time.monotonic()+timeout
    details=[]
    for url in urls:
        remaining=deadline-time.monotonic()
        if remaining<0.5:break
        budget=min(remaining,max(1,timeout/2))
        args=['/usr/bin/curl','--noproxy','','--proxy','socks5h://127.0.0.1:10808','--proto','=https','--silent','--show-error','--connect-timeout',str(min(budget,4)),'--max-time',str(budget),'--range','0-4095','--max-filesize','2097152','--output','/dev/null','--write-out','%{json}',url]
        try:
            r=subprocess.run(args,capture_output=True,timeout=budget+0.5,env={'PATH':'/usr/bin:/usr/sbin'})
            d=json.loads(r.stdout);code=int(d.get('http_code',0));size=int(d.get('size_download',0));ms=int(float(d.get('time_total',0))*1000);tls=d.get('ssl_verify_result')==0
            ok=r.returncode==0 and tls and (code==204 and size==0 if name=='google' else code in (200,206) and size>0)
            details.append(f'{code}-{ms}-{size}-{r.returncode}-{int(tls)}')
            if ok:return 'passed','_'.join(details)
        except (OSError,ValueError,TypeError,subprocess.SubprocessError):details.append('error')
    return 'failed','_'.join(details) or 'budget_exhausted'

def run(timeout):
    timeout=max(8,min(30,int(timeout)))
    with tempfile.TemporaryDirectory(prefix='minimal-health-',dir='/dev/shm') as folder:
        payload=pathlib.Path(folder)/'upload.bin'
        payload.write_bytes(os.urandom(SIZE));payload.chmod(0o600)
        with concurrent.futures.ThreadPoolExecutor(max_workers=11) as pool:
            large=pathlib.Path(folder)/'large.bin';large.write_bytes(os.urandom(1048576));large.chmod(0o600)
            base='https://ams.speedtest.clouvider.net/backend/'
            legs={}
            for provider,dl,ul in [('cf','https://speed.cloudflare.com/__down?bytes=1048576','https://speed.cloudflare.com/__up'),('ls',base+'garbage.php?ckSize=1',base+'empty.php')]:
                legs[provider+'_down']=pool.submit(transfer,dl+'&nonce='+str(time.time_ns()),timeout,None,1048576,True)
                legs[provider+'_up']=pool.submit(transfer,ul,timeout,large,1048576,True)
            routes={name:pool.submit(route_check,name,url,min(timeout,10)) for name,url in ROUTES.items()}
            # Coordinate in the caller so all eleven workers are available for HTTP requests.
            exit_results=exit_proof(pool,folder,timeout)
            route_results={}
            for name,f in routes.items():
                status,detail=f.result()
                route_results['network_route_'+name]=status
                route_results['network_detail_'+name]=detail[:80]
            for name,f in legs.items():
                ok,proof=f.result()
                route_results['network_bytes_'+name]='1048576' if ok else '0'
                route_results['network_transfer_'+name]=proof
            route_results.update(exit_results)
            download=any(route_results['network_bytes_'+k]=='1048576' for k in ('cf_down','ls_down'))
            upload=any(route_results['network_bytes_'+k]=='1048576' for k in ('cf_up','ls_up'))
    return dict(**route_results,network_route_version="v32",minimal_health_version="minimal_health_v2",minimal_download='passed' if download else 'failed',
                minimal_upload='passed' if upload else 'failed',
                minimal_download_bytes=str(1048576) if download else '0',
                minimal_upload_bytes=str(1048576) if upload else '0')

if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit('timeout required')
    print(json.dumps(run(int(sys.argv[1]))))
