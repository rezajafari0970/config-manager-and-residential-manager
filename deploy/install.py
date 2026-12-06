#!/usr/bin/env python3
"""Root-only, bounded installer. Private state is never part of the source tree."""
import base64, contextlib, fcntl, hashlib, importlib.util, ipaddress, json, os, pathlib, pwd, re, secrets, shutil, socket, sqlite3, stat, subprocess, sys, tarfile, tempfile, time, urllib.request, zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
OPT=pathlib.Path('/opt/config-repair'); ETC=pathlib.Path('/etc/config-repair'); DATA=pathlib.Path('/var/lib/config-repair')
SERVICES=['config-repair','config-repair-prober','config-repair-egress']
DATA_UPDATERS=['config-repair-country-update','config-repair-network-update']
MARKER=OPT/'installer.json'
RELEASE_PROGRAMS=('config-panel','config-probe-worker','config-egress-worker','config-compat','config-repair','config-probe-plan','config-route-audit')

def run(*args,**kw):
    return subprocess.run([str(x) for x in args],check=True,**kw)
def sha(path):
    with pathlib.Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def write(path,text,mode=0o600):
    path=pathlib.Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_name(path.name+'.install-new');tmp.write_text(text);tmp.chmod(mode);os.replace(tmp,path)
def install_core_file(source,destination,mode):
    # The build workspace and runtime may be on different filesystems.
    with tempfile.TemporaryDirectory(dir=destination.parent,prefix='.core-') as tmp:
        staged=pathlib.Path(tmp)/destination.name
        shutil.copyfile(source,staged)
        staged.chmod(mode)
        os.replace(staged,destination)

def xray_ready(dest,item):
    binary=dest/'xray'
    if not binary.is_file() or sha(binary)!=item['sha256']:
        return False
    receipt=dest/'.assets-complete'
    if receipt.is_file():
        try:
            record=json.loads(receipt.read_text())
            assets=record['assets']
            return (record['archive']==item['archive_sha256'] and isinstance(assets,dict)
                    and assets.keys()<={'geoip.dat','geosite.dat'}
                    and all((dest/name).is_file() and sha(dest/name)==digest for name,digest in assets.items()))
        except (OSError,KeyError,TypeError,ValueError):
            return False
    # Older installs have no reliable indication which optional assets shipped.
    return False

def install_xray(archive,dest,item,work):
    dest.mkdir(exist_ok=True)
    with zipfile.ZipFile(archive) as bundle:
        assets={}
        programs=('geoip.dat','geosite.dat','xray')
        for name in programs:
            if name!='xray' and name not in bundle.namelist():
                continue
            if bundle.getinfo(name).file_size>150*1024**2:
                raise RuntimeError('Core asset exceeds size limit')
            source=work/name
            with bundle.open(name) as src, source.open('wb') as out:
                shutil.copyfileobj(src,out)
            digest=sha(source)
            if name=='xray' and digest!=item['sha256']:
                raise RuntimeError('Xray binary checksum mismatch')
            if name!='xray':
                assets[name]=digest
            install_core_file(source,dest/name,0o755 if name=='xray' else 0o644)
        write(dest/'.assets-complete',json.dumps({'archive':item['archive_sha256'],'assets':assets})+'\n')

def release_ready(release):
    marker=release/'build-complete'
    if not marker.is_file() or marker.read_text().strip()!=release.name:
        return False
    for name in RELEASE_PROGRAMS:
        binary=release/name
        if not binary.is_file() or not os.access(binary,os.X_OK) or not binary.stat().st_size:
            return False
    # Earlier installers could publish this marker before completing a copy.
    files=[ROOT/'README.md',ROOT/'THIRD_PARTY.md']
    for directory in ('scripts','deploy','docs'):
        files.extend(p for p in (ROOT/directory).rglob('*') if p.is_file() and
                     '__pycache__' not in p.parts and p.suffix!='.pyc')
    for source in files:
        target=release/source.relative_to(ROOT)
        if not target.is_file() or sha(target)!=sha(source):
            return False
    return True

def publish_release(source,release):
    release.parent.mkdir(exist_ok=True,mode=0o755)
    release.parent.chmod(0o755)
    with tempfile.TemporaryDirectory(dir=release.parent,prefix='.cmrm-stage-') as tmp:
        tmp=pathlib.Path(tmp)
        staged=tmp/'release'
        shutil.copytree(source,staged)
        for path in staged.rglob('*'):
            executable=path.parent==staged and path.name in RELEASE_PROGRAMS
            path.chmod(0o755 if path.is_dir() or executable else 0o644)
        staged.chmod(0o755)
        (staged/'build-complete').write_text(release.name+'\n')
        old=tmp/'incomplete'
        if release.exists():
            if (OPT/'current').resolve()==release.resolve():
                raise RuntimeError('Cannot replace an incomplete active release in place')
            release.rename(old)
        try:
            staged.rename(release)
        except BaseException:
            if old.exists():
                old.rename(release)
            raise

def download(url,path,pin=None):
    run('bash',ROOT/'install.sh','--download',url,path,'268435456',pin or '')
def valid_host(value):
    try:ip=ipaddress.ip_address(value);return str(ip)
    except ValueError:
        if len(value)>253 or not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?',value):raise ValueError('CMRM_HOST must be an IP or DNS name')
        return value.lower()
def socket_free(port):
    with socket.socket() as s:s.bind(('0.0.0.0',port))
def health(origin,timeout=45):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        try:
            with urllib.request.urlopen('http://127.0.0.1:18191/healthz',timeout=2) as r:
                if r.status==200:return
        except Exception:pass
        time.sleep(1)
    raise RuntimeError('Panel health failed; inspect journalctl -u config-repair')
def sandbox_check(source,core):
    spec=importlib.util.spec_from_file_location('install_sandbox',source/'scripts/live-probe.py')
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    # ctf is the dedicated fixture scope; no other application's resources touched.
    controllers=pathlib.Path('/sys/fs/cgroup/cgroup.subtree_control')
    current=set(controllers.read_text().split())
    required={'cpu','memory','pids'}
    if required-current:controllers.write_text(' '.join('+'+v for v in sorted(required-current)))
    with mod.Sandbox(core,secrets.token_hex(3),8192,prefix='ctf') as box:
        p=box.launch(mod.SANDBOX_CHECK_CONFIG, True)
        p.wait(timeout=20)
        if p.returncode:raise RuntimeError('Kernel sandbox test failed: namespaces/cgroups/nftables/bubblewrap are required')
def check_existing_database(config_file):
    """Validate the configured store before any build, service change, or new key."""
    config_file=pathlib.Path(config_file)
    db=pathlib.Path(json.loads(config_file.read_text())['database'])
    if not db.is_absolute() or not db.is_file() or db.stat().st_size==0:
        raise RuntimeError('Provisioned database missing or empty; restore the matched data before upgrading')
    with contextlib.closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True,timeout=5)) as connection:
        connection.execute('PRAGMA query_only=ON')
        version=connection.execute('PRAGMA user_version').fetchone()[0]
        row=connection.execute("SELECT value FROM metadata WHERE key='key-check'").fetchone()
    if version<1 or not row or not isinstance(row[0],bytes) or len(row[0])!=47:
        raise RuntimeError('Provisioned database identity unavailable')
    binding=config_file.with_name(config_file.name+'.database-id')
    if binding.exists() and binding.read_text().strip()!=hashlib.sha256(row[0]).hexdigest():
        raise RuntimeError('Provisioned database does not match its protected identity')
    return db

def exclusive_deploy_lock(path):
    fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600)
    lock=os.fdopen(fd,'r+b',buffering=0)
    try:
        info=os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode)!=0o600 or
                (info.st_uid,info.st_gid,info.st_nlink,info.st_size)!=(0,0,1,0)):
            raise RuntimeError('Unexpected deployment lock ownership, type or permissions')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if not os.path.samestat(info,os.lstat(path)):
            raise RuntimeError('Deployment lock path changed during acquisition')
        return lock
    except BaseException:
        lock.close()
        raise

def active(unit):
    return subprocess.run(['systemctl','is-active','--quiet',unit],check=False).returncode==0

def stopped_backup(data,etc,db,backup,services,updaters):
    """Take the old matched recovery point; resume the old units on copy failure."""
    partial=backup.with_name(backup.name+'.partial')
    partial.mkdir(mode=0o700)
    previous=[unit for unit in services if active(unit)]
    timers=[unit+'.timer' for unit in updaters]
    previous.extend(timer for timer in timers if active(timer))
    try:
        if updaters:
            run('systemctl','stop',*timers,*(unit+'.service' for unit in updaters))
        run('systemctl','stop',*services)
        shutil.copytree(etc,partial/'etc')
        def ignore(directory,names):
            if pathlib.Path(directory)!=data:return set()
            return {name for name in names if name in ('worker.lock','resource-budget') or name.endswith('.sock')}
        shutil.copytree(data,partial/'data',copy_function=shutil.copy2,ignore=ignore)
        if data.resolve() not in db.resolve().parents:
            # Custom daemon paths may keep the DB and encrypted vault outside DATA.
            extra=partial/'database-directory'
            extra.mkdir(mode=0o700)
            for file in [db,*(pathlib.Path(str(db)+s) for s in ('-wal','-shm','-journal'))]:
                if file.is_file():shutil.copy2(file,extra/file.name)
            if (db.parent/'blobs').is_dir():shutil.copytree(db.parent/'blobs',extra/'blobs')
        (partial/'release').write_text(str((OPT/'current').resolve()))
        partial.rename(backup)
    except BaseException as failure:
        # Reclaim partial copies before restarting if the copy exhausted space.
        # Never remove a completed or earlier recovery point.
        errors=[]
        try:shutil.rmtree(partial)
        except OSError as error:errors.append(str(error))
        if previous:
            try:run('systemctl','start',*previous)
            except Exception as error:errors.append(str(error))
        if errors:
            raise RuntimeError(f'Backup failed ({failure}); recovery errors: '+', '.join(errors)) from failure
        raise

def save_host_file(path):
    try:info=path.lstat()
    except FileNotFoundError:return None
    if path.is_symlink():return ('link',os.readlink(path),info.st_uid,info.st_gid,0)
    if not stat.S_ISREG(info.st_mode):raise RuntimeError('Unexpected managed file type: '+str(path))
    return ('file',path.read_bytes(),info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))

def restore_host_file(path,saved):
    if save_host_file(path)==saved:return
    if saved is None:
        path.unlink(missing_ok=True)
        return
    kind,value,uid,gid,mode=saved
    with tempfile.TemporaryDirectory(dir=path.parent,prefix='.cmrm-restore-') as directory:
        staged=pathlib.Path(directory)/'old'
        if kind=='link':
            staged.symlink_to(value)
            os.lchown(staged,uid,gid)
        else:
            staged.write_bytes(value)
            os.chown(staged,uid,gid)
            staged.chmod(mode)
        os.replace(staged,path)

def switch_release(release):
    link=OPT/'current.install-new'
    link.unlink(missing_ok=True)
    link.symlink_to(release)
    os.replace(link,OPT/'current')

def unit_enabled(unit):
    return subprocess.run(['systemctl','is-enabled',unit],capture_output=True,text=True).stdout.strip()

def finish_activation(timers,origin,restart=False):
    run('systemctl','daemon-reload')
    run('systemctl','restart' if restart else 'start',*SERVICES)
    health(origin)
    run('systemctl','is-active',*SERVICES)
    run('nginx','-t')
    run('systemctl','start','nginx')
    run('systemctl','reload','nginx')
    run('systemctl','enable',*SERVICES,*timers,'nginx')
    run('systemctl','start',*timers)

class Upgrade:
    def __init__(self,db,paths,units,mount):
        self.db=db
        self.paths={path:save_host_file(path) for path in paths}
        self.active=[unit for unit in units if active(unit)]
        self.enabled={unit:unit_enabled(unit) for unit in units}
        self.mount=mount
        self.forward=pathlib.Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()
        self.monitor=None

    def watch_database(self):
        # data_version values are comparable only on the same connection.
        # The two reads hold no transaction across candidate startup.
        self.monitor=sqlite3.connect(self.db.resolve().as_uri()+'?mode=ro',uri=True,
                                     isolation_level=None,timeout=5)
        try:self.before=self.database_state()
        except BaseException:
            self.monitor.close()
            self.monitor=None
            raise

    def database_state(self):
        info=self.db.stat()
        generation=self.monitor.execute('PRAGMA data_version').fetchone()[0]
        return info.st_dev,info.st_ino,generation

    def restore(self):
        # Even a single committed migration or receipt rules out assuming old
        # binary compatibility. Never rewind that store to its old backup.
        if self.monitor and self.database_state()!=self.before:
            raise RuntimeError('Candidate wrote to the live database. Keeping its release and data; repair candidate startup.')
        if self.monitor:
            # stop also cancels queued/activating units; is-active alone can
            # miss a pending restart just before the release link is restored.
            applications=[unit for unit in self.enabled if unit not in ('nginx',self.mount)]
            run('systemctl','stop',*applications)
        else:
            for unit in self.enabled:
                if unit not in ('nginx',self.mount) and unit not in self.active and active(unit):
                    run('systemctl','stop',unit)
        if self.monitor and self.database_state()!=self.before:
            run('systemctl','start',*SERVICES)
            raise RuntimeError('Database changed while stopping candidate; its release was retained')
        if self.mount and self.mount not in self.active and active(self.mount):
            run('systemctl','stop',self.mount)
        for unit,state in self.enabled.items():
            if state in ('disabled','not-found','') and unit_enabled(unit).startswith('enabled'):
                run('systemctl','disable',unit)
        for path,saved in self.paths.items():restore_host_file(path,saved)
        run('systemctl','daemon-reload')
        if self.forward!='1':run('sysctl','-w','net.ipv4.ip_forward='+self.forward)
        for unit,state in self.enabled.items():
            if state in ('enabled','enabled-runtime') and unit_enabled(unit)!=state:
                run('systemctl','enable',*(['--runtime'] if state=='enabled-runtime' else []),unit)
        if self.active:run('systemctl','start',*self.active)
        if 'nginx' in self.active:
            run('nginx','-t')
            run('systemctl','reload','nginx')
        elif active('nginx'):
            run('systemctl','stop','nginx')

@contextlib.contextmanager
def guarded_upgrade(guard,finish):
    try:
        yield
    except BaseException as failure:
        if guard is None:raise
        if guard.monitor:
            try:
                finish()
                print('[install] Candidate recovered after an interrupted activation.',flush=True)
                return
            except Exception as retry:
                print('Candidate recovery failed: '+str(retry),file=sys.stderr)
        try:guard.restore()
        except Exception as recovery:
            raise RuntimeError(f'Upgrade failed ({failure}); recovery: {recovery}') from failure
        raise
    finally:
        if guard and guard.monitor:guard.monitor.close()

def ensure_budget_mount(budget,user):
    """Reservations have no meaning across boots. Keep the common path volatile."""
    unit=subprocess.check_output(['systemd-escape','--path','--suffix=mount',str(budget)],text=True).strip()
    directory=pathlib.Path('/etc/systemd/system')
    conf=directory/unit
    content=f'[Unit]\nDescription=Volatile Config Manager worker reservations\nBefore=config-repair.service config-repair-prober.service config-repair-egress.service\n\n[Mount]\nWhat=tmpfs\nWhere={budget}\nType=tmpfs\nOptions=mode=0700,uid={user.pw_uid},gid={user.pw_gid},size=8M,nr_inodes=8192,nosuid,nodev,noexec\n\n[Install]\nWantedBy=local-fs.target\n'
    mounted=subprocess.run(['findmnt','-rn','--mountpoint',str(budget),'-o','FSTYPE'],capture_output=True,text=True)
    def verify():
        info=budget.stat()
        if info.st_uid!=user.pw_uid or info.st_gid!=user.pw_gid or info.st_mode&0o7777!=0o700:
            raise RuntimeError('Resource budget owner or permissions are inconsistent')
    if mounted.returncode==0:
        if mounted.stdout.strip()!='tmpfs':raise RuntimeError('Unexpected filesystem mounted at resource budget')
        verify()
    else:
        if any(active(s) for s in SERVICES):
            raise RuntimeError('Refusing to switch a running resource pool')
    if not conf.exists():write(conf,content,0o644)
    run('systemctl','daemon-reload')
    run('systemctl','enable','--now',unit)
    if subprocess.check_output(['findmnt','-rn','--mountpoint',str(budget),'-o','FSTYPE'],text=True).strip()!='tmpfs':
        raise RuntimeError('Volatile resource budget mount missing')
    verify()

def main():
    if os.geteuid()!=0 or sys.version_info<(3,11):raise RuntimeError('Root and Python 3.11+ required')
    os.umask(0o077)
    wrapper=pathlib.Path('/usr/local/sbin/config-repair-maintenance')
    if wrapper.is_file() and not (os.environ.get('CMRM_MAINTENANCE_LOCKED')=='1' and '/configrepairmaintenance.slice/' in pathlib.Path('/proc/self/cgroup').read_text()):
        os.execv(wrapper,[str(wrapper),'--',sys.executable,str(pathlib.Path(__file__).resolve()),*sys.argv[1:]])
    lock=exclusive_deploy_lock('/run/lock/config-repair-deploy.lock')
    owned=MARKER.exists()
    existing=owned and (ETC/'panel.json').exists() and (ETC/'access.txt').exists()
    if not owned and any(p.exists() for p in (ETC,DATA,OPT)):
        raise RuntimeError('Existing unmanaged installation found. Preserve its key/data and use the documented migration procedure.')
    old=json.loads(MARKER.read_text()) if owned else {}
    if old.get('product','cmrm')!='cmrm':raise RuntimeError('Installation ownership mismatch')
    if owned and not existing and (old.get('release','pending')!='pending' or
            any(p.exists() for p in (ETC/'panel.json',ETC/'panel.json.database-id',ETC/'access.txt',ETC/'htpasswd',DATA/'panel.db',DATA/'blobs'))):
        raise RuntimeError('Incomplete existing installation; restore its original credentials/data before upgrading')
    db=check_existing_database(ETC/'panel.json') if existing else DATA/'panel.db'
    if not pathlib.Path('/sys/fs/cgroup/cgroup.controllers').is_file():raise RuntimeError('cgroup v2 required')
    if shutil.disk_usage('/').free<2*1024**3:raise RuntimeError('At least 2 GiB free disk is required for build and backup')
    memory=int(next(x.split()[1] for x in pathlib.Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemTotal:')))*1024
    if memory<1024**3:raise RuntimeError('At least 1 GiB RAM required; 2 GiB or more recommended')
    port=int(os.environ.get('CMRM_PORT',old.get('port',18443)))
    if not 1024<=port<=65535 or port==18191:raise ValueError('CMRM_PORT must be 1024..65535, excluding 18191')
    if existing and port!=old['port']:raise ValueError('Port changes require an explicit reverse proxy/configuration update')
    host=os.environ.get('CMRM_HOST',old.get('host',''))
    if not host:
        routes=json.loads(subprocess.check_output(['ip','-j','route','get','1.1.1.1']))
        host=routes[0].get('prefsrc','')
    host=valid_host(host)
    if existing and host!=old['host']:raise ValueError('Host changes require an explicit origin/certificate update')
    authority=('['+host+']' if ':' in host else host)+':'+str(port);origin='https://'+authority
    if not existing:socket_free(port);socket_free(18191)
    print('Preparing Config manager and residential manager...',flush=True)
    deps=json.loads((ROOT/'deploy/dependencies.json').read_text())
    source_hash=hashlib.sha256()
    for p in sorted(ROOT.rglob('*')):
        rel=p.relative_to(ROOT)
        if p.is_file() and not any(x.startswith('.') or x in ('bin','__pycache__') for x in rel.parts):
            source_hash.update(str(rel).encode());source_hash.update(bytes.fromhex(sha(p)))
    release_id='cmrm-'+source_hash.hexdigest()[:16]
    OPT.mkdir(parents=True,exist_ok=True,mode=0o755);OPT.chmod(0o755)
    if not owned:
        write(MARKER,json.dumps(dict(product='cmrm',release='pending',port=port,host=host))+'\n')
    with tempfile.TemporaryDirectory(prefix='cmrm-build-',dir='/var/tmp') as work:
        work=pathlib.Path(work)
        # Download and verify runtime binaries before changing any running service.
        for item in deps['xray']:
            dest=OPT/('core-'+item['version'])
            if xray_ready(dest,item):continue
            archive=work/'xray.zip';download('https://github.com/XTLS/Xray-core/releases/download/v'+item['version']+'/Xray-linux-64.zip',archive,item['archive_sha256'])
            install_xray(archive,dest,item,work)
        item=deps['sing_box'];dest=OPT/('sing-box-'+item['version']);binary=dest/'sing-box'
        if not binary.exists() or sha(binary)!=item['sha256']:
            archive=work/'sing.tar.gz';download(item['url'],archive,item['archive_sha256'])
            with tarfile.open(archive) as t:
                members=[m for m in t if m.isfile() and pathlib.PurePosixPath(m.name).name=='sing-box']
                if len(members)!=1 or members[0].size>150*1024**2:raise RuntimeError('Invalid sing-box archive')
                p=work/'sing-box';p.write_bytes(t.extractfile(members[0]).read())
            if sha(p)!=item['sha256']:raise RuntimeError('sing-box binary checksum mismatch')
            dest.mkdir(exist_ok=True);install_core_file(p,binary,0o755)
        venv=OPT/'http3-venv'
        if not (venv/'bin/python').exists():run(sys.executable,'-m','venv',venv)
        print('[install] Installing HTTP/3 Python dependencies...',flush=True)
        run(venv/'bin/python','-m','pip','install','--disable-pip-version-check','--timeout','20','--retries','2','aioquic=='+deps['aioquic'])
        print('[install] Checking kernel sandbox support...',flush=True)
        sandbox_check(ROOT,OPT/'core-26.11.9/xray')
        release=OPT/'releases'/release_id
        if not release_ready(release):
            archive=work/'go.tar.gz';download(deps['go']['url'],archive,deps['go']['sha256'])
            with tarfile.open(archive) as t:t.extractall(work,filter='data')
            stage=work/'release';stage.mkdir()
            env=dict(os.environ,GOMAXPROCS='2',GOFLAGS='-p=1',GOTOOLCHAIN='local',GOCACHE=str(work/'go-cache'),GOMODCACHE=str(work/'go-mod'),CGO_ENABLED='0')
            for name in RELEASE_PROGRAMS:
                print('[build] '+name+' (compilation may take several minutes)...',flush=True)
                run(work/'go/bin/go','build','-mod=readonly','-trimpath','-buildvcs=false','-o',stage/name,'./cmd/'+name,cwd=ROOT,env=env)
            shutil.copytree(ROOT/'scripts',stage/'scripts',ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
            shutil.copytree(ROOT/'deploy',stage/'deploy')
            shutil.copytree(ROOT/'docs',stage/'docs')
            for name in ('README.md','THIRD_PARTY.md'):shutil.copy2(ROOT/name,stage/name)
            publish_release(stage,release)
    # Validate TLS and nginx before stopping the live installation.
    run('nginx','-t')
    if not existing and bool(os.environ.get('CMRM_TLS_CERT'))!=bool(os.environ.get('CMRM_TLS_KEY')):raise ValueError('Set both CMRM_TLS_CERT and CMRM_TLS_KEY')
    ETC.mkdir(exist_ok=True,mode=0o750);DATA.mkdir(exist_ok=True,mode=0o700)
    try:user=pwd.getpwnam('config-repair')
    except KeyError:
        run('useradd','--system','--home-dir',DATA,'--shell','/usr/sbin/nologin','config-repair');user=pwd.getpwnam('config-repair')
    os.chown(DATA,user.pw_uid,user.pw_gid);os.chown(ETC,0,user.pw_gid)
    budget=DATA/'resource-budget';budget.mkdir(exist_ok=True);os.chown(budget,user.pw_uid,user.pw_gid);budget.chmod(0o700)
    if existing:
        run(release/'config-panel','-bind-database','-config',ETC/'panel.json')
    if not existing:
        if (DATA/'panel.db').exists():raise RuntimeError('Database present without complete credentials; manual recovery required')
        config=dict(listen='127.0.0.1:18191',public_origin=origin,database=str(DATA/'panel.db'),master_key=base64.b64encode(secrets.token_bytes(32)).decode())
        write(ETC/'panel.json',json.dumps(config,indent=2)+'\n',0o640);os.chown(ETC/'panel.json',0,user.pw_gid)
        password=secrets.token_urlsafe(24)
        digest=subprocess.check_output(['openssl','passwd','-6','-stdin'],input=(password+'\n').encode()).decode().strip()
        write(ETC/'htpasswd','admin:'+digest+'\n',0o640)
        os.chown(ETC/'htpasswd',0,pwd.getpwnam('www-data').pw_gid)
        # nginx master reads certificates; worker needs only htpasswd access.
        ETC.chmod(0o751)
        cert=os.environ.get('CMRM_TLS_CERT');key=os.environ.get('CMRM_TLS_KEY')
        if bool(cert)!=bool(key):raise ValueError('Set both CMRM_TLS_CERT and CMRM_TLS_KEY')
        if cert:shutil.copyfile(cert,ETC/'tls.crt');shutil.copyfile(key,ETC/'tls.key')
        else:
            try:ipaddress.ip_address(host);san='IP:'+host
            except ValueError:san='DNS:'+host
            run('openssl','req','-x509','-newkey','rsa:3072','-sha256','-nodes','-days','365','-subj','/CN='+host,'-addext','subjectAltName='+san,'-keyout',ETC/'tls.key','-out',ETC/'tls.crt',stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        (ETC/'tls.key').chmod(0o600);(ETC/'tls.crt').chmod(0o644)
        write(ETC/'access.txt',f'URL: {origin}\nUser: admin\nPassword: {password}\nTLS: '+('operator certificate' if cert else 'self-signed; install a trusted certificate for subscriptions')+'\n')
        run(release/'config-panel','-initialize','-config',ETC/'panel.json',user=user.pw_uid,group=user.pw_gid,extra_groups=())
        run(release/'config-panel','-bind-database','-config',ETC/'panel.json')
    timed_units=DATA_UPDATERS+['config-repair-egress-recovery','config-repair-queue-audit','config-repair-disk-growth']
    timers=[name+'.timer' for name in timed_units]
    guard=None
    backup=None
    unit_dir=pathlib.Path('/etc/systemd/system')
    if existing:
        mount=subprocess.check_output(['systemd-escape','--path','--suffix=mount',str(budget)],text=True).strip()
        paths=[OPT/'current',pathlib.Path('/etc/nginx/conf.d/config-manager-residential.conf'),
               pathlib.Path('/etc/sysctl.d/90-config-manager-residential.conf'),
               pathlib.Path('/usr/lib/tmpfiles.d/config-repair-egress-recovery.conf'),unit_dir/mount]
        paths.extend(unit_dir/(name+'.service') for name in SERVICES+timed_units)
        paths.extend(unit_dir/timer for timer in timers)
        guard=Upgrade(db,paths,[*SERVICES,*timers,'nginx',mount],mount)
    with guarded_upgrade(guard,lambda:finish_activation(timers,origin)):
        if existing and old.get('release')!=release_id:
            backup=DATA.parent/('config-repair-backup-'+str(int(time.time())))
            updaters=[name for name in DATA_UPDATERS if (unit_dir/(name+'.timer')).is_file()]
            stopped_backup(DATA,ETC,db,backup,SERVICES,updaters)
        ensure_budget_mount(budget,user)
        proxy='''proxy_pass http://127.0.0.1:18191; proxy_set_header Host $http_host; proxy_set_header X-Forwarded-Proto https; proxy_set_header X-Real-IP $remote_addr; proxy_read_timeout 130s; proxy_request_buffering off; proxy_buffering off;'''
        nginx=f'''# Managed by Config manager and residential manager\nserver {{\n listen {port} ssl;\n server_name {host};\n ssl_certificate /etc/config-repair/tls.crt;\n ssl_certificate_key /etc/config-repair/tls.key;\n ssl_protocols TLSv1.2 TLSv1.3;\n access_log off; server_tokens off; client_max_body_size 0;\n auth_basic "Config manager and residential manager"; auth_basic_user_file /etc/config-repair/htpasswd;\n location = /healthz {{ return 404; }}\n location /subscription/ {{ auth_basic off; {proxy} }}\n location /egress-subscription/ {{ auth_basic off; {proxy} }}\n location / {{ {proxy} }}\n}}\n'''
        conf=pathlib.Path('/etc/nginx/conf.d/config-manager-residential.conf')
        if conf.exists() and not owned:raise RuntimeError('Reverse proxy config already exists')
        write(conf,nginx,0o644);run('nginx','-t')
        write('/etc/sysctl.d/90-config-manager-residential.conf','net.ipv4.ip_forward=1\n',0o644)
        run('sysctl','-w','net.ipv4.ip_forward=1')
        tmpfiles=pathlib.Path('/usr/lib/tmpfiles.d/config-repair-egress-recovery.conf')
        write(tmpfiles,(ROOT/'deploy/config-repair-egress-recovery.tmpfiles.conf').read_text(),0o644)
        run('systemd-tmpfiles','--create',tmpfiles)
        for name in SERVICES+timed_units:
            write(unit_dir/(name+'.service'),(ROOT/'deploy'/(name+'.service')).read_text(),0o644)
        for timer in timers:
            write(unit_dir/timer,(ROOT/'deploy'/timer).read_text(),0o644)
        (DATA/'country').mkdir(exist_ok=True,mode=0o700)
        network=DATA/'network'
        network.mkdir(exist_ok=True,mode=0o700)
        os.chown(network,user.pw_uid,user.pw_gid)
        switch_release(release)
        if guard:guard.watch_database()
        print('[install] Starting application services...',flush=True)
        finish_activation(timers,origin,restart=True)
    # Preserve the last confirmed marker until the new panel and its proxy are ready.
    write(MARKER,json.dumps(dict(product='cmrm',release=release_id,port=port,host=host),indent=2)+'\n')
    if subprocess.run(['systemctl','start','--no-block','config-repair-network-update.service']).returncode:
        print('[install] Network update failed to queue; its timer will retry.',file=sys.stderr)
    # Country refresh is bounded; readiness is reported, never silently assumed.
    print('[install] Updating country data...',flush=True)
    if subprocess.run(['systemctl','start','config-repair-country-update.service']).returncode:
        print('[install] Country update failed; its timer will retry.',file=sys.stderr)
    geo=ETC/'egress-country.json'
    ready=geo.exists() and len(json.loads(geo.read_text()).get('providers',[]))>=2
    print('\nInstallation running. '+('Both country providers ready.' if ready else 'Country data incomplete; automatic retries are enabled. Residential checks fail closed.'))
    print((ETC/'access.txt').read_text())
    print('Allow TCP '+str(port)+' in your provider firewall. Existing firewall rules were not changed.')
    if backup:print('Preserved stopped backup: '+str(backup)+'. Never restore it over resumed writes without reconciling subsequent changes.')
if __name__=='__main__':
    try:main()
    except Exception as e:print('INSTALLATION FAILED: '+str(e),file=sys.stderr);sys.exit(1)
