"""Two independent pinned release builds. Only public fingerprints leave the lab."""
from contextlib import contextmanager
import hashlib
import importlib.metadata
import os
from pathlib import Path
import platform
import select
import stat
import subprocess as sp
import sys
import time

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'rollback-0950ecb'))
import drill
lab = drill.lab
require = lab.require
PLAN = lab.strict((ROOT/'limits.json').read_bytes())
pins = PLAN['sources']
clock = time.monotonic
ELF = 'target/release/spiral-lab'
VERSION = 'fd-exec-v1'


def source(slot):
    src = ROOT/slot/'src'
    expected = pins[slot]
    require(lab.tool('git','rev-parse','HEAD',cwd=src)==expected['commit']
            and lab.tool('git','rev-parse','HEAD^{tree}',cwd=src)==expected['tree']
            and not lab.tool('git','status','--porcelain',cwd=src)
            and lab.digest(src/'protocol_rust/Cargo.lock')==expected['cargo_lock_sha256'], 'source drift')
    # This snapshot helper has identical bytes at the two pinned revisions.
    sys.path.insert(0, str(src/'protocol_rust/validation'))
    import load_campaign
    snap = load_campaign.source_snapshot(src)
    require(snap['git_head']==expected['commit'] and not snap['working_tree_dirty']
            and len(snap['files'])==expected['files']
            and snap['source_tree_sha256']==expected['source_sha256'], 'snapshot mismatch')


def contracts(log):
    lines=log.read_text().splitlines()
    require(len({x for x in lines if x.startswith('test_') and x.endswith(' ... ok')})==13
            and any(x.startswith('Ran 13 tests in ') for x in lines)
            and lines[-1]=='OK','13 checks required')


def setup(role):
    lab.check_host(role, lab.os_info())
    require(ROOT.parent==Path.home().resolve() and not (ROOT/'new').exists()
            and not (ROOT/'old').exists(), 'fresh lab under Linux home required')
    for slot in (['new','old'] if role=='oci' else ['new']):
        start=clock()
        folder=ROOT/slot
        folder.mkdir(mode=0o700)
        src=folder/'src'
        pin=pins[slot]['commit']
        print('Preparing',role,slot,pin,flush=True)
        def call(args,cwd=folder,log='setup.log',limit=1800):
            with (folder/log).open('ab') as f:
                f.write((str(args)+'\n').encode())
                f.flush()
                rc=sp.run(args,cwd=cwd,stdout=f,stderr=f,stdin=sp.DEVNULL,
                          timeout=min(limit,PLAN['setup_per_build_s']-(clock()-start))).returncode
            with (folder/'commands.log').open('a') as f:
                print(rc,args,file=f)
            require(rc==0, 'failed command, see '+slot+'/'+log)
        call(['git','init','-q','src'])
        call(['git','remote','add','origin','https://github.com/1xvn/Spiral-KEM.git'],src)
        call(['git','fetch','--quiet','--depth=1','origin',pin],src)
        call(['git','-c','core.autocrlf=false','checkout','-q','--detach',pin],src)
        source(slot)
        if slot=='new':
            call(['python3','-m','venv','.venv'],ROOT)
            call(['.venv/bin/python','-m','pip','install','-r','new/src/protocol_v01/requirements.txt'],ROOT)
            call(['.venv/bin/python','-m','pip','check'],ROOT)
        call(lab.BUILD.split(),src)
        call([str(ROOT/'.venv/bin/python'),'-B','-m','unittest','discover',
              '-s','protocol_rust/validation','-p','test_cross_host_smoke.py','-v'],
              src,'contracts.log',PLAN['contract_s'])
        contracts(folder/'contracts.log')
        source(slot)
        elapsed=clock()-start
        require(0<elapsed<=PLAN['setup_per_build_s'],'build timeout')
        record=build_record(slot)
        record['setup_seconds']=elapsed
        lab.save(folder/'build.json',record)
        print(role,slot,'BINARY_SHA256='+record['binary_sha256'],flush=True)
    provenance(role,role=='oci')
    lab.save(ROOT/'build.json',dict(ready=role))
    print(role.upper()+'_LAB='+ROOT.name)


def build_record(slot):
    root=ROOT/slot
    return dict(**pins[slot],path=slot+'/'+ELF,binary_sha256=lab.digest(root/ELF),
                build=lab.BUILD,build_exit=0,contracts=13,contracts_exit=0,
                contracts_sha256=lab.digest(root/'contracts.log'),
                setup_log_sha256=lab.digest(root/'setup.log'),commands_sha256=lab.digest(root/'commands.log'))


def scripts():
    return {k:lab.digest(ROOT/k) for k in ['rollback.py','builds.py','evidence.py','limits.json']}


def provenance(role,server):
    system=lab.os_info()
    lab.check_host(role,system)
    builds={}
    for slot in (['new','old'] if server else ['new']):
        source(slot)
        contracts(ROOT/slot/'contracts.log')
        row=lab.strict((ROOT/slot/'build.json').read_bytes())
        require(lab.dump(row)==lab.dump(dict(build_record(slot),setup_seconds=row['setup_seconds'])),
                'build or log changed')
        builds[slot]=row
    meta=dict(role=role,system=system,builds=builds,runner=scripts(),
              python=platform.python_version(),rustc=lab.tool('rustup','run','1.99.1','rustc','-V'),
              cargo=lab.tool('rustup','run','1.99.1','cargo','-V'),gcc=lab.tool('gcc','-dumpfullversion'),
              openssl=lab.tool('openssl','version'),cryptography=importlib.metadata.version('cryptography'),
              ssh=lab.tool('ssh','-V'))
    check(meta,role,server)
    return meta


def check(m,role,server):
    require(set(m)==set('role system builds runner python rustc cargo gcc openssl cryptography ssh'.split())
            and m['role']==role and m['runner']==scripts()
            and set(m['system'])=={'os','version','kernel','arch'}, 'host metadata')
    lab.check_host(role,m['system'])
    require(m['rustc'].startswith('rustc 1.99.1 ') and m['cargo'].startswith('cargo 1.99.1 ')
            and all(isinstance(t,str) and t.isprintable() and 0<len(t)<256
                    for t in [m[k] for k in ('python','rustc','cargo','gcc','openssl','ssh','cryptography')]
                    +list(m['system'].values())), 'tool versions')
    rows=m['builds']
    require(set(rows)==({'old','new'} if server else {'new'}),'build inventory')
    for slot,b in rows.items():
        hashes={k:b[k] for k in ('binary_sha256','contracts_sha256','setup_log_sha256','commands_sha256')}
        elapsed=b['setup_seconds']
        require(all(isinstance(x,str) and len(x)==64 and all(y in '0123456789abcdef' for y in x)
                    and int(x,16)>0 for x in hashes.values()),'invalid digest')
        expected=dict(**pins[slot],path=slot+'/'+ELF,build=lab.BUILD,build_exit=0,contracts=13,
                      contracts_exit=0,setup_seconds=elapsed,**hashes)
        require(lab.dump(b)==lab.dump(expected) and type(elapsed) in (int,float)
                and 0<elapsed<=PLAN['setup_per_build_s'],'unexpected build')
    if server:
        require(rows['old']['binary_sha256']!=rows['new']['binary_sha256'],'identical server ELFs')


def hashes(meta):
    return {k:lab.digest(ROOT/v['path']) for k,v in meta['builds'].items()}


def binding(meta,slot,trust):
    row=meta['builds'][slot]
    return dict(path=row['path'],source=row['commit'],sha256=row['binary_sha256'],
                auth=trust['auth'],tls=trust['tls'],method=VERSION)


@contextmanager
def launch(cmd,slot,trust,meta,raw,label):
    """Hash the open ELF and execute that descriptor even for the short-lived failed start."""
    info=binding(meta,slot,trust)
    path=ROOT/info['path']
    require(path.resolve()==path and path.is_file(), 'unexpected binary path')
    previous=lab.ELF
    lab.ELF=path
    try:
        with path.open('rb') as f:
            fd=f.fileno()
            def verify():
                f.seek(0)
                require(os.path.samestat(os.fstat(fd),path.stat()) and f.read(4)==b'\x7fELF',
                        'ELF changed')
                f.seek(0)
                require(hashlib.file_digest(f,'sha256').hexdigest()==info['sha256'],'open ELF hash mismatch')
            verify()
            actual=[path,*cmd[1:]]
            with lab.child(actual,executable='/proc/self/fd/'+str(fd),pass_fds=(fd,),
                           stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.PIPE) as proc:
                lab.save(raw/(label+'.launch.json'),dict(pid=proc.pid,path=str(path),binding=info))
                yield proc
                require(proc.returncode is not None,'unreaped child')
                verify()
    finally:
        lab.ELF=previous


def finish(proc,label,root,raw,start,limit,line=b''):
    p=drill.finish(proc,label,root,raw,start,limit,line)
    witness=lab.strict((raw/(label+'.launch.json')).read_bytes())
    require(witness['pid']==p['pid'] and witness['path']==str(lab.ELF),'launch pairing')
    p['executable']=witness['binding']
    return p


def observe(proc,ready):
    from cross_host_smoke import listening
    procfile=Path('/proc')/str(proc.pid)/'exe'
    require(ready['loopback_only'] is True and listening(ready['listening'],proc.pid)
            and procfile.samefile(lab.ELF),'wrong live server')
    digest=lab.digest(procfile)
    require(digest==lab.digest(lab.ELF),'running server digest')
    return digest


def baseline(root,raw,approval,meta):
    old,client=root/'old',root/'client'
    require(drill.inspect(old)==drill.trust(client)==approval,'baseline trust')
    t=clock()
    with launch(drill.server(old),'old',approval,meta,raw,'before-server') as srv:
        require(select.select([srv.stdout],[],[],PLAN['ready_s'])[0],'baseline readiness')
        line=srv.stdout.readline(4097)
        ready=lab.strict(line)
        digest=observe(srv,ready)
        ready_at=clock()
        require(ready_at-t<=PLAN['ready_s'],'late baseline')
        args=lab.args('client',ready['listening'])+['--payload','64','--pipeline','1',
                  '--ca',client/'ca.pem','--pin',client/'pin.json']
        u=clock()
        with launch(args,'new',approval,meta,raw,'before-client') as cli:
            c=finish(cli,'before-client',root,raw,u,PLAN['baseline_client_s'])
        s=finish(srv,'before-server',root,raw,t,PLAN['baseline_server_s'],line)
        s.update(ready=ready,ready_at=ready_at,owned_loopback=True,exe_matches=True,proc_sha256=digest)
    require(s['auth_key_closed'] is True and s['admission_released'] is True and c['payload_bytes']==64
            and all(s[k]==c[k] for k in ('session_id_sha256','binding_hash_sha256','transcript_hash_sha256'))
            and drill.inspect(old)==drill.trust(client)==approval,'baseline verification')
    return dict(active='old',trust=approval,server=s,client=c)
