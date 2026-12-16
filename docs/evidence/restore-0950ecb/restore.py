#!/usr/bin/env python3
"""Spiral-KEM 0950ecb. One isolated, disposable identity recovery and TLS echo.
No key-path inputs. The only optional credential argument is OpenSSH's existing identity file.
Use setup on both machines, then run on WSL. check reads the public receipt offline.
"""
import argparse
import base64
import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess as sp
import sys
import tempfile
import time

PIN = '0950ecb629a9da413b40e06450a16a626f4ead3c'
TREE = '0957078ad7cb9aab722ba2c862fa323b9185aa2c'
SELECTED = '477e7ee0662fdda359a2927431e75b50fd52651ec7e490c8a809ab4ff3b9a920'
LOCK = 'd696e7f0adeac76f839eee9aaece66f18139876fd6b20374b600b89665b84428'
LOCAL_ELF = '9f7cad836a5010cd4f20a3b776db194821de526672d9874d04050b07381998d8'
SCRIPT = Path(__file__).resolve()
LAB = SCRIPT.parent
SRC = LAB/'src'
ELF = LAB/'target/release/spiral-lab'
NAME, SERVICE = 'spiral-lab.example', 'spiral-research'
BUILD = 'rustup run 1.99.1 cargo build --release --locked -j 1 --manifest-path protocol_rust/Cargo.toml --target-dir ../target --bin spiral-lab'
PORT = 39401
BUDGET = dict(connections=1, messages=1, payload_bytes=64, workers=1, admin_s=5,
              server_s=60, accept_s=10, client_s=40, remote_s=120, controller_s=150, kill_grace_s=5)
FILES = ('ca.pem', 'pin.json', 'cert.pem')
ROLES = {'auth': ('--auth', 'auth.bin', 'auth-seed'), 'tls': ('--key','key.pem','tls-private-key')}
os.umask(0o077)
os.environ['PATH'] = str(Path(os.environ.get('CARGO_HOME', Path.home()/'.cargo'))/'bin') + ':' + os.environ['PATH']


def require(value, why):
    if not value:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    return sha(path.read_bytes())


def dump(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def strict(data):
    def obj(pairs):
        require(len(dict(pairs)) == len(pairs), 'duplicate field')
        return dict(pairs)
    def bad(_):
        raise ValueError('nonfinite value')
    return json.loads(data, object_pairs_hook=obj, parse_constant=bad)


def save(path, data):
    with path.open('xb') as f:
        f.write(json.dumps(data, sort_keys=True, indent=2, allow_nan=False).encode()+b'\n')


def stamp():
    return datetime.now(timezone.utc).isoformat()


def tool(*cmd, cwd=None):
    return sp.check_output(cmd, cwd=cwd, stderr=sp.STDOUT, timeout=10, text=True).strip()


def os_info():
    distro = platform.freedesktop_os_release()
    return dict(os=distro['ID'], version=distro['VERSION_ID'], kernel=platform.release(), arch=platform.machine())


def check_host(role, info):
    if role == 'local':
        require(info['arch'] == 'x86_64', 'expected local x86_64')
        return
    require(info['os'] == 'ubuntu', 'Ubuntu required')
    if role == 'oci':
        require(info['arch'] == 'aarch64' and 'microsoft' not in info['kernel'].lower(), 'expected OCI AArch64')
    else:
        require(role == 'wsl' and info['version'] == '24.04' and info['arch'] == 'x86_64'
                and 'microsoft' in info['kernel'].lower(), 'expected Ubuntu 24.04 under WSL x86-64')


def source(src):
    require(tool('git', 'rev-parse', 'HEAD', cwd=src) == PIN and
            tool('git', 'rev-parse', 'HEAD^{tree}', cwd=src) == TREE and
            not tool('git', 'status', '--porcelain', cwd=src), 'source mismatch or dirty checkout')
    require(digest(src/'protocol_rust/Cargo.lock') == LOCK, 'lock mismatch')
    sys.path.insert(0, str(src/'protocol_rust/validation'))
    import load_campaign
    snap = load_campaign.source_snapshot()
    require(snap['git_head'] == PIN and not snap['working_tree_dirty'] and
            len(snap['files']) == 188 and snap['source_tree_sha256'] == SELECTED, 'snapshot mismatch')


def setup(role):
    check_host(role, os_info())
    require(os.geteuid() != 0, 'run as the test user')
    root = Path(tempfile.mkdtemp(prefix='Spiral-restore-0950ecb.', dir=Path.home()))
    print('LAB=' + str(root), flush=True)
    shutil.copyfile(SCRIPT, root/'run.py')
    start = time.monotonic()
    def call(args, cwd=root):
        print('Preparing', args[0], args[1], flush=True)
        with (root/'setup.log').open('ab') as log:
            log.write((str(args)+'\n').encode())
            log.flush()
            rc = sp.run(args, cwd=cwd, stdout=log, stderr=log, timeout=1800-(time.monotonic()-start)).returncode
            log.write(f'\nexit={rc}\n'.encode())
        require(rc == 0, 'setup failed, see local setup.log')
    src = root/'src'
    call(['git','init','-q','src'])
    call(['git','remote','add','origin','https://github.com/1xvn/Spiral-KEM.git'], src)
    call(['git','fetch','--quiet','--depth=1','origin',PIN], src)
    call(['git','-c','core.autocrlf=false','checkout','--quiet','--detach',PIN], src)
    source(src)
    require(tool('rustup','run','1.99.1','rustc','-V').startswith('rustc 1.99.1 '), 'toolchain missing')
    call(['python3','-m','venv','.venv'])
    call(['.venv/bin/python','-m','pip','install','-r','src/protocol_v01/requirements.txt'])
    call(['.venv/bin/python','-m','pip','check'])
    call(BUILD.split(), src)
    source(src)
    meta=dict(role=role, commit=PIN, binary_sha256=digest(root/'target/release/spiral-lab'),
              runner_sha256=digest(root/'run.py'), build=BUILD, build_exit=0, setup_seconds=time.monotonic()-start)
    save(root/'build.json', meta)
    print(json.dumps(meta))
    print('OCI_LAB=' + root.name if role=='oci' else 'WSL_LAB=' + root.name)


def provenance(role):
    source(SRC)
    info=os_info()
    check_host(role, info)
    binary=digest(ELF)
    if role == 'local':
        require(binary == LOCAL_ELF, 'unexpected local release')
        build='rustup run 1.99.1 cargo build --release --locked -j 2 --manifest-path protocol_rust/Cargo.toml --target-dir protocol_rust/target --bin spiral-lab --example tls_control'
    else:
        manifest=strict((LAB/'build.json').read_bytes())
        require(manifest['binary_sha256']==binary and manifest['runner_sha256']==digest(SCRIPT)
                and manifest['role']==role and manifest['commit']==PIN and manifest['build_exit']==0
                and manifest['build']==BUILD and 0 < manifest['setup_seconds'] <= 1800, 'build manifest mismatch')
        build=BUILD
    from importlib.metadata import version
    meta=dict(role=role, system=info, commit=PIN, tree=TREE, source_sha256=SELECTED, cargo_lock_sha256=LOCK,
              runner_sha256=digest(SCRIPT), binary_sha256=binary, build=build, build_exit=0,
              python=platform.python_version(), rustc=tool('rustup','run','1.99.1','rustc','-V'),
              cargo=tool('rustup','run','1.99.1','cargo','-V'), gcc=tool('gcc','-dumpfullversion'),
              openssl=tool('openssl','version'), cryptography=version('cryptography'), ssh=tool('ssh','-V'))
    require(meta['rustc'].startswith('rustc 1.99.1 ') and meta['cargo'].startswith('cargo 1.99.1 '), 'Rust toolchain')
    return meta


def fingerprints(bundle):
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    require(set(bundle)==set(FILES), 'public bundle inventory')
    pin=strict(bundle['pin.json'])
    require(pin['server_name']==NAME and pin['service']==SERVICE and pin['revoked'] is False
            and pin['not_before'] <= time.time() < pin['not_after'], 'expired or invalid test pin')
    auth=bytes.fromhex(pin['public_key_hex'])
    require(len(auth)==32, 'pin length')
    leaf, ca=x509.load_pem_x509_certificates(bundle['cert.pem'])
    require(ca.public_bytes(Encoding.PEM)==bundle['ca.pem'], 'CA mismatch')
    leaf.verify_directly_issued_by(ca)
    names=leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    require(NAME in names.get_values_for_type(x509.DNSName), 'leaf name')
    now=datetime.now(timezone.utc)
    require(all(c.not_valid_before_utc <= now < c.not_valid_after_utc for c in (leaf,ca)), 'certificate validity')
    spki=leaf.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return dict(auth=sha(auth), tls=sha(spki), ca_pem=sha(bundle['ca.pem']), pin_json=sha(bundle['pin.json']),
                leaf_der=sha(leaf.public_bytes(Encoding.DER)), cert_chain=sha(bundle['cert.pem']),
                server_name=NAME, service=SERVICE, revoked=False, pin_expiry=pin['not_after'])


def send(stream, obj):
    stream.write(dump(obj)+b'\n')
    stream.flush()


def read_line(stream):
    line=stream.readline(65537)
    require(len(line)<=65536 and line.endswith(b'\n'), 'missing or truncated record')
    return strict(line)


def bounded(*args):
    raise TimeoutError('deadline reached')


def private(path):
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1
            and stat.S_IMODE(st.st_mode) in (0o400,0o600) and stat.S_IMODE(path.parent.stat().st_mode)==0o700,
            'private file policy')


def command_record(root, cmd, code, raw, stderr):
    labels=[str(a).replace(str(ELF),'spiral-lab').replace(str(root),'<test>') for a in cmd]
    return dict(argv=labels, exit=code, stdout_sha256=sha(raw), stderr_sha256=sha(stderr))


def recover(root, approved):
    for sub in ('custody','backups','restored'):
        (root/sub).mkdir(mode=0o700)
    records=[]
    def admin(args, expected):
        cmd=[ELF,*args]
        p=sp.run(cmd, capture_output=True, timeout=5)
        require(p.returncode==0 and not p.stderr, f'{args[0]} exit={p.returncode} or stderr')
        v=strict(p.stdout)
        require(v == expected, f'{args[0]} public report mismatch')
        info=command_record(root,cmd,p.returncode,p.stdout,p.stderr)
        info['status']=v['status']
        if 'public_key_sha256' in v:
            info['public_key_sha256']=v['public_key_sha256']
        records.append(info)
    def inspect(folder):
        for role,(flag,name,kind) in ROLES.items():
            path=root/folder/name
            private(path)
            expected=dict(status='loaded', public_key_sha256=approved[role])
            if role=='auth':
                expected['public_key_hex']=strict((root/'original/pin.json').read_bytes())['public_key_hex']
            else:
                expected['key_kind']=kind
            admin([role+'-public',flag,path],expected)
    inspect('original')
    recovery=root/'custody/recovery.bin'
    admin(['recovery-keygen','--recovery-key',recovery],dict(status='created',operation='recovery-keygen'))
    private(recovery)
    for role,(flag,name,kind) in ROLES.items():
        backup=root/'backups'/role
        path=root/'original'/name
        admin([role+'-backup',flag,path,'--recovery-key',recovery,'--backup',backup],
              dict(status='backed-up',key_kind=kind,public_key_sha256=approved[role]))
        private(backup)
        require(backup.stat().st_size==path.stat().st_size+74, 'backup size')
    # Only unlink the two disposable files created by this invocation.
    for _,name,_ in ROLES.values():
        (root/'original'/name).unlink()
    require(not any((root/'original'/name).exists() for _,name,_ in ROLES.values()), 'original still present')
    for role,(flag,name,kind) in ROLES.items():
        admin([role+'-restore',flag,root/'restored'/name,'--recovery-key',recovery,
               '--backup',root/'backups'/role,'--expected-public-key-sha256',approved[role]],
              dict(status='restored',key_kind=kind,public_key_sha256=approved[role]))
    inspect('restored')
    return records


@contextlib.contextmanager
def child(cmd, **kw):
    p=sp.Popen(cmd, **kw)
    try:
        yield p
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except sp.TimeoutExpired:
                p.kill()
                p.wait(timeout=2)


def endpoint(role, root, cmd, rc, raw, err):
    require(rc==0 and not err and raw.endswith(b'\n') and len(raw.splitlines())==1,
            f'{role} exit={rc}, missing or unexpected output')
    obj=strict(raw)
    require(obj['status']=='passed' and obj['role']==role and obj['connections']==1, role+' status')
    session,=obj['sessions']
    result=command_record(root,cmd,rc,raw,err)
    result.update(role=role, connections=1, status='passed', messages=session['messages'],
                  authenticated_close=session['authenticated_close'], live_keys=obj['kem']['live_keys'],
                  executed_jobs=obj['kem']['executed_jobs'], rejected_jobs=obj['kem']['rejected_jobs'])
    # Keep only digests of identifiers. No session values or payloads in the receipt.
    for k,n in [('session_id',32),('transcript_hash',64),('binding_hash',64)]:
        v=session[k]
        require(re.fullmatch('[0-9a-f]{'+str(n)+'}',v) and int(v,16)>0, role+' '+k)
        result[k+'_sha256']=sha(bytes.fromhex(v))
    if role=='server':
        result.update(admission_released=obj['admission_released'],auth_key_closed=obj['auth_key_closed'])
    else:
        result['payload_bytes']=session['payload_bytes']
    return result


def args(role,port):
    return [ELF,role,'--name',NAME,'--service',SERVICE,'--port',str(port),'--connections','1',
            '--messages','1','--workers','1']


def worker(local):
    signal.alarm(120)
    started=time.monotonic()
    role='local' if local else 'oci'
    meta=provenance(role)
    from interop import identities
    run_id=secrets.token_hex(16)
    incoming,outgoing=sys.stdin.buffer,sys.stdout.buffer
    with tempfile.TemporaryDirectory(prefix='temp-identity-',dir=LAB) as td:
        root=Path(td)
        original=root/'original'
        original.mkdir(mode=0o700)
        identities(original,lifetime_seconds=3600)
        public={name:(original/name).read_bytes() for name in FILES}
        approved=fingerprints(public)
        save(root/'original-trust.json',approved)
        send(outgoing,dict(stage='before_backup',run_id=run_id,meta=meta,
             trust=approved,public={k:base64.b64encode(v).decode() for k,v in public.items()}))
        require(read_line(incoming)==dict(run_id=run_id,trust=approved), 'missing pre-backup trust acknowledgement')
        records=recover(root,approved)
        require(approved==strict((root/'original-trust.json').read_bytes())==
                fingerprints({k:(original/k).read_bytes() for k in FILES}), 'original public material changed')
        restored=root/'restored'
        cmd=args('server',0 if local else PORT)+['--cert',original/'cert.pem','--key',restored/'key.pem',
                                                 '--auth',restored/'auth.bin']
        t=time.monotonic()
        with child(cmd, stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.PIPE) as p:
            ready=read_line(p.stdout)
            require(ready['loopback_only'] is True and 0<ready['listening']<65536 and
                    (local or ready['listening']==PORT),'unexpected bind')
            send(outgoing,dict(stage='restored_ready',run_id=run_id,port=ready['listening'],loopback_only=True))
            raw,err=p.communicate(timeout=60-(time.monotonic()-t))
            server=endpoint('server',root,cmd,p.returncode,raw,err)
            server['seconds']=time.monotonic()-t
        require(fingerprints({k:(original/k).read_bytes() for k in FILES})==approved, 'trust drift')
    require(not root.exists() and provenance(role)==meta, 'server cleanup or provenance drift')
    send(outgoing,dict(stage='done',run_id=run_id,meta=meta,admin=records,server=server,
                       server_files_removed=True,original_keys_unlinked_before_restore=True,
                       prebackup_acknowledged=True,server_wall_s=time.monotonic()-started))


def ssh_command(a):
    require(re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9._@-]*',a.target),'use an existing SSH alias or user@host')
    require(re.fullmatch(r'Spiral-restore-0950ecb\.[a-zA-Z0-9_-]{8}',a.oci_lab),'expected OCI_LAB basename')
    cmd=['ssh','-T','-o','RequestTTY=no','-o','StdinNull=no','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
         '-o','ForwardAgent=no','-o','ControlMaster=no','-o','ControlPath=none',
         '-o','ForkAfterAuthentication=no','-o','ExitOnForwardFailure=yes',
         '-o','ConnectTimeout=15','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=2']
    if a.identity:
        identity=Path(a.identity).expanduser()
        require(identity.is_file(),'existing SSH identity file not found')
        cmd+=['-i',str(identity)]
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        port=sock.getsockname()[1]
    remote='cd "$HOME/'+a.oci_lab+'" && exec timeout -k 5s 120s .venv/bin/python -I -B run.py worker'
    return cmd+['-L',f'127.0.0.1:{port}:127.0.0.1:{PORT}',a.target,remote],port


def client(a,local):
    signal.alarm(150)
    started=time.monotonic()
    role='local' if local else 'wsl'
    meta=provenance(role)
    if local:
        cmd,port=[sys.executable,'-I','-B',str(SCRIPT),'local-worker'],None
    else:
        cmd,port=ssh_command(a)
    out=Path(tempfile.mkdtemp(prefix='results-',dir=LAB))
    print('RESULT_DIR='+str(out),flush=True)
    with (out/'controller-private.log').open('xb') as log, child(cmd,stdin=sp.PIPE,stdout=sp.PIPE,stderr=log) as proc:
        hello=read_line(proc.stdout)
        require(hello['stage']=='before_backup' and re.fullmatch(r'[0-9a-f]{32}',hello['run_id']), 'unexpected worker')
        before=hello['meta']
        check_meta(before,'local' if local else 'oci')
        public={k:base64.b64decode(v,validate=True) for k,v in hello['public'].items()}
        trust=fingerprints(public)
        require(hello['trust']==trust,'trust disagreement')
        save(out/'before-backup.json',dict(run_id=hello['run_id'],trust=trust))
        with tempfile.TemporaryDirectory(prefix='public-trust-',dir=LAB) as td:
            root=Path(td)
            for k in FILES:
                (root/k).write_bytes(public[k])
            def cached():
                return fingerprints({k:(root/k).read_bytes() for k in FILES})
            require(cached()==trust,'trust cache mismatch')
            send(proc.stdin,strict((out/'before-backup.json').read_bytes()))
            ready=read_line(proc.stdout)
            require(ready['stage']=='restored_ready' and ready['run_id']==hello['run_id'] and
                    ready['loopback_only'] is True and (local or ready['port']==PORT), 'restore or listener failed')
            if local:
                port=ready['port']
            require(cached()==trust,'trust changed before connect')
            c=args('client',port)+['--payload','64','--pipeline','1','--ca',root/'ca.pem','--pin',root/'pin.json']
            t=time.monotonic()
            p=sp.run(c, capture_output=True, timeout=40)
            report=endpoint('client',root,c,p.returncode,p.stdout,p.stderr)
            report['seconds']=time.monotonic()-t
            trust_used=cached()
            require(trust_used==trust,'client public material changed')
        final=read_line(proc.stdout)
        require(final['stage']=='done' and final['run_id']==hello['run_id'] and final['meta']==before,
                'server identity or build changed')
        require(proc.wait(timeout=15)==0 and proc.stdout.read(1)==b'', 'controller failed or trailing data')
    require(not root.exists() and provenance(role)==meta,'client cleanup or source/binary drift')
    result=dict(schema='spiral-temporary-restore-echo/v1', scope='local' if local else 'wsl-oci',
                run_id=hello['run_id'],started_utc=a.utc,finished_utc=stamp(),budget=BUDGET,
                trust_before=trust, trust_used=trust_used, server_source=before, client_source=meta,
                controller_exit=proc.returncode,client=report, server=final['server'],admin=final['admin'],
                controller_wall_s=time.monotonic()-started,server_wall_s=final['server_wall_s'],
                ready=ready,prebackup_acknowledged=final['prebackup_acknowledged'],
                original_keys_unlinked_before_restore=final['original_keys_unlinked_before_restore'],
                server_files_removed=final['server_files_removed'],client_files_removed=True,
                provenance_unchanged=True)
    save(out/'unverified-local-copy.json',result)
    validate(result)
    path=out/('Spiral-restored-'+result['scope']+'-0950ecb.json')
    save(path,result)
    validate(strict(path.read_bytes()))
    path.with_suffix('.json.sha256').write_text(digest(path)+'  '+path.name+'\n')
    print('PASS',result['scope'],'one verified echo, authenticated CLOSE at both ends')
    print('PUBLIC_RESULT='+str(path))
    print('SHA256='+digest(path))


def check_meta(m,role):
    check_host(role,m['system'])
    require(m['role']==role and m['commit']==PIN and m['tree']==TREE and m['source_sha256']==SELECTED
            and m['cargo_lock_sha256']==LOCK and m['runner_sha256']==digest(SCRIPT)
            and re.fullmatch('[0-9a-f]{64}',m['binary_sha256']) and m['build_exit']==0
            and (m['binary_sha256']==LOCAL_ELF if role=='local' else m['build']==BUILD)
            and m['rustc'].startswith('rustc 1.99.1 ') and m['cargo'].startswith('cargo 1.99.1 ')
            and all(m[k] for k in ['gcc','openssl','ssh','python','cryptography']), 'host evidence')


def validate(r):
    def checked_event(v):
        require(type(v['exit'])==int and v['exit']==0 and v['stderr_sha256']==sha(b'')
                and re.fullmatch('[0-9a-f]{64}',v['stdout_sha256']) and v['stdout_sha256']!=sha(b''), 'exit or output')
    require(type(r['controller_exit'])==int and r['schema']=='spiral-temporary-restore-echo/v1' and r['budget']==BUDGET
            and r['scope'] in ('local','wsl-oci') and r['controller_exit']==0
            and 0<r['controller_wall_s']<=150 and 0<r['server_wall_s']<=120, 'invalid budget or run')
    local=r['scope']=='local'
    check_meta(r['server_source'],'local' if local else 'oci')
    check_meta(r['client_source'],'local' if local else 'wsl')
    require(all(r[k] is True for k in ('server_files_removed','client_files_removed','prebackup_acknowledged',
            'original_keys_unlinked_before_restore','provenance_unchanged')), 'incomplete lifecycle')
    t=r['trust_before']
    require(t==r['trust_used'] and t['server_name']==NAME and t['service']==SERVICE and t['revoked'] is False
            and all(re.fullmatch('[0-9a-f]{64}',t[k]) for k in ('auth','tls','ca_pem','pin_json','leaf_der','cert_chain'))
            and t['auth']!=t['tls'], 'trust mismatch')
    require(re.fullmatch('[0-9a-f]{32}',r['run_id']) and r['ready']['stage']=='restored_ready' and r['ready']['loopback_only'] is True
            and r['ready']['run_id']==r['run_id'] and (local or r['ready']['port']==PORT), 'listener')
    expected=[]
    recovery=['--recovery-key','<test>/custody/recovery.bin']
    for operation,folder,status in [('public','original','loaded'),('backup','original','backed-up'),
                                    ('restore','restored','restored'),('public','restored','loaded')]:
        if operation=='backup':
            expected.append((['spiral-lab','recovery-keygen',*recovery],'created',None))
        for role,(flag,name,_) in ROLES.items():
            cmd=['spiral-lab',role+'-'+operation,flag,'<test>/'+folder+'/'+name]
            if operation!='public':
                cmd.extend([*recovery,'--backup','<test>/backups/'+role])
            if operation=='restore':
                cmd.extend(['--expected-public-key-sha256',t[role]])
            expected.append((cmd,status,t[role]))
    require(len(r['admin'])==len(expected),'incorrect operation count')
    for ev,(cmd,status,fp) in zip(r['admin'],expected):
        checked_event(ev)
        require(ev['argv']==cmd and ev['status']==status and ev.get('public_key_sha256')==fp,
                'operation order, path or fingerprint')
    for role,n in [('server',2),('client',1)]:
        v=r[role]
        checked_event(v)
        require(all(type(v[k])==int for k in ('connections','executed_jobs','live_keys','rejected_jobs'))
                and v['role']==role and v['status']=='passed' and v['authenticated_close'] is True
                and type(v['messages'])==int and v['messages']==v['connections']==1
                and v['executed_jobs']==n and v['live_keys']==v['rejected_jobs']==0
                and 0<v['seconds']<=BUDGET[role+'_s'], role+' metrics')
        port=int(v['argv'][7])
        if role=='server':
            require(port==(0 if local else PORT), 'requested server port')
        else:
            require(0<port<=65535 and (not local or port==r['ready']['port']), 'client port')
        cmd=['spiral-lab',*args(role,port)[1:]]
        if role=='server':
            cmd.extend(['--cert','<test>/original/cert.pem','--key','<test>/restored/key.pem',
                        '--auth','<test>/restored/auth.bin'])
            require(v['auth_key_closed'] is True and v['admission_released'] is True
                    and 0<r['ready']['port']<=65535, 'server cleanup or port')
        else:
            cmd.extend(['--payload','64','--pipeline','1','--ca','<test>/ca.pem','--pin','<test>/pin.json'])
            require(v['payload_bytes']==64,'payload size')
        require(v['argv']==cmd,role+' command')
    for key in ('session_id_sha256','transcript_hash_sha256','binding_hash_sha256'):
        require(r['client'][key]==r['server'][key] and re.fullmatch('[0-9a-f]{64}',r['client'][key]),
                'different session or binding')


def main():
    arg=argparse.ArgumentParser(description=__doc__)
    sub=arg.add_subparsers(dest='command',required=True)
    sub.add_parser('setup').add_argument('role', choices=('oci','wsl'))
    run=sub.add_parser('run')
    run.add_argument('--target',required=True,help='existing SSH alias or user@host')
    run.add_argument('--oci-lab',required=True,help='basename printed by OCI setup')
    run.add_argument('--identity',help='optional identity file for SSH')
    for command in ('worker','local-worker','local'):
        sub.add_parser(command)
    sub.add_parser('check').add_argument('receipt',type=Path)
    a=arg.parse_args()
    a.utc=stamp()
    signal.signal(signal.SIGALRM,bounded)
    signal.signal(signal.SIGTERM,bounded)
    if a.command=='setup':
        setup(a.role)
    elif a.command=='check':
        require(a.receipt.stat().st_size<=65536,'oversized receipt')
        data=strict(a.receipt.read_bytes())
        validate(data)
        print('PASS',data['scope'],'receipt consistency',digest(a.receipt))
    elif a.command in ('worker','local-worker'):
        worker(a.command=='local-worker')
    else:
        client(a,a.command=='local')


if __name__=='__main__':
    main()
