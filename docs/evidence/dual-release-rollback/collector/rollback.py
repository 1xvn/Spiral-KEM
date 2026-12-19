"""One isolated release and identity rollback. Keep raw streams on their originating hosts."""
import argparse
import base64
from datetime import datetime
import hashlib
import math
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import stat
import subprocess as sp
import sys
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parent
os.umask(0o077)
FROZEN = {
    'restore-0950ecb/restore.py': '050fbdb8e4d47e6337efe1d58000e0bf97cbfa6ab55e2819d5a472080432292a',
    'rollback-0950ecb/drill.py': 'efbb350c9a48746e91a46e4228b7b01e6abd536b5f28c0efa8745e027bc8c576',
    'rollback-0950ecb/budget.json': 'cede22590fc75a67297ae820eeaf9afa735666ad36bf2169945aaa7adaa372fc',
    'rollback-0950ecb/new.stdout': '6850f11e823394d9369f1f6babe78304a9aa109033a5b67d3427d7a995cf283e',
    'rollback-0950ecb/new.stderr': '1420b4b7030f6320e71b435ed34715625acea1d43eac1f73679ee9859329d89f',
    'limits.json': '27b0d8b4d141344fec711ceb173cb53146f6a68d8aca61fdebe8f5e0b3c0ea50',
}
for name, digest in FROZEN.items():
    if hashlib.sha256((ROOT/name).read_bytes()).hexdigest() != digest:
        raise ValueError('modified input: ' + name)
sys.path.insert(0, str(ROOT/'rollback-0950ecb'))
sys.path.insert(0, str(ROOT))
import drill
import builds
lab = drill.lab
require = lab.require
lab.SCRIPT = Path(__file__).resolve()
lab.LAB, lab.SRC, lab.ELF = ROOT, ROOT/'new/src', ROOT/'new/target/release/spiral-lab'
PLAN = lab.strict((ROOT/'limits.json').read_bytes())
SCHEMA = 'spiral-dual-release-rollback/v1'
DEST = 'Spiral-dual-rollback-wsl-oci.json'
LAB_PATTERN = r'Spiral-dual\.[a-zA-Z0-9]{8}'
HOST_PATTERN = r'[a-zA-Z0-9_][a-zA-Z0-9._@-]*'
FIELDS = ('session_id_sha256', 'transcript_hash_sha256', 'binding_hash_sha256')
clock = time.monotonic


def check_directory():
    require(os.geteuid() != 0 and sys.platform == 'linux', 'non-root Linux required')
    for path in (ROOT, *ROOT.parents):
        st = path.stat()
        require(st.st_uid in (0, os.geteuid()) and
                (not (st.st_mode & 0o022) or (st.st_uid == 0 and st.st_mode & stat.S_ISVTX)),
                'use private Linux home, check directory ancestors')
    require(ROOT.stat().st_uid == os.geteuid() and stat.S_IMODE(ROOT.stat().st_mode) == 0o700,
            'expected private lab directory mode 0700')


def provenance(role):
    return builds.provenance(role, role=='oci' or (role=='local' and ROOT.name=='local-worker'))


def begin(role, budget):
    signal.alarm(PLAN[budget])
    check_directory()
    lab.check_host(role, lab.os_info())
    raw = ROOT/('private-'+role)
    raw.mkdir(mode=0o700)  # one attempt per prepared lab, never reuse old output
    lab.save(raw/'limits.json',PLAN)
    return raw


def attest(name, item, raw):
    """Reparse the original streams on the host. Match normalized process records."""
    p = item
    out,err = [(raw/(name+'.'+s)).read_bytes() for s in ('stdout','stderr')]
    row = lab.strict((raw/(name+'.json')).read_bytes())
    keys = ('argv','exit','pid','start','reaped','proc_absent','stdout_sha256','stderr_sha256')
    require(row == {k:p[k] for k in keys} and lab.sha(out)==row['stdout_sha256']
            and lab.sha(err)==row['stderr_sha256'],'process/stream digest')
    launch=lab.strict((raw/(name+'.launch.json')).read_bytes())
    exact(launch,dict(pid=p['pid'],path=str(ROOT/p['executable']['path']),binding=p['executable']),
          'launch record mismatch')
    if name == 'new':
        require(out==(ROOT/'rollback-0950ecb/new.stdout').read_bytes()
                and err==(ROOT/'rollback-0950ecb/new.stderr').read_bytes(), 'unexpected rejection stream')
    else:
        if name.endswith('server'):
            first, out = out.split(b'\n',1)
            require(lab.strict(first)==p['ready'], 'readiness record')
        actual = lab.endpoint(p['role'],ROOT,p['argv'],p['exit'],out,err)
        actual.pop('stdout_sha256')
        require(all(actual[k]==p[k] for k in actual), 'raw endpoint report')


def ack(run_id, trust):
    return dict(stage='old_trust_stored',run_id=run_id,trust=trust)


def raw_check(raw, side, record):
    require(lab.strict((raw/'limits.json').read_bytes())==PLAN, 'limits')
    require(lab.strict((raw/'ack.json').read_bytes())==ack(record['run_id'],record['old']), 'approval record')
    if side == 'worker':
        for name, part in [('before-server',record['before']['server']),
                           ('before-client',record['before']['client']),
                           ('new',record['rejected']),('restart-server',record['restart'])]:
            attest(name,part,raw)
    else:
        attest('restart-client',record['restart'],raw)
    require(builds.hashes(record['meta'])==record['elf_after'], 'ELF changed')


def complete(raw, side, record):
    raw_check(raw,side,record)
    lab.save(raw/'record.json',record)
    r = lab.strict((raw/'record.json').read_bytes())
    require(r==record, 'record readback')
    return r


def server_worker(local):
    started = clock()
    role = 'local' if local else 'oci'
    raw = begin(role,'remote_s')
    meta = provenance(role)
    from interop import identities
    run_id = secrets.token_hex(16)
    outgoing,incoming = sys.stdout.buffer,sys.stdin.buffer
    # Reserve no public address. The active server binds after the rejection.
    if not local:
        with socket.socket() as s:
            s.bind(('127.0.0.1',lab.PORT))
    with tempfile.TemporaryDirectory(prefix='fixture-',dir=ROOT) as tmp:
        root = Path(tmp)
        old,new,client = (root/k for k in ('old','new','client'))
        for folder in (old,new,client):
            folder.mkdir(mode=0o700)
        for folder in (old,new):
            identities(folder,lifetime_seconds=PLAN['fixture_lifetime_s'])
        prior,candidate = drill.inspect(old),drill.inspect(new)
        require(all(prior[k]!=candidate[k] for k in ('auth','tls','ca_pem','pin_json')), 'identity reuse')
        approval = root/'approved.json'
        lab.save(approval,prior)
        approval.chmod(0o400)
        public = {}
        for name in lab.FILES:
            data = (old/name).read_bytes()
            (client/name).write_bytes(data)
            (client/name).chmod(0o400)
            public[name] = base64.b64encode(data).decode()
        lab.send(outgoing,dict(stage='before',run_id=run_id,meta=meta,trust=prior,public=public))
        confirmation=lab.read_line(incoming)
        require(confirmation==ack(run_id,prior), 'missing acknowledgement')
        lab.save(raw/'ack.json',confirmation)
        acknowledged=clock()
        before=builds.baseline(root,raw,prior,meta)
        require(before['server']['proc_absent'] and before['client']['proc_absent'], 'baseline cleanup')
        bad=new/'auth.bin'
        original=bad.read_bytes()
        try:
            bad.chmod(0o644)
            mode = stat.S_IMODE(bad.lstat().st_mode)
            parent = stat.S_IMODE(new.stat().st_mode)
            require(mode==0o644 and parent==0o700, 'fault not isolated')
            t=clock()
            with builds.launch(drill.server(new),'new',candidate,meta,raw,'new') as p:
                failed=builds.finish(p,'new',root,raw,t,PLAN['rejection_s'])
        finally:
            bad.chmod(0o600)
        attest('new',failed,raw)
        require(bad.read_bytes()==original and drill.inspect(new)==candidate, 'new identity drift')
        require(lab.strict(approval.read_bytes())==drill.inspect(old)==prior, 'old approval changed')
        require(not Path(f"/proc/{failed['pid']}").exists(), 'failed PID still present')
        rechecked=clock()
        cmd=drill.server(old)
        cmd[7]=str(0 if local else lab.PORT)
        t=clock()
        with builds.launch(cmd,'old',prior,meta,raw,'restart-server') as p:
            require(select.select([p.stdout],[],[],PLAN['ready_s'])[0], 'server readiness timeout')
            line=p.stdout.readline(4097)
            ready=lab.strict(line)
            require(ready['loopback_only'] is True and 0<ready['listening']<65536
                    and (local or ready['listening']==lab.PORT), 'wrong listener')
            running=builds.observe(p,ready)
            ready_at=clock()
            require(ready_at-t<=PLAN['ready_s'], 'late listener')
            lab.send(outgoing,dict(stage='old_restarted',run_id=run_id,ready=ready,
                                    trust=prior,rejected_pid_absent=True))
            server=builds.finish(p,'restart-server',root,raw,t,PLAN['restart_server_s'],line)
            server.update(ready=ready,ready_at=ready_at,owned_loopback=True,exe_matches=True,proc_sha256=running)
        active=drill.inspect(old)
        require(active==prior==lab.strict(approval.read_bytes()),'old identity changed')
    require(not root.exists() and meta==provenance(role), 'cleanup or source drift')
    rec=dict(run_id=run_id,meta=meta,started=started,acknowledged=acknowledged,old=prior,
             new=candidate,before=before,rejected=failed,pid_absent_at=rechecked,
             fault_mode=oct(mode),parent_mode=oct(parent),new_unchanged=True,
             active='old',active_trust=active,restart=server,cleaned=True,
             elf_after=builds.hashes(meta),finished=clock())
    lab.send(outgoing,dict(stage='done',worker=complete(raw,'worker',rec)))


def ssh_command(a):
    require(re.fullmatch(HOST_PATTERN,a.target) and re.fullmatch(LAB_PATTERN,a.oci_lab), 'SSH input')
    cmd=['ssh','-T']
    for opt in ('RequestTTY=no','StdinNull=no','BatchMode=yes','StrictHostKeyChecking=yes',
                'ForwardAgent=no','ControlMaster=no','ControlPath=none','ForkAfterAuthentication=no',
                'ExitOnForwardFailure=yes','ConnectTimeout=15','ServerAliveInterval=15','ServerAliveCountMax=2'):
        cmd.extend(['-o',opt])
    if a.identity:
        key=Path(a.identity).expanduser()
        require(key.is_file(),'SSH identity not found')
        cmd+=['-i',str(key)]
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        port=s.getsockname()[1]
    remote=('cd "$HOME/'+a.oci_lab+'" && sha256sum -c SHA256SUMS >&2 && '
            'export PATH="$HOME/.cargo/bin:$PATH" && '
            'exec timeout -k 5s 120s .venv/bin/python -I -B rollback.py worker')
    return cmd+['-L',f'127.0.0.1:{port}:127.0.0.1:{lab.PORT}',a.target,remote],port


def controller(a, local):
    started=clock()
    role='local' if local else 'wsl'
    raw=begin(role,'controller_s')
    meta=provenance(role)
    if local:
        # The Debian rehearsal uses a separate worker and no SSH.
        cmd=[sys.executable,'-I','-B',str(ROOT.parent/'local-worker'/'rollback.py'),'local-worker']
        port=None
    else:
        cmd,port=ssh_command(a)
    with (raw/'worker-private.log').open('xb') as log, lab.child(
            cmd,stdin=sp.PIPE,stdout=sp.PIPE,stderr=log) as p:
        hello=lab.read_line(p.stdout)
        run_id=hello['run_id']
        require(hello['stage']=='before' and re.fullmatch('[0-9a-f]{32}',run_id),'unexpected worker')
        builds.check(hello['meta'],'local' if local else 'oci',True)
        public={k:base64.b64decode(v,validate=True) for k,v in hello['public'].items()}
        trust=lab.fingerprints(public)
        require(hello['trust']==trust, 'trust disagreement')
        from cross_host_smoke import listening
        if not local:
            require(listening(port,p.pid), 'tunnel listener not owned by SSH')
        with tempfile.TemporaryDirectory(prefix='cached-trust-',dir=ROOT) as tmp:
            root=Path(tmp)
            client=root/'client'
            client.mkdir(mode=0o700)
            for name in lab.FILES:
                (client/name).write_bytes(public[name])
                (client/name).chmod(0o400)
            require(drill.trust(client)==trust, 'initial trust')
            lab.save(raw/'ack.json',ack(run_id,trust))
            stored=clock()
            lab.send(p.stdin,lab.strict((raw/'ack.json').read_bytes()))
            msg=lab.read_line(p.stdout)
            require(msg['stage']=='old_restarted' and msg['run_id']==run_id and
                    msg['rejected_pid_absent'] is True and msg['trust']==trust==drill.trust(client)
                    and msg['ready']['loopback_only'] is True,'activation')
            if local:
                port=msg['ready']['listening']
            else:
                require(msg['ready']['listening']==lab.PORT and listening(port,p.pid),'tunnel')
            c=lab.args('client',port)+['--payload','64','--pipeline','1',
                                      '--ca',client/'ca.pem','--pin',client/'pin.json']
            t=clock()
            with builds.launch(c,'new',trust,meta,raw,'restart-client') as proc:
                reported=builds.finish(proc,'restart-client',root,raw,t,PLAN['client_s'])
            used=drill.trust(client)
            require(used==trust,'trust changed after connection')
        final=lab.read_line(p.stdout)
        worker=final['worker']
        require(final['stage']=='done' and worker['run_id']==run_id and worker['meta']==hello['meta']
                and worker['restart']['ready']==msg['ready'],'remote record mismatch')
        require(p.wait(timeout=15)==0 and p.stdout.read(1)==b'', 'worker failure or trailing data')
        require(not Path(f'/proc/{p.pid}').exists() and (local or not listening(port)), 'worker cleanup')
    require(not root.exists() and meta==provenance(role),'client cleanup or source drift')
    rec=dict(meta=meta,elf_after=builds.hashes(meta),run_id=run_id,started=started,stored=stored,
             old=trust,used=used,local_port=port,restart=reported,cleaned=True,finished=clock(),
             transport='direct' if local else 'ssh-L-loopback',worker_exit=p.returncode,
             worker_absent=True,forward_verified=not local)
    r=dict(schema=SCHEMA,scope='local-only' if local else 'wsl-oci',started_utc=a.utc,
           finished_utc=lab.stamp(),limits=PLAN,worker=worker,controller=complete(raw,'controller',rec))
    validate(r,local)
    lab.save(raw/'combined.json',r)
    print('Validated one',r['scope'],'rollback. Waiting for outer exit verification.')


def exact_keys(obj, names):
    require(type(obj) is dict and set(obj)==set(names.split()),'receipt field set')


def exact(a,b,reason):
    require(lab.dump(a)==lab.dump(b),reason)


def digest_ok(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) and int(value,16)>0


def number(v):
    return type(v) in (float,int) and math.isfinite(v) and v>0


def validate(r, local=False):
    """Reconcile hosts via the acknowledgement and session digests, never subtract host clocks."""
    exact_keys(r,'schema scope started_utc finished_utc limits worker controller')
    require(r['schema']==SCHEMA and r['scope']==('local-only' if local else 'wsl-oci'), 'wrong scope')
    exact(r['limits'],PLAN,'limits')
    begin_time,end_time=[datetime.fromisoformat(r[k]).timestamp() for k in ('started_utc','finished_utc')]
    require(0<end_time-begin_time<=PLAN['controller_s'],'UTC duration')
    w,c=r['worker'],r['controller']
    exact_keys(w,'run_id meta started acknowledged old new before rejected pid_absent_at fault_mode '
                 'parent_mode new_unchanged active active_trust restart cleaned elf_after finished')
    exact_keys(c,'meta elf_after run_id started stored old used local_port restart cleaned finished '
                 'transport worker_exit worker_absent forward_verified')
    require(w['run_id']==c['run_id'] and re.fullmatch('[0-9a-f]{32}',w['run_id']), 'run ID')
    require(w['cleaned'] is True and c['cleaned'] is True and c['worker_absent'] is True
            and c['forward_verified'] is (not local) and c['transport']==('direct' if local else 'ssh-L-loopback'),
            'controller cleanup or forwarding')
    exact(c['worker_exit'],0,'SSH or local worker status')
    for side,role,limit in ((w,'oci','remote_s'),(c,'wsl','controller_s')):
        m=side['meta']
        builds.check(m,'local' if local else role,role=='oci')
        exact(side['elf_after'],{k:v['binary_sha256'] for k,v in m['builds'].items()},'ELF changed')
        require(number(side['started']) and number(side['finished']) and
                0<side['finished']-side['started']<=PLAN[limit], 'host deadline')
    require((w['elf_after']['new']==c['elf_after']['new']) is local, 'host build separation')
    require(w['elf_after']['old']!=c['elf_after']['new'], 'old server equals new client')
    require(w['finished']-w['started']<=c['finished']-c['started'], 'elapsed times')
    old,new=w['old'],w['new']
    hashes=('auth','tls','ca_pem','pin_json','leaf_der','cert_chain')
    for trust in (old,new):
        exact_keys(trust,' '.join(hashes)+' server_name service revoked pin_expiry')
        require(trust['server_name']==lab.NAME and trust['service']==lab.SERVICE
                and trust['revoked'] is False and type(trust['pin_expiry']) is int
                and end_time<trust['pin_expiry']<=begin_time+PLAN['fixture_lifetime_s']+PLAN['controller_s']
                and all(digest_ok(trust[k]) for k in hashes) and trust['auth']!=trust['tls'],'trust or expiry')
    require(all(old[k]!=new[k] for k in hashes),'generations are not distinct')
    base=w['before']
    exact_keys(base,'active trust server client')
    for t in (c['old'],c['used'],w['active_trust'],base['trust']):
        exact(t,old,'trust mismatch')
    require(w['active']==base['active']=='old' and w['fault_mode']=='0o644' and w['parent_mode']=='0o700'
            and w['new_unchanged'] is True, 'generation or fault')
    require(type(c['local_port']) is int and 0<c['local_port']<=65535,'client port')
    pids={'worker':set(),'controller':set()}

    def process(p,role,folder,port,limit,host='worker'):
        keys='argv exit pid start reaped proc_absent stdout_sha256 stderr_sha256 executable'
        slot='old' if folder=='old' else 'new'
        who=w if host=='worker' else c
        expected=builds.binding(who['meta'],slot,new if folder=='new' else old)
        exact(p['executable'],expected,'executable, source or identity mismatch')
        command=['spiral-lab',*lab.args(role,port)[1:]]
        prefix='<test>/'+folder+'/'
        if role=='server':
            command+=['--cert',prefix+'cert.pem','--key',prefix+'key.pem','--auth',prefix+'auth.bin']
        else:
            command+=['--payload','64','--pipeline','1','--ca',prefix+'ca.pem','--pin',prefix+'pin.json']
        require(p['argv']==command and type(p['pid']) is int and p['pid']>0 and p['pid'] not in pids[host]
                and p['proc_absent'] is True,'process or arguments')
        pids[host].add(p['pid'])
        require(number(p['start']) and number(p['reaped']) and
                0<p['reaped']-p['start']<=PLAN[limit], 'process time')
        require(digest_ok(p['stdout_sha256']) and p['stdout_sha256']!=lab.sha(b''),'empty stdout')
        if folder=='new':
            exact_keys(p,keys+' report')
            exact(p['exit'],1,'wrong startup exit')
            exact(p['report'],dict(status='failed',kem=dict(executed_jobs=0,rejected_jobs=0,live_keys=0)),'fault metrics')
            for k in ('stdout','stderr'):
                require(p[k+'_sha256']==FROZEN['rollback-0950ecb/new.'+k], 'startup evidence')
            return
        keys+=' role status connections messages authenticated_close live_keys executed_jobs rejected_jobs '+' '.join(FIELDS)
        metrics=dict(exit=0,role=role,status='passed',connections=1,messages=1,authenticated_close=True,
                     live_keys=0,executed_jobs=2 if role=='server' else 1,rejected_jobs=0,stderr_sha256=lab.sha(b''))
        if role=='server':
            keys+=' ready admission_released auth_key_closed'
            metrics.update(admission_released=True,auth_key_closed=True)
            n=p['ready']['listening']
            require(type(n) is int and 0<n<65536 and (port==0 or port==n),'listener port')
            exact(p['ready'],dict(listening=n,loopback_only=True),'loopback only')
            keys+=' exe_matches owned_loopback ready_at proc_sha256'
            metrics.update(owned_loopback=True,exe_matches=True,proc_sha256=expected['sha256'])
            require(number(p['ready_at']) and p['start']<p['ready_at']<p['reaped']
                    and p['ready_at']-p['start']<=PLAN['ready_s'],'late ready')
        else:
            keys+=' payload_bytes'
            metrics.update(payload_bytes=64)
        exact_keys(p,keys)
        exact({k:p[k] for k in metrics},metrics,'endpoint metrics')
        require(all(digest_ok(p[k]) for k in FIELDS),'session digest')

    b,d,f,s,client=base['server'],base['client'],w['rejected'],w['restart'],c['restart']
    process(b,'server','old',0,'baseline_server_s')
    process(d,'client','client',b['ready']['listening'],'baseline_client_s')
    process(f,'server','new',0,'rejection_s')
    process(s,'server','old',0 if local else lab.PORT,'restart_server_s')
    process(client,'client','client',c['local_port'],'client_s','controller')
    require(not local or c['local_port']==s['ready']['listening'],'local port')
    require(all(number(x) for x in (w['acknowledged'],w['pid_absent_at'],c['stored']))
            and w['started']<w['acknowledged']<b['start']<b['ready_at']<d['start']<d['reaped']<=b['reaped']
            <f['start']<f['reaped']<=w['pid_absent_at']<=s['start']<s['reaped']<w['finished']
            and c['started']<c['stored']<client['start']<client['reaped']<c['finished'],'stage order')
    require(all(b[k]==d[k] and s[k]==client[k] and b[k]!=s[k] for k in FIELDS),'session pairing or freshness')


def publish(local):
    role='local' if local else 'wsl'
    raw=ROOT/('private-'+role)
    require((ROOT/'controller.exit').read_bytes()==b'0\n','outer controller exit')
    report=lab.strict((raw/'combined.json').read_bytes())
    validate(report,local)
    exact(provenance(role),report['controller']['meta'],'client after run')
    raw_check(raw,'controller',report['controller'])
    exact(lab.strict((raw/'record.json').read_bytes()),report['controller'],'local receipt')
    dest=ROOT/'public'
    dest.mkdir(mode=0o700)
    path=dest/('LOCAL-ONLY.json' if local else DEST)
    lab.save(path, report)
    path.with_suffix('.json.sha256').write_text(lab.digest(path)+'  '+path.name+'\n')
    check(path,local)
    print('PUBLIC_RESULT='+str(path))


def check(path,local=False):
    data=path.read_bytes()
    require(len(data)<=65536 and path.name==('LOCAL-ONLY.json' if local else DEST),'file name or size')
    require(path.with_suffix('.json.sha256').read_bytes()==(lab.sha(data)+'  '+path.name+'\n').encode(),
            'receipt checksum')
    r=lab.strict(data)
    validate(r,local)
    print('PASS',r['scope'],'cold rollback. Active old identity, 1 echo after rollback, both CLOSE.')
    for side in ('worker','controller'):
        print(r[side]['meta']['role'],r[side]['elf_after'])
    print('SHA256='+lab.sha(data))


def recheck(side):
    role='oci' if side=='worker' else 'wsl'
    raw=ROOT/('private-'+role)
    record=lab.strict((raw/'record.json').read_bytes())
    exact(provenance(role),record['meta'],'build')
    raw_check(raw,side,record)
    print('RAW_MATCH='+lab.sha(lab.dump(record)))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    cmd=parser.add_subparsers(dest='command',required=True)
    cmd.add_parser('setup').add_argument('role',choices=('oci','wsl'))
    p=cmd.add_parser('run')
    p.add_argument('--target',required=True)
    p.add_argument('--identity')
    p.add_argument('--oci-lab',required=True)
    cmd.add_parser('check').add_argument('receipt',type=Path)
    cmd.add_parser('raw').add_argument('side',choices=('worker','controller'))
    for k in ('worker','publish','local-worker','local','publish-local'):
        cmd.add_parser(k)
    a=parser.parse_args()
    a.utc=lab.stamp()
    signal.signal(signal.SIGTERM,lab.bounded)
    signal.signal(signal.SIGALRM,lab.bounded)
    if a.command=='setup':
        check_directory()
        require(re.fullmatch(LAB_PATTERN,ROOT.name),'expected new Spiral-dual lab')
        builds.setup(a.role)
    elif a.command in ('worker','local-worker'):
        server_worker(a.command=='local-worker')
    elif a.command in ('local','run'):
        controller(a,a.command=='local')
    elif a.command=='check':
        check(a.receipt)
    elif a.command=='raw':
        recheck(a.side)
    else:
        publish(a.command=='publish-local')


if __name__=='__main__':
    main()
