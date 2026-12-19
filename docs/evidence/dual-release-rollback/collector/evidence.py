"""Read back private originals in place and package only the approved public files."""
import argparse
import base64
import contextlib
import io
from pathlib import Path
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rollback as run

lab, require, root = run.lab, run.require, run.ROOT
name = run.DEST
bundle = 'Spiral-dual-rollback-wsl-oci.tar.gz'
streams = ('new.stdout', 'new.stderr')


def verify_streams(side):
    """Only hash the successful endpoint streams. The failed output must match #73 exactly."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        run.recheck(side)
    result = dict(exit=0, record_sha256=buf.getvalue().strip().removeprefix('RAW_MATCH='))
    if side == 'worker':
        for k in streams:
            data = (root/'private-oci'/k).read_bytes()
            require(lab.sha(data) == run.FROZEN['rollback-0950ecb/'+k], 'unexpected failure text')
            result[k] = base64.b64encode(data).decode()
    else:
        require((root/'controller.exit').read_bytes()==b'0\n','controller exit')
    lab.send(sys.stdout.buffer, result)


def validate(files):
    expected = {name, name+'.sha256', 'controller.exit', 'readback.json', *streams}
    require(set(files)==expected, 'archive inventory')
    report = lab.strict(files[name])
    run.validate(report)
    require(files[name+'.sha256']==(lab.sha(files[name])+'  '+name+'\n').encode(),'receipt digest')
    require(files['controller.exit']==b'0\n','outer exit code')
    for k in streams:
        require(lab.sha(files[k])==run.FROZEN['rollback-0950ecb/'+k],'startup stream')
    attest = {side:dict(exit=0,record_sha256=lab.sha(lab.dump(report[side]))) for side in ('worker','controller')}
    run.exact(lab.strict(files['readback.json']),attest,'independent readback mismatch')
    return report


def read_archive(path, expected=None):
    require(path.name==bundle and 0<path.stat().st_size<131072,'unexpected file')
    data=path.read_bytes()
    require(Path(str(path)+'.sha256').read_bytes()==(lab.sha(data)+'  '+path.name+'\n').encode(), 'archive checksum')
    files={}
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as archive:
        for item in archive:
            require(item.isfile() and item.name not in files and 0<item.size<=65536 and len(files)<6,
                    'unexpected archive member')
            files[item.name]=archive.extractfile(item).read()
    if expected is not None:
        require(files==expected, "existing archive differs from this run")
    r=validate(files)
    print('Verified', r['scope'], r['worker']['run_id'], 'old -> rejected new -> old')
    for side in ('worker','controller'):
        for slot,build in r[side]['meta']['builds'].items():
            print(r[side]['meta']['role'],slot,build['commit'],build['path'],build['binary_sha256'])
    print('Running old ELF SHA256='+r['worker']['restart']['proc_sha256'])
    print('Old',r['worker']['old']['auth'],r['worker']['old']['tls'])
    print('New',r['worker']['new']['auth'],r['worker']['new']['tls'])
    print('One post-rollback echo, 64 bytes each way. Both authenticated CLOSE. No live keys.')
    print('SHA256='+lab.sha(data))


def pack():
    pub=root/'public'
    files={k:(pub/k).read_bytes() for k in (name,name+'.sha256')}
    files['controller.exit']=(root/'controller.exit').read_bytes()
    proof={side:lab.strict((root/(side+'.readback')).read_bytes()) for side in ('worker','controller')}
    for k in streams:
        files[k]=base64.b64decode(proof['worker'].pop(k), validate=True)
    files['readback.json']=lab.dump(proof)+b'\n'
    validate(files)
    path=pub/bundle
    if not path.exists():
        with tarfile.open(path,mode='x:gz') as archive:
            for k,data in files.items():
                item=tarfile.TarInfo(k)
                item.mode=0o600
                item.size=len(data)
                archive.addfile(item,io.BytesIO(data))
        with Path(str(path)+'.sha256').open('x') as f:
            f.write(lab.digest(path)+'  '+path.name+'\n')
    read_archive(path, files)
    print('SUBMIT='+str(path))
    print('SUBMIT='+str(path)+'.sha256')


if __name__=='__main__':
    a=argparse.ArgumentParser()
    sub=a.add_subparsers(dest='op',required=True)
    sub.add_parser('verify').add_argument('path',type=Path)
    sub.add_parser('read').add_argument('side',choices=('worker','controller'))
    sub.add_parser('pack')
    args=a.parse_args()
    if args.op=='read':
        verify_streams(args.side)
    elif args.op=='pack':
        pack()
    else:
        read_archive(args.path)
