"""One Linux loopback cold rollback using disposable candidate fixtures."""
import argparse
import os
from pathlib import Path
import platform
import select
import signal
import stat
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'restore-0950ecb'))
import restore as lab

require = lab.require
budget = lab.strict((HERE / 'budget.json').read_bytes())


def trust(folder):
    return lab.fingerprints({k: (folder / k).read_bytes() for k in lab.FILES})


def inspect(folder):
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    info = trust(folder)
    seed, pem = folder / 'auth.bin', folder / 'key.pem'
    lab.private(seed)
    lab.private(pem)
    auth = Ed25519PrivateKey.from_private_bytes(seed.read_bytes()).public_key()
    tls = ser.load_pem_private_key(pem.read_bytes(), password=None).public_key()
    require(lab.sha(auth.public_bytes_raw()) == info['auth'], 'pin mismatch')
    require(lab.sha(tls.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo))
            == info['tls'], 'certificate mismatch')
    return info


def server(folder):
    return lab.args('server', 0) + ['--cert', folder / 'cert.pem', '--key',
                                    folder / 'key.pem', '--auth', folder / 'auth.bin']


def finish(proc, label, root, raw, start, limit, prefix=b''):
    out, err = proc.communicate(timeout=limit - (time.monotonic() - start))
    end = time.monotonic()
    (raw / (label + '.stdout')).write_bytes(prefix + out)
    (raw / (label + '.stderr')).write_bytes(err)
    record = lab.command_record(root, proc.args, proc.returncode, prefix + out, err)
    record.update(pid=proc.pid, start=start, reaped=end,
                  proc_absent=not Path(f'/proc/{proc.pid}').exists())
    lab.save(raw / (label + '.json'), record)
    require(record['proc_absent'] and 0 < end - start <= limit, label + ' cleanup or limit')
    if label == 'new':
        require(proc.returncode == 1 and err == b'Error: Input\n', 'unexpected failure')
        require(len(out.splitlines()) == 1, 'unexpected readiness')
        record['report'] = lab.strict(out)
        require(record['report'] == dict(status='failed', kem=dict(
            executed_jobs=0, rejected_jobs=0, live_keys=0)), 'failed generation metrics')
    else:
        role = label.split('-')[1]
        metrics = lab.endpoint(role, root, proc.args, proc.returncode, out, err)
        metrics.pop('stdout_sha256')  # Hash the full server stream, including readiness.
        record.update(metrics)
        require(record['authenticated_close'] is True and record['messages'] == 1
                and record['executed_jobs'] == (2 if role == 'server' else 1)
                and record['live_keys'] == record['rejected_jobs'] == 0, 'endpoint metrics')
    return record


def healthy(label, root, raw, approval):
    old, client = root / 'old', root / 'client'
    require(inspect(old) == trust(client) == approval, 'old generation no longer approved')
    start = time.monotonic()
    with lab.child(server(old), stdout=-1, stderr=-1) as srv:
        require(select.select([srv.stdout], [], [], budget['listen_s'])[0], 'no readiness')
        line = srv.stdout.readline()
        ready = lab.strict(line)
        port = ready['listening']
        require(ready['loopback_only'] is True and 0 < port <= 65535
                and time.monotonic() - start <= budget['listen_s'], 'listener')
        require(Path(f'/proc/{srv.pid}/exe').samefile(lab.ELF), 'unexpected server ELF')
        cmd = lab.args('client', port) + ['--payload', '64', '--pipeline', '1',
              '--ca', client / 'ca.pem', '--pin', client / 'pin.json']
        t = time.monotonic()
        with lab.child(cmd, stdout=-1, stderr=-1) as cli:
            c = finish(cli, label + '-client', root, raw, t, budget['client_s'])
        s = finish(srv, label + '-server', root, raw, start, budget['server_s'], line)
    require(s['auth_key_closed'] and s['admission_released'] and c['payload_bytes'] == 64,
            'missing close or response')
    for k in ('session_id_sha256', 'transcript_hash_sha256', 'binding_hash_sha256'):
        require(s[k] == c[k], 'different sessions')
    require(inspect(old) == trust(client) == approval, 'trust drift')
    return dict(active='old', trust=approval, ready=ready, server=s, client=c)


def run(build, raw, expected):
    from cryptography import __version__ as crypto
    require(os.geteuid() != 0 and sys.platform == 'linux', 'non-root Linux only')
    lab.ELF = build / 'target/release/spiral-lab'
    lab.source(build / 'src')
    require(budget['candidate'] == lab.PIN and lab.digest(lab.ELF) == expected, 'build mismatch')
    sys.path.insert(0, str(build / 'src/protocol_rust'))
    from interop import identities
    raw.mkdir(mode=0o700)
    r = dict(commit=lab.PIN, elf=expected, snapshot=lab.SELECTED, system=lab.os_info(),
             python=platform.python_version(), cryptography=crypto, utc=lab.stamp(),
             plan=lab.digest(HERE / 'budget.json'), runner=lab.digest(Path(__file__)))
    with tempfile.TemporaryDirectory(dir=raw) as directory:
        root = Path(directory)
        old, new, client = (root / name for name in ('old', 'new', 'client'))
        for folder in (old, new, client):
            folder.mkdir(mode=0o700)
        identities(old)
        identities(new)
        for name in lab.FILES:
            (client / name).write_bytes((old / name).read_bytes())
            (client / name).chmod(0o400)
        r['old'], r['new'] = inspect(old), inspect(new)
        require(all(r['old'][k] != r['new'][k] for k in ('auth', 'tls', 'pin_json', 'ca_pem')),
                'expected distinct generations')
        approval = root / 'approved.json'
        lab.save(approval, r['old'])
        approval.chmod(0o400)
        r['before'] = healthy('before', root, raw, lab.strict(approval.read_bytes()))
        bad = new / 'auth.bin'
        original = bad.read_bytes()
        bad.chmod(0o644)
        try:
            r['mode'] = oct(stat.S_IMODE(bad.stat().st_mode))
            require(r['mode'] == '0o644' and stat.S_IMODE(new.stat().st_mode) == 0o700,
                    'fault setup')
            t = time.monotonic()
            with lab.child(server(new), stdout=-1, stderr=-1) as proc:
                r['rejected'] = finish(proc, 'new', root, raw, t, budget['rejected_start_s'])
        finally:
            bad.chmod(0o600)
        require(original == bad.read_bytes() and inspect(new) == r['new'], 'new generation changed')
        require(lab.strict(approval.read_bytes()) == r['old'], 'approval drift')
        r['restart'] = healthy('restart', root, raw, r['old'])
    require(not root.exists() and lab.digest(lab.ELF) == expected, 'cleanup or ELF drift')
    lab.source(build / 'src')
    r.update(cleaned=True, elf_after=lab.digest(lab.ELF), elapsed=time.monotonic()-started)
    lab.save(raw / 'receipt.json', r)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--elf', default=budget['recorded_elf_sha256'])
    args = parser.parse_args()
    started = time.monotonic()
    signal.signal(signal.SIGALRM, lab.bounded)
    signal.signal(signal.SIGTERM, lab.bounded)
    signal.alarm(budget['controller_s'])
    run(args.build.resolve(), args.output.resolve(), args.elf)
    print('One cold rollback completed. Verify the receipt and child streams.')
