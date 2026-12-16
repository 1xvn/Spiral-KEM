"""Check the saved cold rollback, optionally comparing the original local streams."""
import argparse
from copy import deepcopy
from datetime import datetime
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'restore-0950ecb'))
import restore as lab

require = lab.require
plan = lab.strict((HERE / 'budget.json').read_bytes())
fields = ('session_id', 'transcript_hash', 'binding_hash')


def check(r):
    require(r['commit'] == lab.PIN == plan['candidate'] and r['snapshot'] == lab.SELECTED
            and r['elf'] == r['elf_after'] == plan['recorded_elf_sha256'], 'build')
    require(r['plan'] == lab.digest(HERE / 'budget.json')
            and r['runner'] == lab.digest(HERE / 'drill.py'), 'plan or runner')
    require(0 < r['elapsed'] <= plan['controller_s'] and r['cleaned'] is True, 'cleanup or time')
    for k in ('auth', 'tls', 'ca_pem', 'pin_json', 'cert_chain', 'leaf_der'):
        a, b = r['old'][k], r['new'][k]
        require(a != b and all(re.fullmatch('[0-9a-f]{64}', x) for x in (a, b)), 'identities')
    t = r['old']
    require(t['revoked'] is False and t['server_name'] == lab.NAME and t['service'] == lab.SERVICE
            and t['pin_expiry'] > datetime.fromisoformat(r['utc']).timestamp() + r['elapsed'],
            'approval')

    pids = set()

    def process(p, expected, code, seconds):
        require(p['pid'] > 0 and p['pid'] not in pids and p['proc_absent'] is True, 'child')
        pids.add(p['pid'])
        require(p['argv'] == expected and type(p['exit']) is int and p['exit'] == code, 'command')
        require(0 < p['reaped'] - p['start'] <= seconds, 'deadline')
        require(re.fullmatch('[0-9a-f]{64}', p['stdout_sha256'])
                and p['stdout_sha256'] != lab.sha(b''), 'stdout')

    def command(role, port, folder):
        cmd = ['spiral-lab', role, '--name', lab.NAME, '--service', lab.SERVICE,
               '--port', str(port), '--connections', '1', '--messages', '1', '--workers', '1']
        base = '<test>/' + folder + '/'
        if role == 'server':
            return cmd + ['--cert', base+'cert.pem', '--key', base+'key.pem', '--auth', base+'auth.bin']
        return cmd + ['--payload', '64', '--pipeline', '1', '--ca', base+'ca.pem', '--pin', base+'pin.json']

    fail = r['rejected']
    process(fail, command('server', 0, 'new'), 1, plan['rejected_start_s'])
    raw = (HERE / 'new.stdout').read_bytes()
    err = (HERE / 'new.stderr').read_bytes()
    require(r['mode'] == '0o644' and err == b'Error: Input\n' and lab.sha(err) == fail['stderr_sha256']
            and lab.sha(raw) == fail['stdout_sha256'] and len(raw.splitlines()) == 1
            and lab.strict(raw) == fail['report'] == dict(status='failed',
            kem=dict(executed_jobs=0, rejected_jobs=0, live_keys=0)), 'failure witness')
    for phase in ('before', 'restart'):
        h = r[phase]
        require(h['trust'] == t and h['active'] == 'old', 'active identity')
        port = h['ready']['listening']
        require(h['ready']['loopback_only'] is True and 0 < port <= 65535, 'listener')
        s, c = h['server'], h['client']
        process(s, command('server', 0, 'old'), 0, plan['server_s'])
        process(c, command('client', port, 'client'), 0, plan['client_s'])
        require(s['start'] < c['start'] < c['reaped'] <= s['reaped'], 'phase order')
        require(s['auth_key_closed'] is True and s['admission_released'] is True
                and c['payload_bytes'] == 64, 'return or payload')
        for p, role, jobs in ((s, 'server', 2), (c, 'client', 1)):
            require(p['role'] == role and p['status'] == 'passed' and p['connections'] == p['messages'] == 1
                    and p['authenticated_close'] is True and p['live_keys'] == p['rejected_jobs'] == 0
                    and p['executed_jobs'] == jobs and p['stderr_sha256'] == lab.sha(b''), 'endpoint')
        for k in fields:
            key = k + '_sha256'
            require(re.fullmatch('[0-9a-f]{64}', s[key]) and s[key] == c[key], 'session')
    a, b = r['before']['server'], r['restart']['server']
    require(a['reaped'] < fail['start'] and fail['reaped'] < b['start']
            and b['reaped'] - a['start'] <= r['elapsed'], 'rollback order')
    require(a['session_id_sha256'] != b['session_id_sha256'], 'fresh session')


def streams(r, root):
    require((root / 'receipt.json').read_bytes() == (HERE / 'receipt.json').read_bytes(), 'receipt')
    for label in ('before-server', 'before-client', 'new', 'restart-server', 'restart-client'):
        out = (root / (label + '.stdout')).read_bytes()
        err = (root / (label + '.stderr')).read_bytes()
        meta = lab.strict((root / (label + '.json')).read_bytes())
        require(meta['stdout_sha256'] == lab.sha(out) and meta['stderr_sha256'] == lab.sha(err), 'stream')
        if label == 'new':
            p = r['rejected']
        else:
            phase, role = label.split('-')
            p = r[phase][role]
            lines = out.splitlines()
            if role == 'server':
                require(lab.strict(lines.pop(0)) == r[phase]['ready'], 'ready')
            require(len(lines) == 1, 'output lines')
            obj = lab.strict(lines[0])
            session, = obj['sessions']
            for k in ('role', 'status', 'connections', 'auth_key_closed', 'admission_released'):
                require(obj.get(k) == p.get(k), 'report')
            for k in ('messages', 'authenticated_close', 'payload_bytes'):
                require(session.get(k) == p.get(k), 'metrics')
            for k in fields:
                require(lab.sha(bytes.fromhex(session[k])) == p[k + '_sha256'], 'session digest')
            require(obj['kem'] == {k: p[k] for k in ('executed_jobs', 'live_keys', 'rejected_jobs')}, 'jobs')
        require(all(meta[k] == p[k] for k in ('argv', 'exit', 'pid', 'proc_absent', 'start',
                'reaped', 'stdout_sha256', 'stderr_sha256')), 'process record')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--raw', type=Path)
    args = parser.parse_args()
    require((HERE / 'controller.exit').read_bytes() == b'0\n', 'controller exit')
    receipt = lab.strict((HERE / 'receipt.json').read_bytes())
    check(receipt)
    if args.raw:
        streams(receipt, args.raw)
        print('Matched 5 original command records and 10 child streams')
    print('PASS old -> rejected new -> old, fresh session, 1 verified echo after rollback')
    for path, replacement in [
        ('mode', '0o600'), ('rejected.exit', 0), ('rejected.proc_absent', False),
        ('rejected.report.kem.executed_jobs', 1), ('rejected.stderr_sha256', lab.sha(b'')),
        ('restart.server.start', receipt['rejected']['start']), ('old.revoked', True),
        ('restart.active', 'new'), ('restart.trust', receipt['new']),
        ('restart.client.pid', receipt['before']['client']['pid']),
        ('restart.client.binding_hash_sha256', '0'*64), ('restart.client.messages', 0),
        ('restart.client.authenticated_close', False), ('restart.server.authenticated_close', False),
        ('restart.server.live_keys', 1), ('restart.server.admission_released', False),
        ('cleaned', False), ('elapsed', 91),
    ]:
        trial = deepcopy(receipt)
        item = trial
        *prefix, last = path.split('.')
        for part in prefix:
            item = item[part]
        require(item[last] != replacement, 'unchanged control')
        item[last] = replacement
        try:
            check(trial)
        except ValueError as exc:
            print('Rejected', path, str(exc))
        else:
            raise ValueError('accepted change to ' + path)
