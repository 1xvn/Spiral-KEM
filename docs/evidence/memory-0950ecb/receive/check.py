"""Offline cross-check for the archived 0950ecb Linux x86-64 diagnostics only."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[3] / 'protocol_rust/diagnostics'))
from libtest_memory import parse_memcheck

BASE = json.loads((HERE.parent / 'summary.json').read_bytes())
VERSIONS = json.loads((HERE.parent / 'versions/summary.json').read_bytes())
CANDIDATE = '0950ecb629a9da413b40e06450a16a626f4ead3c'
SUITE = 'TLS_AES_256_GCM_SHA384'
WARNING = 'Conditional jump or move depends on uninitialised value(s)'
ORIGIN = 'Uninitialised value was created by a stack allocation'
DECRYPT = VERSIONS['normalized_target'][1]
EDDSA = VERSIONS['normalized_target'][-1]
COMPARE = 'ring_core_0_17_14__CRYPTO_memcmp'


def require(ok, label):
    if not ok:
        raise ValueError(label)


def checked(path, digest):
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, path.name)
    return data


def tool(*args):
    return subprocess.check_output(args, text=True)


def image(path):
    """Read the archived decrypter, comparator relocation and two application read sites."""
    name = path.name
    checked(path, BASE['binary_sha256'][name])
    symbols = tool('nm', '-SC', path).splitlines()

    def symbol(wanted):
        row, = [s.split(maxsplit=3) for s in symbols if s.endswith(' ' + wanted)]
        return int(row[0], 16), int(row[1], 16)

    def listing(start, stop):
        text = tool('objdump', '-dwC', '--no-show-raw-insn', '--start-address='+hex(start),
                    '--stop-address='+hex(stop), path)
        return {int(a, 16): ' '.join(op.split()) for a, op in
                re.findall(r'^\s*([0-9a-f]+):\s+(.+)$', text, re.M)}

    begin, size = symbol(DECRYPT)
    code = listing(begin, begin + size)
    pc = begin + 0x189
    require(code[pc].startswith('je ') and code[pc-2] == 'test %eax,%eax'
            and code[pc-13] == 'mov $0x10,%edx', 'tag result branch')
    slot = int(re.match(r'call \*0x[0-9a-f]+\(%rip\) # ([0-9a-f]+) ', code[pc-8])[1], 16)
    dest, = [int(v, 16) for off, v in re.findall(
        r'^([0-9a-f]+)\s+\S+\s+R_X86_64_RELATIVE\s+([0-9a-f]+)\s*$',
        tool('readelf', '-rW', path), re.M) if int(off, 16) == slot]
    require(dest == symbol(COMPARE)[0], 'ring comparator')
    spiral = name == 'spiral-lab'
    entry = '<spiral_protocol::channel::Session>::start::{closure#1}' if spiral else 'tls_control::main::{closure#0}'
    start, length = symbol(entry)
    caller = listing(start, start + length)
    if spiral:
        require('$0x28,' in caller[0x1dd44b] and '$0x28,' in caller[0x1dd461], 'header capacity')
        marker = 'read_exact::ReadExact<tokio::io::split::ReadHalf'
        sites = [0x1dd47b, 0x1dd735]
    else:
        require(caller[0x149bc6] == 'mov $0x1,%eax' and caller[0x149bd3] == 'mov %rax,0x288(%rsp)'
                and '$0x78,' in caller[0x14d347], 'EOF and echo capacities')
        marker = '::AsyncRead>::poll_read>'
        sites = [0x149bfc, 0x14d3be]
    require([i for i, op in caller.items() if op.startswith('call ') and marker in op] == sites,
            'read calls')
    require(all(i+5 in caller for i in sites), 'frame PC is return address minus one')
    return dict(decrypt=hex(begin), size=size, slot=hex(slot), ring_memcmp=hex(dest),
                eddsa=hex(symbol(EDDSA)[0]), read_calls=list(map(hex, sites)))


def extract(folder, label, row):
    """Keep only public diagnostics. Do not copy commands, session data or full logs."""
    block = label.startswith('run-')
    case = 'success' if block else label
    raw = (folder / 'result.json').read_bytes()
    if not block:
        require(hashlib.sha256(raw).hexdigest() == BASE['evidence_sha256']['loopback/result.json'],
                'original result')
    result, = [x for x in json.loads(raw) if x['case'] == case]
    binary = 'spiral-lab' if case == 'success' else 'tls_control'
    digest = row['log_sha256']
    log = checked(folder / (case + '.log'), digest).decode()
    stats = parse_memcheck(log)['summary']
    version = row['valgrind'] if block else '3.24.0'
    require('Using Valgrind-' + version + ' ' in log and 'ERROR SUMMARY:' in log.splitlines()[-1]
            and stats['errors'] == result['memcheck_errors'] and stats['suppressed_errors'] == 0
            and stats['suppressed_contexts'] == 0, 'summary')
    require(result['tls'] == dict(cipher=SUITE, protocol='TLSv1.3') and not result['passed']
            and result['expected_exit'] == 0 and result['process_exit'] == 99 and 'error' not in result
            and not result['stderr'] and result['binary_sha256'] == BASE['binary_sha256'][binary]
            and result['memcheck_log_path'] == case+'.log' and result['memcheck_log_sha256'] == digest,
            'result binding')
    if block:
        end = json.loads((folder / 'exit.json').read_bytes())
        require(end['exit'] == 1 and end['binary_after'] == result['binary_sha256']
                and stats == row['summary'], 'version collector')
    else:
        require(int((folder.parent / 'loopback.exit').read_text()) == 1 and row['exit'] == 99
                and (stats['errors'], stats['contexts']) == (row['errors'], row['contexts']), 'loopback')
    lines = log.splitlines()
    lo, hi = target_lines(label)
    part = lines[lo-1:hi]
    normalized = [re.sub(r'^==\d+==\s*(?:(?:at|by) 0x[0-9A-F]+: )?', '', s).split(' (in /')[0]
                  for s in part]
    if binary == 'spiral-lab':
        require(normalized == VERSIONS['normalized_target'], 'session receive stack')
        index = 6
    else:
        require(normalized[:2] == [WARNING, DECRYPT] and normalized[-2:] == [ORIGIN, EDDSA]
                and '::read_io' in normalized[2] and '::poll_fill_buf' in normalized[3]
                and '::poll_read' in normalized[4] and normalized[5] == 'tls_control::main::{closure#0}',
                'TLS control receive stack')
        index = 5
    pcs = [int(re.search(r'0x[0-9A-F]+:', part[i])[0][:-1], 16) for i in (1, index, -1)]
    use, caller, origin = pcs
    return [use % 4096, caller - use, origin - use]


def target_lines(label):
    if label.startswith('run-'):
        run = VERSIONS['runs'][int(label[4:])-1]
        context, = [c for c in run['contexts'] if c['path'] == 'session' and c['origin'] == 'eddsa_digest']
        return context['lines']
    return {'success': [38, 52], 'tls-only-default': [47, 59], 'tls-only-aes256': [35, 47]}[label]


def replay(data):
    require(BASE['source'] == VERSIONS['source'] == CANDIDATE and BASE['exits']['loopback'] == 1,
            'candidate')
    rows = {r['case']: r for r in BASE['loopback'] if r['case'] in
            ('success', 'tls-only-default', 'tls-only-aes256')}
    require(len(rows) == 3 and all(r['cipher'] == SUITE and r['exit'] == 99 for r in rows.values()),
            'baseline cases')
    require(len(VERSIONS['runs']) == 6 and VERSIONS['original_log_sha256'] == rows['success']['log_sha256']
            and VERSIONS['original_target_lines'] == target_lines('success'), 'rounds')
    for i, r in enumerate(VERSIONS['runs'], 1):
        require(r['run'] == i and r['valgrind'] == ('3.24.0' if i % 2 else '3.27.1')
                and r['tls'] == dict(cipher=SUITE, protocol='TLSv1.3')
                and r['binary_sha256'] == BASE['binary_sha256']['spiral-lab']
                and (r['memcheck_exit'], r['collector_exit'], r['strict']) == (99, 1, 'failed'), 'round')
        rows[f'run-{i}'] = r
    require(set(rows) == set(data['frames']) == set(data['logs']), 'coverage')
    for label, row in rows.items():
        require(data['logs'][label] == row['log_sha256'], 'log association')
        elf = data['images']['tls_control' if label.startswith('tls-') else 'spiral-lab']
        low, caller_delta, origin_delta = data['frames'][label]
        require(0 <= low < 4096, 'page offset')
        # Only one offset fits this symbol for a page-aligned PIE load bias.
        offset = (low - int(elf['decrypt'], 16)) % 4096
        require(offset == 0x189 and offset < elf['size'] < 4096, 'use')
        use = int(elf['decrypt'], 16) + offset
        require(use + origin_delta == int(elf['eddsa'], 16) + 10, 'stack origin')
        require(use + caller_delta == int(elf['read_calls'][0], 16) + 4, 'read caller')
        print(label, 'lines', *target_lines(label), 'decrypt+0x189', 'caller', hex(use + caller_delta),
              'eddsa_digest+0xa', 'strict failed')
    return rows


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--originals', nargs=3, type=Path, metavar=('RELEASE', 'LOOPBACK', 'VERSIONS'))
    args = parser.parse_args()
    data = json.loads((HERE / 'sites.json').read_bytes())
    rows = replay(data)
    if args.originals:
        release, loop, versions = args.originals
        images = {p.name: image(p) for p in (release/'spiral-lab', release/'examples/tls_control')}
        frames = {k: extract(versions/k if k.startswith('run-') else loop, k, v) for k, v in rows.items()}
        require(data['images'] == images and data['frames'] == frames, 'archived sites')
        print('Originals matched two ELF files and nine logged contexts')
