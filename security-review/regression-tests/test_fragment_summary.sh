#!/bin/sh
# The fragment Flow DSR carries one datagram ID; the Network DSR is its summary.
set -eu
cd "$(dirname "$0")/../.."

python3 - <<'PY'
import base64
import json
from pathlib import Path
import struct
import subprocess
import tempfile


# Flow and Network DSRs from the December 31 sensor handoff.
v4 = bytes.fromhex('02018105 c0000201 c6336402 11000000 00001234')
v6 = bytes.fromhex('0201820b 20010db8000000000000000000000001 '
                   '20010db8000000000000000000000002 11000000 10203040')
summary = {0x1234: bytes.fromhex('30452005 00000002 00001234 00300020 00100000'),
           0x10203040: bytes.fromhex('30452005 00000002 10203040 00300020 00100000')}
keys = {0x1234: v4, 0x10203040: v6}


def record(flow, net=b''):
    time = bytes.fromhex('03021903 00000064 00000000')
    meter = bytes.fromhex('10010602 00020064')
    body = flow + time + meter + net
    return struct.pack('!BBH', 0x15, 0x10, 1 + len(body) // 4) + body


def inspect(path):
    data = subprocess.check_output(['bin/radsrs', '-X', '-r', path], timeout=15)
    records = [json.loads(item) for item in data.split(b'\x1e') if item.strip()]
    assert b''.join(base64.b64decode(r['record']['raw_base64']) for r in records) == path.read_bytes()
    return [r for r in records if 'flow' in r['canonical']]


def ports(path, *conditions):
    return subprocess.check_output(['bin/ra', '-X', '-nn', '-L-1', '-c', ',', '-r', path,
                                    '-s', 'proto,sport,dport', '--', *conditions],
                                   text=True, timeout=15).splitlines()


fixture = Path('security-review/regression-tests/fixtures/valid_v5_record.argus').read_bytes()
mar = fixture[:4 * int.from_bytes(fixture[2:4], 'big')]
with tempfile.TemporaryDirectory() as directory:
    source = Path(directory) / 'fragments.argus'
    source.write_bytes(mar + b''.join(record(flow, summary[i]) for i, flow in keys.items()))
    for client, args in [('direct', []), ('ra', []), ('racluster', []), ('radium', ['-P', '0'])]:
        path = source
        if client != 'direct':
            path = Path(directory) / (client + '.argus')
            subprocess.run(['bin/' + client, '-X', *args, '-r', source, '-w', path], check=True, timeout=15)
        records = inspect(path)
        assert len(records) == 2, client
        seen = set()
        for r in records:
            flow = r['canonical']['flow']['fields']
            ident = flow['ip_id']
            seen.add(ident)
            assert flow['ip_p'] == 17 and not {'sport', 'dport', 'smask', 'dmask'}.intersection(flow), flow
            net = r['canonical']['net']
            assert net['header']['qualifier'] == 0x20, net
            assert net['fields'] == dict(fragnum=2, frag_id=ident, totlen=48, currlen=32, maxfraglen=16), net
            dsrs = {d['type_raw']: base64.b64decode(d['raw_base64']) for d in r['dsrs']}
            assert dsrs[2] == keys[ident] and dsrs[0x30] == summary[ident], (client, dsrs)
        assert seen == keys.keys(), (client, seen)

    # The same IPv6 final word represents two real ports without the fragment qualifier.
    ordinary = v6[:2] + b'\x02' + v6[3:]
    source.write_bytes(source.read_bytes() + record(ordinary))
    assert ports(source, 'fragonly') == ['17,,', '17,,']
    assert ports(source, 'port', '4128', 'or', 'port', '12352') == ['17,4128,12352']

    # Repeated reports keep a readable compact key. Distinct datagrams on the
    # same endpoints, and real UDP traffic, remain separate with the full tuple.
    more = []
    for ident, flow in keys.items():
        more.append(record(flow, summary[ident]))
        next_flow = flow[:-1] + bytes([flow[-1] + 1])
        next_net = summary[ident][:8] + struct.pack('!I', ident + 1) + summary[ident][12:]
        more.append(record(next_flow, next_net))
    source.write_bytes(source.read_bytes() + b''.join(more))
    aggregate = Path(directory) / 'groups.argus'
    subprocess.run(['bin/racluster', '-X', '-m', 'saddr', 'daddr', 'proto', 'sport', 'dport',
                    '-r', source, '-w', aggregate], check=True, timeout=15)
    groups = inspect(aggregate)
    frag_ids = sorted(r['canonical']['flow']['fields']['ip_id'] for r in groups if 'net' in r['canonical'])
    assert len(groups) == 5 and frag_ids == [0x1234, 0x1235, 0x10203040, 0x10203041], frag_ids
    assert ports(aggregate, 'port', '4128') == ['17,4128,12352']

print('PASS: fragment IDs, summary fields, port selection and v5 round trips')
PY
