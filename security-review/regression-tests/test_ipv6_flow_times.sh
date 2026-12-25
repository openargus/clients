#!/bin/sh
# Check both client decoding and native v5 relay of IPv6 flows with and
# without the optional mask word. The time and meter DSRs follow the flow.
set -eu
cd "$(dirname "$0")/../.."

python3 - <<'PY'
from ipaddress import IPv6Address
from pathlib import Path
import struct
import subprocess
import tempfile


def flow_record(seq, masks):
    transport = struct.pack('!4BII', 1, 3, 1, 3, 1, seq)
    qualifier = 0x42 if masks else 0x02
    flow = bytes((2, 1, qualifier, 11 + len(masks) // 4))
    flow += IPv6Address('2001:db8::1').packed + IPv6Address('2001:db8::2').packed
    flow += struct.pack('!IHH', 17 << 24, 12345, 53) + masks
    times = struct.pack('!4B4I', 3, 0x1a, 0x19, 5,
                        1797426874, 773804000, 1797426875, 123456000)
    meter = struct.pack('!4B4H', 0x10, 4, 6, 3, 2, 120, 64, 0)
    body = transport + flow + times + meter
    return struct.pack('!BBH', 0x15, 0x10, 1 + len(body) // 4) + body


fixture = Path('security-review/regression-tests/fixtures/valid_v5_record.argus').read_bytes()
mar = fixture[:4 * int.from_bytes(fixture[2:4], 'big')]
flows = flow_record(1, b'') + flow_record(2, struct.pack('!HH', 128, 128))
with tempfile.TemporaryDirectory() as directory:
    source = Path(directory) / 'ipv6.argus'
    relay = Path(directory) / 'relayed.argus'
    source.write_bytes(mar + flows)
    subprocess.run(['bin/radium', '-X', '-P', '0', '-r', source, '-w', relay],
                   check=True, timeout=15)
    expected = [f'{seq},1797426874.773804,1797426875.123456,17,12345,53,2,120'
                for seq in (1, 2)]
    for path in (source, relay):
        rows = subprocess.check_output([
            'bin/ra', '-X', '-nn', '-L-1', '-u', '-p', '6', '-c', ',', '-r', path,
            '-s', 'seq', 'stime', 'ltime', 'proto', 'sport', 'dport', 'spkts', 'sbytes',
        ], text=True, timeout=15).splitlines()
        if rows != expected:
            raise SystemExit(f'{path.name}: expected {expected}, got {rows}')
    print('PASS: ra and radium preserved IPv6 flow times, ports and counters')
PY
