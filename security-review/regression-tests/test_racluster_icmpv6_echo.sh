#!/bin/sh
# Native echo IDs, direction correction, and request/reply correlation.
set -eu
cd "$(dirname "$0")/../.."

python3 - <<'PY'
import base64
from ipaddress import IPv6Address
import json
from pathlib import Path
import struct
import subprocess
import tempfile


def run(command, data):
    return subprocess.check_output(command, input=data, timeout=15)


def cluster(data, *options):
    return run(['bin/racluster', '-X', *options, '-r', '-', '-w', '-'], data)


def check(label, data, expected):
    # Read addresses, numeric IDs and counters through ra. Check type, code
    # and network-order ID independently in the corresponding wire Flow DSR.
    csv = run(['bin/ra', '-X', '-nn', '-L-1', '-r', '-', '-c', ',', '-s',
               'saddr,daddr,icmpid,spkts,dpkts,sbytes,dbytes', '--', 'ipv6'], data)
    rows = [line.split(',') for line in csv.decode().splitlines()]
    docs = run(['bin/radsrs', '-X', '-r', '-'], data)
    words = []
    for doc in docs.split(b'\x1e'):
        if doc.strip():
            for dsr in json.loads(doc).get('dsrs', []):
                if dsr['type_raw'] == 2:
                    wire = base64.b64decode(dsr['raw_base64'])
                    words.append(struct.unpack_from('!BBH', wire, 40))
    assert len(words) == len(rows), label
    actual = []
    for (src, dst, identifier, *counts), (kind, code, wire_id) in zip(rows, words):
        assert int(identifier) == wire_id, (label, identifier, wire_id)
        actual.append((src, dst, kind, code, wire_id, *map(int, counts)))
    assert sorted(actual) == sorted(expected), (label, actual, expected)


a, b = 'fe80::5678', 'fe80::1234'
# Argus 5.2 sensor handoff, V028 four-packet Ethernet capture.
sensor = Path('security-review/regression-tests/fixtures/icmpv6-echo.argus').read_bytes()
mar = sensor[:4 * int.from_bytes(sensor[2:4], 'big')]
expected = [(a, b, 128, 0, 4660, 2, 1, 124, 62), (a, b, 128, 0, 22136, 1, 0, 62, 0)]
check('direct sensor fixture', sensor, expected)
check('aggregated sensor fixture', cluster(sensor), expected)


def record(src, dst, kind, code, identifier, start, pkts=1, dst_start=None, reverse=False):
    flow = bytes((2, 0x41 if reverse else 1, 2, 11))
    flow += IPv6Address(src).packed + IPv6Address(dst).packed
    flow += struct.pack('!IBBH', 58 << 24, kind, code, identifier)
    if dst_start is None:
        time = struct.pack('!4BII', 3, 0x09, 0x18, 3, start, 0)
        meter = struct.pack('!4BHH', 16, 1, 6, 2, pkts, 62 * pkts)
    else:
        time = struct.pack('!4B4I', 3, 0x2a, 0x18, 5, start, 0, dst_start, 0)
        meter = bytes((16, 1, 1, 2, pkts, 62 * pkts, 1, 62))
    body = flow + time + meter
    return struct.pack('!BBH', 0x15, 0x10, 1 + len(body) // 4) + body


# Use a nonzero code to catch code/ID swaps, normalization or zeroing.
request = record(a, b, 128, 7, 4660, 100, pkts=2)
reply = record(b, a, 129, 7, 4660, 101)
other_id = record(b, a, 129, 7, 22136, 102)
other_code = record(b, a, 129, 8, 4660, 103)
other_initiator = record(b, a, 128, 7, 4660, 104)
inputs = mar + request + other_id + other_code + other_initiator + reply
separate = [(b, a, 129, 7, 22136, 1, 0, 62, 0), (b, a, 129, 8, 4660, 1, 0, 62, 0),
            (b, a, 128, 7, 4660, 1, 0, 62, 0)]
check('reverse lookup', cluster(inputs), [(a, b, 128, 7, 4660, 2, 1, 124, 62), *separate])
check('reverse lookup disabled', cluster(inputs, '-M', 'nocorrect'),
      [(a, b, 128, 7, 4660, 2, 0, 124, 0), (b, a, 129, 7, 4660, 1, 0, 62, 0), *separate])

# An earlier request arriving after a cached reply rekeys the accumulator.
# The following reply must still find it. The retained reply type stays 129.
check('out-of-order rekey', cluster(mar + reply + request + reply),
      [(a, b, 129, 7, 4660, 2, 2, 124, 124)])

# A reply-first sensor report has request type in the wire tuple, with
# ARGUS_REVERSE indicating that the reply sender is reported first.
reply_first = record(a, b, 128, 7, 4660, 99, reverse=True)
combined = cluster(mar + reply_first + request + reply)
check('reply-first sensor report', combined, [(b, a, 128, 7, 4660, 2, 2, 124, 124)])
check('reaggregate reply-first report', cluster(combined), [(b, a, 128, 7, 4660, 2, 2, 124, 124)])

# True direction correction: the destination timestamp precedes the source.
# There is only one record, so a reverse hash lookup cannot cause the swap.
with tempfile.TemporaryDirectory() as directory:
    config = Path(directory) / 'rarc'
    config.write_text('RA_RECORD_CORRECTION=yes\nRA_LOCAL_DIRECTION=time\n')
    data = mar + record(a, b, 128, 7, 4660, 101, pkts=2, dst_start=100)
    check('time correction', cluster(data, '-F', config), [(b, a, 128, 7, 4660, 1, 2, 62, 124)])

# Boundary identifiers and an exported NetFlow echo whose last two bytes
# are L4_DST_PORT rather than a captured ID. Preserve its original encoding.
for identifier in (0, 65535):
    data = mar + record(a, b, 128, 0, identifier, 100) + record(b, a, 129, 0, identifier, 101)
    check('boundary identifier', cluster(data), [(a, b, 128, 0, identifier, 1, 1, 62, 62)])
imported = record(a, b, 128, 0, 128, 100)
check('NetFlow import', cluster(mar + b'\x35' + imported[1:]), [(a, b, 128, 0, 128, 1, 0, 62, 0)])

print('PASS: racluster preserves ICMPv6 echo fields, direction and per-ID counters')
PY
