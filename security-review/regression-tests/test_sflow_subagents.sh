#!/bin/sh
# B008: the Transport interface word can be a sub-agent ID, and overlapping
# reports from different sub-agents must retain their full observation range.
set -eu
cd "$(dirname "$0")/../.."

python3 - <<'PY'
from ipaddress import ip_address
from pathlib import Path
import struct
import subprocess

fixture = Path('security-review/regression-tests/fixtures/valid_v5_record.argus').read_bytes()
mar = fixture[:4 * int.from_bytes(fixture[2:4], 'big')]

def report(exporter, interface, start=1000, end=None):
    addr = ip_address(exporter)
    subtype = 3  # source ID and sequence
    if isinstance(interface, int):
        subtype |= 4  # network-order sFlow sub-agent ID
        interface = struct.pack('!I', interface)
    qual = 0x11 if addr.version == 4 else 0x12
    transport = bytes((1, subtype, qual, 3 + len(addr.packed) // 4))
    transport += addr.packed + interface + struct.pack('!I', 1)
    flow = bytes.fromhex('02010105 0a000001 0a000101 1100 03e9 07d1 0000')
    if end is None:
        time = struct.pack('!4BII', 3, 0x09, 0x18, 3, 1, start)
        packets = 1
    else:
        time = struct.pack('!4B4I', 3, 0x1a, 0x18, 5, 1, start, 1, end)
        packets = 2
    meter = struct.pack('!4BHH', 16, 1, 6, 2, packets, 42 * packets)
    body = transport + flow + time + meter
    return struct.pack('!BBH', 0x15, 0x10, 1 + len(body) // 4) + body

def read(data, fields):
    args = ['bin/ra', '-X', '-n', '-u', '-p6', '-L-1', '-c', ',', '-s', fields, '-r', '-']
    return subprocess.check_output(args, input=data, timeout=10).splitlines()

ipv4 = '192.0.2.10'
span = report(ipv4, 1, 0, 3000)
point = report(ipv4, 2147483649)
for order in ((span, point), (point, span)):
    args = ['bin/racluster', '-X', '-m', 'saddr', 'daddr', 'proto', 'sport', 'dport', '-r', '-', '-w', '-']
    merged = subprocess.check_output(args, input=mar + b''.join(order), timeout=10)
    rows = read(merged, 'stime,ltime,spkts')
    assert rows == [b'1.000000,1.003000,3'], rows
print('PASS: both merge orders retain all three packets and the full interval')

ipv6 = '2001:db8::1'
data = mar + span + point + report(ipv6, 0) + report(ipv6, 0xffffffff)
data += report(ipv6, 0x73666c30) + report(ipv6, b'sfl0') + report(ipv4, b'en0\0')
# Check both inclusive ASCII limits and a DEL among otherwise printable bytes.
data += report(ipv4, int.from_bytes(b'A ~Z', 'big')) + report(ipv4, 0x737f6c30)
rows = read(data, 'srcid,inf')
assert rows == [b'192.0.2.10/1,1', b'192.0.2.10/2147483649,2147483649',
                b'2001:db8::1/0,0', b'2001:db8::1/4294967295,4294967295',
                b'2001:db8::1/sfl0,sfl0', b'2001:db8::1/sfl0,sfl0',
                b'192.0.2.10/en0,en0', b'192.0.2.10/A ~Z,A ~Z',
                f'192.0.2.10/{0x737f6c30},{0x737f6c30}'.encode()], rows
# The default fixed columns also fit a full IPv6 monitor ID and decimal suffix.
long_ipv6 = '2001:abcd:1234:5678:9abc:def0:1234:5678'
args = ['bin/ra', '-X', '-n', '-L-1', '-s', 'srcid,inf', '-r', '-']
cols = subprocess.check_output(args, input=mar + report(long_ipv6, 0xffffffff), timeout=10).split()
assert cols == [(long_ipv6 + '/4294967295').encode(), b'4294967295'], cols
print('PASS: printable interfaces retain their names; tagged nonprintable IDs use unsigned decimal')
PY
