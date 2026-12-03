#!/bin/sh
# Check the shared record filter through two clients. Each input flow has a
# distinct key and start second, so compare the actual selected records.
set -eu
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
bin="$dir/../../bin"
exec python3 - "$dir/fixtures/prp_mac_v2.argus" "${RA_BIN:-$bin/ra}" "${RACLUSTER_BIN:-$bin/racluster}" <<'PY'
import struct
import subprocess
import sys
from pathlib import Path

fixture = Path(sys.argv[1]).read_bytes()
mar_len = struct.unpack_from('!H', fixture, 2)[0] * 4
mar, far = fixture[:mar_len], fixture[mar_len:]
dsrs = {}
offset = 4
while offset < len(far):
    size = far[offset + 3] * 4
    assert 4 <= size <= len(far) - offset
    dsrs[far[offset]] = far[offset:offset + size]
    offset += size

LAN_A, LAN_B, BAD_RCT = 1, 2, 4
PRESENT, VALID, MALFORMED, TRUNCATED = 1, 2, 4, 8


def mac_v2(src, dst, legacy=False):
    def direction(flags):
        counts = struct.pack('!III', flags, bool(flags & LAN_A), bool(flags & LAN_B))
        return counts if legacy else counts + bytes(12)  # pair count and skew

    mac = bytearray(dsrs[0x42][:20] + direction(src) + direction(dst))
    mac[2] = (4 if src else 0) | (8 if dst else 0)
    mac[3] = len(mac) // 4
    return mac


def record(second, mac=b'', supervision=None, proto=17):
    time = bytearray(dsrs[0x03])
    struct.pack_into('!I', time, 4, second)
    struct.pack_into('!I', time, 12, second)
    flow = bytearray(dsrs[0x02])
    net = b''
    if supervision is None:
        flow[7] = second  # unique IPv4 source
        flow[12] = proto
    else:
        # Ethernet flow with PRP EtherType and individually identifiable MAC.
        flow = bytearray.fromhex('02 01 03 05 01154e000100 020000000000 88fb 0000')
        flow[15] = second
        net = bytes.fromhex('30 46 00 0b') + struct.pack('!I', supervision) + bytes(36)
    body = flow + time + dsrs[0x10] + mac + net
    return far[:2] + struct.pack('!H', 1 + len(body) // 4) + body


# Base MAC with legacy PORT_INDEX set (same bit as the v2 source qualifier).
base_mac = bytes.fromhex('42 00 04 05') + dsrs[0x42][4:20]
data = mar + b''.join([
    record(1, mac_v2(LAN_A, 0), proto=6),
    record(2, mac_v2(0, LAN_B, legacy=True)),
    record(3, mac_v2(LAN_B, LAN_A)),
    record(4, supervision=PRESENT | VALID),
    record(5, mac_v2(0, LAN_A), supervision=PRESENT | MALFORMED),
    record(6, supervision=PRESENT | TRUNCATED),
    record(7, base_mac),
    record(8, mac_v2(BAD_RCT, 0)),
    record(9),
    record(10, supervision=0),  # subtype alone is insufficient
])

cases = {
    'prp': [1, 2, 3, 4, 5, 6],
    'not prp': [7, 8, 9, 10],
    'proto prp': [4, 5, 6],
    'prp and not (proto prp)': [1, 2, 3],
    'prp and tcp': [1],
    'proto tcp': [1],
    'lan_a': [1, 3, 5],
    'lan_b': [2, 3],
    'lan_a or lan_b': [1, 2, 3, 5],
    'lan_a and lan_b': [3],
    'prp and lan_a and not lan_b': [1, 5],
    'proto prp and lan_a': [5],
}
for client in sys.argv[2:]:
    for expr, expected in cases.items():
        cmd = [client, '-X', '-n', '-u', '-L-1', '-s', 'stime', '-r', '-', '--', expr]
        output = subprocess.check_output(cmd, input=data).splitlines()
        actual = sorted(int(float(line)) for line in output if line.strip())
        if actual != expected:
            sys.exit(f'{client} {expr!r}: expected {expected}, got {actual}')
    print(f'PASS: {Path(client).name}: {len(cases)} PRP filter expressions')
PY
