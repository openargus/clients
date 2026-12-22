#!/bin/sh
# Inspector access to a modified record's input must not change native v5 relay.
set -eu
cd "$(dirname "$0")/../.."

python3 - <<'PY'
from pathlib import Path
import subprocess
import tempfile


def relayed_flows(path):
    with path.open('rb') as stream:
        while header := stream.read(4):
            length = int.from_bytes(header[2:4], 'big') * 4
            assert length >= 4
            frame = header + stream.read(length - 4)
            assert len(frame) == length
            if header[0] == 0x15:
                yield frame


archive = Path('pythonlib/test/argus.2024.01.09.out').read_bytes()
arp = archive[41476:41960]
reply = Path('security-review/regression-tests/fixtures/locality.argus').read_bytes()[636:764]

# Archive 54: only the outer length, Network length and 48-byte tail change.
assert arp[228:232] == bytes.fromhex('30 10 00 2c')
shortened = bytearray(arp[:228 + 128] + arp[228 + 176:])
shortened[2:4] = (len(shortened) // 4).to_bytes(2, 'big')
shortened[231] = 32

with tempfile.TemporaryDirectory() as directory:
    directory = Path(directory)
    source = directory / 'input.argus'
    source.write_bytes(archive[:128] + arp + reply)
    for correction in ('no', 'yes'):
        config = directory / 'rarc'
        config.write_text('RA_RECORD_CORRECTION=' + correction + '\n')
        output = directory / (correction + '.argus')
        subprocess.run(['bin/radium', '-X', '-F', config, '-P', '0', '-r', source, '-w', output],
                       check=True, timeout=15)
        archive_flow, locality_flow = relayed_flows(output)
        assert archive_flow == shortened
        if correction == 'no':
            assert locality_flow == reply
        else:
            # Request-key order: only the destination sent a packet (42 bytes).
            assert len(locality_flow) == 124
            assert locality_flow[4:24] == bytes.fromhex('02 06 04 0d') + reply[12:28]
            assert locality_flow[68:76] == bytes.fromhex('10 01 0a 02 00 01 00 2a')
            assert locality_flow[100:112] == bytes.fromhex('6a 00 03 03 00 00 00 02 00 00 00 00')
        print(f'PASS: correction={correction}, archive {len(archive_flow)} bytes, locality {len(locality_flow)} bytes')
PY
