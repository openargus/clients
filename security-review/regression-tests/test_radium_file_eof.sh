#!/bin/sh
# A short file can reach EOF before the radium output thread gets a turn.
set -eu
cd "$(dirname "$0")/../.."

python3 - <<'PY'
import base64
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

# C01 one-flow reproducer from phase3-linux-sflow-cache-hash.md.
fixture = base64.b64decode(
    'hRAAIAAAAADlcVDLAAAAAAAAAAAAAAABaywZZwAFX1wAAAABAAAAAAUCAAAAPAA8AAAAAAAAAAAA'
    'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
    'AAAAAAAAAAAAAP////8VYAAYARcRBMAAAgqAAAABAAAAAQIBAQUKAAABCgABAREAA+kH0QAAAwEZ'
    'AwAAAAEAD0JAEAEGAgABACowAAABSAABAkAAAAAgAAADAAAAAgAAAABSAQADAAAAAQAPQkA=')
assert hashlib.sha256(fixture).hexdigest() == '15cf89a0fc72031ff68143a27b713ebd7e243ee059b0d4c9a0cf1a47cdbbfffa'
expected = [b'192.0.2.10/2147483649,2147483649,1']

with tempfile.TemporaryDirectory() as directory:
    env = dict(os.environ, HOME=directory)
    source = Path(directory) / 'one.argus'
    source.write_bytes(fixture)
    for run in range(1, 33):
        output = Path(directory) / f'out.{run}'  # radium appends to existing files
        subprocess.run(['bin/radium', '-X', '-P', '0', '-r', source, '-w', output],
                       env=env, check=True, timeout=15)
        # Read all flows so that an unexpected second row also fails the run.
        rows = subprocess.check_output(['bin/ra', '-X', '-L-1', '-n', '-c', ',',
                                        '-s', 'srcid,inf,spkts', '-r', output],
                                       env=env, timeout=15).splitlines()
        if rows != expected:
            raise SystemExit(f'run {run}: expected {expected}, got {rows} ({output.stat().st_size} bytes)')
print('PASS: all 32 file relays retained the single flow and its sFlow identity and packet count')
PY
