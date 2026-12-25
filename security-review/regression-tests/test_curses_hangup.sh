#!/bin/sh
# The curses input thread must exit on PTY hangup, including inside a prompt.
set -eu
cd "$(dirname "$0")/../.."
if ! grep -q '^#define ARGUS_CURSES ' include/argus_config.h; then
    echo 'SKIP: curses is not enabled'
    exit 0
fi

python3 - "$@" <<'PY'
import fcntl
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time


def wait_for_display(fd, marker):
    output = bytearray()
    deadline = time.monotonic() + 5
    while marker not in output:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise AssertionError(f'waiting for {marker!r}: {output[-200:]!r}')
        data = os.read(fd, 4096)
        if not data:
            raise AssertionError(f'terminal closed before {marker!r}')
        output.extend(data)


def check(binary, keys, home, readline):
    master, slave = pty.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 30, 120, 0, 0))
        # No controlling terminal: closing the master must work even without SIGHUP.
        proc = subprocess.Popen(
            [binary, '-X', '-n', '-r', 'security-review/regression-tests/fixtures/valid_v5_record.argus'],
            stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
            env=dict(os.environ, HOME=home, TERM='xterm'),
        )
        try:
            wait_for_display(master, b'udp')
            if readline and keys.startswith(b':'):
                os.write(master, b':')
                wait_for_display(master, b':')
                if keys[1:]:
                    os.write(master, keys[1:])
            elif keys:
                os.write(master, keys)
            if readline and keys == b'/needle':
                wait_for_display(master, b'needle')
            if keys == b':q\n':
                # Drain the terminal while readline restores its settings.
                wait_for_display(master, b'\x1b[?1049l')
            else:
                assert proc.poll() is None, 'exited with the terminal still attached'
                os.close(master)
                master = None
            assert proc.wait(timeout=5) == 0, f'exit status {proc.returncode}'
        except subprocess.TimeoutExpired as error:
            raise AssertionError(f'{binary} did not exit (input {keys!r})') from error
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    finally:
        if master is not None:
            os.close(master)
        os.close(slave)


with tempfile.TemporaryDirectory() as home:
    readline = '#define ARGUS_READLINE ' in Path('include/argus_config.h').read_text()
    for binary in sys.argv[1:] or ['bin/ratop', 'bin/rabehave']:
        for keys in (b'', b':', b'/needle', b'\x1b[', b':q\n'):
            check(binary, keys, home, readline)
        print(f'PASS: {binary} exited on terminal hangup and interactive quit')
PY
