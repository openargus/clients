"""Run with the installed extension, outside the source and build directories."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import argusPython
import _argusPython


def records(stream):
    pending = b""
    while chunk := stream.read(256 * 1024):
        parts = (pending + chunk).split(b"\x1e")
        for part in parts[:-1]:
            if part:
                yield part
        pending = parts[-1]
    if pending:
        yield pending


def verify(command, source, expected_count):
    digest = hashlib.sha256()
    count = 0
    with source.open("rb") as original, tempfile.TemporaryFile() as errors:
        with subprocess.Popen(command + ["-r", str(source)], stdout=subprocess.PIPE, stderr=errors) as proc:
            for line in records(proc.stdout):
                record = json.loads(line)["record"]
                data = base64.b64decode(record["raw_base64"], validate=True)
                assert data and data == original.read(len(data))
                digest.update(b"\x1e" + line)
                count += 1
            status = proc.wait()
        errors.seek(0)
        assert status == 0 and not errors.read()
        assert count == expected_count and original.read(1) == b""
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    for name in ("radsrs", "script", "platlib", "legacy", "locality"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    for module in (argusPython, _argusPython):
        path = Path(module.__file__).resolve()
        assert path.parent == args.platlib.resolve(), path
        print(path, flush=True)
    with tempfile.TemporaryDirectory() as directory:
        sustained = Path(directory) / "repeated.argus"
        with sustained.open("wb") as stream:
            archive = args.legacy.read_bytes()
            for _ in range(10):
                stream.write(archive)
        for source, count in [(args.locality, 9), (args.legacy, 10970), (sustained, 109700)]:
            c_digest = verify([str(args.radsrs), "-X"], source, count)
            python_digest = verify([sys.executable, str(args.script)], source, count)
            assert c_digest == python_digest
            print(source.name, count, "records exact; matching JSON", flush=True)


if __name__ == "__main__":
    main()
