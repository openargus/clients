"""Prepare replayable byte streams; all Argus record decoding stays in Reader."""

import bz2
import gzip
import hashlib
import lzma
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from urllib.parse import urlsplit


def copy_capture(source, output):
    digest = hashlib.sha256()
    while chunk := source.read(1024 * 1024):
        output.write(chunk)
        digest.update(chunk)
    output.flush()
    return digest.hexdigest()


def database_capture(reader, uri):
    parts = urlsplit(uri)
    if (not re.fullmatch(r"/[A-Za-z0-9_]+/[A-Za-z0-9_]+", parts.path) or parts.query or parts.fragment
            or len(os.fsencode(uri)) >= 1000):
        raise ValueError("expected mysql://[USER@]HOST[:PORT]/DATABASE/TABLE with plain table names")
    # Do not publish credentials in ready/page metadata or diagnostics.
    name = "mysql://" + parts.netloc.rsplit("@", 1)[-1] + parts.path
    local = Path(__file__).resolve().parents[2] / "bin/rasql"
    rasql = os.environ.get("RASQL") or (str(local) if local.is_file() else shutil.which("rasql"))
    if not rasql:
        raise ValueError("database input requires a MySQL-enabled Argus rasql (or set RASQL)")
    with tempfile.TemporaryFile() as capture, tempfile.TemporaryFile() as diagnostics:
        # nocreate keeps the native SQL client from issuing CREATE DATABASE.
        with subprocess.Popen([rasql, "-X", "-M", "nocreate", "-r", uri, "-w", "-"],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=diagnostics) as proc:
            try:
                digest = copy_capture(proc.stdout, capture)
            except BaseException:
                proc.terminate()
                raise
            finally:
                proc.stdout.close()
            if proc.wait():
                diagnostics.seek(max(0, diagnostics.tell() - 2048))
                message = diagnostics.read().decode(errors="replace").strip().replace(uri, name)
                if parts.password:
                    message = message.replace(parts.password, "***")
                raise ValueError(f"{name}: {message or 'rasql read failed'}")
        reader.add_fd(capture.fileno(), name)
    return {"type": "mysql", "name": name, "replayable": True, "capture_sha256": digest}


def add_stored_source(reader, path):
    if path.startswith("mysql://"):
        return database_capture(reader, path)
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise ValueError(f"{path}: stored input requires a regular capture file")
    with open(path, "rb") as source:
        metadata = os.fstat(source.fileno())
        info = {"type": "file", "name": path, "replayable": True, "size": metadata.st_size, "mtime_ns": str(metadata.st_mtime_ns)}
        magic = source.read(6)
        for signature, codec, decode in ((b"\x1f\x8b", "gzip", gzip.open), (b"BZh", "bzip2", bz2.open),
                                         (b"\xfd7zXZ\x00", "xz", lzma.open)):
            if magic.startswith(signature):
                source.seek(0)
                with decode(source, "rb") as stream, tempfile.TemporaryFile() as capture:
                    try:
                        digest = copy_capture(stream, capture)
                    except (OSError, EOFError, lzma.LZMAError) as exc:
                        raise ValueError(f"{path}: {codec} decoding failed: {exc}") from exc
                    if capture.tell() == 0:
                        raise ValueError(f"{path}: empty decompressed capture")
                    reader.add_fd(capture.fileno(), path)
                return {**info, "type": codec, "capture_sha256": digest}
    reader.add_file(path)
    return info
