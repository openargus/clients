"""Set ARGUS_TEST_POSTGRES or ARGUS_TEST_MYSQL to 1 for private socket-only fixtures."""

import bz2
import gzip
import json
import lzma
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

if __package__:
    from .sources import add_stored_source
else:
    from sources import add_stored_source

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parents[1] / "security-review/regression-tests/fixtures/valid_v5_record.argus"
SAMPLE = HERE.parents[1] / "pythonlib/test/argus.2024.01.09.out"


def pages(sources, env):
    requests = [{"model": name} for name in ("flows", "host-pairs")]
    requests.extend(({"op": "model", "model": "flows", "key": "saddr"}, {"model": "flows"}))
    result = subprocess.run([sys.executable, str(HERE / "worker.py"), "--", *sources],
                            input="".join(json.dumps(r) + "\n" for r in requests), text=True,
                            capture_output=True, env=env, timeout=15)
    if result.returncode:
        raise AssertionError(result.stderr)
    ready, flows, pairs, changed, replayed = map(json.loads, result.stdout.splitlines())
    if changed["type"] != "result":
        raise AssertionError(changed)
    return ready, [(p["cached"], p["matched"], p["rows"]) for p in (flows, pairs, replayed)]


class StoredSourceTest(unittest.TestCase):
    def check_executable(self, source, expected, environment):
        """Run a copy with no checkout, Bun or rasql on its search path."""
        import fcntl
        import pty
        import select
        import struct
        import termios

        with tempfile.TemporaryDirectory() as directory:
            program = shutil.copy2(HERE.parents[1] / "bin/ratop-tui", directory)
            env = dict(environment, HOME=directory, TMPDIR=directory, TERM="xterm-256color",
                       PATH=os.defpath, RA_COLOR_CONFIG="")
            for key in ("PYTHON", "PYTHONPATH", "RASQL"):
                env.pop(key, None)
            master, slave = pty.openpty()
            try:
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 26, 172, 0, 0))
                with subprocess.Popen([program, "-r", source], cwd=directory, env=env,
                                      stdin=slave, stdout=slave, stderr=slave) as client:
                    screen = bytearray()
                    sent_quit = False
                    deadline = time.monotonic() + 15
                    try:
                        # Keep draining the PTY through the final redraw and terminal reset.
                        while time.monotonic() < deadline and client.poll() is None:
                            if select.select([master], [], [], 0.2)[0]:
                                screen.extend(os.read(master, 65536))
                                if not sent_quit and expected in screen:
                                    os.write(master, b"q")
                                    sent_quit = True
                        self.assertTrue(sent_quit, screen[-500:])
                        self.assertEqual(client.poll(), 0, screen[-500:])
                    finally:
                        if client.poll() is None:
                            client.terminate()
            finally:
                os.close(master)
                os.close(slave)
            self.assertEqual(list(Path(directory).glob("ratop-tui-*")), [])

    @unittest.skipUnless(os.getenv("ARGUS_TEST_STANDALONE") == "1", "requires make ratop-tui")
    def test_compiled_client(self):
        self.check_executable(FIXTURE, b"30.0.0.2", os.environ)

    def complete_models(self, source, env):
        # Request all pages, including on both sides of an interactive time change.
        with subprocess.Popen([sys.executable, str(HERE / "worker.py"), "--", str(source)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env) as worker:
            def request(payload):
                worker.stdin.write(json.dumps(payload) + "\n")
                worker.stdin.flush()
                reply = json.loads(worker.stdout.readline())
                self.assertNotEqual(reply["type"], "error", reply)
                return reply

            result = []
            try:
                self.assertEqual(json.loads(worker.stdout.readline())["records"], 10968)
                for window in (None, "2024/01/09.10:00+1h"):
                    if window:
                        request({"op": "time", "range": window})
                    for model in ("flows", "host-pairs"):
                        rows = []
                        while True:
                            page = request({"model": model, "offset": len(rows), "limit": 1024})
                            rows.extend(tuple(r.values()) for r in page["rows"])
                            if len(rows) >= page["matched"]:
                                break
                            self.assertTrue(page["rows"])
                        result.append(sorted(rows))
            finally:
                worker.stdin.close()
            self.assertEqual(worker.wait(timeout=5), 0)
            return result

    def test_compressed_and_mixed_collections(self):
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ, HOME=directory, RA_COLOR_CONFIG="")
            data = FIXTURE.read_bytes()
            expected = pages([FIXTURE, FIXTURE], env)[1]
            for codec, encode in (("gzip", gzip.compress), ("bzip2", bz2.compress), ("xz", lzma.compress)):
                with self.subTest(codec=codec):
                    path = Path(directory) / "compressed capture"
                    path.write_bytes(encode(data))
                    ready, actual = pages([path, FIXTURE], env)
                    self.assertEqual(actual, expected)
                    self.assertEqual(ready["source_info"][0]["type"], codec)
                    self.assertEqual(ready["records"], 2)

    def test_failed_materialization_does_not_publish_partial_results(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.gz"
            path.write_bytes(gzip.compress(FIXTURE.read_bytes())[:-6])
            result = subprocess.run([sys.executable, str(HERE / "worker.py"), str(FIXTURE), str(path)],
                                    input="", text=True, capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertIn(str(path), result.stderr)

    def test_postgres_rejects_ambiguous_tables_before_query(self):
        for path in ("db", "db/", "db/a/b", "db/a.b.c", "db/flows_%Y", "db/flows#fragment"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "expected postgres://"):
                add_stored_source(None, "postgres:///" + path)

    def test_sql_diagnostics_omit_connection_details(self):
        with tempfile.TemporaryDirectory() as directory:
            tool = Path(directory) / "rasql"
            tool.write_text('#!/bin/sh\necho "$@" >&2\nexit 1\n')
            tool.chmod(0o700)
            with patch.dict(os.environ, RASQL=str(tool)):
                for scheme in ("mysql", "postgres", "postgresql"):
                    uri = f"{scheme}://observer:private@localhost/db/flows"
                    if scheme != "mysql":
                        uri += "?password=hidden"
                    with self.assertRaises(ValueError) as error:
                        add_stored_source(None, uri)
                    self.assertIn("localhost/db/flows", str(error.exception))
                    self.assertNotRegex(str(error.exception), "observer|private|hidden")

    @unittest.skipUnless(os.getenv("ARGUS_TEST_POSTGRES") == "1", "private PostgreSQL fixture is opt-in")
    def test_postgres_bytea_matches_file(self):
        with tempfile.TemporaryDirectory(prefix="apg-") as directory:
            root = Path(directory)
            env = {key: value for key, value in os.environ.items() if not key.startswith("PG")}
            env.update(HOME=directory, RA_COLOR_CONFIG="", PGHOST=directory, PGUSER="argus_owner",
                       PGDATABASE="postgres", PGDATA=str(root / "data"))
            def run(*args):
                subprocess.run(args, env=env, check=True, stdout=subprocess.DEVNULL, timeout=45)

            run("initdb", "--no-sync", "-U", env["PGUSER"], "--auth-local=trust", "--auth-host=reject")
            run("pg_ctl", "-l", root / "server.log", "-o", f"-k '{directory}' -h ''", "-w", "start")
            try:
                writer = HERE.parents[1] / "bin/rasqlinsert"
                run(writer, "-X", "-nn", "-r", SAMPLE, "-m", "none", "-s", "stime", "pkts", "bytes",
                    "-w", "postgres:///postgres/flows")
                run("psql", "-X", "-v", "ON_ERROR_STOP=1", "-c", """
                    CREATE ROLE observer LOGIN;
                    CREATE SCHEMA site;
                    CREATE VIEW site.flows AS SELECT record FROM argus.flows;
                    CREATE TABLE site.empty (record bytea);
                    GRANT USAGE ON SCHEMA argus, site TO observer;
                    GRANT SELECT ON argus.flows, site.flows, site.empty TO observer;
                """)
                env["PGUSER"] = "observer"
                expected = self.complete_models(SAMPLE, env)
                self.assertEqual(self.complete_models("postgres:///postgres/flows", env), expected)
                qualified = "postgresql://observer@/postgres/site.flows?application_name=opentui"
                self.assertEqual(self.complete_models(qualified, env), expected)
                if os.getenv("ARGUS_TEST_STANDALONE") == "1":
                    self.check_executable(qualified, b"10968 flows read", env)
                ready, actual = pages(["postgres:///postgres/site.empty", FIXTURE], env)
                self.assertEqual(actual, pages([FIXTURE], env)[1])
                self.assertEqual(ready["source_info"][0]["type"], "postgres")
                ready, actual = pages(["postgresql://observer@/postgres/site.empty?application_name=test"], env)
                self.assertEqual(ready["sources"], ["postgres:///postgres/site.empty"])
                self.assertEqual(actual, [(0, 0, [])] * 3)
            finally:
                run("pg_ctl", "-m", "fast", "-w", "stop")

    @unittest.skipUnless(os.getenv("ARGUS_TEST_MYSQL") == "1", "private mysqld fixture is opt-in")
    def test_mysql_record_blob_matches_file(self):
        for tool in ("mysqld", "mysql"):
            self.assertIsNotNone(shutil.which(tool))
        with tempfile.TemporaryDirectory(prefix="ar-") as directory:
            root = Path(directory)
            env = dict(os.environ, HOME=directory, RA_COLOR_CONFIG="", MYSQL_UNIX_PORT=str(root / "s"))
            base = ["mysqld", "--no-defaults", f"--datadir={root / 'data'}"]
            subprocess.run([*base, "--initialize-insecure"], env=env, stdout=subprocess.DEVNULL, check=True)
            server = subprocess.Popen([*base, "--skip-networking", "--mysqlx=OFF", f"--socket={root / 's'}",
                                       f"--pid-file={root / 'pid'}", f"--log-error={root / 'log'}"], env=env)
            try:
                cli = ["mysql", "--no-defaults", "--protocol=SOCKET", f"--socket={root / 's'}", "-u", "root"]
                deadline = time.monotonic() + 20
                while subprocess.run([*cli, "-e", "SELECT 1"], capture_output=True).returncode:
                    if server.poll() is not None or time.monotonic() >= deadline:
                        self.fail((root / "log").read_text())
                    time.sleep(0.1)
                data = FIXTURE.read_bytes()
                record = data[int.from_bytes(data[2:4], "big") * 4:]
                subprocess.run(cli, input=("CREATE DATABASE argus; USE argus; "
                    "CREATE TABLE flows (stime DOUBLE, record BLOB); "
                    f"INSERT INTO flows VALUES(0,X'{record.hex()}'),(0,X'{record.hex()}'); "
                    "CREATE USER 'observer'@'localhost'; GRANT SELECT ON argus.* TO 'observer'@'localhost';"),
                    text=True, check=True)
                ready, actual = pages(["mysql://observer@localhost/argus/flows"], env)
                self.assertEqual(actual, pages([FIXTURE, FIXTURE], env)[1])
                self.assertEqual(ready["source_info"][0]["type"], "mysql")
                subprocess.run([*cli, "-e", "DELETE FROM argus.flows"], check=True)
                ready, actual = pages(["mysql://observer@localhost/argus/flows"], env)
                self.assertEqual(ready["records"], 0)
                self.assertEqual(actual, [(0, 0, [])] * 3)

                # Load the full native v5 sample as individual SQL record BLOBs.
                data = SAMPLE.read_bytes()
                offset, values = 0, []
                while offset < len(data):
                    size = int.from_bytes(data[offset+2:offset+4], "big") * 4
                    self.assertTrue(0 < size <= len(data) - offset)
                    if data[offset] >> 4 == 1:  # FAR; the capture's MAR is not a flow row
                        values.append(f"(0,X'{data[offset:offset+size].hex()}')")
                    offset += size
                with tempfile.TemporaryFile(mode="w+") as sql:
                    for pos in range(0, len(values), 256):
                        sql.write("INSERT INTO argus.flows VALUES" + ",".join(values[pos:pos+256]) + ";\n")
                    sql.seek(0)
                    subprocess.run(cli, stdin=sql, check=True)
                expected = self.complete_models(SAMPLE, env)
                self.assertEqual([len(rows) for rows in expected[:2]], [10968, 986])
                stored = root / "day.gz"
                stored.write_bytes(gzip.compress(data))
                self.assertEqual(self.complete_models(stored, env), expected)
                self.assertEqual(self.complete_models("mysql://observer@localhost/argus/flows", env), expected)
            finally:
                server.terminate()
                server.wait(timeout=20)


if __name__ == "__main__":
    unittest.main()
