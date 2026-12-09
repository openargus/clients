"""Run with python3 test_sources.py; ARGUS_TEST_MYSQL=1 also starts a private SQL fixture."""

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
