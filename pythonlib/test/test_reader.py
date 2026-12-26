#!/usr/bin/env python3
"""Regression tests for argusPython.Reader streaming and columnar batch APIs."""

import base64
import gzip
import hashlib
import json
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib

import argusPython


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
FIXTURE_DIR = os.path.join(REPO_ROOT, "security-review", "regression-tests", "fixtures")
FIXTURE = os.path.join(FIXTURE_DIR, "valid_v5_record.argus")
RADSRS_BIN = os.path.join(REPO_ROOT, "bin", "radsrs")

SOCKET_KEY = "sid saddr daddr proto sport dport"
SOCKET_ROW = "resolver 42 analyst 4u IPv4 1 0t0 UDP 1.1.1.1:39381->30.0.0.2:3503"


def lsof_event(flow, rows, *, compressed=False, different_sid=False, marker="prog:/usr/local/bin/argus-lsof"):
    # Reuse the fixture's v5 transport and timestamp, not its metric or flow DSR.
    transport = bytearray(flow[4:32])
    if different_sid:
        transport[4] ^= 1
    text = (marker + "\nCOMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n" + "\n".join(rows)).encode()
    payload = zlib.compress(text) if compressed else text
    words = (len(payload) + 11) // 4
    data = struct.pack("!BBHHH", 0x50, 0x98 if compressed else 0x90, words, len(text), len(payload))
    body = transport + flow[52:64] + data + payload.ljust(words * 4 - 8, b"\0")
    return struct.pack("!BBH", 0x45, 0x20, 1 + len(body)//4) + body


@contextmanager
def live_source(send_records):
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(8)

        def serve():
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(8)
                send_records(conn)
                conn.shutdown(socket.SHUT_WR)
                try:
                    while conn.recv(4096):
                        pass
                except ConnectionResetError:
                    pass

        done = pool.submit(serve)
        yield f"argus-tcp://127.0.0.1:{listener.getsockname()[1]}"
        done.result(timeout=10)


class ReaderTest(unittest.TestCase):
    def test_reference_requires_fresh_inputs_to_change_key(self):
        with argusPython.Reader().add_file(FIXTURE) as reader:
            self.assertEqual(reader.load_baseline("saddr", ("pkts", "bytes")), 1)
            with self.assertRaisesRegex(ValueError, "same single key"):
                reader.aggregate("proto")
            reader.add_file(FIXTURE).aggregate("saddr")
            count, latest = reader.latest()
            self.assertEqual(count, 1)
            self.assertEqual(list(latest.values()), [(("1", "60"), 1, 60)])
            with self.assertRaisesRegex(ValueError, "fresh baseline"):
                reader.replace_model(0, "proto")
            reader.select_keys([])
            self.assertEqual(reader.snapshot()["matched"], 0)
            reader.select_keys(latest, reference=True)
            self.assertEqual(reader.snapshot()["keys"], list(latest))
            with argusPython.Reader().add_file(FIXTURE) as inputs:
                reader.replace_model(0, "proto", baseline=inputs)
            reader.select_keys()
            self.assertEqual(reader.snapshot()["matched"], 1)
        with argusPython.Reader().add_file(FIXTURE) as reader:
            reader.load_baseline("proto", ("pkts",))
        with argusPython.Reader().add_file(FIXTURE) as reader:
            self.assertEqual(reader.aggregate("proto"), 1)

    def test_comparison_rank_validation_and_recovery(self):
        with argusPython.Reader().add_file(FIXTURE) as reader:
            reader.load_baseline("saddr", ("pkts",))
            reader.add_file(FIXTURE).aggregate("saddr")
            token = next(iter(reader.latest()[1]))
            for ranks in ({}, {token: 1}):
                reader.select_keys(ranks=ranks)
                with self.assertRaisesRegex(ValueError, "rank"):
                    reader.snapshot(sort="state")
            reader.select_keys(ranks={token: (0, 32)})
            self.assertEqual(reader.snapshot(sort="state score", fields="score")["rows"], [("0",)])
            reader.select_keys()
            with self.assertRaisesRegex(ValueError, "sort field"):
                reader.snapshot(sort="state")

    def test_run_keyed_preserves_wire_and_matches_native_model(self):
        data = Path(FIXTURE).read_bytes()
        flow = data[4 * int.from_bytes(data[2:4], "big"):]
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "two.argus"
            source.write_bytes(data + flow)
            for model in ("sid saddr daddr proto sport dport", "srcid saddr daddr", "saddr daddr"):
                seen = []
                with argusPython.Reader().add_file(str(source)) as reader:
                    count = reader.run_keyed(model, lambda *args: seen.append(args), fields="saddr pkts bytes")
                self.assertEqual(count, 2)
                self.assertEqual(seen[0], seen[1])
                self.assertEqual(seen[0][2], flow)
                self.assertEqual(seen[0][1][1:], ("1", "60"))
                with argusPython.Reader().add_file(str(source)) as reader:
                    reader.aggregate(model)
                    page = reader.snapshot(limit=1, fields="pkts bytes", identify=True)
                    self.assertEqual(page["cached"], 1)
                    self.assertEqual(page["top_key"], seen[0][0].hex())
                    self.assertEqual(page["rows"], [("2", "120")])

    def test_run_keyed_callback_error_releases_parser(self):
        def fail(*_):
            raise RuntimeError("stop keyed input")
        with argusPython.Reader().add_file(FIXTURE) as reader:
            with self.assertRaisesRegex(RuntimeError, "stop keyed input"):
                reader.run_keyed("saddr", fail)
        with argusPython.Reader().add_file(FIXTURE) as reader:
            self.assertEqual(reader.run_keyed("saddr", lambda *_: None), 1)

    @classmethod
    def setUpClass(cls):
        with open(FIXTURE, "rb") as handle:
            cls.fixture_bytes = handle.read()
        env = dict(os.environ, HOME=tempfile.gettempdir())
        cls.expected_jsonseq = subprocess.check_output(
            [RADSRS_BIN, "-X", "-r", FIXTURE],
            env=env,
        )

    def test_file_streaming_matches_radsrs_and_wire_bytes(self):
        records = []
        with argusPython.Reader() as reader:
            reader.add_file(FIXTURE)
            delivered = reader.run(records.append)

        self.assertEqual(delivered, 2)
        self.assertEqual([r.sequence for r in records], [0, 1])
        self.assertEqual(
            [r.fidelity for r in records],
            ["exact_native_v3_v5", "exact_native_v3_v5"],
        )
        self.assertEqual(b"".join(r.raw for r in records), self.fixture_bytes)
        self.assertEqual(b"".join(r.json_seq for r in records), self.expected_jsonseq)

    def test_truncated_final_record(self):
        # C20 sensor output: initial MAR, 84 UDP flows, one byte of the next header.
        limited = Path(FIXTURE_DIR, "c20-limited.argus")
        data = limited.read_bytes()
        self.assertEqual(len(data), 8193)
        self.assertEqual(data[-1:], b"\x15")
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory, "prefix")
            prefix.write_bytes(data[:-1])
            partial_body = Path(directory, "partial-body")
            partial_body.write_bytes(data[:-1] + data[128:136])  # header + one body word

            def read(command, *args):
                def run(path):
                    return subprocess.run([*command, "-r", path, *args], check=True,
                                          capture_output=True, timeout=15,
                                          env=dict(os.environ, HOME=directory))

                control = run(prefix)
                self.assertEqual(control.stderr, b"", command)
                for path, trailing in ((limited, 1), (partial_body, 8)):
                    with self.subTest(command=command, path=path.name):
                        result = run(path)
                        self.assertEqual(result.stdout, control.stdout)
                        self.assertEqual(len(result.stderr.splitlines()), 1)
                        self.assertIn(b"truncated final record", result.stderr)
                        self.assertIn(f"{trailing} trailing byte".encode(), result.stderr)
                return control.stdout

            rows = read([os.path.join(REPO_ROOT, "bin", "ra"), "-X", "-nn", "-L-1", "-c", ",",
                         "-s", "sport,spkts,sbytes"], "--", "udp")
            self.assertEqual(rows.decode().splitlines(), [f"{port},1,42" for port in range(12000, 12084)])
            counts = read([os.path.join(REPO_ROOT, "bin", "racount"), "-X"], "--", "udp")
            self.assertEqual(counts.decode().splitlines()[-1].split(),
                             ["sum", "84", "84", "84", "0", "3528", "3528", "0"])

            sequence = read([RADSRS_BIN, "-X"])
            self.assertEqual(read([sys.executable, os.path.join(REPO_ROOT, "examples/radsrs/radsrs.py")]),
                             sequence)
            records = [json.loads(doc)["record"] for doc in sequence.split(b"\x1e") if doc.strip()]
            self.assertEqual([r["type"] for r in records], ["management"] + ["flow"] * 84)
            self.assertEqual(b"".join(base64.b64decode(r["raw_base64"]) for r in records), data[:-1])

    def test_radsrs_ipv6_matrix_addresses_and_raw_records(self):
        # Bidirectional matrix from the Argus 5.2 sensor's locality.py fixture.
        matrix = os.path.join(FIXTURE_DIR, "matrix6-Bidirectional.argus")
        expected_addresses = [
            ("2001:db8:1::99", "2001:db8:1::10"),
            ("2001:db8:1::10", "2001:db8:2::99"),
        ]
        with open(matrix, "rb") as fixture:
            expected_raw = []
            while header := fixture.read(4):
                length = 4 * int.from_bytes(header[2:4], "big")
                expected_raw.append(header + fixture.read(length - 4))

        script = os.path.join(REPO_ROOT, "examples", "radsrs", "radsrs.py")
        for command in ([RADSRS_BIN, "-X"], [sys.executable, script]):
            with self.subTest(command=command):
                output = subprocess.check_output([*command, "-r", matrix])
                records = [json.loads(doc) for doc in output.split(b"\x1e") if doc.strip()]
                raw = [
                    base64.b64decode(r["record"]["raw_base64"], validate=True)
                    for r in records
                ]
                self.assertEqual(raw, expected_raw)
                flows = [
                    r["canonical"]["flow"]["fields"] for r in records
                    if r["record"]["type"] == "flow"
                ]
                self.assertEqual(
                    [(flow["ip_src"], flow["ip_dst"]) for flow in flows], expected_addresses
                )

    def test_radsrs_compact_jitter(self):
        # B001 archive record 66: four 20-byte statistics blocks, then IP attributes.
        archive = os.path.join(REPO_ROOT, "pythonlib", "test", "argus.2024.01.09.out")
        with open(archive, "rb") as fixture:
            mar = fixture.read(128)
            fixture.seek(47980)
            flow = fixture.read(756)
        self.assertEqual(flow[312:316], bytes.fromhex("46 00 0f 15"))
        with open(os.path.join(REPO_ROOT, "include", "argus_config.h")) as config:
            have_xdr = any(line.split()[:2] == ["#define", "HAVE_XDR"] for line in config)

        script = os.path.join(REPO_ROOT, "examples", "radsrs", "radsrs.py")
        with tempfile.NamedTemporaryFile() as sample:
            sample.write(mar + flow)
            sample.flush()
            for command in ([RADSRS_BIN, "-X"], [sys.executable, script]):
                with self.subTest(command=command):
                    output = subprocess.check_output([*command, "-r", sample.name])
                    _, record = [json.loads(doc) for doc in output.split(b"\x1e") if doc.strip()]
                    self.assertEqual(record["fidelity"], "exact_native_v3_v5")
                    self.assertEqual(base64.b64decode(record["record"]["raw_base64"], validate=True), flow)
                    self.assertEqual(len(record["dsrs"]), 15)
                    self.assertEqual(record["dsrs"][7]["offset_bytes"], 396)
                    self.assertEqual(record["canonical"]["ipattr"]["header"]["qualifier"], 3)
                    if have_xdr:
                        jitter = record["canonical"]["jitter"]
                        counts = [jitter[side][period]["n"]
                                  for side in ("src", "dst") for period in ("act", "idle")]
                        self.assertEqual(counts, [2, 162, 2042, 124])

    def test_radsrs_creation_time_units(self):
        def timestamp(qualifier, fraction):
            return struct.pack("!BBBBII", 3, 0x09, qualifier, 3, 2, fraction)

        def context(fraction):
            return struct.pack("!BBBBII", 0x52, 1, 0, 3, 1, fraction)

        # Wire DSRs and expected fractional microseconds (start, creation).
        # The same small fraction is valid in either precision; magnitude alone
        # cannot distinguish them. Context can also precede Time on the wire.
        cases = [
            (timestamp(0x19, 230000000) + context(100000000), 230000, 100000),
            (context(123456) + timestamp(0x19, 123456), 123, 123),
            (context(123456) + timestamp(0x18, 123456), 123456, 123456),
            (timestamp(0x18, 230000) + context(100000000), 230000, 100000),  # old rewrite
            (timestamp(0x19, 100000000), 100000, None),
        ]
        flow = bytes.fromhex("02 01 01 05 c0 00 02 0a c0 00 02 4d 11 00 05 78 09 60 00 00")
        meter = bytes.fromhex("10 01 06 02 00 01 00 2a")
        frames = []
        for dsrs, _, _ in cases:
            body = flow + dsrs + meter
            frames.append(struct.pack("!BBH", 0x15, 0x10, 1 + len(body) // 4) + body)

        with tempfile.NamedTemporaryFile() as sample:
            sample.write(self.fixture_bytes[:128] + b"".join(frames))
            sample.flush()
            script = os.path.join(REPO_ROOT, "examples", "radsrs", "radsrs.py")
            for command in ([RADSRS_BIN, "-X"], [sys.executable, script]):
                with self.subTest(command=command):
                    output = subprocess.check_output([*command, "-r", sample.name])
                    records = [json.loads(doc) for doc in output.split(b"\x1e") if doc.strip()]
                    self.assertEqual(len(records), 1 + len(cases))
                    for doc, frame, (_, start, created) in zip(records[1:], frames, cases):
                        self.assertEqual(doc["fidelity"], "exact_native_v3_v5")
                        self.assertEqual(base64.b64decode(doc["record"]["raw_base64"], validate=True), frame)
                        raw_dsrs = [base64.b64decode(d["raw_base64"], validate=True) for d in doc["dsrs"]]
                        self.assertEqual(b"".join(raw_dsrs), frame[4:])
                        canonical = doc["canonical"]
                        self.assertEqual(canonical["time"]["src"]["start"], {"tv_sec": 2, "tv_usec": start})
                        if created is None:
                            self.assertNotIn("context", canonical)
                        else:
                            self.assertEqual(canonical["context"]["ctime"], {"tv_sec": 1, "tv_usec": created})

    def test_large_archive_record_preserves_raw_bytes(self):
        archive = os.path.join(REPO_ROOT, "pythonlib", "test", "argus.2024.01.09.out")
        with open(archive, "rb") as fixture:
            mar = fixture.read(128)
            fixture.seek(18224)
            flow = fixture.read(3692)
        self.assertEqual(4 * int.from_bytes(flow[2:4], "big"), len(flow))

        with tempfile.NamedTemporaryFile() as sample:
            sample.write(mar + flow)
            sample.flush()
            records = []
            with argusPython.Reader() as reader:
                reader.add_file(sample.name)
                reader.run(records.append)
            self.assertEqual(records[1].fidelity, "exact_native_v3_v5")
            self.assertEqual(records[1].raw, flow)

    def inspect_modified_flow(self, path, offset, length):
        with open(path, "rb") as fixture:
            mar = fixture.read(128)
            fixture.seek(offset)
            flow = fixture.read(length)
        self.assertEqual(len(flow), length)
        with tempfile.NamedTemporaryFile() as sample:
            sample.write(mar + flow)
            sample.flush()
            records = []
            with argusPython.Reader() as reader:
                reader.add_file(sample.name)
                reader.run(records.append)
            self.assertEqual([r.raw for r in records], [mar, flow])
            self.assertEqual(records[1].fidelity, "exact_native_v3_v5")
            doc = json.loads(records[1].json_seq[1:])
            self.assertEqual(doc["fidelity"], records[1].fidelity)
            self.assertEqual(base64.b64decode(doc["record"]["raw_base64"], validate=True), flow)
            self.assertEqual(b"".join(base64.b64decode(d["raw_base64"], validate=True)
                                      for d in doc["dsrs"]), flow[4:])

            script = os.path.join(REPO_ROOT, "examples", "radsrs", "radsrs.py")
            for command in ([RADSRS_BIN, "-X"], [sys.executable, script]):
                with self.subTest(command=command):
                    output = subprocess.check_output([*command, "-r", sample.name])
                    self.assertEqual(output, b"".join(r.json_seq for r in records))

            batches = []
            with argusPython.Reader(batch_size=2) as reader:
                reader.add_file(sample.name)
                reader.run_batches(batches.append)
            batch, = batches
            self.assertEqual([bytes(batch.raw(i)) for i in range(batch.count)], [mar, flow])
            self.assertEqual(batch.fidelity_labels[batch.columns["fidelity"][1]], records[1].fidelity)
            for side in ("src", "dst"):
                stats = doc["canonical"]["metric"][side]
                self.assertEqual(batch.columns[side + "_packets"][1], int(stats["pkts"]))
                self.assertEqual(batch.columns[side + "_bytes"][1], int(stats["bytes"]))
        return doc

    def test_modified_archive_arp_raw(self):
        archive = os.path.join(REPO_ROOT, "pythonlib", "test", "argus.2024.01.09.out")
        doc = self.inspect_modified_flow(archive, 41476, 484)
        self.assertEqual(len(doc["dsrs"]), 12)
        net, = [d for d in doc["dsrs"] if d["type_raw"] == 0x30]
        self.assertEqual((net["offset_bytes"], net["length_words"]), (228, 44))
        canonical = doc["canonical"]
        self.assertEqual(canonical["net"]["header"]["length_words"], 32)
        flow = canonical["flow"]["fields"]
        self.assertEqual((flow["arp_spa"], flow["arp_tpa"]), ("192.168.1.1", "192.168.1.108"))
        for side in ("src", "dst"):
            self.assertEqual(canonical["metric"][side], {"pkts": "1744", "bytes": "73248", "appbytes": "24416"})

    def test_modified_locality_reply_raw(self):
        doc = self.inspect_modified_flow(os.path.join(FIXTURE_DIR, "locality.argus"), 636, 128)
        wire_flow, = [d for d in doc["dsrs"] if d["type_raw"] == 2]
        self.assertEqual(wire_flow["subtype_raw"], 0x46)
        canonical = doc["canonical"]
        self.assertEqual(canonical["flow"]["header"]["subtype"], 0x06)
        flow = canonical["flow"]["fields"]
        self.assertEqual((flow["arp_spa"], flow["arp_tpa"]), ("192.0.2.10", "198.51.100.4"))
        self.assertEqual(canonical["metric"]["src"], {"pkts": "0", "bytes": "0", "appbytes": "0"})
        self.assertEqual(canonical["metric"]["dst"], {"pkts": "1", "bytes": "42", "appbytes": "0"})
        local = canonical["local"]
        self.assertEqual((local["header"]["qualifier"], local["sloc"], local["dloc"]), (3, 0, 2))

    def test_b001_archive_raw_fidelity(self):
        path = os.path.join(REPO_ROOT, "pythonlib", "test", "argus.2024.01.09.out")
        with open(path, "rb") as fixture:
            archive = fixture.read()
        self.assertEqual(hashlib.sha256(archive).hexdigest(),
                         "f3282451d129c5e137a3a1db2b2e6a8107c72a8a78d30a3fcee594c11b95e8ad")
        frames = []
        offset = 0
        while offset < len(archive):
            size = 4 * int.from_bytes(archive[offset + 2:offset + 4], "big")
            self.assertGreaterEqual(size, 4)
            self.assertLessEqual(offset + size, len(archive))
            frames.append(archive[offset:offset + size])
            offset += size
        self.assertEqual(len(frames), 10970)

        # Compare each CLI's complete sequence to Reader one entry at a time.
        script = os.path.join(REPO_ROOT, "examples", "radsrs", "radsrs.py")
        with tempfile.TemporaryFile() as c_output, tempfile.TemporaryFile() as py_output:
            for command, output in (([RADSRS_BIN, "-X"], c_output), ([sys.executable, script], py_output)):
                subprocess.run([*command, "-r", path], stdout=output, check=True)
                output.seek(0)
            expected = iter(enumerate(frames))

            def check_record(record):
                sequence, frame = next(expected)
                self.assertEqual(record.sequence, sequence)
                self.assertEqual(record.fidelity, "exact_native_v3_v5")
                self.assertEqual(record.raw, frame)
                doc = json.loads(record.json_seq[1:])
                self.assertEqual(doc["sequence"], sequence)
                self.assertEqual(doc["fidelity"], record.fidelity)
                self.assertEqual(base64.b64decode(doc["record"]["raw_base64"], validate=True), frame)
                self.assertEqual(c_output.read(len(record.json_seq)), record.json_seq)
                self.assertEqual(py_output.read(len(record.json_seq)), record.json_seq)

            with argusPython.Reader() as reader:
                reader.add_file(path)
                self.assertEqual(reader.run(check_record), len(frames))
            self.assertEqual(c_output.read(1), b"")
            self.assertEqual(py_output.read(1), b"")

        reconstructed = bytearray()
        expected = iter(enumerate(frames))

        def check_batch(batch):
            for i in range(batch.count):
                sequence, frame = next(expected)
                self.assertEqual(batch.columns["sequence"][i], sequence)
                self.assertEqual(batch.fidelity_labels[batch.columns["fidelity"][i]], "exact_native_v3_v5")
                raw = batch.raw(i)
                self.assertEqual(raw, frame)
                reconstructed.extend(raw)

        with argusPython.Reader(fields=("sequence", "raw", "fidelity"), batch_size=512) as reader:
            reader.add_file(path)
            self.assertEqual(reader.run_batches(check_batch), len(frames))
        self.assertEqual(reconstructed, archive)

    def test_filtered_streaming_selects_matching_records(self):
        udp_records = []
        with argusPython.Reader(filter="udp") as reader:
            reader.add_file(FIXTURE)
            delivered = reader.run(udp_records.append)

        self.assertEqual(delivered, 1)
        self.assertEqual(len(udp_records), 1)
        self.assertEqual(udp_records[0].sequence, 0)

        tcp_records = []
        with argusPython.Reader(filter="tcp") as reader:
            reader.add_file(FIXTURE)
            delivered = reader.run(tcp_records.append)

        self.assertEqual(delivered, 0)
        self.assertEqual(tcp_records, [])

    def test_batches_and_field_selection(self):
        batches = []
        with argusPython.Reader(batch_size=1) as reader:
            reader.add_file(FIXTURE)
            delivered = reader.run_batches(
                lambda batch: batches.append(
                    (
                        batch.count,
                        {k: v.copy() for k, v in batch.columns.items()},
                        bytes(batch.raw(0)),
                    )
                )
            )

        self.assertEqual(delivered, 2)
        self.assertEqual(len(batches), 2)
        self.assertEqual(batches[0][0], 1)
        self.assertEqual(batches[1][0], 1)
        self.assertEqual(batches[0][2] + batches[1][2], self.fixture_bytes)

        mar_cols = batches[0][1]
        flow_cols = batches[1][1]
        self.assertFalse(bool(mar_cols["flow_valid"][0]))
        self.assertTrue(bool(flow_cols["flow_valid"][0]))
        self.assertEqual(int(flow_cols["protocol"][0]), socket.IPPROTO_UDP)
        self.assertTrue(bool(flow_cols["metrics_valid"][0]))
        self.assertGreater(int(flow_cols["src_packets"][0]) + int(flow_cols["dst_packets"][0]), 0)

        subset_columns = []
        with argusPython.Reader(fields=("sequence", "protocol")) as reader:
            reader.add_file(FIXTURE)
            reader.run_batches(lambda batch: subset_columns.append(set(batch.columns.keys())))

        self.assertEqual(subset_columns, [{"sequence", "protocol"}])

    def test_independent_file_aggregations_match_racluster(self):
        sample = os.path.join(os.path.dirname(__file__), "argus.2024.01.09.out")
        keys = ("sid saddr daddr proto sport dport", "sid saddr daddr")
        counts = []
        with argusPython.Reader().add_file(sample) as reader:
            self.assertGreater(reader.aggregate(*keys), 0)
            for index, key in enumerate(keys):
                reference = subprocess.check_output([
                    os.path.join(REPO_ROOT, "bin", "racluster"), "-X", "-n", "-M", "nocorrect",
                    "-r", sample, "-m", *key.split(), "-L", "-1", "-c", ",", "-s", *reader.snapshot_fields,
                ], text=True).splitlines()
                count = reader.snapshot(index, limit=1)["cached"]
                rows = [row for offset in range(0, count, 1024)
                        for row in reader.snapshot(index, offset=offset, limit=1024)["rows"]]
                self.assertCountEqual([",".join(row) for row in rows], reference)
                packets = [int(row[-2]) for row in rows]
                self.assertEqual(packets, sorted(packets, reverse=True))
                counts.append(count)
            self.assertGreater(counts[0], counts[1])
            first_page = reader.snapshot(limit=2)
            volume = reader.snapshot(filter="udp", sort="bytes")
            self.assertLess(volume["matched"], counts[0])
            self.assertTrue(volume["rows"])
            sizes = [int(row[-1]) for row in volume["rows"]]
            self.assertEqual(sizes, sorted(sizes, reverse=True))
            self.assertEqual(first_page, reader.snapshot(limit=2))
        self.assertEqual(len(first_page["rows"]), 2)  # Owned strings survive close.

    def test_native_sort_keys_and_selection_across_reordering(self):
        sample = Path(__file__).with_name("argus.2024.01.09.out")
        with argusPython.Reader().add_file(str(sample)) as reader:
            reader.aggregate("sid saddr daddr proto sport dport")
            first = reader.snapshot(limit=1, sort="bytes pkts", identify=True)
            key = first["top_key"]
            reverse = reader.snapshot(limit=1, sort="bytes pkts", reverse=True)
            self.assertLess(int(reverse["rows"][0][-1]), int(first["rows"][0][-1]))
            pinned = reader.snapshot(limit=1, sort="bytes pkts", reverse=True, identify=True, anchor=key)
            self.assertEqual(pinned["rows"], first["rows"])
            self.assertGreater(pinned["offset"], 0)
            self.assertEqual(pinned["top_key"], key)
            with self.assertRaises(ValueError):
                reader.snapshot(sort="unknown", filter="tcp")
            self.assertEqual(first, reader.snapshot(limit=1, sort="bytes pkts", identify=True))

    def test_model_replay_and_native_export(self):
        sample = Path(__file__).with_name("argus.2024.01.09.out")
        fields = ("saddr", "pkts", "bytes")
        with tempfile.TemporaryDirectory() as directory, argusPython.Reader().add_file(str(sample)) as reader:
            reader.aggregate("daddr", "sid saddr daddr")
            other = reader.snapshot(1)
            reader.replace_model(0, "saddr")
            self.assertEqual(reader.snapshot(1), other)
            with self.assertRaises(ValueError):
                reader.replace_model(0, "illegal")
            output = Path(directory) / "filtered.argus"
            count = reader.export(output, filter="pkts gt 100")
            with self.assertRaises(FileExistsError):
                reader.export(output)
            reference = subprocess.check_output([
                os.path.join(REPO_ROOT, "bin", "racluster"), "-X", "-n", "-M", "nocorrect", "-r", str(sample),
                "-m", "saddr", "-L", "-1", "-c", ",", "-s", *fields], text=True).splitlines()
            printed = subprocess.check_output([
                os.path.join(REPO_ROOT, "bin", "ra"), "-X", "-n", "-r", str(output),
                "-L", "-1", "-c", ",", "-s", *fields], text=True).splitlines()
            self.assertEqual(len(printed), count)
            self.assertCountEqual(printed, [row for row in reference if int(row.split(",")[1]) > 100])
            packets = [int(row.split(",")[1]) for row in printed]
            self.assertEqual(packets, sorted(packets, reverse=True))

    def test_native_time_replay_preserves_model_settings_and_rolls_back_on_error(self):
        sample = Path(__file__).with_name("argus.2024.01.09.out")
        window = "2024/01/09.10:00+1h"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture"
            path.symlink_to(sample)
            with argusPython.Reader().add_file(str(path)) as reader:
                total = reader.aggregate("saddr", "proto")
                reader.replace_model(0, "saddr", filter="udp", label="team=ops")
                count = reader.replay(window)
                self.assertTrue(0 < count < total)
                selection = reader.time_window
                self.assertEqual(selection["end_us"] - selection["start_us"], 3600000000)
                for index, key, expression in ((0, "saddr", ["--", "udp"]), (1, "proto", [])):
                    rows = reader.snapshot(index, limit=1024, fields=(key, "bytes", "pkts"))
                    reference = subprocess.check_output([
                        os.path.join(REPO_ROOT, "bin", "racluster"), "-X", "-n", "-M", "nocorrect", "-t", window,
                        "-r", str(sample), "-m", key, "-L", "-1", "-c", ",", "-s", key, "bytes", "pkts", *expression],
                        text=True).splitlines()
                    self.assertCountEqual([",".join(row) for row in rows["rows"]], reference)
                labels = reader.snapshot(fields="label")
                self.assertEqual(set(labels["rows"]), {("team=ops",)})
                with self.assertRaises(ValueError):
                    reader.replay("2024/01/10-2024/01/09")
                path.unlink()
                with self.assertRaises(FileNotFoundError):
                    reader.replay()
                path.write_bytes(self.fixture_bytes)
                with self.assertRaisesRegex(ValueError, "capture changed"):
                    reader.replace_model(0, "proto")
                path.unlink()
                self.assertEqual(reader.time_window, selection)
                self.assertEqual(labels, reader.snapshot(fields="label"))
                path.symlink_to(sample)
                self.assertEqual(total, reader.replay())
                self.assertIsNone(reader.time_window)
                for calendar_day in ("2024/02/29", "2024/12/31"):
                    self.assertEqual(reader.replay(calendar_day), 0)
                    resolved = reader.time_window
                    self.assertEqual(resolved["end_us"] - resolved["start_us"], 86400000000)

    def test_lsof_correlation_both_orders_replay_and_export(self):
        mar, flow = self.fixture_bytes[:128], self.fixture_bytes[128:]
        for event_first in (False, True):
            with self.subTest(event_first=event_first), tempfile.TemporaryDirectory() as directory:
                # Replay of the flow's day must drop labels learned on a different day.
                event_source = bytearray(flow)
                seconds, = struct.unpack_from("!I", flow, 56)
                struct.pack_into("!I", event_source, 56, seconds + 2 * 86400)
                event = lsof_event(event_source, [SOCKET_ROW], compressed=event_first)
                path = Path(directory) / "capture"
                path.write_bytes(mar + (event + flow if event_first else flow + event))
                with argusPython.Reader(filter="event or udp").add_file(str(path)) as reader:
                    self.assertEqual(reader.aggregate(SOCKET_KEY, "sid saddr daddr", correlate_events=True), 1)
                    page = reader.snapshot(fields="label pkts bytes", identify=True)
                    task = {"pid": 42, "usr": "analyst", "app": "resolver"}
                    label, pkts, octets = page["rows"][0]
                    self.assertEqual(json.loads("{" + label + "}"), {"task": task})
                    self.assertEqual((pkts, octets, page["lsof_reports"], page["socket_entries"]), ("1", "60", 1, 1))
                    self.assertEqual(reader.snapshot(1, fields="label")["rows"], [("",)])
                    reader.replace_model(0, SOCKET_KEY, label="team=ops")
                    self.assertEqual(reader.play(1000000, lambda *_: 0), 1)
                    merged = reader.snapshot(fields="label", identify=True)
                    self.assertEqual(merged["top_time"], page["top_time"])
                    self.assertEqual(json.loads(merged["rows"][0][0]), {"task": task, "team": "ops"})
                    output = Path(directory) / "export"
                    self.assertEqual(reader.export(output), 1)
                    printed = subprocess.check_output([os.path.join(REPO_ROOT, "bin/ra"), "-X", "-n", "-r", str(output),
                                                       "-L", "-1", "-s", "label:200"], text=True)
                    self.assertEqual(json.loads(printed), {"task": task, "team": "ops"})
                    self.assertEqual(reader.replay(time.strftime("%Y/%m/%d", time.localtime(seconds))), 1)
                    selected = reader.snapshot(fields="label")
                    self.assertEqual((selected["socket_entries"], selected["rows"]), (0, [("team=ops",)]))
                    reader.replay()
                    path.unlink()
                    with self.assertRaises(FileNotFoundError):
                        reader.replay()
                    self.assertEqual(reader.snapshot(fields="label", identify=True), merged)

    def test_lsof_config_and_nonmatching_sockets(self):
        mar, flow = self.fixture_bytes[:128], self.fixture_bytes[128:]
        with tempfile.TemporaryDirectory() as home:
            events = Path(home) / "events"
            flows = Path(home) / "flows"
            flows.write_bytes(mar + flow)
            # Different observation domain, remote port, protocol and listeners do not match.
            rows = [SOCKET_ROW.replace("39381", "39382"), SOCKET_ROW.replace("UDP", "TCP"),
                    SOCKET_ROW.split("UDP")[0] + "TCP *:443 (LISTEN)", "incomplete row"]
            events.write_bytes(mar + lsof_event(flow, [SOCKET_ROW], different_sid=True) + lsof_event(flow, rows) +
                               lsof_event(flow, [SOCKET_ROW], marker="other-event"))
            def worker(setting):
                (Path(home) / ".rarc").write_text(setting)
                cmd = [sys.executable, os.path.join(REPO_ROOT, "examples/opentui/worker.py"), str(flows), str(events)]
                p = subprocess.run(cmd, input='{"fields":["pkts","label"]}\n', text=True, capture_output=True,
                                   env=dict(os.environ, HOME=home, RA_COLOR_CONFIG=""), check=True, timeout=10)
                return list(map(json.loads, p.stdout.splitlines()))
            ready, page = worker('RA_CORRELATE_EVENTS="yes"\n')
            self.assertTrue(ready["correlate_events"])
            self.assertEqual(page["rows"], [{"label": "", "pkts": "1"}])
            self.assertEqual((page["lsof_reports"], page["socket_entries"]), (2, 3))
            with events.open("ab") as f:
                owners = [SOCKET_ROW, SOCKET_ROW.replace("resolver 42", "worker 43"), SOCKET_ROW]
                f.write(lsof_event(flow, owners, marker='<ArgusEventData Type = "Program: /usr/sbin/lsof -i -n -P +c0">'))
            for setting in ('', 'RA_CORRELATE_EVENTS="yes"\nRA_CORRELATE_EVENTS=no\n'):
                ready, page = worker(setting)
                self.assertFalse(ready["correlate_events"])
                self.assertEqual((page["rows"][0]["label"], page["socket_entries"]), ("", 0))
            ready, page = worker('RA_CORRELATE_EVENTS="YES"\n')
            task = json.loads(page["rows"][0]["label"])["task"]
            self.assertEqual(task, {"pid": [42, 43], "usr": "analyst", "app": ["resolver", "worker"]})
            self.assertEqual(ready["records"], 1)

    def test_opentui_flow_policy_and_frozen_reference(self):
        event = lsof_event(self.fixture_bytes[128:], [SOCKET_ROW], compressed=True)
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            local = home / "local.conf"
            local.write_text("RALABEL_LOCALITY_OVERWRITE=no\n30.0.0.2/32 4\n1.1.1.1/32 1\n")
            # Each capture has its own stored label and socket report. Only
            # the incoming side is allowed to learn from a socket report.
            for name in ("baseline", "observed"):
                capture = home / name
                with argusPython.Reader().add_file(FIXTURE) as reader:
                    reader.aggregate(SOCKET_KEY)
                    reader.replace_model(0, SOCKET_KEY, label="team=" + name)
                    reader.export(capture)
                with capture.open("ab") as out:
                    out.write(event)
            fields = "saddr daddr sloc dloc sloc::%s dloc::%s label"
            def run(comparison, enabled, correct):
                (home / ".rarc").write_text(
                    'RA_LOCAL="~/local.conf"\nRA_LOCALITY_DISPLAY=site\nRA_LOCAL_DIRECTION="force:dst"\n'
                    'RA_PORT_DIRECTION=wellknown\nRA_RECORD_CORRECTION=' + correct +
                    '\nRA_CORRELATE_EVENTS=' + enabled + '\n')
                app = Path(REPO_ROOT, "examples/opentui")
                args = [app / "behave.py", "--baseline", home / "baseline"] if comparison else [app / "worker.py"]
                page = {"fields": fields}
                if comparison:
                    page["view"] = "new" if correct == "yes" else "normal"
                requests = [page]
                if comparison and correct == "yes":
                    missing = {"fields": fields, "view": "missing"}
                    requests += [missing, {"op": "model", "key": "saddr daddr"}, missing,
                                 {"op": "model", "key": SOCKET_KEY}, page]
                proc = subprocess.run([sys.executable, *args, home / "observed"],
                                      input="".join(json.dumps(r) + "\n" for r in requests),
                                      text=True, capture_output=True, timeout=10, check=True,
                                      env=dict(os.environ, HOME=directory, RA_COLOR_CONFIG=""))
                ready, observed, *rest = map(json.loads, proc.stdout.splitlines())
                self.assertEqual(ready["correction"], correct == "yes")
                self.assertEqual(observed["lsof_reports"], int(enabled == "yes"))
                if rest:
                    before, _, changed, _, replayed = rest
                    self.assertEqual(before["rows"], [dict(zip(fields.split(), (
                        "30.0.0.2", "1.1.1.1", "", "", "", "", "team=baseline")))])
                    self.assertEqual(changed["rows"], before["rows"])
                    self.assertEqual(replayed["rows"], observed["rows"])
                return observed["rows"][0]

            for comparison in (False, True):
                with self.subTest(comparison=comparison):
                    original = run(comparison, "no", "no")
                    self.assertEqual(original, dict(zip(fields.split(), (
                        "30.0.0.2", "1.1.1.1", "4", "1", "lan", "wan", "team=observed"))))
                    oriented = run(comparison, "yes", "yes")
                    self.assertEqual(json.loads(oriented.pop("label")), {
                        "team": "observed", "task": {"pid": 42, "usr": "analyst", "app": "resolver"}})
                    self.assertEqual(oriented, dict(zip(fields.split()[:-1], (
                        "1.1.1.1", "30.0.0.2", "1", "4", "wan", "lan"))))

    def test_qualified_zero_and_groups_on_shared_comparison_page(self):
        mar, flow = self.fixture_bytes[:128], self.fixture_bytes[128:]
        # Only the source score is qualified. The unqualified destination
        # defaults to 2 on the reference and uses the site rule on input.
        locality = struct.pack("!BBBBHBBHH", 0x6A, 0, 1, 3, 0, 0, 0, 0, 0)
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "capture"
            local = Path(directory) / "local.conf"
            capture.write_bytes(mar + flow[:2] + struct.pack("!H", len(flow)//4 + 3) + flow[4:] + locality)
            local.write_text("RALABEL_LOCALITY_OVERWRITE=no\n30.0.0.2/32 4 site-a\n1.1.1.1/32 1 site-b\n")
            fields = "sloc dloc loc sgrp dgrp sloc::%s"
            with argusPython.Reader().add_file(str(capture)) as reader:
                reader.load_baseline(SOCKET_KEY, "pkts")
                reader.add_file(str(capture)).aggregate(SOCKET_KEY, flow_options=[("RA_LOCAL", str(local))])
                self.assertEqual(reader.snapshot(fields=fields)["rows"], [("0", "1", "0", "site-a", "site-b", "me")])
                reader.select_keys(reference=True)
                self.assertEqual(reader.snapshot(fields=fields)["rows"], [("0", "2", "0", "", "", "me")])

    def test_no_observation_enrichment_from_baseline_events(self):
        with tempfile.TemporaryDirectory() as directory:
            reference = Path(directory) / "reference"
            reference.write_bytes(self.fixture_bytes + lsof_event(self.fixture_bytes[128:], [SOCKET_ROW]))
            with argusPython.Reader().add_file(str(reference)) as reader:
                reader.load_baseline(SOCKET_KEY, "pkts")
                reader.add_file(FIXTURE).aggregate(SOCKET_KEY, correlate_events=True)
                page = reader.snapshot(fields="label")
                self.assertEqual((page["lsof_reports"], page["rows"]), (0, [("",)]))

    def test_flow_options_allow_only_flow_settings(self):
        for name, value in (("RA_ARGUS_SERVER", "localhost"), ("RA_LOCALITY_DISPLAY", "invalid")):
            with self.subTest(name=name), argusPython.Reader().add_file(FIXTURE) as reader:
                with self.assertRaisesRegex(ValueError, name):
                    reader.aggregate(SOCKET_KEY, flow_options=[(name, value)])
                reader.aggregate(SOCKET_KEY)
                self.assertFalse(reader.correction)

    def test_live_lsof_labels_existing_flow_at_report_boundary(self):
        mar, flow = self.fixture_bytes[:128], self.fixture_bytes[128:]
        first_page = threading.Event()
        def bursts(conn):
            conn.sendall(mar + flow)
            self.assertTrue(first_page.wait(5))
            conn.sendall(lsof_event(flow, [SOCKET_ROW, SOCKET_ROW.replace("39381", "39382")], compressed=True))

        with tempfile.TemporaryDirectory() as directory, live_source(bursts) as server, \
                argusPython.Reader().add_server(server) as reader:
            local = Path(directory) / "local.conf"
            local.write_text("30.0.0.2/32 4\n1.1.1.1/32 1\n")
            reader.start_live(SOCKET_KEY, idle_seconds=0, capacity=1, correlate_events=True,
                              flow_options=[("RA_LOCAL", str(local)), ("RA_LOCAL_DIRECTION", "force:dst"),
                                            ("RA_LOCAL_CORRECT", "yes")])
            def report():
                page = reader.snapshot(fields="label pkts")
                if page["rows"] and not first_page.is_set():
                    self.assertEqual(page["rows"], [("", "1")])
                    first_page.set()
            reader.follow(report, interval_ms=40)
            page = reader.snapshot(fields="label pkts")
            self.assertEqual(reader.live_status()["records"], 1)
            self.assertEqual((page["lsof_reports"], page["socket_entries"], page["cached"]), (1, 1, 1))
            self.assertIn('"resolver"', page["rows"][0][0])
            self.assertEqual(reader.snapshot(fields="saddr sloc daddr dloc")["rows"],
                             [("1.1.1.1", "1", "30.0.0.2", "4")])

    def test_ipv6_task_matches_protocol_and_reverse_endpoints(self):
        mar, original = self.fixture_bytes[:128], self.fixture_bytes[128:]
        left, right = "2001:db8:1234::1", "2001:db8:5678::2"
        def flow6(proto):
            ip = socket.inet_pton(socket.AF_INET6, left) + socket.inet_pton(socket.AF_INET6, right)
            descriptor = bytes([2, 1, 2, 12]) + ip + struct.pack("!IHHHH", proto << 24, 3503, 39381, 128, 128)
            body = original[4:32] + descriptor + original[52:76]  # transport, IPv6 tuple, time, meter
            return struct.pack("!BBH", 0x15, 0x10, 1 + len(body)//4) + body

        row = f'agent 7 user 4u IPv6 1 0t0 TCP [{right}]:39381->[{left}]:3503 (ESTABLISHED)'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ipv6"
            path.write_bytes(mar + flow6(socket.IPPROTO_UDP) + lsof_event(original, [row]) + flow6(socket.IPPROTO_TCP))
            with argusPython.Reader().add_file(str(path)) as reader:
                self.assertEqual(reader.aggregate(SOCKET_KEY, correlate_events=True), 2)
                rows = dict(reader.snapshot(fields="proto label")["rows"])
                self.assertEqual(rows["udp"], "")
                self.assertIn('"app":"agent"', rows["tcp"])

    def test_idle_socket_report_cannot_label_a_new_live_flow(self):
        mar, flow = self.fixture_bytes[:128], self.fixture_bytes[128:]
        expired = threading.Event()
        def bursts(conn):
            conn.sendall(mar + lsof_event(flow, [SOCKET_ROW]))
            self.assertTrue(expired.wait(6))
            conn.sendall(flow)

        with live_source(bursts) as server, argusPython.Reader().add_server(server) as reader:
            reader.start_live(SOCKET_KEY, idle_seconds=1, correlate_events=True)
            def report():
                page = reader.snapshot(fields="label")
                if not expired.is_set() and page["lsof_reports"] and not page["socket_entries"]:
                    self.assertEqual(reader.live_status()["records"], 0)
                    expired.set()
            reader.follow(report, interval_ms=50)
            self.assertEqual(reader.snapshot(fields="label pkts")["rows"], [("", "1")])

    def test_search_wraps_within_filtered_projection(self):
        sample = Path(__file__).with_name("argus.2024.01.09.out")
        with argusPython.Reader().add_file(str(sample)) as reader:
            reader.aggregate("proto saddr")
            opts = dict(fields="proto saddr", filter="tcp", sort="bytes", identify=True, limit=1)
            first = reader.snapshot(**opts)
            last = reader.snapshot(**opts, search="tcp", backwards=True)
            self.assertEqual(last["offset"], first["matched"] - 1)
            wrapped = reader.snapshot(**opts, anchor=last["top_key"], search="tcp")
            self.assertEqual(wrapped["top_key"], first["top_key"])
            missing = reader.snapshot(**opts, anchor=last["top_key"], search="udp")
            self.assertFalse(missing["found"])
            self.assertEqual(missing["top_key"], last["top_key"])

    def test_paced_replay_can_report_and_change_speed_during_a_large_time_gap(self):
        sample = Path(__file__).with_name("argus.2024.01.09.out")
        data = subprocess.check_output([os.path.join(REPO_ROOT, "bin", "ra"), "-X", "-r", str(sample),
                                       "-N", "2", "-w", "-", "--", "ip"])
        first = int.from_bytes(data[2:4], "big") * 4
        second = first + int.from_bytes(data[first + 2:first + 4], "big") * 4
        with tempfile.NamedTemporaryFile() as capture:
            # These two flows are hours apart. Write them in event-time order.
            capture.write(data[:first] + data[second:] + data[first:second])
            capture.flush()
            with argusPython.Reader().add_file(capture.name) as reader:
                reader.aggregate("saddr", "daddr")
                expected = [reader.snapshot(i) for i in range(2)]
                boundary = []
                def report(count, event_us):
                    if count == 1 and time.monotonic() - start >= 0.2:
                        boundary.append(event_us)
                        self.assertEqual(reader.snapshot(1)["cached"], 1)
                        with self.assertRaises(ValueError):
                            reader.replace_model(0, "proto")
                        return 0.0  # complete at full read speed
                start = time.monotonic()
                self.assertEqual(reader.play(1, report), 2)
                self.assertLess(time.monotonic() - start, 2)
                self.assertTrue(boundary)
                self.assertEqual(expected, [reader.snapshot(i) for i in range(2)])

    def test_snapshot_print_columns_are_a_projection_of_the_cached_page(self):
        key = "sid saddr daddr proto sport dport"
        fields = "stime dir ndir proto spkts dbytes label cor ind dsrs".split()
        with argusPython.Reader().add_file(FIXTURE) as reader:
            reader.aggregate(key)
            original = reader.snapshot()
            self.assertTrue(set(fields) <= set(reader.print_fields))
            # A separator that does not appear in dsrs or empty label cells.
            reference = subprocess.check_output([
                os.path.join(REPO_ROOT, "bin", "racluster"), "-X", "-n", "-M", "nocorrect",
                "-r", FIXTURE, "-m", *key.split(), "-L", "-1", "-c", "|", "-s", *fields,
            ], text=True).rstrip("\n").split("|")
            self.assertEqual(reader.snapshot(fields=fields)["rows"], [tuple(cell.strip() for cell in reference)])
            self.assertEqual(reader.snapshot(fields="dbytes rank spkts spkts")["rows"], [("0", "1", "1", "1")])
            for invalid in [(), ("unknown",), ("spkts\0ignored",), ("bytes",) * 260]:
                with self.assertRaises(ValueError):
                    reader.snapshot(fields=invalid, filter="tcp")  # Validate even for empty pages.
            self.assertEqual(reader.snapshot(), original)

    def test_aggregation_errors_release_or_preserve_the_right_cache(self):
        with argusPython.Reader().add_file(FIXTURE) as reader:
            with self.assertRaises(ValueError):
                reader.aggregate("sid", "not-a-key")
            self.assertEqual(reader.aggregate("saddr"), 1)
            with self.assertRaises(ValueError):
                reader.snapshot(filter="tcp and (")
            with self.assertRaises(IndexError):
                reader.snapshot(1)
            with self.assertRaises(RuntimeError):
                argusPython.Reader().add_file(FIXTURE).run(lambda _: None)
            self.assertEqual(reader.snapshot(filter="tcp")["rows"], [])
            self.assertEqual(reader.snapshot()["matched"], 1)
        with argusPython.Reader().add_file(FIXTURE) as reader:
            self.assertEqual(reader.run(lambda _: None), 2)

    def test_color_rules_match_aggregate_records_in_file_order(self):
        with tempfile.TemporaryDirectory() as directory, argusPython.Reader() as reader:
            reader.add_file(FIXTURE).add_file(FIXTURE)
            reader.aggregate("sid saddr daddr proto sport dport", "sid saddr daddr")
            original = reader.snapshot()
            rules = Path(directory) / "racolor.conf"
            included = Path(directory) / "colors.inc"
            included.write_text('filter="tcp" color="all:RED"\n'
                                'filter="src pkts gt 1" color="all:GREEN" cont\n')
            rules.write_text(f'#include {included}\nfilter="udp" color="proto:VIOLET"\n'
                             'filter="udp" color="all:RED"\n')
            reader.set_color_config(str(rules))
            painted = reader.snapshot()
            self.assertEqual(painted.pop("colors"), ["all:GREEN;proto:VIOLET"])
            self.assertEqual(painted, original)
            self.assertEqual(reader.snapshot(1)["colors"], ["all:GREEN;proto:VIOLET"])
            self.assertEqual(reader.snapshot(offset=1)["colors"], [])

            # A failed replacement must leave the old rules usable on the next page.
            rules.write_text('color="all:RED" cont\nfilter="tcp and (" color="proto:BLUE"\n')
            with self.assertRaises(ValueError):
                reader.set_color_config(str(rules))
            self.assertEqual(reader.snapshot()["colors"], ["all:GREEN;proto:VIOLET"])
            reader.set_color_config(None)
            self.assertEqual(reader.snapshot(), original)

    def test_address_colors_precede_flow_rules_and_follow_record_direction(self):
        with tempfile.TemporaryDirectory() as directory, argusPython.Reader() as reader:
            local = Path(directory) / "local.conf"
            local.write_text("RALABEL_LOCALITY_OVERWRITE=no\n30.0.0.2/32 4\n1.1.1.1/32 5\n")
            reader.add_file(FIXTURE).aggregate(SOCKET_KEY, flow_options=[
                ("RA_LOCAL", str(local)), ("RA_LOCAL_DIRECTION", "force:src"), ("RA_LOCAL_CORRECT", "yes")])
            original = reader.snapshot(fields="saddr daddr")
            self.assertEqual(original["rows"], [("1.1.1.1", "30.0.0.2")])
            reader.set_color_config(None, address_colors=True)
            self.assertEqual(reader.snapshot()["colors"], ["saddr:BLUE;daddr:CYAN"])
            rules = Path(directory) / "colors"
            rules.write_text('filter="src host 1.1.1.1" color="saddr:RED" cont\n'
                             'filter="udp" color="daddr:WHITE+DIM"\n')
            reader.set_color_config(str(rules), address_colors=True)
            page = reader.snapshot(fields="saddr daddr")
            self.assertEqual(page.pop("colors"), ["saddr:BLUE;daddr:CYAN;saddr:RED;daddr:WHITE+DIM"])
            self.assertEqual(page, original)
            reader.set_color_config(None)
            self.assertEqual(reader.snapshot(fields="saddr daddr"), original)

    def test_multicast_and_example_colors_on_baseline(self):
        sample = Path(__file__).with_name("baseline.2024.01.25.out")
        with argusPython.Reader().add_file(str(sample)) as reader:
            reader.aggregate(SOCKET_KEY)
            reader.set_color_config(None, address_colors=True)
            for destination, color in (("224.0.0.251", "VIOLET"), ("255.255.255.255", "VIOLET"), ("ff02::fb", "BASE00")):
                page = reader.snapshot(filter="dst host " + destination, limit=1, fields="proto")
                self.assertEqual(page["colors"], ["daddr:" + color])
            reader.set_color_config(os.path.join(REPO_ROOT, "support/Config/racolor.conf"), address_colors=True)
            page = reader.snapshot(limit=2, fields="proto sport dport")
            self.assertEqual(page["rows"], [("tcp", "60583", "445"), ("udp", "7210", "37037")])
            counters = "spkts,dpkts,sbytes,dbytes:RED+BLINK"
            self.assertEqual(page["colors"], [
                "saddr,daddr,dir,sport,dport,proto:WHITE;sport:BLUE+DIM;" + counters,
                "proto:VIOLET;" + counters])

    def test_loopback_server_streaming(self):
        ready = threading.Event()
        port_holder = []

        def serve():
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(10)
                port_holder.append(listener.getsockname()[1])
                ready.set()
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(10)
                    conn.sendall(self.fixture_bytes)
                    conn.shutdown(socket.SHUT_WR)
                    try:
                        while conn.recv(4096):
                            pass
                    except (ConnectionResetError, socket.timeout):
                        pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.assertTrue(ready.wait(timeout=5))

        records = []
        with argusPython.Reader() as reader:
            reader.add_server(f"argus-tcp://127.0.0.1:{port_holder[0]}")
            delivered = reader.run(records.append)
            self.assertFalse(reader.remote_filter_fallback)

        thread.join(timeout=5)
        self.assertEqual(delivered, 2)
        self.assertEqual(b"".join(r.raw for r in records), self.fixture_bytes)

    def test_live_models_report_before_eof_and_match_files(self):
        sample = Path(__file__).with_name("argus.2024.01.09.out")
        data = sample.read_bytes()
        keys = ("sid saddr daddr proto sport dport", "sid saddr daddr")

        def rows(reader, index):
            count = reader.snapshot(index, limit=1)["cached"]
            return [row for offset in range(0, count, 1024)
                    for row in reader.snapshot(index, offset=offset, limit=1024)["rows"]]

        with argusPython.Reader().add_file(str(sample)) as reader:
            total = reader.aggregate(*keys)
            expected = [rows(reader, i) for i in range(2)]
        first_report = threading.Event()

        def bursts(conn):
            conn.sendall(data[:len(data) // 2])
            if not first_report.wait(6):
                raise AssertionError("no native report before EOF")
            conn.sendall(data[len(data) // 2:])

        with live_source(bursts) as server, argusPython.Reader() as reader:
            reader.add_server(server).start_live(*keys, idle_seconds=0)

            def report():
                if not reader.live_status()["records"]:
                    return
                self.assertTrue(reader.snapshot(0, limit=1)["rows"])
                self.assertTrue(reader.snapshot(1, limit=1)["rows"])
                with self.assertRaises(RuntimeError):
                    reader.close()
                first_report.set()

            reader.follow(report, interval_ms=50)
            self.assertTrue(first_report.is_set())
            self.assertEqual(reader.live_status()["records"], total)
            self.assertEqual(reader.live_status()["evicted"], 0)
            for i in range(2):
                self.assertCountEqual(rows(reader, i), expected[i])

    def test_live_capacity_and_quiet_expiry(self):
        data = Path(__file__).with_name("argus.2024.01.09.out").read_bytes()
        expired = threading.Event()

        def burst(conn):
            conn.sendall(data)
            if not expired.wait(7):
                raise AssertionError("quiet connection did not expire records")

        with live_source(burst) as server, argusPython.Reader() as reader:
            reader.add_server(server).start_live("saddr daddr", "daddr", idle_seconds=1, capacity=8)

            def report():
                stats = reader.live_status()
                for i in range(2):
                    self.assertLessEqual(reader.snapshot(i)["cached"], 8)
                if stats["expired"] and not reader.snapshot()["cached"]:
                    self.assertGreater(stats["evicted"], 0)
                    expired.set()

            reader.follow(report, interval_ms=50)
            self.assertTrue(expired.is_set())
            self.assertEqual(reader.snapshot(1)["rows"], [])

    def test_live_replacement_starts_at_boundary_and_preserves_other_history(self):
        first = self.fixture_bytes
        next_flow = first[int.from_bytes(first[2:4], "big") * 4:]
        changed = threading.Event()
        def bursts(conn):
            conn.sendall(first)
            self.assertTrue(changed.wait(5))
            conn.sendall(next_flow)

        with live_source(bursts) as server, argusPython.Reader() as reader:
            reader.add_server(server).start_live("daddr", "saddr", idle_seconds=0)
            def report():
                if reader.live_status()["records"] == 1 and not changed.is_set():
                    reader.set_retention(0, idle_seconds=60, capacity=1)
                    reader.replace_model(0, "proto", filter="udp", label="team=live")
                    self.assertEqual(reader.snapshot(0)["cached"], 0)
                    self.assertEqual(reader.snapshot(1, fields="pkts")["rows"], [("1",)])
                    changed.set()
            reader.follow(report, interval_ms=50)
            self.assertEqual(reader.snapshot(0, fields="proto pkts label")["rows"], [("udp", "1", "team=live")])
            self.assertEqual(reader.snapshot(1, fields="pkts label")["rows"], [("2", "")])

    def test_validation_and_compressed_rejection(self):
        with self.assertRaises(ValueError):
            argusPython.Reader(fields=("not_a_field",))

        with argusPython.Reader() as reader:
            with self.assertRaises(ValueError):
                reader.run(lambda _: None)

        with tempfile.NamedTemporaryFile(suffix=".gz") as tmp:
            tmp.write(gzip.compress(self.fixture_bytes))
            tmp.flush()
            with argusPython.Reader() as reader:
                reader.add_file(tmp.name)
                with self.assertRaises(ValueError):
                    reader.run(lambda _: None)

    def test_reader_lifecycle_and_reentrancy_guards(self):
        with self.assertRaises(ValueError):
            argusPython.Reader(batch_size=(1 << 21))

        reader = argusPython.Reader()
        reader.close()
        with self.assertRaises(RuntimeError):
            reader.add_file(FIXTURE)
        with self.assertRaises(RuntimeError):
            reader.set_filter("udp")
        with self.assertRaises(RuntimeError):
            reader.run(lambda _: None)

        seen = []
        with argusPython.Reader() as active_reader:
            active_reader.add_file(FIXTURE)

            def on_record(rec):
                seen.append(rec.sequence)
                if len(seen) == 1:
                    with self.assertRaises(RuntimeError):
                        active_reader.add_file(FIXTURE)
                    with self.assertRaises(RuntimeError):
                        active_reader.set_filter("tcp")
                    with self.assertRaises(RuntimeError):
                        active_reader.run(lambda _: None)
                    with self.assertRaises(RuntimeError):
                        argusPython.readArgusData(FIXTURE)

            delivered = active_reader.run(on_record)
        self.assertEqual(delivered, 2)
        self.assertEqual(seen, [0, 1])

    def test_record_batch_raw_index_validation(self):
        batches = []
        with argusPython.Reader(batch_size=8) as reader:
            reader.add_file(FIXTURE)
            reader.run_batches(batches.append)

        self.assertEqual(len(batches), 1)
        batch = batches[0]
        self.assertEqual(batch.count, 2)
        self.assertGreater(len(batch.raw(0)), 0)

        with self.assertRaises(TypeError):
            batch.raw(True)
        with self.assertRaises(TypeError):
            batch.raw("0")
        with self.assertRaises(IndexError):
            batch.raw(-1)
        with self.assertRaises(IndexError):
            batch.raw(batch.count)

        no_raw_batches = []
        with argusPython.Reader(fields=("sequence",)) as reader:
            reader.add_file(FIXTURE)
            reader.run_batches(no_raw_batches.append)
        with self.assertRaises(KeyError):
            no_raw_batches[0].raw(0)

    def test_legacy_scoring_and_time_validation(self):
        import warnings
        import numpy as np

        self.assertEqual(argusPython.argusInit(), 0)
        self.assertEqual(
            argusPython.setArgusSchema("SrcAddr,DstAddr,Proto,Sport,Dport,SrcPkts,DstPkts"),
            1,
        )
        self.assertEqual(argusPython.setArgusBaseline(FIXTURE), 1)
        self.assertEqual(argusPython.readArgusData(FIXTURE), 1)

        rc, start, end = argusPython.argustime("2025/01/02.03:04:05+1h")
        self.assertEqual(rc, 1)
        self.assertGreater(start, 0)
        self.assertEqual(end - start, 3600)

        bad_rc, bad_start, bad_end = argusPython.argustime("not-a-valid-time-range")
        self.assertEqual(bad_rc, 0)
        self.assertEqual(bad_start, -1)
        self.assertEqual(bad_end, -1)

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)

            with self.assertRaises(TypeError):
                argusPython.argus_critic([1.0, 2.0], [1.0, 2.0])
            with self.assertRaises(ValueError):
                argusPython.argus_critic(np.ones((4,), dtype=np.float64), np.ones((4,), dtype=np.float64))
            with self.assertRaises(ValueError):
                argusPython.argus_critic(np.ones((2, 3), dtype=np.float64), np.ones((2, 4), dtype=np.float64))

            valid_matrix = np.array(
                [[0x0A000001, 0x0A000002, 17.0, 53.0, 53.0, 10.0, 10.0]],
                dtype=np.float64,
            )
            critic_out = argusPython.argus_critic(valid_matrix, valid_matrix)
            self.assertEqual(critic_out.shape, (1, 7))

            with self.assertRaises(TypeError):
                argusPython.argus_match([1.0, 2.0])
            with self.assertRaises(ValueError):
                argusPython.argus_match(np.ones((3,), dtype=np.float64))

            match_out = argusPython.argus_match(valid_matrix)
            self.assertEqual(match_out.shape, (1,))


if __name__ == "__main__":
    unittest.main()
