#!/usr/bin/env python3
"""Regression tests for argusPython.Reader streaming and columnar batch APIs."""

import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

import argusPython


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
FIXTURE_DIR = os.path.join(REPO_ROOT, "security-review", "regression-tests", "fixtures")
FIXTURE = os.path.join(FIXTURE_DIR, "valid_v5_record.argus")
RADSRS_BIN = os.path.join(REPO_ROOT, "bin", "radsrs")


class ReaderTest(unittest.TestCase):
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
