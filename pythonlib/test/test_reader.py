#!/usr/bin/env python3
"""Regression tests for argusPython.Reader streaming and columnar batch APIs."""

import base64
import gzip
import json
import os
import socket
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
