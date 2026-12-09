#!/usr/bin/env python3
"""Regression tests for argusPython.Reader streaming and columnar batch APIs."""

import gzip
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
FIXTURE = os.path.join(
    REPO_ROOT,
    "security-review",
    "regression-tests",
    "fixtures",
    "valid_v5_record.argus",
)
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

    def test_live_lsof_labels_existing_flow_at_report_boundary(self):
        mar, flow = self.fixture_bytes[:128], self.fixture_bytes[128:]
        first_page = threading.Event()
        def bursts(conn):
            conn.sendall(mar + flow)
            self.assertTrue(first_page.wait(5))
            conn.sendall(lsof_event(flow, [SOCKET_ROW, SOCKET_ROW.replace("39381", "39382")], compressed=True))

        with live_source(bursts) as server, argusPython.Reader().add_server(server) as reader:
            reader.start_live(SOCKET_KEY, idle_seconds=0, capacity=1, correlate_events=True)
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
