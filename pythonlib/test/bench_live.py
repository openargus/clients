"""Loopback live-reader throughput; run each model count in a fresh process."""

import argparse
import json
from pathlib import Path
import resource
import statistics
import subprocess
import sys
import time

from test_reader import live_source
from argusPython import Reader


def measure_worker(repeats):
    """Time actual ordered NDJSON requests from write/flush through decoded reply."""
    sample = Path(__file__).with_name("argus.2024.01.09.out")
    data = sample.read_bytes()
    with Reader().add_file(str(sample)) as reader:
        expected = reader.aggregate("saddr") * repeats
    def stream(conn):
        for _ in range(repeats):
            conn.sendall(data)

    worker = sample.parents[2] / "examples/opentui/worker.py"
    latencies = []
    with live_source(stream) as server, subprocess.Popen(
            [sys.executable, str(worker), "-S", server], text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            assert json.loads(proc.stdout.readline())["type"] == "ready"
            started = time.perf_counter()
            while True:
                model = "flows" if len(latencies) % 2 == 0 else "host-pairs"
                then = time.perf_counter()
                proc.stdin.write(json.dumps({"model": model, "limit": 50, "identify": True}) + "\n")
                proc.stdin.flush()
                reply = json.loads(proc.stdout.readline())
                latencies.append((time.perf_counter() - then) * 1000)
                if reply["records"] == expected:
                    elapsed = time.perf_counter() - started
                    break
                if reply["state"] == "Reconnecting":
                    raise RuntimeError(f"source closed at {reply['records']}/{expected} inputs")
        finally:
            proc.stdin.close()
            proc.terminate()
    print(f"{expected} observations, {len(latencies)} alternating pages in {elapsed:.2f}s; "
          f"median {statistics.median(latencies):.1f} ms, max {max(latencies):.1f} ms round trip")


def measure(count, repeats):
    data = Path(__file__).with_name("argus.2024.01.09.out").read_bytes()
    keys = ("sid saddr daddr proto sport dport", "sid saddr daddr", "saddr", "daddr")[:count]
    page_ms = []

    def replay(conn):
        for _ in range(repeats):
            conn.sendall(data)

    with live_source(replay) as server, Reader() as reader:
        reader.add_server(server).start_live(*keys, idle_seconds=0)

        def report():
            then = time.perf_counter()
            reader.snapshot(0, limit=50)
            page_ms.append((time.perf_counter() - then) * 1000)

        start = time.perf_counter()
        reader.follow(report, interval_ms=250)
        elapsed = time.perf_counter() - start
        status = reader.live_status()
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        mib = rss / (1024**2 if sys.platform == "darwin" else 1024)
        print(f"{count} models: {status['records']} flows in {elapsed:.3f}s; "
              f"{status['records']/elapsed:,.0f} flows/s, {mib:.1f} MiB peak RSS, "
              f"{len(page_ms)} reports, max 50-row snapshot {max(page_ms):.2f} ms, "
              f"{status['evicted']} evicted")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("models", choices=("1", "2", "4", "worker"))
    cli.add_argument("--repeats", type=int, default=100)
    args = cli.parse_args()
    if args.repeats < 1:
        cli.error("--repeats must be positive")
    if args.models == "worker":
        measure_worker(args.repeats)
    else:
        measure(int(args.models), args.repeats)
