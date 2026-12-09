"""Loopback live-reader throughput; run each model count in a fresh process."""

import argparse
from pathlib import Path
import resource
import sys
import time

from test_reader import live_source
from argusPython import Reader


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
    cli.add_argument("models", type=int, choices=(1, 2, 4))
    cli.add_argument("--repeats", type=int, default=100)
    args = cli.parse_args()
    measure(args.models, args.repeats)
