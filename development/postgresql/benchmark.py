"""Compare the two local SQL clients. See performance.md before running."""
import argparse
from collections import Counter
from contextlib import ExitStack
import csv
import os
from pathlib import Path
import re
import subprocess
import sys
from time import perf_counter
import uuid

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("ARGUS_BINDIR", ROOT / "bin"))
FIXTURE = ROOT / "pythonlib/test/argus.2024.01.09.out"
FIELDS = "stime sid inf saddr daddr proto sport dport pkts bytes".split()
PRINT = "-L -1 -c, -s sport dport pkts bytes".split()
READS = {
    "decode": ["-q"],
    "binary": ["-w", "-"],
    "print": PRINT,
    "filter": ["-M", "sql=pkts>=100", *PRINT],
}


def log(*args):
    print(*args, file=sys.stderr, flush=True)


def execute(args, capture=False, data=None):
    start = perf_counter()
    result = subprocess.run(args, input=data, stdin=subprocess.DEVNULL if data is None else None,
                            timeout=120,
                            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                            stderr=subprocess.PIPE)
    seconds = perf_counter() - start
    if result.returncode or (result.stderr and args[0] not in ("mysql", "psql")):
        raise RuntimeError(f"{args[0]} exited {result.returncode}: {result.stderr.decode()}")
    if result.stderr:
        log(result.stderr.decode().strip())
    return result.stdout if capture else seconds


def records(raw):
    offset = 0
    while offset < len(raw):
        size = int.from_bytes(raw[offset+2:offset+4], "big") * 4
        if not 4 <= size <= len(raw) - offset:
            raise ValueError(f"Invalid binary record at offset {offset}")
        yield raw[offset:offset+size]
        offset += size


def decoded(source, data=None):
    args = [BIN / "ra", "-X", "-nn", "-r", source, *PRINT, "trans", "--", "ip"]
    return Counter(execute(args, capture=True, data=data).splitlines())


def verify(sql, table, mysql, reader, rows, subset, reference):
    for operation, expected in (("print", rows), ("filter", subset)):
        output = execute(reader + READS[operation], capture=True)
        if Counter(output.splitlines()) != expected:
            raise ValueError(f"{table} {operation} disagrees with ra")

    column = "hex(record)" if mysql else "encode(record,'hex')"
    stored = Counter(bytes.fromhex(line) for line in
                     sql(f"SELECT {column} FROM {table}").splitlines())
    raw = execute(reader + READS["binary"], capture=True)
    if decoded("-", raw) != reference:
        raise ValueError(f"Binary replay of {table} disagrees with ra")
    stream = records(raw)
    if next(stream)[0] & 0xf0 != 0x80:
        raise ValueError("Missing initial management record")
    replayed = Counter(stream)
    if sum(replayed.values()) != sum(rows.values()):
        raise ValueError(f"Incomplete replay of {table}")
    log(table, "stored records changed by replay", sum((stored - replayed).values()))
    return stored, replayed


def benchmark(name, clients, trials, output):
    reference = decoded(FIXTURE)
    source = execute([BIN / "ra", "-X", "-nn", "-r", FIXTURE, *PRINT, "--", "ip"],
                     capture=True).splitlines()
    rows = Counter(source)
    subset = Counter(line for line in source if int(line.split(b",")[2]) >= 100)
    n, selected = len(source), sum(subset.values())
    pkts, octets = (sum(int(line.split(b",")[i]) for line in source) for i in (2, 3))
    if (n, selected, pkts, octets) != (10733, 413, 69679625, 83406785920):
        raise ValueError("Unexpected fixture or ra output")
    log(n, "IP rows,", selected, "selected,", pkts, "packets,", octets, "bytes")
    output.writerow(["workload", "trial", "database", "operation", "rows",
                     "table_record_bytes", "seconds"])

    for mode in ("native", "stripped", "matched"):
        table = f"{name}.{mode}"
        opts = [] if mode == "native" else ["-M", "dsrs=-suser,-duser"]
        sizes = {}
        for trial in range(trials + 1):
            checks = {}
            order = clients if trial % 2 else reversed(clients)
            for db in order:
                sql, prefix = clients[db]
                mysql = db == "mysql"
                uri = prefix + mode
                writer = [BIN / "rasqlinsert", "-X", "-n", "-r", FIXTURE, "-m", "none",
                          "-s", *FIELDS, "-w", uri, *opts]
                reader = [BIN / "rasql", "-X", "-nn", "-r", uri]
                if trial == 0:
                    execute(writer + ["-N", "1", "--", "ip"])
                    if mode == "matched" and mysql:
                        sql(f"ALTER TABLE {table} ADD INDEX(stime), ADD INDEX(saddr), "
                            "ADD INDEX(daddr)")
                    if mysql:
                        indexes = sql("SELECT column_name FROM information_schema.statistics "
                                      f"WHERE table_schema='{name}' AND table_name='{mode}'")
                    else:
                        indexes = sql("SELECT indexdef FROM pg_indexes "
                                      f"WHERE schemaname='{name}' AND tablename='{mode}'")
                    log(db, mode, "indexes", indexes.splitlines())

                sql(f"TRUNCATE TABLE {table}")
                times = {"insert": execute(writer + ["--", "ip"])}
                counts = sql(f"SELECT count(*), count(record), sum(pkts), sum(bytes), "
                             f"sum(CASE WHEN pkts>=100 THEN 1 ELSE 0 END), "
                             f"sum(octet_length(record)) FROM {table}")
                *totals, size = map(int, counts.split())
                if totals != [n, n, pkts, octets, selected] or size != sizes.setdefault(db, size):
                    raise ValueError(f"{db} {mode} inconsistent load: {counts}")
                for op, flags in READS.items():
                    times[op] = execute(reader + flags)
                if trial:
                    for op, seconds in times.items():
                        output.writerow([mode, trial, db, op, selected if op == "filter" else n,
                                         size, f"{seconds:.9f}"])
                    sys.stdout.flush()
                log(mode, trial or "warmup", db, size, "bytes", round(times["insert"], 3), "s")
                if trial in (0, trials):
                    checks[db] = verify(sql, table, mysql, reader, rows, subset, reference)
            if checks:
                for label, a, b in zip(("stored", "replayed"), checks["mysql"], checks["postgres"]):
                    delta = sum((a - b).values())
                    log(mode, label, "differences between engines", delta)
                    if mode != "native" and a != b:
                        raise ValueError(f"{mode} {label} records differ")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mysql-user", required=True)
    parser.add_argument("--trials", type=int, default=6)
    args = parser.parse_args()
    pgdb = os.environ.get("PGDATABASE", "postgres")
    os.environ.update(TZ="UTC", LC_ALL="C", PGDATABASE=pgdb)
    host = os.environ.setdefault("PGHOST", "/tmp")
    sock = os.environ.setdefault("MYSQL_UNIX_PORT", "/tmp/mysql.sock")
    if not host.startswith("/") or "," in host or os.environ.get("PGHOSTADDR") or not sock.startswith("/"):
        parser.error("Use local Unix sockets for both servers")
    if not all(re.fullmatch(r"[A-Za-z0-9_]+", s) for s in (args.mysql_user, pgdb)) or args.trials < 1:
        parser.error("Use simple user/database names and a positive trial count")

    def mysql(query):
        return execute(["mysql", "--protocol=socket", "--socket=" + sock, "-u", args.mysql_user,
                        "-NB", "-e", query], capture=True).decode().strip()

    def postgres(query):
        return execute(["psql", "-XwqAt", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-c", query],
                       capture=True).decode().strip()

    name = "argusbench_" + uuid.uuid4().hex[:16]
    clients = {"mysql": (mysql, f"mysql://{args.mysql_user}@localhost/{name}/"),
               "postgres": (postgres, f"postgresql:///{pgdb}/{name}.")}
    log("Scratch MySQL database and PostgreSQL schema", name)
    with ExitStack() as cleanup:
        mysql(f"CREATE DATABASE {name}")
        cleanup.callback(mysql, f"DROP DATABASE {name}")
        postgres(f"CREATE SCHEMA {name}")
        cleanup.callback(postgres, f"DROP SCHEMA {name} CASCADE")
        benchmark(name, clients, args.trials, csv.writer(sys.stdout, lineterminator="\n"))
    log("Removed", name, "from both servers")


if __name__ == "__main__":
    main()
