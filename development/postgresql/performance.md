# Local MySQL and PostgreSQL performance

On this Mac, with identical stored Argus records and three single-column
indexes on each table, PostgreSQL loaded **27,110 records/s** and MySQL
loaded **3,824 records/s**. A full read with output suppressed took
**35.73 ms** and **67.49 ms**, respectively. The PostgreSQL advantage
narrowed to **1.44×** for binary export. These measurements cover the
Argus command line, both client drivers and the running local servers.

## Workloads

Each invocation of `rasqlinsert` appended 10,733 IP records from the same
file with `-m none` and the SQL fields
`stime sid inf saddr daddr proto sport dport pkts bytes` plus `record`.
The client generated each schema. The byte counts below are the sums of
`octet_length(record)` over all rows. Physical storage and indexes are
excluded from those counts.

| Workload | User data | Indexed fields on MySQL / PostgreSQL | MySQL bytes | PostgreSQL bytes |
| --- | --- | --- | ---: | ---: |
| native | Client defaults | None / stime, saddr, daddr | 31,781,844 | 5,751,500 |
| stripped | Omit both user data fields | None / stime, saddr, daddr | 3,355,284 | 3,355,284 |
| matched | Omit both user data fields | stime, saddr, daddr on both | 3,355,284 | 3,355,284 |

Use **native** for the behavior of the current clients and **matched** to
compare equal binary payloads with the same indexed columns. The two
controls use `-M dsrs=-suser,-duser`. Only the matched workload adds
indexes to MySQL. Column types and transaction policies still differ.

## Measurements

Each time is the median in milliseconds with the minimum and maximum
in parentheses. Rates divide the number of rows inserted or returned by
median wall time. The last column divides MySQL time by PostgreSQL time.
The [raw timings](performance.csv) include all six trials for each pair.

| Workload | Operation | MySQL ms | PostgreSQL ms | MySQL rows/s | PostgreSQL rows/s | PG speedup |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| native | insert | 2,545.90 (2,438.19–2,851.36) | 392.69 (388.69–414.04) | 4,216 | 27,332 | 6.48× |
| native | decode | 97.74 (89.71–100.29) | 35.20 (34.23–38.70) | 109,816 | 304,913 | 2.78× |
| native | binary | 88.89 (87.04–89.86) | 53.15 (52.05–56.11) | 120,741 | 201,926 | 1.67× |
| native | print | 88.50 (87.25–92.43) | 56.86 (56.73–60.10) | 121,274 | 188,767 | 1.56× |
| native | filter | 33.02 (32.14–33.75) | 25.72 (25.32–28.23) | 12,509 | 16,058 | 1.28× |
| stripped | insert | 2,456.59 (2,437.29–2,545.73) | 387.15 (367.98–405.17) | 4,369 | 27,723 | 6.35× |
| stripped | decode | 70.43 (64.35–74.49) | 34.40 (32.94–35.80) | 152,382 | 312,037 | 2.05× |
| stripped | binary | 73.66 (70.17–76.30) | 51.26 (50.33–52.09) | 145,710 | 209,399 | 1.44× |
| stripped | print | 82.05 (80.31–87.47) | 55.14 (54.78–55.48) | 130,809 | 194,638 | 1.49× |
| stripped | filter | 51.96 (49.27–53.47) | 25.97 (25.78–26.18) | 7,949 | 15,901 | 2.00× |
| matched | insert | 2,806.69 (2,429.71–3,490.88) | 395.91 (381.84–425.82) | 3,824 | 27,110 | 7.09× |
| matched | decode | 67.49 (59.50–73.06) | 35.73 (33.51–37.81) | 159,031 | 300,431 | 1.89× |
| matched | binary | 75.61 (71.57–77.53) | 52.45 (51.40–53.83) | 141,958 | 204,637 | 1.44× |
| matched | print | 82.45 (80.99–84.25) | 56.47 (55.22–57.88) | 130,172 | 190,049 | 1.46× |
| matched | filter | 52.85 (41.99–56.25) | 26.91 (25.94–27.89) | 7,814 | 15,348 | 1.96× |

- **insert** includes reading and filtering the file, connecting, writing,
  committing and exiting.
- **decode** runs `rasql -q` over the entire table. **binary** runs
  `rasql -w -` to serialize the results as an Argus stream.
- **print** formats `sport dport pkts bytes` as CSV. **filter** formats
  the 413 rows selected by `-M 'sql=pkts>=100'`. Neither table has a
  `pkts` index. For that query the elapsed time includes scanning the
  table and starting the client, so latency is the most useful metric.

The MySQL matched inserts varied from 2.43 to 3.49 seconds. Six runs
give a baseline for this batch size. They cannot isolate the cost of
each index or predict sustained ingest, concurrent writers, keyed cache
updates, cold reads or remote connections. The
[MySQL writer](../../examples/ramysql/rasqlinsert.c) drains queued SQL
statements in transactions. The [PostgreSQL driver](../../common/argus_db_pg.c)
uses prepared statements and commits every 256 file records plus the
final partial batch. For this table size the [MySQL reader](../../examples/ramysql/rasql.c)
buffers the result and PostgreSQL streams binary rows.

## Integrity checks

Every load had 10,733 non-null records, 69,679,625 packets and
83,406,785,920 traffic bytes. Full and filtered `rasql` output matched
direct `ra` output for both ports and both counters, including duplicate
rows. The benchmark compares records as multisets so table order is
irrelevant. A separate verification run also read each binary export
back through `ra` and matched those four fields plus `trans` against the
original file.

Two differences matter when interpreting the results.

1. **Storage.** With native settings, 6,775 stored records differed
   between engines. An independent comparison excluding the user data
   sections and the record length found zero remaining differences.
   The [MySQL path](../../examples/ramysql/raclient.c#L1479) caps large
   user data sizes at 2,048 and recomputes their section lengths. The
   PostgreSQL append path returns before that adjustment. This fixture
   yielded 13,369 user data sections of 2,056 bytes in MySQL, including
   their headers. The default workloads therefore move very different
   quantities of binary data. Both control workloads matched byte for
   byte across engines, for stored records and separately for exports.
2. **Replay.** On both paths `rasql -w -` regenerated 7,560 records with
   different bytes from their stored values, excluding the initial
   management record. The fixture contains 7,560 single-transaction rows.
   Inspecting the PostgreSQL export found an 80-byte aggregation section
   replaced by padding in those rows. The shared [v5 serializer](../../common/argus_output.c#L2468)
   omits this section for a duration metric with count one and
   [pads the record](../../common/argus_output.c#L3275) to preserve its
   length. Decoded transaction counts still matched. Use the SQL column
   directly when comparing the exact bytes stored.

## Environment and reproduction

Measured 2026-12-25 UTC on `carter/postgres` at client revision
`bf5493a6f0f0b8b192ce871e62b02fa7f97a9f8c`, macOS 27.3 arm64,
Apple M1, 16 GiB. Both commands came from one clean, threaded build
with both drivers enabled. The repository fixture
`pythonlib/test/argus.2024.01.09.out` had SHA-256
`f3282451d129c5e137a3a1db2b2e6a8107c72a8a78d30a3fcee594c11b95e8ad`.
No new sensor capture was involved.

- MySQL 26.10.0 used InnoDB, `root@localhost` through `/tmp/mysql.sock`,
  a 128 MiB buffer pool, binary logging, `sync_binlog=1` and
  `innodb_flush_log_at_trx_commit=1`.
- PostgreSQL 19.0 used database `postgres` through the Unix socket in
  `/tmp` on port 5432, 128 MiB shared buffers, `wal_level=replica`,
  `fsync=on`, `full_page_writes=on` and `synchronous_commit=on`.

The [benchmark](benchmark.py) uses `-X`, UTC and the C locale. It does
one warm-up per workload and engine. Six measured pairs follow, with
MySQL first on odd trials. Each process runs alone from launch to exit,
timed with Python's monotonic performance counter. Timed output goes
to `/dev/null`. Table creation, truncation before each load, SQL checks
and output comparisons run outside the timers. Reads follow a fresh
load and a validation scan with caches left warm.

Run from the feature worktree with Python 3, `mysql` and `psql` available.
Use local accounts that can create and drop a MySQL database and a
PostgreSQL schema. The harness prints a random scratch name to stderr
and removes the objects it created on exit. Normal server logging applies.
No server setting changes or restarts are needed.

```sh
set -e
build=$(mktemp -d)
git archive bf5493a6 | tar -x -C "$build"
(
    cd "$build"
    ./configure --with-mysql=/opt/homebrew/opt/mysql --with-postgresql
    make -j5 -C common
    make -j5 -C clients
    make -j5 -C examples/ramysql
)
export ARGUS_BINDIR="$build/bin" MYSQL_UNIX_PORT=/tmp/mysql.sock
export PGHOST=/tmp PGPORT=5432 PGDATABASE=postgres
PGOPTIONS='-c client_min_messages=warning' \
    python3 development/postgresql/benchmark.py --mysql-user root --trials 6 \
    > "$build/timings.csv"
```
