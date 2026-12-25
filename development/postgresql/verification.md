# PostgreSQL development verification

The implementation tested on 2026-12-24 was client revision
`807bd804f58abe35d8ca1ca3da3ac650d0357eb1` on `carter/postgres`.
It is based on `4b805f8b`. This report covers the feature worktree before
integration. See the [5.2.0 compatibility register](../releases/5.2.0/compatibility.md)
for the release build.

Tests ran on macOS 27.3 arm64 with the normal threaded build, PostgreSQL
19.0 and MySQL 26.10.0. Both test servers used temporary data directories
and private Unix sockets with TCP disabled. All fixture tests used
`TZ=UTC` and `-X`. The input was the repository archive
`pythonlib/test/argus.2024.01.09.out` with SHA-256
`f3282451d129c5e137a3a1db2b2e6a8107c72a8a78d30a3fcee594c11b95e8ad`.
No new sensor capture was involved.

## Build and install

All four configure combinations built with make. The dual-driver build
linked both client libraries into the database clients. The plain `ra`
executable had neither database dependency.

| MySQL option | PostgreSQL option | Observed |
| --- | --- | --- |
| `--without-mysql` | `--with-postgresql` | PostgreSQL suite passed in tree and from a staged installation |
| `--with-mysql=/opt/homebrew/opt/mysql` | `--with-postgresql` | PostgreSQL suite and live MySQL comparison passed |
| `--with-mysql=/opt/homebrew/opt/mysql` | `--without-postgresql` | MySQL comparison passed, PostgreSQL input rejected |
| `--without-mysql` | `--without-postgresql` | Build passed and `ra` rejected PostgreSQL input |

The source distribution was generated using `make dist` in a disposable
copy. The package inherited the checkout version string. It was used for
testing only. In the extracted source directory, the following sequence
tested the installed tools. Both `prefix` and `stage` were absolute
temporary paths. The staging root also caught the platform Perl path.

```sh
./configure --with-postgresql --without-mysql --prefix="$prefix"
make -j5
make DESTDIR="$stage" install
ARGUS_BINDIR="$stage$prefix/bin" PGDATABASE=postgres python3 examples/ramysql/test_postgresql.py
```

## Results

The [integration test](../../examples/ramysql/test_postgresql.py) creates
and drops its own schema. The [usage guide](../../examples/ramysql/POSTGRESQL.md)
contains the two-row insert and query. The MySQL comparison used the same
field list and filter with `mysql://root@localhost/argus/flows` on the
temporary socket. Comparing `lower(hex(record))` with
`encode(record,'hex')` ordered by `stime` found identical binary values.

| Check | Expected and observed |
| --- | --- |
| SQL predicate plus Argus filter, also under read-only libpq defaults | `58707,445,20208520,24191491187` |
| Network-order v5 records | Two 824-byte rows with embedded zeros. Replayed output after the start management record matched both database payloads. |
| v3 output and replay | Both records carried version 3 and preserved packet totals. |
| Large user data, identity, selective rewrite | All 4096 bytes preserved, ID 512 printed intact, only the selected row lost its two user DSRs. |
| Key `sid inf saddr daddr` | In-memory aggregation, a cache restart and concurrent writers all yielded 30,986,150 packets and 37,360,782,502 bytes. The decoded record agreed. |
| Direction and identity | A changed sensor UUID and a changed interface gave three distinct keys. Reversed endpoints under `-m matrix` merged to 40,417,040 packets. |
| Failure handling | Duplicate key, incompatible schema or prefix, missing payload, corrupt cache row and missing table with `nocreate` were rejected. A failed two-row batch left zero rows. |
| Table selection | Daily table and `$proto` substitution passed. The reader required a time range for date templates. |
| Baseline and interactive clients | `rascore` and `rasrvs` read explicit baselines. Terminal runs of `ratop` and `rabehave` displayed both flows. The `:r` command changed to the aggregate table and both exited with status 0. |
| Local archive index | Ranges [128,920) and [920,1712) survived re-indexing. Reading by day, hour and across midnight matched direct `ra` output. A truncated file was rejected. |

The existing `sh examples/radsrs/test_radsrs.sh` checks and all 16
`make -C pythonlib test` tests passed with local loopback sockets enabled.
The modified manual pages passed mandoc error checks.

## Default schema on first use

On 2026-12-25 a clean build of `5abc16c0` reproduced the missing schema
error on the same Mac and fixture. With the default schema change, both
the dual-driver and PostgreSQL-only builds passed the integration suite
on a private PostgreSQL 19 cluster. No new sensor output was used.
The following commands used local Eastern time and a fresh `postgres`
database with no `argus` schema.

```sh
bin/rasqlinsert -X -n -r pythonlib/test/argus.2024.01.09.out \
  -m none -M time 1d -s stime sid inf saddr daddr proto sport dport pkts bytes \
  -w 'postgres:///postgres/argus_%Y_%m_%d' -- ip
bin/rasql -X -nn -L -1 -M time 1d -t 2024/01/09 \
  -r 'postgres:///postgres/argus_%Y_%m_%d' | wc -l
```

The writer created `argus.argus_2024_01_09`. Both the pattern and the
literal table returned the expected 10,733 records, with SQL totals of
69,679,625 packets and 83,406,785,920 bytes. A role lacking database
CREATE failed without leaving a schema. After the owner created `argus`
and granted USAGE and CREATE there, the same role wrote all 10,733 rows
to a separate table. The regression also covers concurrent creation of
two different tables, explicit schema names, reads, rewrite and `nocreate`.

After making `postgres://` the preferred spelling, the dual-driver build
repeated the daily insert above on a private PostgreSQL 19 server.
Reading the same table through `postgres://` and `postgresql://` produced
the same 10,733 rows as direct `ra` output for all ten selected fields
after sorting. The integration test also appends with the longer spelling
and reads the result with the shorter one.

## Missing databases and table replacement

On 2026-12-25 a clean dual-driver build of `837ffd5d` reproduced the
connection failure when `daily` was absent. The updated writer used the
same macOS host, archive, build options and private PostgreSQL 19 setup
as the schema check. No new sensor capture was involved. The full
archive test ran in local Eastern time.

```sh
bin/rasqlinsert -X -n -r pythonlib/test/argus.2024.01.09.out \
  -M time 1d -m none -s stime sid inf saddr daddr proto sport dport pkts bytes \
  -w 'postgres:///daily/argus_%Y_%m_%d' -- ip
bin/rasql -X -nn -L -1 -M time 1d -t 2024/01/09 \
  -r 'postgres:///daily/argus_%Y_%m_%d' | wc -l
```

| Operation | Expected and observed |
| --- | --- |
| First insert | Created `daily`, `argus` and `argus_2024_01_09`. SQL and `rasql` counted 10,733 records with 69,679,625 packets and 83,406,785,920 bytes. |
| Repeat the insert | 21,466 rows, twice the original totals. |
| Replace `-M time 1d` with `-M drop time 1d` or `-M time 1d -M drop` | 10,733 rows and the original totals. A separate test confirmed the previous day's table was unchanged. |
| Filter `-- ip and not ip` with `-M drop` | A fixed table was replaced and empty. A date template left the old table and its two rows intact. |
| Role without CREATEDB | Creation failed and the database remained absent. |
| Existing database with connections disabled | The connection failed and the database OID stayed the same. |

On the private cluster, `ARGUS_TEST_CREATEDB=1 python3 examples/ramysql/test_postgresql.py`
ran the additional database checks in UTC. Two simultaneous first writers
stored four rows in a single new database. Reads, `nocreate` and `rewrite`
left a missing database absent. The dual-driver and PostgreSQL-only builds
both passed. Read-only checks of both retained `argus_inspect.flows` tables
returned 10,733 rows each with the dual-driver `rasql`.

## Optional SQL drivers

On 2026-12-25 a clean `b25e3c45` build on macOS 27.3 arm64 found libpq
19.0 but missed Homebrew MySQL 26.10.0 with plain `./configure`.
In the resulting PostgreSQL-only build, `rasql -X -F` with a MySQL
`RA_DATABASE` printed usage. The changes to driver detection and diagnostics
were tested on the same host with the normal threaded build. No new
sensor output was involved.

Each row used a fresh source tree, `make -j4` and `make install DESTDIR="$stage"`.
The [driver checks](../../examples/ramysql/test_sql_drivers.py) ran against
both `bin` and `--bindir "$stage/usr/local/bin"`. The expected results matched.

| `./configure` options | Test options | SQL programs |
| --- | --- | --- |
| Defaults | `--mysql --postgresql` | Both drivers in `rasql`, `rasqlinsert` and `rasqltimeindex`. MySQL only in `rasqlcheckconf`. |
| `--with-mysql=/opt/homebrew/opt/mysql --without-postgresql` | `--mysql` | All four commands, MySQL only. |
| `--without-mysql --with-postgresql=/opt/homebrew/opt/postgresql` | `--postgresql` | Three shared commands, PostgreSQL only. |
| `--without-mysql --without-postgresql` | No options | No SQL programs. Ordinary `ra` remained usable. |

`otool -L` confirmed the selected libraries and no SQL dependencies in
`ra`. The checks covered help, `-r`, `-w`, `RA_DATABASE`, baseline URIs and
both PostgreSQL spellings. Missing drivers returned status 1, named the
configure flag on standard error and omitted the URI. With both drivers
built, `rasqlcheckconf` reported that it cannot read PostgreSQL.

An additional compiler wrapper rejected links to `-lpq`, the MySQL/MariaDB
libraries, or both, leaving all headers installed. Automatic detection
selected the remaining drivers in all three cases. Explicit nonexistent
prefixes stopped configuration. With both helper programs disabled and
the Homebrew package metadata on `PKG_CONFIG_PATH`, `pkg-config` found
both drivers.

Both staged PostgreSQL builds passed the private-server suite above.
The default build from `make dist` also passed the staged driver checks.
The packaged and worktree `rasql` each read 10,733 records from both
retained benchmark tables. The single-driver builds returned the same
count from their respective databases. These reads used the local sockets,
`-X -nn -L -1 -M nocreate` and a configuration naming the other driver to
verify that an explicit `-r` takes precedence. The macOS linker warned that
the installed libpq targets 27.2 while the clients target 27.0. Execution
was verified on 27.3 only.

## Remaining qualification and separate workloads

The Linux CI build now runs the PostgreSQL suite on an ephemeral cluster.
At the end of feature testing, Linux execution, MariaDB, remote TLS,
extended live-stream tests, site-specific field formats and sustained-load
testing remained open.
The [local performance comparison](performance.md) covers file inserts
and warm reads with both drivers on macOS.

The next database consumers need their own schema work. Configuration
comparison needs normalized setting names and restart semantics. Status
reporting needs host identity, metric units and retention rules. Rollups
and Perl DBI scripts need PostgreSQL time expressions and driver bindings.
SQL events, DNS and host inventory need individual key and lifecycle
reviews. Python database dispatch should be tested against the same
records once it is enabled. The current Python tests cover the existing
reader API.
