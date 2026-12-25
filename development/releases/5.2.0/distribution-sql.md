# Argus Clients 5.2.0 with PostgreSQL

On 2026-12-25 the [source archive](../../../dist/2e6bef4c/argus-clients-5.2.0.tar.gz)
built and passed staged tests on macOS and Ubuntu arm64. Both hosts
verified the [same SHA-256](../../../dist/2e6bef4c/argus-clients-5.2.0.tar.gz.sha256).
The [earlier build](distribution-5.2.0.md) and the pinned RC have separate results.

| Input | Revision or SHA-256 |
| --- | --- |
| Clients | `2e6bef4cdb214e91bede1b12f0537029919d5bb7` |
| Source archive | `5124cbbd8d4722b961e5b572c452022bcfd89cfc2c7f9de24ea0695d648ca73b` |
| Sensor checkout | `47b2755b0a781f6adb9abdf6402e9e762d19b0c5` |
| Existing macOS sensor executable | `2d630a1921505de120a911b90da2216bd00d87065f39c950caf55107b0c62890` |
| Generated `locality.argus` shared by both hosts | `989df351c5efe8836811d10afa13763917898485b503ceb66791252c033d7444` |
| Shipped `pythonlib/test/argus.2024.01.09.out` | `f3282451d129c5e137a3a1db2b2e6a8107c72a8a78d30a3fcee594c11b95e8ad` |

## Integration and correction

`release/5.2.0` advanced from `4b805f8b` to `carter/postgres` at
`54cd51a6`. The [feature checks](../../postgresql/verification.md) cover
builds with each driver, both drivers and neither. The first integrated
archive at `510237e8` passed on macOS. On Ubuntu the two-row
`rasqlinsert -3` PostgreSQL test aborted in `ArgusGenerateV3Record`.
The display formatter adds padding, a separator and a terminator.
The v3 conversion and PostgreSQL archive index now use the unpadded
source ID directly. The final clean builds passed the original case.
The index test also checks the sensor UUID and interface against
`d91ba14b-e0e5-50e6-86de-534d5ede8b2c/en0`.

## Staged installation

Run `./configure --with-libmaxminddb --with-pythonlib` and `make dist`
in a clean export of the clients revision on macOS to generate a new
archive. To repeat the checks with the tested bytes, start with the
pinned archive and checksum above. Follow the [staged build procedure](distribution-5.2.0.md#staged-builds)
using `dist/2e6bef4c` and the following configuration on **both** hosts.

```sh
./configure --prefix="$d/prefix" --with-libmaxminddb --with-pythonlib
make -j4
make install DESTDIR="$d/stage"
bin="$d/stage$d/prefix/bin"
"$PYTHON" examples/ramysql/test_sql_drivers.py --mysql --postgresql --bindir "$bin"
```

| Host | Build | Database clients |
| --- | --- | --- |
| macOS 27.3 arm64 | Homebrew Python 3.15.2, NumPy 2.5.5, `make -j8` | MySQL 26.10.0, PostgreSQL 19.0 |
| Ubuntu 24.04.5 arm64 VM | GCC 13.3, /usr/bin/python3 3.12.3, NumPy 1.26.4, SWIG 4.2, `make -j4` | MySQL 8.0.46, PostgreSQL 16.16 |

Ubuntu used temporary package extracts for PostgreSQL, SWIG, NumPy,
libmaxminddb headers and support libraries. The build used those tools,
headers and libraries via the search paths, including `SWIG_LIB`,
`CPATH`, `LIBRARY_PATH`, `LD_LIBRARY_PATH` and `PYTHONPATH`. Both hosts
autodetected both drivers, installed 172 files and left the unstaged
prefix absent. The macOS linker warned about newer library deployment
targets. Only macOS 27.3 was tested.

## SQL round trips

On each host, use a disposable PostgreSQL cluster with `PGHOST` pointing
to its private Unix socket directory, `PGPORT` set for that instance,
`PGDATABASE=postgres` and a role with CREATEDB. Run from the extracted tree.

```sh
ARGUS_BINDIR="$bin" ARGUS_TEST_CREATEDB=1 "$PYTHON" examples/ramysql/test_postgresql.py
export TZ=America/New_York
legacy="$PWD/pythonlib/test/argus.2024.01.09.out"
uri='postgres:///daily/argus_%Y_%m_%d'
"$bin/rasqlinsert" -X -n -r "$legacy" -M time 1d -m none \
  -s stime sid inf saddr daddr proto sport dport pkts bytes -w "$uri" -- ip
"$bin/rasql" -X -nn -L -1 -M time 1d -t 2024/01/09 -r "$uri" \
  -s stime sid inf saddr daddr proto sport dport pkts bytes | LC_ALL=C sort > "$d/pg.csv"
"$bin/ra" -X -nn -L -1 -r "$legacy" \
  -s stime sid inf saddr daddr proto sport dport pkts bytes -- ip | LC_ALL=C sort > "$d/ra.csv"
cmp "$d/ra.csv" "$d/pg.csv"
```

All eight [PostgreSQL test groups](../../../examples/ramysql/test_postgresql.py)
passed on both systems. They include v3 and v5 replay, filtered queries,
rewrite, rollback, cache aggregation, concurrent first use, dated tables
and archive indexing. A separate MySQL instance on macOS used a private
`MYSQL_UNIX_PORT` socket and `mysql://argus_fixture@localhost/argus_check/flows`
with the same fields and filter, omitting the time options. All three
loads matched these expected values.

| Measurement | Expected and observed |
| --- | ---: |
| Rows and non-null binary records | 10,733 |
| Packets | 69,679,625 |
| Bytes | 83,406,785,920 |

All sorted ten-field outputs had SHA-256
`bda41dbb27e1bed5a939bf1bcff7c7d73c73598527c666725e3b8d47b2097ea0`.
Read-only checks of the two retained benchmark tables on macOS
also returned 10,733 records each. A MariaDB server and remote TLS
were outside these tests.

## Reader and relay checks

Both hosts repeated the [fixture, replay and labeling procedure](distribution-5.2.0.md#replay-and-labeling)
using the installed tools and Python modules with `TZ=UTC`. The
[replay verifier](../../../dist/9d7a7a62/verify-replay.py) matched every
input byte and the C and Python JSON sequences for 9 sensor records,
10,970 archive records and 109,700 repeated records. The legacy CSV
matched the B001 digest. The four UDP rows kept their endpoint scores
through `ralabel` and file-based `radium` relay with the documented
fill-only policy and default direction correction.

With the corresponding checkout fixtures and links to the staged
commands, both hosts passed the `radsrs` file and loopback tests, all
16 Python reader tests, the locality and group suite, and the `ratop`
and `rabehave` terminal hangup and interactive quit checks.
