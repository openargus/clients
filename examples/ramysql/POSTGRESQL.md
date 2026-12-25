# PostgreSQL record tables

## Selecting drivers

Run `./configure` in a clean source tree. It detects the two client
libraries independently by compiling and linking against their headers.
The checks work offline. The final `SQL drivers` line shows what was found.
Use `--with-mysql` or `--with-postgresql` to require a driver. Configuration
fails if a required driver is missing. For example, to require PostgreSQL
and omit MySQL, run

```sh
./configure --with-postgresql --without-mysql
make -j4
```

| Configure options | SQL commands |
| --- | --- |
| `--with-mysql --with-postgresql` | `rasql`, `rasqlinsert` and `rasqltimeindex` accept both URI families. `rasqlcheckconf` uses MySQL. |
| `--with-mysql --without-postgresql` | All four commands use MySQL/MariaDB. |
| `--without-mysql --with-postgresql` | The three shared commands use PostgreSQL. |
| `--without-mysql --without-postgresql` | SQL programs are skipped. File and stream clients still build. |

Configure looks for `mysql_config` or `mariadb_config`, `pg_config`,
`pkg-config` metadata and standard installation paths. To select an
installation use `--with-mysql=DIR` or `--with-postgresql=DIR`, or set
`MYSQL_CONFIG` or `PG_CONFIG` to a specific helper executable.

`bin/rasql -h` shows the URI schemes in that build. Selecting an omitted
driver reports the missing driver and the configure option on standard
error, then exits with status 1. These are build-time choices. If a
linked shared library is removed after installation, the system loader
can prevent startup. Restore the library or rebuild without the driver.

## PostgreSQL table URIs

Both `rasqlinsert -w` and `rasql -r` accept
`postgres://[user@][host][:port]/database/[schema.]table[?options]`.
The alias `postgresql://` also works. The last slash separates the database
from the table. A dot separates a schema from its table.

| URI | Target |
| --- | --- |
| `postgres:///traffic/flows` | Local connection defaults, database `traffic`, table `argus.flows` |
| `postgres://writer@db:5432/traffic/site.flows` | Role `writer` on host `db`, port 5432, database `traffic`, table `site.flows` |
| `postgres:///daily/argus_%Y_%m_%d` | With `-M time 1d`, a daily table such as `argus.argus_2024_01_09` in database `daily` |

`rasqlinsert` tries the target database first. If the connection fails,
it can check the catalog using the same role and server via the `postgres`
maintenance database (`template1` when the target is `postgres`). If the
target is absent, the writer needs access to the maintenance database
and the PostgreSQL CREATEDB privilege to create it. It then reconnects
to the requested database. A failed load can leave a newly created
database in place.

If you omit the schema, `rasqlinsert` creates
the default `argus` schema with the first table when needed. This requires
CREATE on the database. For an existing schema, USAGE and CREATE on that
schema suffice to create tables. Explicitly named schemas must exist.
Reads, `-M rewrite` and `-M nocreate` never create a database or schema.

## First insert and read

The examples use an existing database named `traffic`.
Use a read-only role for readers. Use `PGHOST`, `PGPORT`, `PGUSER`,
a service file and a password file as appropriate. Keep passwords out
of command lines and interactive history. For remote connections configure
certificate verification with libpq, for example `PGSSLMODE=verify-full`.

```sh
bin/rasqlinsert -X -n -N 2 -r pythonlib/test/argus.2024.01.09.out \
  -m none -s stime sid inf saddr daddr proto sport dport pkts bytes \
  -w postgres:///traffic/flows -- ip
bin/rasql -X -nn -r postgres:///traffic/flows \
  -M "sql=dport='445'" -c, -s sport dport pkts bytes -- src port 58707
```

The data row is `58707,445,20208520,24191491187`. Libpq connection options
go after the table, for example `?application_name=argus`. The writer quotes identifiers
and binds the selected values. A reader streams one binary result at a time.
Use `-M sql=` only for a trusted PostgreSQL predicate. The SQL runs first.
Argus applies its time and flow filters to the decoded records. A query
without an explicit order has no ordering guarantee.

## Choosing a table

* Use `-m none` to append observations. Duplicate inputs produce duplicate
  rows. File input commits in groups of up to 256 rows. A new table or end
  of input flushes the current group. Live input commits each write.
* For keyed flows include each mask field in the explicit `-s` list. For
  example, use `-m sid inf saddr daddr -s stime sid inf saddr daddr pkts bytes`.
  An unexpected existing key fails the write. Use `-M cache` for persistent
  aggregation. Each aligned contribution locks and merges the stored Argus
  record and commits the scalars and payload together. A conflicting first
  insert retries the lookup. After an uncertain commit, check the stored
  totals before resubmitting data.
* The logical mask supplies the primary key. `autoid` adds an identity,
  unique on keyed tables and the primary key on append tables. Reading
  IDs is limited to the positive signed 32-bit range. The writer validates
  column types and primary-key order. It records key settings in the
  table comment on newly created keyed tables. Preserve this comment.
  On externally created tables without it only catalog checks are possible.
* Each `record bytea` contains one network-order processed v5 or `-3` v3
  record. Re-serialization and aggregation can change the original input.
  `stime`, `ltime` and `dur` are decimal seconds with six fractional places.
  Integer fields use signed bigint. `suser` and `duser` hold raw bytes.
  Absent locality is NULL. `-s -record` creates a report-only projection.
* Use `-M nocreate` to require an existing database, schema and table.
* **`-M drop` discards existing table data.** It replaces a fixed table
  at startup even if no records pass the filter. With `-M drop time 1d`,
  each daily table is replaced once on the first record for that day.
  Other days, the schema and the database remain in place.
  Table creation commits separately from the first data
  batch. Store only one aggregation model per table.
* `-M rewrite` reads the existing projection and primary key from the
  catalog. It locks rows and updates selected rows in place, rolling back
  that table on error. It requires a stable key and a payload.
  Example for a table with `autoid` or a flow key follows.

```sh
bin/rasqlinsert -X -M rewrite dsrs=-suser,-duser -w postgres:///traffic/argus.daily
```

For daily tables use `-M time 1d` and a quoted target. This example
appends the archive to the `daily` database.

```sh
bin/rasqlinsert -X -n -r pythonlib/test/argus.2024.01.09.out \
  -M time 1d -m none -s stime sid inf saddr daddr proto sport dport pkts bytes \
  -w 'postgres:///daily/argus_%Y_%m_%d' -- ip
bin/rasql -X -nn -M time 1d -t 2024/01/09 -r 'postgres:///daily/argus_%Y_%m_%d'
```

Use the same time zone
in both commands and add an explicit `-t` range on reads. Missing intervals
are skipped. Scans and writes are bounded to 4096 intervals or targets.
Append routes by record start time. Include earlier buckets when looking for
long-running flows. Writer templates also accept selected scalar fields
such as `'by_$proto'`. Read those tables by their expanded names.

## Other clients

`ratop` and `rabehave` accept the same `-r` table URI, including when
changing the input interactively. `rabehave`, `rascore` and `rasrvs`
accept explicit baseline tables. Supply annual and monthly targets in
order, then a daily target for `rabehave` or `rasrvs`. The live input's
SQL predicate and record limit do not restrict baseline scans.

```sh
bin/rascore -X -r postgres:///traffic/argus.flows \
  -M baseline=postgres:///traffic/argus.annual \
     baseline=postgres:///traffic/argus.monthly
```

## Local archive index

An index table contains file ranges. Use a separate target and index whole,
uncompressed, local Argus files. The files must remain accessible under
the same absolute paths. Read only indexes you trust to select local files.

```sh
bin/rasqltimeindex -X -r /data/flows.argus -w postgres:///traffic/argus.ranges
bin/rasql -X -M archive -t 2024/01/09 -r postgres:///traffic/argus.ranges
```

Re-indexing replaces a file's ranges in one transaction. The reader checks
size, modification time in seconds and offset bounds, takes a covering
range per file and applies the ordinary Argus filters. Re-index after any
change. These metadata checks cannot detect every same-size replacement.

## Verification

Point libpq at a disposable database in which your role can create schemas.
The script creates a random schema and drops it on exit. If `argus` is
absent it also checks first use and removes its test tables and the empty
default schema. It needs `psql`, Python 3 and the repository fixture.
`ARGUS_BINDIR` selects installed tools.

```sh
PGDATABASE=argus_test python3 examples/ramysql/test_postgresql.py
```

On a disposable cluster with CREATEDB, set `ARGUS_TEST_CREATEDB=1` to
test two writers creating the same database concurrently. This test
creates and removes a randomly named database.

MySQL-specific administration, status reporting, rollups and external
Perl/Python database integrations are separate workloads. They retain
their existing behavior. PostgreSQL record tables use the C clients above.
