# PostgreSQL record tables

Build the clients from the repository root with libpq headers, a C compiler
and the normal Argus build dependencies. Configure detects libpq automatically.
Use the following options to require PostgreSQL and omit MySQL.

```sh
./configure --with-postgresql --without-mysql
make -j4
```

For both drivers omit `--without-mysql` and enable MySQL as usual.
`--with-postgresql=DIR` selects a PostgreSQL prefix. `PG_CONFIG` can
point to a specific pg_config executable. `--without-postgresql` disables
the driver. Use a fresh build tree when changing drivers.

## PostgreSQL table URIs

Both `rasqlinsert -w` and `rasql -r` accept
`postgresql://[user@][host][:port]/database/[schema.]table[?options]`.
The alias `postgres://` also works. The last slash separates the database
from the table. A dot separates a schema from its table.

| URI | Target |
| --- | --- |
| `postgresql:///traffic/flows` | Local connection defaults, database `traffic`, table `argus.flows` |
| `postgresql://writer@db:5432/traffic/site.flows` | Role `writer` on host `db`, port 5432, database `traffic`, table `site.flows` |
| `postgresql:///postgres/argus_%Y_%m_%d` | With `-M time 1d`, a daily table such as `argus.argus_2024_01_09` in `postgres` |

The database must exist. If you omit the schema, `rasqlinsert` creates
the default `argus` schema with the first table when needed. This requires
CREATE on the database. For an existing schema, USAGE and CREATE on that
schema suffice to create tables. Explicitly named schemas must exist.
Reads, `-M rewrite` and `-M nocreate` never create a schema.

## First insert and read

The examples use an existing database named `traffic`.
Use a read-only role for readers. Use `PGHOST`, `PGPORT`, `PGUSER`,
a service file and a password file as appropriate. Keep passwords out
of command lines and interactive history. For remote connections configure
certificate verification with libpq, for example `PGSSLMODE=verify-full`.

```sh
bin/rasqlinsert -X -n -N 2 -r pythonlib/test/argus.2024.01.09.out \
  -m none -s stime sid inf saddr daddr proto sport dport pkts bytes \
  -w postgresql:///traffic/flows -- ip
bin/rasql -X -nn -r postgresql:///traffic/flows \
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
* Use `-M nocreate` to require an existing table. `-M drop` replaces a
  target on first use and loses previous data. The DDL commits separately
  from the first data batch. Store only one aggregation model per table.
* `-M rewrite` reads the existing projection and primary key from the
  catalog. It locks rows and updates selected rows in place, rolling back
  that table on error. It requires a stable key and a payload.
  Example for a table with `autoid` or a flow key follows.

```sh
bin/rasqlinsert -X -M rewrite dsrs=-suser,-duser -w postgresql:///traffic/argus.daily
```

For daily tables use `-M time 1d` and a quoted target such as
`'postgresql:///traffic/argus.flows_%Y_%m_%d'`. Use the same time zone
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
bin/rascore -X -r postgresql:///traffic/argus.flows \
  -M baseline=postgresql:///traffic/argus.annual \
     baseline=postgresql:///traffic/argus.monthly
```

## Local archive index

An index table contains file ranges. Use a separate target and index whole,
uncompressed, local Argus files. The files must remain accessible under
the same absolute paths. Read only indexes you trust to select local files.

```sh
bin/rasqltimeindex -X -r /data/flows.argus -w postgresql:///traffic/argus.ranges
bin/rasql -X -M archive -t 2024/01/09 -r postgresql:///traffic/argus.ranges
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

MySQL-specific administration, status reporting, rollups and external
Perl/Python database integrations are separate workloads. They retain
their existing behavior. PostgreSQL record tables use the C clients above.
