# PostgreSQL support for Argus clients

The [implementation and test guide](../../examples/ramysql/POSTGRESQL.md)
covers the commands integrated into `release/5.2.0` from `carter/postgres` through `54cd51a6`. See the
[verification report](verification.md) for functional coverage and the
[local performance comparison](performance.md) for MySQL and PostgreSQL
insert and read timings. The proposal below
records the original design and longer-term work, including optional
bulk loading, native partitioning and other database consumers.

The original proposal was based on clients `4b805f8b90a8f91db09d6bf86e16b1fde6e5547d`.
The commands and schemas below are proposals. The [client trace](client-trace.md)
records what the current MySQL programs actually generated.

## Recommendation

Keep **one `rasqlinsert` and one `rasql`**. Select the database driver from the
source or destination. Write a new PostgreSQL driver in C using libpq, keep the
existing MySQL/MariaDB path working, and share the Argus record operations.
Start with one ordinary table, append and replay. Then add keyed aggregation,
persistent cache, time tables and the interactive readers.

| Approach | Benefit | Cost |
| --- | --- | --- |
| Copy `ramysql` and translate the calls | Quick first insert | Copies the workers, SQL strings and table logic. Every new field, wire change and baseline fix then has two implementations. |
| Write a separate PostgreSQL client suite | Freedom to design a fixed schema | Reimplements masks, direction, binning, record versions, filters and output. Existing workflows would diverge. |
| Share the record operations and write native drivers | Preserves the commands and lets PostgreSQL bind binary records, stream results and manage conflicts | Requires an explicit contract for fields, keys, buffer ownership and transaction boundaries. Introduce it one operation at a time. |

The deciding case is `-M cache`. In the [two-flow trace](client-trace.md),
the database supplied a record containing 20,208,520 packets. The next
observation contributed 10,777,630. Argus produced 30,986,150 packets,
changed the start time and cleared a source port that no longer described
both flows. Replacing the row would lose history. Adding SQL counters alone
would leave the binary record stale. Keep the merge in Argus and write both
representations in one transaction.

## What the current programs do

| Path | Behavior to preserve or account for |
| --- | --- |
| [Common options](../../common/argus_util.c), [parser](../../include/argus_parser.h) | `-r`, `-w`, `-M baseline=`, `-M sql=`, `RA_DATABASE`, `RA_DB_*` and `RA_BASELINE` reach several different paths. Some check `mysql:` literally. Names such as `inventory`, `services` and `ipMatrix` can also select a mask and disable correction. |
| [Writer](../../examples/ramysql/rasqlinsert.c), [record processing](../../examples/ramysql/raclient.c) | `RaMySQLInit` parses the target, connects, probes server variables, creates/selects the database. `RaProcessRecord` and `RaProcessThisRecord` handle direction, alignment, bins and cache hits. `ArgusProcessSqlData` schedules modified records. |
| [Field table](../../include/argus_util.h), [mask definitions](../../include/argus_cluster.h) | `ArgusCreateSQLSaveTable` uses the selected print fields and MySQL `dbformat` strings. It combines aggregator masks for the primary key, requires the key fields in the projection, can prepend `autoid`, adds address indexes and normally adds `record blob`. |
| [Writer SQL](../../examples/ramysql/rasqlinsert.c), [queue entry](../../examples/ramysql/rasqlinsert.h) | `ArgusGenerateSQLQuery` formats scalar values, serializes and escapes the record, then constructs SQL text. Insert, select, update and delete workers share a connection under a mutex. `ArgusCheckSQLCache` also does a synchronous lookup. Rewrite opens a second connection. |
| [Reader](../../examples/ramysql/rasql.c), [common routines](../../examples/ramysql/rasql_common.c) | Discover columns, set up an Argus input with a synthetic start management record, select `record` with optional `autoid`, then call `ArgusHandleRecord`. Large reads above 524,288 rows use 300-second windows. SQL selection precedes the usual Argus time, direction and filter processing. |
| [Rewrite](../../man/man1/rasqlinsert.1) | Derives fields and keys from the existing table. Can remove selected data-specific records (DSRs). Excludes cache, drop and external input. The implementation assumes like schemas across the target tables. |
| [Archive index](../../examples/ramysql/rasqltimeindex.h) | `Probes`, `Filename` and `Seconds` locate **files and byte ranges**. A database-only time query can feed `RaSQLProcessQueue` and `ArgusAddFileList`. These rows do not contain a flow payload. |

The [build rules](../../examples/ramysql/Makefile.in) link `rasql_common.o`
into the core tools. The prepared-query and result-bind helpers in that
directory use MySQL types and are outside those link rules. Neither they
nor [argus_sql.h](../../include/argus_sql.h), which includes event-specific
MySQL DDL, provide a portable driver interface. [ARCHITECTURE.md](../../ARCHITECTURE.md)
mentions PostgreSQL, but this revision has no libpq implementation or
configure test. Treat that mention as an outstanding documentation correction.

## Row contract

**Store one complete network-order Argus record in `record bytea` by default.**
Keep the selected fields alongside it for SQL predicates, indexes and reports.
The binary value is authoritative for replay and aggregation. Use the same
final Argus object to derive both. A [PostgreSQL binary string](https://www.postgresql.org/docs/current/datatype-binary.html)
can hold embedded zeros directly. No hex, base64, large-object handles,
per-DSR tables or server-side Argus extension are needed.

1. For a processed record call [`ArgusGenerateRecord`](../../common/argus_output.c)
   with the selected v3/v5 version, then use the existing host-to-network
   conversion on little-endian machines. Own the bytes before queueing them.
   Preserve the header, including its version and length in 32-bit words.
2. Check the value before decoding. Require a non-null binary field of the
   expected type, at least a header, a supported version and record type,
   a length below `ARGUS_MAXRECORDSIZE` that fits the destination, and
   `ntohs(hdr.len) * 4 == byte_count`. Copy into aligned, writable storage.
   Let the existing decoder validate the contents. Report malformed rows
   with table and row context. Never treat a damaged cache entry as a miss.
3. `-s -record` creates a projection-only table. Allow reports and inserts,
   reject record reads, persistent cache and rewrite before processing.

Distinguish two guarantees. Database round trip means the driver returns
exactly the bytes it received. Original input preservation would require a
separate explicit mode. In the [trace](client-trace.md), even `-m none`
turned two 792-byte records into two 824-byte records. The jitter DSR grew
by 32 bytes. The writer also caps user buffers at 2,048 bytes in
`RaProcessThisRecord`. Keep that policy separate from the driver. For a
future archival mode, copy validated native input while it is available
(see [`ArgusRadsrsGetInputRecord`](../../common/argus_radsrs.c)), disallow
transformations and preserve stream order and management records explicitly.

### Fields and keys

Compile a table description once from the effective `-s` and `-m` settings.
Map each field ID to its logical type, extractor, missing-value policy and
key eligibility. Keep MySQL's existing `dbformat` for its driver. There are
259 print entries, including mutable format overrides in `ArgusProcessSOptions`.
Display width, name resolution and rounding must never determine row identity.
Reject unsupported fields or incompatible masks with a diagnostic before
writing. Add field families incrementally.

| Field | Suggested PostgreSQL representation |
| --- | --- |
| `stime`, `ltime`, `dur` | Exact epoch seconds or duration in [`numeric(20,6)`](https://www.postgresql.org/docs/current/datatype-numeric.html) for microsecond data. Construct from integer components. Declare a higher scale for finer inputs. |
| Packet and byte totals | Checked `bigint` for signed-range values, `numeric(20,0)` where the full unsigned 64-bit domain is required. Check derived sums for overflow. |
| `sid`, `inf`, `srcid`, protocol, ports, flags, labels | Canonical, unpadded `text` for compatibility. The trace includes `tcp` and an empty merged port. A numeric-only port schema would need a defined non-port policy. |
| Addresses | Use `text` for mixed record families. Offer [`inet` and `macaddr`](https://www.postgresql.org/docs/current/datatype-net-types.html) for explicitly typed tables. Preserve prefixes where part of the mask. |
| Locality, narrow unsigned fields | Range-checked `smallint`, `integer` or `bigint` as needed. Store an absent locality as SQL NULL and a qualified zero as 0. |
| `suser`, `duser` | Use `bytea` for raw user data with explicit lengths. Keep any formatted text projections distinct. |
| `autoid` | Use [identity](https://www.postgresql.org/docs/current/sql-createtable.html) and check all client widths before exposing 64-bit IDs. The parser currently has a `char ArgusAutoId` and the record has an unsigned integer. |

The [manual](../../man/man1/rasqlinsert.1) describes a five-tuple default.
With no explicit mask, `raclient.c` requests **`sid` plus the five-tuple**.
In the trace adding `-s +sid` made the writer emit that key. Explicit
`-m srcid saddr daddr` also selected `inf` through
[`ArgusNewAggregator`](../../common/argus_client.c). Preserve the effective
mask, including interface scope. Include missing default key fields in the
PostgreSQL default projection and flag omissions in explicit projections.
Test `sid`, `sid inf`, `srcid` and cross-sensor aggregation separately.

Require a deterministic representation of every key part. Reject missing
key components until the field has a documented canonical encoding. Include
mask lengths, direction policy and record family in schema compatibility
checks. Separate incompatible models into separate targets. A generated
`autoid` can identify a physical row, but a keyed table still needs a
unique constraint on the logical flow key alone.

## The first usable pair

These proposed invocations use a pre-existing database `traffic` and schema
`argus`. The first example captures the same two IP flows as the trace.

```sh
rasqlinsert -X -n -N 2 -r pythonlib/test/argus.2024.01.09.out \
  -m none -s stime sid inf saddr daddr proto sport dport pkts bytes \
  -w 'postgres://writer@db/traffic/argus.flows' -- ip

rasql -X -nn -r 'postgres://reader@db/traffic/argus.flows' \
  -M sql="dport='445'" -c, -s sport dport pkts bytes -- src port 58707
```

The read should print one data row, `58707,445,20208520,24191491187`.
Here is a possible generated table and the parameterized statement for it.

```sql
CREATE TABLE argus.flows (
    stime numeric(20,6) NOT NULL,
    sid text, inf text, saddr text, daddr text,
    proto text, sport text, dport text,
    pkts bigint, bytes bigint,
    record bytea NOT NULL CHECK (octet_length(record) >= 4
                               AND octet_length(record) % 4 = 0)
);
CREATE INDEX ON argus.flows (stime);

INSERT INTO argus.flows
    (stime, sid, inf, saddr, daddr, proto, sport, dport, pkts, bytes, record)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::bytea);
```

This append table permits duplicate flows. For the packaged
[IP matrix](../../pkg/rhel/share/argus-clients/rasqlinsert.ipmatrix)
use a separate table with its selected metrics and
`PRIMARY KEY (sid, inf, saddr, daddr)`. Add secondary indexes for measured
predicates such as `(saddr, stime)` or `(daddr, stime)`. Keep the payload out
of indexes. Add a stable sequence and explicit ordering if ordered replay
is required.

## Implementation boundary

Introduce a small optional C library shared by SQL-capable programs. A
possible layout is `include/argus_db.h` for the contract, `common/argus_db.c`
for shared operations and separate `argus_db_mysql.c` and `argus_db_pg.c`
objects linked only by consumers. Keep driver handles private. The common
layer owns the target, table description,
Argus input setup, window selection, field extraction, aggregation and
record encoding. A driver owns connection state, SQL, parameter bindings,
catalog queries, result lifetimes, transactions and errors.

| Operation | Contract |
| --- | --- |
| `open`, `describe`, `ensure_table` | Resolve the database, schema and table separately. Return ordered fields, types, identities and key columns even for empty tables. Distinguish absent, incompatible and inaccessible tables. |
| `scan` | Deliver bounded rows as record bytes, length and optional ID to a caller callback. The ordinary reader, scorer and rewriter supply different callbacks. Support cancellation and return final query status. |
| `begin`, `lookup`, `insert`, `update`, `delete`, `commit`, `rollback` | Use an ordered key and owned typed values. Distinguish a miss, a conflicting insert, affected-row count, retryable transaction failure and unknown commit outcome. |
| `flush`, `close` | Drain pending operations before success. Propagate failures to the program exit status and release results, statements and connections. |

Replace queued SQL strings with an operation, target, key, values and owned
wire bytes. Start with one ordered writer and a bounded queue. Do not hold
the parser mutex across I/O. Keep operations for one key in order, including
cache reads. Use a separate connection for an independent scan.
[libpq disallows simultaneous use of one connection](https://www.postgresql.org/docs/current/libpq-threading.html).

### PostgreSQL driver details

- **Connect.** Accept `postgres://` and `postgresql://` alongside unchanged
  `mysql://`. The final `/[schema.]table` is Argus syntax. Split it off before
  [libpq URI parsing](https://www.postgresql.org/docs/current/libpq-connect.html),
  preserving query parameters and literal `%Y` and `$field` templates. Default
  the schema to `argus`. Leave a database-only target for baselines or the
  archive index. Use libpq connection parameters and service settings,
  [password files](https://www.postgresql.org/docs/current/libpq-pgpass.html)
  and [verified TLS](https://www.postgresql.org/docs/current/libpq-ssl.html)
  for remote deployments. Keep credentials out of status lines and history.
- **Discover.** Connect directly to the selected database. Provision the
  database and schema separately. Readers issue no DDL. Writers may create
  missing tables unless configured otherwise. Validate each table against
  the expected description, including [constraint column order](https://www.postgresql.org/docs/current/catalog-pg-constraint.html).
  Store the Argus model and formatting policy separately if the catalog
  cannot reconstruct them. Skip missing intervals only in a requested range.
  No equivalents of MySQL's `USE`, engine clause, packet-size probes or
  post-rewrite `OPTIMIZE TABLE` are required.
- **Bind.** Quote each validated identifier with `PQescapeIdentifier`, enforce
  the server's [identifier length limit](https://www.postgresql.org/docs/current/limits.html)
  after expansion and bind every generated value. Use [`PQexecParams` or
  `PQprepare` and `PQexecPrepared`](https://www.postgresql.org/docs/current/libpq-exec.html).
  For the example, parameter index 10 has format 1, an explicit byte count
  and a pointer to the record. Numeric scalars can use locale-independent
  text parameters. Cache prepared statements per connection and table shape.
- **Stream.** Send `SELECT record` using `PQsendQueryParams` with binary
  results. Enable [single-row mode](https://www.postgresql.org/docs/current/libpq-single-row-mode.html)
  immediately. Check `PQgetisnull`, `PQgetlength` and `PQgetvalue`, copy before
  `PQclear`, check final status and drain through a null `PQgetResult`.
  The result format applies to every column. Decode a binary ID at its actual
  width or select `autoid::text` and parse a bounded copy. Report late failures
  even after rows have been printed.
- **Filter.** Preserve `-M sql=` as an explicit trusted PostgreSQL predicate
  using a reader role and [read-only transactions](https://www.postgresql.org/docs/current/sql-set-transaction.html).
  Parenthesize it before adding generated bounds.
  Do not translate MySQL functions or accept multiple statements. Keep the
  trailing Argus filter and [`ArgusCheckTime`](../../common/argus_util.c)
  authoritative. Push down only predicates that cannot exclude a valid
  result. A start-only lower bound can lose a flow that ends in the window.

## Writes and table lifetime

**Append.** With `-m none` batch prepared inserts in bounded transactions.
Measure throughput, memory, write-ahead log volume and latency first. Then
benchmark [COPY FROM STDIN](https://www.postgresql.org/docs/current/libpq-copy.html)
for append workloads. [Binary COPY](https://www.postgresql.org/docs/current/sql-copy.html)
requires framing and type-specific encoders for every field. A stream of
raw Argus records alone is insufficient.

**Keyed writes.** Without cache, insert each new aggregate and update only
snapshots owned by this run. Treat an unexpected pre-existing key as a
conflict and suggest `-M cache`. An [upsert](https://www.postgresql.org/docs/current/sql-insert.html)
can publish a complete snapshot under exclusive ownership. It cannot merge
two independent Argus records.

**Persistent cache.** For each flush, send only the uncommitted contribution
for that key. Keep it immutable until commit. With PostgreSQL
[Read Committed](https://www.postgresql.org/docs/current/transaction-iso.html),
use a short transaction for the following steps.

1. Fetch the exact key with [`SELECT record ... FOR UPDATE`](https://www.postgresql.org/docs/current/explicit-locking.html).
   On a hit, decode a private copy. Following `RaProcessThisRecord`, call
   `ArgusMergeRecords(agg, working_copy_of_new, stored)`. Regenerate all
   non-key columns and the payload from the result and update one row.
2. On a miss, insert the contribution with
   `ON CONFLICT (key_columns) DO NOTHING RETURNING 1`. A miss locks no
   existing row. If no row was inserted, repeat the locked lookup in a new
   statement and merge the winning row. Bound retries.
3. Commit before retiring that contribution. On a confirmed rollback retry
   only a transient failure from the original contribution. On a lost commit
   acknowledgment stop and report uncertainty. Blind replay can double-count.

Never merge a cumulative snapshot that already includes the database row
back into that row. For live updates, swap the pending contribution out of
the bin at flush time and accumulate later inputs separately.

**Time tables.** Initially retain named tables such as `flows_%Y_%m_%d`
with `-M time 1d`. Use a single calendar calculation for writing and
enumeration, an explicit time zone, record time and half-open bucket bounds.
Keep Argus alignment and splitting distinct from table selection. Test
late input, daylight saving changes, month boundaries, missing days and
flows crossing midnight. For `$field` destinations, track the expanded
names in a catalog or require explicit names for reads. Limit fan-out.

Later offer a single [range-partitioned parent](https://www.postgresql.org/docs/current/ddl-partitioning.html)
for retention and pruning. Pre-create intervals ahead of ingest, keep late
arrivals in the retention window and report gaps before accepting a batch.
For a daily matrix, partition by an immutable
`bucket_start` column and key by `(bucket_start, sid, inf, saddr, daddr)`.
PostgreSQL requires the partition key in a parent unique constraint.
An earlier observation can move `stime` backwards. Keep a global flow
cache unpartitioned by time if it must merge across days.

**Rewrite and drop.** Validate every target and derive the key and projection
before starting. Rewrite in bounded transactions using stable keys, locked
rows and the normal DSR policy. Reject a key change or a keyless table
without a stable ID. For the latter, offer an explicit copy into a new
table. Keep the current rewrite exclusions. Allow `-M drop` only on explicit
writer request, once per resolved target, never as a response to schema drift.

## Delivery and acceptance

| Stage | Work and exit test |
| --- | --- |
| 1. Build and route | Add `--with-postgresql` and independent `ARGUS_POSTGRESQL` detection using [pkg-config or pg_config](https://www.postgresql.org/docs/current/libpq-build.html) in [acsite.m4](../../acsite.m4) and [configure.ac](../../configure.ac). Split the current `@ARGUS_MYSQL@` directory and program gates in [examples](../../examples/Makefile.in) and [ramysql](../../examples/ramysql/Makefile.in). Compile each shared command once. Keep MySQL-only tools gated. Check neither driver, each alone and both together. Unsupported URIs must fail before file handling. |
| 2. One table | Extract scan and append operations with MySQL regression coverage. Implement the example above in libpq. Test duplicate append, embedded zeros, large records, v3/v5, missing `record`, read-only access, SQL plus Argus filters and `-w` output. Compare fetched bytes with the pre-bind buffer and independently verify decoded values. |
| 3. Stateful writes | Compare a single run with a cache restart using the [trace totals](client-trace.md). Exercise reversed endpoints, interface and sensor separation, conflicting writers, rollback, shutdown, time templates, rewrite and drop. Check that every selected metric agrees with its decoded payload. |
| 4. Interactive and baseline consumers | Replace local `rasql_common.c` copies in [ratop](../../examples/ratop/) and [rabehave](../../examples/rabehave/). Update both `racurses.c` input and display paths. Exercise changing sources, cancellation, and annual, monthly and daily baselines. Share the scanner with [rascore](../../examples/ramysql/rascore.c) and [rasrvs](../../examples/ramysql/rasrvs.c) while retaining their scoring callbacks and independent baseline time policy. |
| 5. Other workloads | Port the archive index as a separate file-range API, verifying offsets against direct file reads. Plan [configuration](../../examples/ramysql/rasqlcheckconf.c), [status](../../examples/ramysql/rastatus.c), [rollups](../../examples/ramysql/radbaserollup.pl.in), Perl DBI scripts, [radns](../../examples/radns/rasql.c), [rahosts](../../examples/rahosts/rahosts.c), SQL event code and deployment templates by schema. Audit [Python dispatch](../../pythonlib/argusPython.c) separately. It recognizes MySQL syntax but its database read case is commented out. |

For migration, pilot one closed daily table. A `rasql -w -` to
`rasqlinsert -r -` pipeline is useful for logical reprocessing. For
byte-preserving migration, transfer each existing blob with its explicit
length, key and selected fields directly to `bytea`. Validate schema, row
counts, per-key totals, byte digests and sampled decodes. Do not reaggregate
already merged rows. Retain the original tables for rollback.

Before shipping, run live MySQL/MariaDB and PostgreSQL tests on clean
macOS and Linux builds and installed commands from a source archive. Use
the [compatibility fixtures](../releases/5.2.0/compatibility.md) for
legacy data, current sensor output, IPv6 matrices and qualified zero versus
absent locality. Check C and Python inspectors on the same exported stream
against known sensor values. Record revisions, options, key, time zone,
input and observed results in a future development report.
