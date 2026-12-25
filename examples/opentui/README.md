# Argus OpenTUI client

`bin/ratop-tui` opens Argus captures (including gzip, bzip2, and xz), PostgreSQL or MySQL native-record tables, or a live Argus server with `-S host[:port]`. It runs alongside the existing `bin/ratop`. The flow table is on the left, with a command and filter prompt fixed beneath it. The status sidebar on the right shows the source, flow and cache counts, visible range, sort key, and display filter.

```sh
./bin/ratop-tui -r pythonlib/test/argus.2024.01.09.out
./bin/ratop-tui -r 'postgres:///daily/argus_2024_01_09'
./bin/ratop-tui -r 'postgres://observer@db:5432/traffic/site.flows'
./bin/ratop-tui -r 'mysql://observer@localhost/argus/flows'
```

The split layout fits terminals at least 76 columns wide and 10 rows tall. Smaller terminals show compact status above the table; below six rows, that space goes to the output and prompt. Columns and page size adapt to the output pane.

Files are read once, in argument order. File results appear after EOF; server results appear while the connection is open. Use **Tab** to switch between three views:

| View | Native aggregation key | Initial sort |
| --- | --- | --- |
| Flows | `sid saddr daddr proto sport dport` | Packets |
| Host pairs | `sid saddr daddr` | Packets |
| Flow volume | Same cache as Flows | Bytes |

**:** opens the command line. **/** edits the current view’s Argus display filter (for example, `udp` or `host 192.168.1.108`). Press **Enter** to apply, submit an empty filter to show all rows, or **Esc** to cancel. **s** toggles packet/byte ranking, **↑/↓** scroll, **PgUp/PgDn** page, and **q** quits. Each view keeps its own columns, filter, sort, and scroll position for the session.

## Change columns

At startup, the **Flows** tab uses `RA_FIELD_SPECIFIER` from `~/.rarc`, including column order and explicit display widths. For example:

```text
RA_FIELD_SPECIFIER="stime:16 proto saddr daddr spkts dpkts"
```

Separate fields with spaces or commas. The same field names, widths and `+`/`-` edits as `:s` are accepted. A missing or empty setting uses the width-dependent defaults; an invalid list keeps those defaults and displays a message in the prompt area. The other tabs keep their own layouts, and interactive edits do not write back to `~/.rarc`.

Type a `:s` command and press **Enter**. `:F` is also accepted, as in `ratop`.

| Command | Effect on the active view |
| --- | --- |
| `:s` | Open the current field list for editing; **Esc** cancels. |
| `:s saddr daddr proto spkts dpkts` | Replace the columns with these fields, in this order. |
| `:s +label:24` | Append a label column 24 characters wide. |
| `:s +0stime -dpkts` | Insert start time at position zero and remove destination packets. |

`field:width` sets the display width; plain field names are sized to fit. Use exact names from the native Argus print table. Custom printf formats and index expressions are not supported. A bad command leaves the previous layout intact. Commands reformat the cached aggregate records; they do not reread the input or change the aggregation key.

## See which process owns a flow

Enable `RA_CORRELATE_EVENTS="yes"` in `~/.rarc` before starting the client. The sensor must supply `argus-lsof` events alongside its flows. From the repository root run

```sh
./bin/ratop-tui -S localhost:561
```

In **Flows**, enter `:s proto saddr daddr label:60`, or press **Enter** to inspect the native `label` field. A connected socket might add `"task":{"pid":42,"usr":"analyst","app":"resolver"}`. `:info` shows whether correlation is enabled, how many lsof reports were received, and how many socket entries are cached. To limit acquisition to UDP while retaining the reports, use `-- 'event or udp'`; a source filter of `-- udp` discards the events. A `/udp` display filter leaves acquisition unchanged.

The match requires the same sensor ID, protocol and both IP:port endpoints, in either direction. A report can label a flow already on screen or one that arrives later. **Flow volume** shares these labels; **Host pairs** lacks the ports and protocol needed to attribute a process. Unconnected listeners do not create flows. The native label union preserves existing model labels and can accumulate multiple observed owners. `:w` includes these labels in the binary capture. An absent setting or `RA_CORRELATE_EVENTS="no"` leaves correlation off.

Stored input uses the same rules: for separate event and flow captures, open both, e.g. `./bin/ratop-tui flows.argus events.argus.gz`. Only observations admitted by the source filter and time selection participate. Live socket entries expire by last **event** arrival, independently of flow activity; their initial limits are 60 seconds and 65,536 entries. An already applied label remains with its aggregate until that aggregate is removed.

## Inspect, change models, and export

* `:P bytes pkts` uses native sort keys in order; `:v` reverses the order. `:f display udp` is equivalent to entering `udp` at the `/` prompt. `:h` opens help.
* `j`/`k` or the arrows move the top record. **Enter** inspects it; **PgUp/PgDn** page its fields, **Esc** returns. In a scrolled live view or inspection, the native aggregation key keeps the same record in sight if its rank changes. If an inspected record disappears, the table resumes.
* `:search TEXT` finds the next occurrence in the active view's native-formatted columns (before terminal truncation). `?` searches backward. `n`/`N` repeat forward/backward, wrapping once. Text is literal and case-sensitive; a miss keeps the current position.
* `:m` edits the current model key; for example, `:m sid saddr`. This changes **all tabs using that model**. Stored files are replayed into a replacement cache; live changes start empty at the next report boundary. The other model keeps its history. Supported key components are `sid`, `saddr`, `daddr`, `proto`, `sport`, and `dport`.
* `:w FILE` writes **all** aggregates matching the active display filter, in display order, as a new native Argus capture. Column selection and page size do not limit the export. An existing file is preserved.
* `:f model udp` filters observations entering this model. `:label team=ops` attaches a native Argus label as those records are modeled. These have the same replay/live boundary as `:m`, preserve the other model, and affect all tabs sharing the changed model. Omit the expression or label to clear it. `:s +label` displays the label, which is also included in binary exports.
* `:t 2024/01/09.10:00+1h` replays **all models** over that native Argus event-time range. `:t` by itself restores the entire input. Use `-t RANGE` at startup to select a window on the first read. These commands work with plain, compressed and materialized database sources; a live server cannot rewind. A failed replay keeps the previous models.
* `:U 10` plays the current window at ten event-time seconds per wall-clock second. During playback, change speed with `:U RATE`, or finish the remaining records immediately with `:U 0`. Views, search, inspection and export work on the current partial result. Finish playback before changing models or time ranges. Input stays in source order; backwards timestamps do not introduce a delay. `\` pauses the **display** during playback or live capture. `:u SECONDS` changes the display refresh interval independently of native reporting.
* `:info` shows the active model ID, key, generation, input boundary, filters, label, time window and ordered sources. Live sources are marked forward-only; materialized sources show the capture digest. Use **PgUp/PgDn** in help or info and **Esc** to return.

## Build and run

The optional `ratop-tui` target requires Bun 1.5.0 or newer at build time
and the [Python binding dependencies](../../pythonlib/README.md) including
SWIG, NumPy and Python development headers. To require PostgreSQL support
on a fresh checkout, run the following from the repository root.

```sh
PYTHON=python3 ./configure --with-pythonlib --with-postgresql
make ratop-tui
./bin/ratop-tui -h
```

In a configured tree, rerun `make ratop-tui` after changing the worker, UI
or native clients. The target installs locked dependencies and compiles
the UI with the Bun runtime, Python worker, native extension and, when
configured, `rasql`. The executable unpacks its worker files into a private
temporary directory for the session. It runs without a separate Bun installation
or checkout. It still needs an ABI-compatible Python with NumPy and the linked
system and database libraries. It prefers the build interpreter and falls
back to `python3` on PATH. Set `PYTHON` to override it.

For a server, for example `./bin/ratop-tui -S localhost:561 -- udp`, the terminating expression is a native **input** filter. It applies before either model sees the record. The reader also requests the filter remotely and falls back to local filtering if the server rejects it. `/` changes only the current tab's **display** filter. Files also accept `-r` and a terminating input filter.

Stored sources may be mixed in argument order, for example `./bin/ratop-tui day1.argus.gz day2.argus.xz`. Compression is detected by content.

### SQL input

Use a table containing the binary `record` column written by `rasqlinsert`.
The worker runs `rasql -X -M nocreate` with binary output. Set `RASQL`
to override the packaged reader. See the [SQL guide](../ramysql/POSTGRESQL.md)
for driver selection and table creation.

* PostgreSQL uses `postgres://[user@][host][:port]/database/[schema.]table`
  and accepts the `postgresql://` alias and libpq query options. The default
  schema is `argus`. Omit the host for local connection defaults. Use
  `~/.pgpass` for passwords. The `record` column must be `bytea`.
* MySQL and MariaDB use `mysql://[user@]host[:port]/database/table` and a
  `record` BLOB. Use MySQL client option files for credentials.

Specify concrete table names. To read several daily tables, pass one URI
per day. OpenTUI applies `-t` to the staged records and does not expand
`strftime` table patterns or tail a changing table.

Compressed and SQL sources are copied in bounded chunks into anonymous temporary files for replay. Allow temporary disk space for the expanded native captures. Replaying these sources does not run the query or decompression again. Plain-file replay reopens the original path and checks device, inode, size and modification time against the first read. A changed file requires a new session.

Live mode requests a page every second. Press **\\** to pause automatic display updates; acquisition, model updates, expiry, and connection recovery continue. Manual navigation or commands can still request a fresh page. Press **\\** again to resume. The last displayed page remains visible during a connection attempt. Reconnects use the same caches, with backoff from 1 to 30 seconds. Records retransmitted by a server count as new observations.

Live retention uses last arrival at the model, not the timestamps inside a flow: by default keys idle for 60 seconds expire and each model evicts its least recently updated keys above 65,536 entries. `:T SECONDS [MAX_ENTRIES]` changes the active model's limits in place; `:T 0` disables idle expiry while preserving its entry bound. Lowering a limit takes effect at the command boundary. The sidebar distinguishes expiry from capacity eviction. File mode retains all keys until close. The [worker protocol](worker-protocol.md) describes these limits and report timing.

## Development and testing

The default Argus build is independent of Bun. For live development after
building, run `bun run start ../../pythonlib/test/argus.2024.01.09.out` in
`examples/opentui` to use the source files. Run the suites from the repository
root with the Python interpreter used for the build.

```sh
make -C pythonlib test
(cd examples/opentui && bun test)
ARGUS_TEST_STANDALONE=1 ARGUS_TEST_POSTGRES=1 ARGUS_TEST_MYSQL=1 python3 examples/opentui/test_sources.py
```

The standalone test runs a copy of the binary in a temporary terminal.
The two SQL test flags independently enable private socket-only servers.
See the [worker protocol](worker-protocol.md) for dependencies.

## Color rules

OpenTUI automatically reads `~/.racolor.conf` if present. To try another file, set `RA_COLOR_CONFIG=/path/to/racolor.conf` in the environment; set it to an empty string to disable rule coloring. The settings read from `~/.rarc` are `RA_FIELD_SPECIFIER` and `RA_CORRELATE_EVENTS`.

```text
filter="udp"             color="all:WHITE" cont
filter="udp and port 53" color="proto,dport:CYAN+DIM"
```

The same native flow labeler as `ratop` compiles the filters and evaluates them against the **aggregate record on the page**. A nonmatch advances; a match stops unless it has `cont`. Later paints replace earlier ones on the same field, including the attribute. `all` paints the row; comma-separated names paint only those visible fields. For example, total packets are `pkts`, distinct from `spkts` and `dpkts`.

OpenTUI uses `ratop`’s 256-color palette and supports normal, dim, underline, reverse, blink, and invisible text. Standout maps to reverse; the curses-specific protect, alternate-character-set, and character-mask attributes have no styling equivalent. See the [example rules](../../support/Config/racolor.conf).

## Data path

`worker.py` owns one `argusPython.Reader`. `Reader.aggregate(*keys)` dispatches each eligible flow to every native aggregation before serialization and returns the number of flow records read. Each cache owns its records until `Reader.close()`. The process-global parser is reserved during this interval, so use a context manager when calling the binding directly.

`Reader.snapshot(index, filter=..., sort=..., offset=..., limit=..., fields=...)` filters and sorts the selected **aggregate records**, then returns an owned page (up to 1,024 rows). `Reader.print_fields` lists the available native printers. Pass field names in the desired order, or omit `fields` for `Reader.snapshot_fields`. Packet and byte counts cross the worker boundary as strings to preserve exact values. NDJSON carries only requests and results between Python and OpenTUI.

Both modes use directed, cumulative native aggregation. Server sessions reuse the same model definitions; the native client timeout supplies consistent snapshot boundaries.

See the [`ratop` workflow coverage matrix](ratop-coverage.md) for command compatibility, remaining gaps, and the live and historical source verification cases.
