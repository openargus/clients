# `ratop` workflow coverage

Status describes the operator-visible OpenTUI implementation. References: [`ratop(1)`](../../man/man1/ratop.1), the [command handlers and built-in help](../ratop/racurses.c), and the [native client](../ratop/raclient.c). Git checkpoint `bb49622` preserves the original matrix for the file-only `ab932aa` baseline.

| Workflow | Status | Operator-visible behavior and remaining differences |
| --- | --- | --- |
| Read completed captures | Supported | Positional files or `-r`; plain, gzip, bzip2 and xz captures may be mixed in argument order. Both models see each input in a single pass. |
| Read database records | Supported for PostgreSQL bytea and MySQL BLOB tables | `-r postgres:///db/schema.table` or `-r mysql://host/db/table` retrieves native records through the Argus SQL client. The resulting capture is replayable. No arbitrary SQL, table rotation, or live database tailing. |
| Manage live sources | Partial | `-S host[:port]` uses the native reader, with connection state, retries and continuous caches. No interactive connect/drop or simultaneous servers. |
| Browse independent models | Supported | Flow and host-pair caches share one input; Flows and Flow volume share one model. Each view has independent columns, filter, ranking and position. |
| Change aggregation (`:m`, `-M`) | Partial | `:m` replaces one model and updates its generation for all referencing views. Stored input replays and live input starts at the next observation. Eight directed key components are supported. Configured direction processing runs before keying. Matrix keys, address masks and reverse-key merging are unavailable. |
| Apply display, local and remote filters | Partial | `:f display` or `/` changes only the view. `:f model` changes one model's input filter. `-- EXPR` is a source input filter: on a server it is also requested remotely with native local fallback. No interactive replacement of the remote filter. |
| Choose fields and formatting | Partial | `:s`/`:F` replace, append, insert, remove or set display widths. Values use native printers, including `sloc::%s` and `dloc::%s`. Long values wrap in record detail. Other printf formats, field index expressions and interactive name/precision controls are absent. |
| Rank records | Supported for native sort keywords | `:P` takes ordered sort keys, `:v` reverses order; `s` remains a packet/byte shortcut. No sort address-prefix modifiers. |
| Load operator defaults | Partial | The initial view honors `RA_FIELD_SPECIFIER`. Both clients load [locality, direction and event policy](README.md#incoming-flow-policy) from `~/.rarc`. `ratop-tui` also honors `RA_COLOR_SUPPORT` and `RA_COLOR_CONFIG`. Other directives such as `RA_SORT_ALGORITHMS` are not loaded. |
| Color records | Supported for [flow rules and address defaults](README.md#color-rules) | Native `RA_COLOR_CONFIG` filters run in order after local and multicast address coloring. `cont`, `all`, field overrides and `-M nocolor` are supported. The curses availability highlight and some terminal-specific attributes are absent. |
| Label records | Partial | `:label` supplies model labels. `argus-lsof` supplies PID, user and application to matching full-flow aggregates, before or after the corresponding traffic arrives. Both survive export. No wireless event status display. |
| Navigate and inspect | Partial | Arrows, `j`/`k`, pages, native-key anchoring and Enter/Esc detail inspection. `:search`, `?` and `n`/`N` find literal text in displayed fields. `/` remains the display filter; regex search is not supported. |
| Monitor status and use help | Partial | Source, connection state, counts, visible range and retention losses. `:info` shows model settings, generation and source provenance. `:h` opens paged help. No interactive debug levels. |
| Expire, refresh and pause | Supported for live caches | `:T` changes a model's arrival-idle timeout and optional entry bound at a native report boundary. `\` pauses automatic display refresh only. `:u` changes the display cadence independently of reporting. |
| Historical time controls | Supported for replayable sources | `-t` and `:t` select before modeling. `:U` starts native event-time playback, changes speed in flight, or finishes unpaced at zero. `:u` changes display cadence. Seek is a sequential replay over the captured sources; SQL time predicates are not pushed to the database. |
| Write native Argus records | Supported | `:w FILE` exports the complete filtered, sorted projection as native records. Atomically creates a new capture; never overwrites an existing file. |

## Native binding decisions and evidence

The baseline `Reader.run()` could stream raw records from a server, but `aggregate()` rejected servers and `snapshot()` retained a sorted array of pointers into a completed cache. The live increment added `start_live()`/`follow()` and reused the native Argus timeout to publish consistent pages. Cache mutation invalidates the projection. The model-change increment replays into a replacement *before* releasing the previous cache, and uses the native key bytes for selection. The source increment added a seekable descriptor to `Reader`; this allows compressed and SQL sources to replay without a second query or a second parser.

The [worker interface and benchmark](worker-protocol.md) specify model identity, provenance, event versus arrival time, and retention bounds. The [native suite](../../pythonlib/test/test_reader.py) compares file models with `racluster -M nocorrect`, reopens binary exports with `ra`, and compares both live models before/after EOF with file results. The [terminal suite](client.test.ts) exercises interaction during live changes and pause. The [stored-source suite](test_sources.py) checks equivalent rows after decompression, SQL materialization, and model replay.

In a controlling terminal, `bin/ratop -X -n -s saddr daddr proto pkts bytes -r security-review/regression-tests/fixtures/valid_v5_record.argus` displayed one UDP flow. Its interactive `:w` capture and the OpenTUI `flows` export both reopened with `ra -X -n -L -1 -c , -s saddr daddr proto pkts bytes` as `30.0.0.2,1.1.1.1,udp,1,60`. This checks an operator round trip; it does not imply byte-identical capture headers or parity for every curses command.

With correlation enabled and a compressed lsof event following that flow, native `ratop` displayed `resolver`; its `:w` export reopened with one packet, 60 bytes and `"task":{"pid":42,"usr":"analyst","app":"resolver"}`. OpenTUI produced the same task and counts from both arrival orders and from a MySQL table containing the flow and event BLOBs. A separate live check on `localhost:561` found task labels on 26 of 37 cached flows after one 81-socket report. Coverage depends on the sockets the sensor sampled.

## Shared flow policy check

Tested the `opentui` working tree based on `55171ab1` on macOS arm64
(Darwin 27.3.0), using the checkout binaries, Python 3.15.2 and Bun 1.5.0.
Configure used `--with-readline=/opt/homebrew/opt/readline --with-mysql=/opt/homebrew/opt/mysql --with-postgresql --with-pythonlib PYTHON=/opt/homebrew/bin/python3`.
The input was the repository's `valid_v5_record.argus` with generated labels
and a compressed socket event. No sensor checkout was involved.

The [reader tests](../../pythonlib/test/test_reader.py) generate both labeled
captures in `test_opentui_flow_policy_and_frozen_reference`. The working key
is `sid saddr daddr proto sport dport`, without `srcid` or `inf`.
With `RALABEL_LOCALITY_OVERWRITE=no`, site scores 4 for `30.0.0.2/32` and
1 for `1.1.1.1/32`, `force:dst` and correction enabled, curses `ratop`
and both OpenTUI readers showed the expected source `1.1.1.1` (1, wan)
and destination `30.0.0.2` (4, lan). The observation retained its team
label and gained the resolver task. The reference kept its original direction
and label through a change to `saddr daddr` and back. A separate check
preserved a qualified zero on both sides and applied site groups only to
the observation.

Run these checks from the repository root after building both clients.

```sh
make -C pythonlib test
/opt/homebrew/bin/python3 examples/opentui/test_behave.py
(cd examples/opentui && bun test)
ARGUS_TEST_STANDALONE=1 ARGUS_TEST_POSTGRES=1 ARGUS_TEST_MYSQL=1 \
  /opt/homebrew/bin/python3 examples/opentui/test_sources.py
sh security-review/regression-tests/test_locality_and_groups.sh
```

All 40 reader, 11 comparison, 17 terminal and 8 source tests passed,
along with the locality and group regressions. The terminal tests include
the four-counter removal and label edit at 110 columns. Both standalone
binaries also displayed the combined source and event label in a 224-column
terminal without `PYTHON`, `PYTHONPATH` or `RASQL` overrides.

## Color check

We rebuilt `bin/ratop` and `bin/ratop-tui` on the `55171ab1` working tree
with the platform and build configuration above and compared their output
in `xterm-256color` terminals. No sensor checkout was involved. Both ran
with `-r security-review/regression-tests/fixtures/valid_v5_record.argus`;
`ratop` also used `-n`. The temporary `.rarc` enabled `RA_COLOR_SUPPORT`,
disabled `RA_RECORD_CORRECTION`, set `RA_FIELD_SPECIFIER` to
`proto saddr sport daddr dport pkts bytes` and named two files:

* `RA_LOCAL`: `RALABEL_LOCALITY_OVERWRITE=no`, `30.0.0.2/32 4`, `1.1.1.1/32 5`.
* `RA_COLOR_CONFIG`:

```text
filter="tcp"            color="all:RED"
filter="udp"            color="proto,sport,dport:WHITE" cont
filter="dst port 39381" color="daddr:GREEN;dport:CYAN+DIM"
filter="udp"            color="all:RED"
```

Both showed the expected cyan source, white protocol and source port,
green destination, dim cyan destination port and gray counters (1 packet,
60 bytes). The final red rule was skipped. `make -C pythonlib test` also
checks the shipped rules on `pythonlib/test/baseline.2024.01.25.out`;
`bun test` in this directory checks the displayed colors and a live
aggregate crossing a packet threshold.
