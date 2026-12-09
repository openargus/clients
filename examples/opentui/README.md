# Argus OpenTUI client

Open one or more uncompressed Argus files in a terminal. The flow table is on the left, with a command and filter prompt fixed beneath it. The status sidebar on the right shows the input files, flow and cache counts, visible range, sort key, and filter.

The split layout fits terminals at least 76 columns wide and 10 rows tall. Smaller terminals show compact status above the table; below six rows, that space goes to the output and prompt. Columns and page size adapt to the output pane.

The files are read once, in argument order. After EOF, use **Tab** to switch between three views:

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

## Build and run

From the repository root, build the Python binding as described in [`pythonlib/README`](../../pythonlib/README). For a fresh checkout with SWIG, NumPy, and Python development headers available:

```sh
PYTHON=python3 ./configure --with-pythonlib=yes
make
```

In an already configured tree, `make` rebuilds the native libraries and Python extension. Set `PYTHON` when starting the client if the interpreter used to build it is not `python3` on your path.

Install Bun 1.3.14 or newer (`brew install oven-sh/bun/bun` on macOS), then:

```sh
cd examples/opentui
bun install --frozen-lockfile
bun run start ../../pythonlib/test/argus.2024.01.09.out
```

The example is opt-in; the Argus build does not invoke Bun. To test both layers from the repository root, run `make -C pythonlib test` and `(cd examples/opentui && bun test)`.

## Color rules

OpenTUI automatically reads `~/.racolor.conf` if present. To try another file, set `RA_COLOR_CONFIG=/path/to/racolor.conf` in the environment; set it to an empty string to disable rule coloring. The only setting read from `~/.rarc` is `RA_FIELD_SPECIFIER`.

```text
filter="udp"             color="all:WHITE" cont
filter="udp and port 53" color="proto,dport:CYAN+DIM"
```

The same native flow labeler as `ratop` compiles the filters and evaluates them against the **aggregate record on the page**. A nonmatch advances; a match stops unless it has `cont`. Later paints replace earlier ones on the same field, including the attribute. `all` paints the row; comma-separated names paint only those visible fields. For example, total packets are `pkts`, distinct from `spkts` and `dpkts`.

OpenTUI uses `ratop`’s 256-color palette and supports normal, dim, underline, reverse, blink, and invisible text. Standout maps to reverse; the curses-specific protect, alternate-character-set, and character-mask attributes have no styling equivalent. See the [example rules](../../support/Config/racolor.conf).

## Data path

`worker.py` owns one `argusPython.Reader`. `Reader.aggregate(*keys)` dispatches each eligible flow to every native aggregation before serialization and returns the number of flow records read. Each cache owns its records until `Reader.close()`. The process-global parser is reserved during this interval, so use a context manager when calling the binding directly.

`Reader.snapshot(index, filter=..., sort=..., offset=..., limit=..., fields=...)` filters and sorts the selected **aggregate records**, then returns an owned page (up to 1,024 rows). `Reader.print_fields` lists the available native printers. Pass field names in the desired order, or omit `fields` for `Reader.snapshot_fields`. Packet and byte counts cross the worker boundary as strings to preserve exact values. NDJSON carries only requests and results between Python and OpenTUI.

This version offers directed, cumulative file aggregation. Live sources, idle/status reporting, database input, and interactive aggregation-key changes are not exposed by the UI.

See the [`ratop` workflow coverage matrix](ratop-coverage.md) for command compatibility, remaining gaps, and the live and historical source verification cases.
