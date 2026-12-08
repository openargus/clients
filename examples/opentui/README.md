# Argus OpenTUI client

Open one or more uncompressed Argus files in a terminal. The files are read once, in argument order. After EOF, use **Tab** to switch between three views:

| View | Native aggregation key | Initial sort |
| --- | --- | --- |
| Flows | `sid saddr daddr proto sport dport` | Packets |
| Host pairs | `sid saddr daddr` | Packets |
| Flow volume | Same cache as Flows | Bytes |

**/** edits the current view’s Argus display filter (for example, `udp` or `host 192.168.1.108`). Press **Enter** to apply, submit an empty filter to show all rows, or **Esc** to cancel. **s** toggles packet/byte ranking, **↑/↓** scroll, **PgUp/PgDn** page, and **q** quits. Each view keeps its own filter, sort, and scroll position.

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

OpenTUI automatically reads `~/.racolor.conf` if present. To try another file, set `RA_COLOR_CONFIG=/path/to/racolor.conf` in the environment; set it to an empty string to disable rule coloring. Unlike `ratop`, the worker does not load `.rarc`.

```text
filter="udp"             color="all:WHITE" cont
filter="udp and port 53" color="proto,dport:CYAN+DIM"
```

The same native flow labeler as `ratop` compiles the filters and evaluates them against the **aggregate record on the page**. A nonmatch advances; a match stops unless it has `cont`. Later paints replace earlier ones on the same field, including the attribute. `all` paints the row; comma-separated names paint only those visible fields. For example, total packets are `pkts`, distinct from `spkts` and `dpkts`.

OpenTUI uses `ratop`’s 256-color palette and supports normal, dim, underline, reverse, blink, and invisible text. Standout maps to reverse; the curses-specific protect, alternate-character-set, and character-mask attributes have no styling equivalent. See the [example rules](../../support/Config/racolor.conf).

## Data path

`worker.py` owns one `argusPython.Reader`. `Reader.aggregate(*keys)` dispatches each eligible flow to every native aggregation before serialization and returns the number of flow records read. Each cache owns its records until `Reader.close()`. The process-global parser is reserved during this interval, so use a context manager when calling the binding directly.

`Reader.snapshot(index, filter=..., sort=..., offset=..., limit=...)` filters and sorts the selected **aggregate records**, then returns an owned page (up to 1,024 rows). Native Argus printers supply the fields in `Reader.snapshot_fields` order. Packet and byte counts cross the worker boundary as strings to preserve exact values. NDJSON carries only requests and result pages between Python and OpenTUI.

This version offers directed, cumulative file aggregation. Live sources, idle/status reporting, database input, and interactive aggregation-key changes are not exposed by the UI.
