# Argus Python library

`argusPython` is the Python module supplied with Argus Clients. It lets a Python program read native Argus records from an archive, a pipe, or a live sensor or `radium` feed. It uses the same C parser as the command-line clients and delivers the results directly to your Python code.

`argusPython.Reader()` creates a reader. It can deliver records to a callback or maintain native aggregation caches for interactive queries.

| Reader method | What your function receives | Typical use |
| --- | --- | --- |
| `reader.run(function)` | One `argusPython.Record` at a time, with decoded JSON, a fidelity label, and the original bytes when available | Inspect a flow's individual data segment records (DSRs), as the Python `radsrs.py` client does |
| `reader.run_batches(function)` | An `argusPython.RecordBatch` containing the selected NumPy columns | Sum traffic counters or analyze many flows at once |
| `reader.run_keyed(key, function, fields=...)` | Native key bytes, a tuple of field strings and the original bytes when available | Score individual flows against a previously aggregated baseline |
| `reader.aggregate(*keys)` | A flow count and caches available through `snapshot()` | Explore stored records and replay time windows |
| `reader.start_live(*keys)` then `reader.follow(report)` | Periodic opportunities to query the live caches | Monitor a sensor or relay |

`run()`, `run_batches()` and `run_keyed()` return the number of records delivered on normal completion. Using a reader in a `with` block closes it when the block ends.

## Build and install

Start in the top-level **Argus Clients source directory**, where `configure`
lives. In addition to the [client build prerequisites](../INSTALL), you need
Python 3 with development headers (`Python.h`), SWIG, NumPy, and setuptools.
For example, to build and install into a virtual environment:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install numpy setuptools
PYTHON="$(command -v python)" ./configure --with-pythonlib=yes
make
make -C pythonlib install
python -c 'from argusPython import Reader; print(Reader.__name__)'
```

The final command should print `Reader`. The extension links the Argus libraries
built by `make`; use the same Python interpreter to build, install, and import
it. Outside a virtual environment, `make -C pythonlib install-user` installs
into that interpreter's user site-packages.

## Example 1. Read UDP records from an archive

Run the examples from the top-level Argus Clients directory after installing the module. This first example reads the [bundled archive](test/argus.2024.01.09.out) and saves one JSON entry for each matching UDP record. The reader calls `save_record` once per match.

```python
import argusPython

with argusPython.Reader(filter="udp") as reader, open("udp.jsonseq", "wb") as output:
    def save_record(record):
        output.write(record.json_seq)

    reader.add_file("pythonlib/test/argus.2024.01.09.out")
    count = reader.run(save_record)

print(f"Wrote {count} UDP records to udp.jsonseq")
```

With the bundled archive, this prints `Wrote 7541 UDP records to udp.jsonseq`.
Each `record.json_seq` is one framed RFC 7464 JSON entry with the wire record,
its DSRs in wire order, and the canonical decoded view.
Writing entries consecutively produces the same JSON text sequence as
`bin/radsrs -X -r pythonlib/test/argus.2024.01.09.out -- udp`.
The [Python `radsrs` example](../examples/radsrs/radsrs.py) uses this callback
for files, stdin, and TCP feeds.

If you need the binary record itself, `record.raw` is a Python `bytes` copy
when available, otherwise `None`. Check `record.fidelity`: `exact_native_v3_v5`
means the bytes are the validated original native v3/v5 record. Fidelity
describes only the raw bytes: the canonical view in `record.json_seq` and the
decoded batch columns can reflect corrections, including a change of direction.
A derived record may also have bytes. The same distinction applies to
`batch.raw(i)`; look up the row's numeric `fidelity` in `RecordBatch.fidelity_labels`.

## Example 2. Sum byte counts with NumPy

The callback uses NumPy's
masked sum to count source and destination bytes only on records that have
traffic counters. It requests just the three arrays it uses.

```python
from argusPython import Reader


def summarize(batch):
    columns = batch.columns
    measured = columns["metrics_valid"]
    src = columns["src_bytes"].sum(where=measured)
    dst = columns["dst_bytes"].sum(where=measured)
    print(f"{batch.count} records, {measured.sum()} with metrics")
    print(f"{src} source bytes, {dst} destination bytes")


with Reader(fields=("metrics_valid", "src_bytes", "dst_bytes")) as reader:
    reader.add_file("pythonlib/test/argus.2024.01.09.out")
    reader.run_batches(summarize)
```

With the default batch size, the whole sample fits in one batch:

```text
10970 records, 10968 with metrics
35958086894 source bytes, 47450910766 destination bytes
```

## Reading live traffic or standard input

**To use a live feed**, replace the `add_file(...)` line with
`reader.add_server("argus-tcp://localhost:561")`, using your sensor or relay
address. For a pipe carrying uncompressed Argus records, use `reader.add_stdin()`.
The calculation stays the same. On a low-volume live feed, set a smaller
`batch_size` to receive results after fewer records.

To select records before delivery, pass an Argus filter when you create the
reader, for example `Reader(filter="udp")`. The reader enforces it locally. For TCP it
also requests the filter from the server; if the server rejects it, the reader
reconnects and filters locally. You can check `reader.remote_filter_fallback`
after the run, before leaving the `with` block.

## Read individual flows with a native aggregation key

```python
from argusPython import Reader

def inspect(key, fields, raw):
    print(key.hex(), fields, len(raw) if raw is not None else None)

with Reader(filter="tcp").add_file("pythonlib/test/argus.2024.01.09.out") as reader:
    reader.run_keyed("sid saddr daddr proto dport", inspect, fields="sport pkts bytes dur")
```

The callback receives one unmerged flow at a time. The field tuple describes
the input before masking, including fields omitted from the key. `raw` is
`None` when the original bytes are unavailable. For the same directed model
in this build, `key.hex()` matches `snapshot(identify=True)["top_key"]`.
Treat key bytes as opaque and local to the run. Supported key fields are
`sid`, `srcid`, `inf`, `smac`, `dmac`, `saddr`, `daddr`, `proto`, `sport` and `dport`.

For an interactive comparison, use `reader.load_baseline(key, fields)`
after adding the reference sources. Then add the observation sources and
call `aggregate(key)` or `start_live(key)` on the same reader. The native
reference remains separate from the observation cache. `latest()` returns
the reference input count and a mapping from keys to the latest unmerged
fields and aggregate packet and byte counts. `select_keys(keys)` limits
snapshots and exports to those keys. Omit the key set for the union,
preferring observed rows. Use `reference=True` for reference rows alone.
An optional `ranks` dictionary maps each selected key to two integers
`(state_order, score)`. This enables ascending `state` (also `compare`)
and descending `score` sorts alongside native sort fields before paging
and export. Pass a fresh dictionary when ranks change. The reader caches
the ordering by dictionary identity and leaves record fields unchanged.
A different key requires passing a fresh reader with the
original sources to `replace_model(..., baseline=fresh)`. See
[rabehave-tui](../examples/opentui/rabehave.md) for the interaction model.

## Query native aggregation caches

Read a capture once to build independent directed flow and host-pair models.

```python
from argusPython import Reader

with Reader().add_file("pythonlib/test/argus.2024.01.09.out") as reader:
    count = reader.aggregate("sid saddr daddr proto sport dport", "sid saddr daddr")
    print(count, reader.snapshot(0, sort="bytes", limit=10)["rows"])
    print(reader.snapshot(1, limit=1)["cached"])
```

`add_fd(fd, label)` accepts a seekable native capture, including an anonymous
temporary file. `aggregate(*keys, time_range="")` selects an event-time window.
`snapshot(index, ...)` filters, sorts and formats a page. Pass `identify=True`
for a key stable within the generation and the first record's event times.
`export(path, index, ...)` writes the full matching projection to a new capture.
`replace_model(index, key, filter=..., label=...)` replays just that model.
`replay(time_range)` rebuilds all models. `play(rate, report)` paces the
current window in source order. Its `report(count, event_us)` callback can
request pages, change the rate or stop.

For live aggregation, register one server and call
`start_live(*keys, idle_seconds=60, capacity=65536)`, then
`follow(report, interval_ms=500)`. The argument-free callback can call
`snapshot()` and `live_status()` while the caches are stable. Return `False`
to stop. After a disconnect, query the retained caches or call `follow()`
again to reconnect. Idle age uses arrival time. Zero disables idle expiry
and capacity must be positive. `set_retention(index, idle_seconds=..., capacity=...)`
changes one cache's bounds in place. Replacing a live model starts that model
empty and preserves the other caches.

Both `aggregate()` and `start_live()` accept `flow_options`, an ordered
sequence of native resource settings. For example, pass
`flow_options=[("RA_LOCAL", "/path/to/local.conf"), ("RA_LOCAL_DIRECTION", "force:src"), ("RA_RECORD_CORRECTION", "yes")]`.
The other supported keys are `RA_PORT_DIRECTION`, `RA_LOCAL_CORRECT` and
`RA_LOCALITY_DISPLAY`. `reader.correction` reports the resulting flag.
The binding reads no resource file by default. OpenTUI passes the selected
settings from `~/.rarc`. Direction processing precedes key generation.
The native printers accept `sloc::%s` and `dloc::%s` for named scores.
Reference loading and re-keying preserve the baseline's stored orientation,
scores and labels independently of incoming settings.

After `aggregate()` or `start_live()`, call `reader.set_color_config(path)`
to include one ordered `colors` string per snapshot row. The native `ratop`
filters evaluate the aggregate even when the requested columns omit a filter
field. Pass `address_colors=True` to prepend the local and multicast address
defaults. Use `reader.set_color_config(None, address_colors=True)` for just
those defaults or `reader.set_color_config(None)` to disable coloring.
Colors are display metadata and leave the exported records unchanged.

Pass `correlate_events=True` to `aggregate()` or `start_live()` to enable
native `argus-lsof` task labels for the full `sid saddr daddr proto sport dport`
key. The binding defaults to off. OpenTUI reads this option from `~/.rarc`.
`snapshot()` includes `lsof_reports` and `socket_entries`. Live socket
retention uses the original idle and capacity limits. Events do not extend
flow lifetime. See the [OpenTUI worker protocol](../examples/opentui/worker-protocol.md).

## What reaches NumPy?

`Reader.default_fields` lists the selectable fields in the `argus.python/1`
batch schema. Each numeric column is a one-dimensional NumPy array.

| Fields | NumPy type | Meaning |
| --- | --- | --- |
| `sequence`, `record_type`, `version` | `uint64`, `uint8`, `uint8` | Delivery order (starting at 0), record header type byte, and format version |
| `start_time_ns`, `end_time_ns` | `int64` | Timestamps in nanosecond units, derived from the client's microsecond values |
| `src_addr`, `dst_addr`, `protocol`, `src_port`, `dst_port` | `uint32` addresses, `uint8` protocol, `uint16` ports | Classic IPv4 five-tuple |
| `src_packets`, `dst_packets`, `src_bytes`, `dst_bytes` | `int64` | Directional counters from the metric DSR |
| `flow_valid`, `metrics_valid` | `bool` | IPv4 tuple available; metric counters available, respectively |
| `fidelity` | `uint8` | Index into `RecordBatch.fidelity_labels` |

**Choose the mask for the question.** An IPv6 flow with traffic counters has
`flow_valid=False` (no classic IPv4 tuple) and `metrics_valid=True`. Its bytes
belong in the sum above. Unavailable tuple and counter values are filled with
zero; the corresponding mask distinguishes a missing value from a measured zero.
IPv6 addresses, ICMPv6 echo IDs, and locality scores have no dedicated batch
columns in 5.2. Inspect those fields with `run()`.

**Batch size and ownership.** The C extension fills arrays with decoded values;
they are not zero-copy views of the input stream. `batch_size` limits rows
(default 65,536). The optional `raw` field, included by default, copies wire
bytes into one `uint8` array (`raw_data`), with `raw_offsets` and `raw_valid`
to locate each record. `batch.raw(i)` returns a `memoryview` into that array,
or `None` if the bytes are unavailable for that row. `max_bytes` limits this
raw buffer (default 8 MiB), not total memory. Batches remain usable after the
callback returns; process and release each one to keep memory use bounded.

## Runtime and compatibility

- Records arrive in input order. At end of input the reader delivers the final partial batch.
- One streaming reader or cached session owns the process-global parser.
  A cached session holds it until `close()`, including between page requests.
  Do not mix an active `Reader` with the legacy parser APIs.
- Use trusted, uncompressed Argus input in-process. For untrusted or malformed
  input use a subprocess: fatal errors in the native parser can terminate the
  host. Filter compilation forks, so run filtered reads in a subprocess if
  the host application is multithreaded.
- `argus_critic()` and `argus_match()` remain available for compatibility and
  emit deprecation warnings. Use `Reader` for new native ingestion.

For the implementation, see the [reader architecture](../ARCHITECTURE.md#python-library),
[Python API definitions](argusPython.i), and [native reader](argusPython_reader.c).
In a repository checkout with the regression fixtures, `make -C pythonlib test`
runs the [Reader tests](test/test_reader.py).
