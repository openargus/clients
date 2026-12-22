# Argus Python library

`argusPython.Reader` provides a binary path from a native Argus file, standard
input, or a live Argus TCP feed to NumPy. The Argus Clients 5.2 C parser
decodes records inside your Python process. You choose what your callback
receives:

| If you need to… | Use | What you get |
| --- | --- | --- |
| Sum counters, select rows, or build features | `run_batches(callback)` | Selected fields written directly into typed NumPy arrays, with optional wire bytes. No `ra` subprocess, CSV export, or JSON parsing. |
| Inspect a record, including fields without NumPy columns | `run(callback)` | One `Record` with its raw bytes when available, a wire-fidelity label, and the same decoded JSON entry as `radsrs`. |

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

## Quick start: count bytes in the bundled capture

Run this from the same top-level directory. The [sample capture](test/argus.2024.01.09.out)
is a native Argus file included in the distribution. The callback uses NumPy's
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

## What reaches NumPy?

`Reader.default_fields` lists the selectable fields in the `argus.python/1`
batch schema. Each numeric column is a one-dimensional NumPy array:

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

## Inspect individual records with `run()`

For example, to save the decoded UDP records from the same capture:

```python
from argusPython import Reader

with Reader(filter="udp") as reader, open("udp.jsonseq", "wb") as output:
    reader.add_file("pythonlib/test/argus.2024.01.09.out")
    reader.run(lambda record: output.write(record.json_seq))
```

Each `record.json_seq` is one framed RFC 7464 JSON entry with the wire record,
its data-specific records (DSRs) in wire order, and the canonical decoded view.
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

## Runtime and compatibility

- Both run methods deliver records in input order and return the number of
  records delivered. A final partial batch is delivered at end of input.
- Only one run can be active per process because the C parser has global
  state. Do not mix an active `Reader` with the legacy parser APIs.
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
