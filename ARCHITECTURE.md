# Argus Clients Architecture

This document describes the architecture of the Argus clients ecosystem - the tools for reading, processing, analyzing, and managing Argus flow data.

---

## System Overview

Argus clients provide a comprehensive suite of tools for flow data processing, analysis, and management.

```
┌────────────────────────────────────────────────────────────────────────┐
│                   Argus Clients Ecosystem                              │
├────────────────────────────────────────────────────────────────────────┤
│                                                                        │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │                    Core Processing Tools                        │   │
│  └─────────────────────────────────────────────────────────────────┘   │
│                                                                        │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐       │
│  │    ra       │ │  radump     │ │   rasort    │ │  ragrep     │       │
│  │  (viewer)   │ │ (inspect)   │ │  (sort)     │ │ (filter)    │       │
│  └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘       │
│                                                                        │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐       │
│  │ racluster   │ │   rasum     │ │  rahisto    │ │  rahosts    │       │
│  │(aggregate)  │ │ (summary)   │ │(histogram)  │ │ (resolve)   │       │
│  └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘       │
│                                                                        │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐       │
│  │ raconvert   │ │ ranonymize  │ │  ralabel    │ │  rastream   │       │
│  │ (convert)   │ │ (privacy)   │ │ (enrich)    │ │ (stream)    │       │
│  └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘       │
│                                                                        │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐       │
│  │   ragraph   │ │   rasql     │ │   radium    │ │  ramanage   │       │
│  │  (graph)    │ │  (SQL)      │ │  (monitor)  │ │ (archive)   │       │
│  └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘       │
│                                                                        │
└────────────────────────────────────────────────────────────────────────┘
```

---

## Component Architecture

### Core Client Library

| Component    | File                   | Lines | Responsibility                  |
|--------------|------------------------|-------|---------------------------------|
| Client Core  | `argus_client.c`       |  710K | Main client library, record I/O |
| Utilities    | `argus_util.c`         |  1.1M | Common utilities, formatting    |
| Output       | `argus_output.c`       |  235K | Output formatting, display      |
| Filter       | `argus_filter.c`       |   87K | Filter expression evaluation    |
| Code         | `argus_code.c`         |  172K | Data encoding/decoding          |
| Labeling     | `argus_label.c`        |  224K | Flow labeling, classification   |
| Import       | `argus_import.c`       |  185K | Import from other formats       |
| JSON         | `argus_json.c`         |   23K | JSON output support             |
| GeoIP        | `argus_label_geoip.c`  |   43K | Geographic IP lookup            |
| Auth         | `argus_auth.c`         |   20K | Authentication, encryption      |
| Grep         | `argus_grep.c`         |    5K | Pattern matching                |
| Timer        | `argus_timer.c`        |    9K | Time-based operations           |
| Event        | `argus_event.c`        |   31K | Event processing                |
| Parser       | `argus_parser.c`       |   12K | Command-line parsing            |
| Main         | `argus_main.c`         |   17K | Common main() logic             |
| Config       | `argus_clientconfig.c` |    5K | Client configuration            |
| Lockfile     | `argus_lockfile.c`     |    7K | Process locking                 |
| Split Mode   | `argus_split_mode.c`   |    9K | File splitting logic            |
| Time Parse   | `argus_parse_time.c`   |   20K | Time expression parsing         |

### Client Tools

| Tool          | File              | Lines | Purpose                     |
|---------------|-------------------|-------|-----------------------------|
| ra            | `ra.c`            |   31K | Main flow viewer/filter     |
| radump        | `radump.c`        |     - | File format inspection      |
| racluster     | `racluster.c`     |   54K | Flow aggregation/clustering |
| rasort        | `rasort.c`        |   18K | Sort flow records           |
| racount       | `racount.c`       |   42K | Count flows by criteria     |
| raconvert     | `raconvert.c`     |     - | Format conversion           |
| rasum         | `rasum.c`         |     - | Summary statistics          |
| rahisto       | `rahisto.c`       |     - | Histogram generation        |
| rahosts       | `rahosts.c`       |     - | Host resolution             |
| ragrep        | `ragrep.c`        |     - | Pattern filtering           |
| rafilter      | `rafilter.c`      |     - | Address filtering           |
| ralabel       | `ralabel.c`       |     - | Flow labeling               |
| ranonymize    | `ranonymize.c`    |   81K | Data anonymization          |
| rastream      | `rastream.c`      |   61K | Stream processing           |
| raevent       | `raevent.c`       |     - | Event processing            |
| rascore       | `rascore.c`       |     - | Scoring/anomaly detection   |
| rapolicy      | `rapolicy.c`      |     - | Policy enforcement          |
| rapath        | `rapath.c`        |     - | Path analysis               |
| ramatrix      | `ramatrix.c`      |     - | Traffic matrix              |
| rarpwatch     | `rarpwatch.c`     |     - | ARP monitoring              |
| radecode      | `radecode.c`      |     - | Packet decoding             |
| rabins        | `rabins.c`        |   54K | Process using time bins     |
| radbaserollup | `radbaserollup.c` |     - | Database aggregation        |
| raclique      | `raclique.c`      |     - | Clique detection            |
| raqsort       | `raqsort.c`       |     - | Quick sort                  |
| raservices    | `raservices.c`    |     - | Service identification      |
| raports       | `raports.c`       |     - | Port analysis               |
| radium        | `radium.c`        |   32K | Argus data redistribution   |
| radns         | `radns.c`         |     - | DNS processing              |
| radnsdb       | `radnsdb.c`       |     - | DNS database                |
| ramanage      | `ramanage.c`      |   61K | Archive management          |
| rasql         | `rasql.c`         |     - | SQL record reader           |
| rasqlinsert   | `rasqlinsert.c`   |     - | SQL record writer           |
| ragraph       | `ragraph.c`       |     - | Graph generation            |
| raplot        | `raplot.c`        |     - | Plot generation             |

### Common Libraries

| Component       | File        | Responsibility                 |
|-----------------|-------------|--------------------------------|
| Scanner         | `scanner.l` | Filter expression lexer        |
| Grammar         | `grammar.y` | Filter expression parser       |
| SHA1            | `sha1.c`    | SHA1 hashing                   |
| Ring Buffer     | `ring.c`    | Circular buffer implementation |
| Version         | `version.c` | Build version info             |

---

## Data Flow Architecture

### Flow Processing Pipeline

```
┌──────────────────────────────────────────────────────────────────────┐
│                       Client Processing Flow                         │
├──────────────────────────────────────────────────────────────────────┤
│                                                                      │
│  INPUT SOURCE                                                        │
│  ┌───────────────────────────────────────────────────────────────┐   │
│  │ • Argus flow file (/var/log/argus/*.argus)                    │   │
│  │ • Socket stream (live data from argus daemon)                 │   │
│  │ • Standard input (piped data)                                 │   │
│  │ • Compressed file (.gz)                                       │   │
│  └───────────────────────────┬───────────────────────────────────┘   │
│                              ▼                                       │
│  RECORD READING (argus_client.c)                                     │
│  ┌───────────────────────────────────────────────────────────────┐   │
│  │ • File header validation                                      │   │
│  │ • Record parsing (binary format)                              │   │
│  │ • DSR block extraction                                        │   │
│  │ • Format conversion (if needed)                               │   │
│  └───────────────────────────┬───────────────────────────────────┘   │
│                              ▼                                       │
│  FILTERING (argus_filter.c, argus_grep.c)                            │
│  ┌───────────────────────────────────────────────────────────────┐   │
│  │ • Time range filtering                                        │   │
│  │ • Address filtering (source/destination)                      │   │
│  │ • Protocol filtering                                          │   │
│  │ • Port filtering                                              │   │
│  │ • Pattern matching (grep)                                     │   │
│  └───────────────────────────┬───────────────────────────────────┘   │
│                              ▼                                       │
│  TRANSFORMATION (argus_util.c)                                       │
│  ┌───────────────────────────────────────────────────────────────┐   │
│  │ • Field selection                                             │   │
│  │ • Data enrichment (DNS, GeoIP)                                │   │
│  │ • Address anonymization                                       │   │
│  │ • Protocol decoding                                           │   │
│  │ • Labeling/classification                                     │   │
│  └───────────────────────────┬───────────────────────────────────┘   │
│                              ▼                                       │
│  AGGREGATION (racluster.c, rasum.c)                                  │
│  ┌───────────────────────────────────────────────────────────────┐   │
│  │ • Time-based aggregation                                      │   │
│  │ • Address-based clustering                                    │   │
│  │ • Protocol aggregation                                        │   │
│  │ • Statistical summaries                                       │   │
│  │ • Histogram generation                                        │   │
│  └───────────────────────────┬───────────────────────────────────┘   │
│                              ▼                                       │
│  OUTPUT FORMATTING (argus_output.c)                                  │
│  ┌───────────────────────────────────────────────────────────────┐   │
│  │ • Tabular display (default)                                   │   │
│  │ • CSV format                                                  │   │
│  │ • JSON format                                                 │   │
│  │ • Binary output                                               │   │
│  │ • Graph/plot data                                             │   │
│  │ • SQL insert statements                                       │   │
│  └───────────────────────────┬───────────────────────────────────┘   │
│                              ▼                                       │
│  OUTPUT DESTINATION                                                  │
│  ┌───────────────────────────────────────────────────────────────┐   │
│  │ • Standard output (terminal)                                  │   │
│  │ • File (with rotation)                                        │   │
│  │ • Database (MySQL, PostgreSQL)                                │   │
│  │ • Socket (stream to another process)                          │   │
│  │ • Graphing tool (gnuplot, etc.)                               │   │
│  └───────────────────────────────────────────────────────────────┘   │
│                                                                      │
└──────────────────────────────────────────────────────────────────────┘
```

---

## Tool Categories

### 1. Data Viewing & Filtering

| Tool           | Primary Use        | Key Options                     |
|----------------|--------------------|---------------------------------|
| ra             | View and filter    | `-o` (output fields),           |
|                | flows              | `-s` (sort), `-M` (format)      |
| radump         | tcpdump format     | `-v` (verbose),                 |
|                |                    | `-R` (raw)                      |
| ragrep         | Pattern matching   | `-s` (search field),            |
|                |                    | `-p` (pattern)                  |
| rafilter       | Address filtering  | `-s` (source),                  |
|                |                    | `-d` (destination)              |

### 2. Aggregation & Analysis

| Tool           | Primary Use        | Key Options                     |
|----------------|--------------------|---------------------------------|
| racluster      | Cluster flows      | `-n` (time window), `-k` (keys) |
| rasum          | Summary statistics | `-n` (interval), `-M` (format)  |
| rahisto        | Histograms         | `-k` (field), `-n` (buckets)    |
| racount        | Count flows        | `-k` (grouping), `-n` (limit)   |
| ramatrix       | Traffic matrix     | `-s` (source), `-d` (dest)      |

### 3. Data Transformation

| Tool           | Primary Use        | Key Options                     |
|----------------|--------------------|---------------------------------|
| raconvert      | Format conversion  | `-F` (input), `-f` (output)     |
| ranonymize     | Privacy protection | `-k` (key), `-s` (scope)        |
| ralabel        | Flow labeling      | `-l` (label file), `-m` (match) |
| rasort         | Sort records       | `-k` (key), `-r` (reverse)      |
| raqsort        | Quick sort         | `-k` (key), `-n` (limit)        |

### 4. Enrichment & Resolution

| Tool           | Primary Use        | Key Options                     |
|----------------|--------------------|---------------------------------|
| rahosts        | DNS resolution     | `-r` (resolve), `-R` (reverse)  |
| radns          | DNS analysis       | `-q` (query), `-a` (answer)     |
| ralabel        | Classification     | `-l` (labels), `-c` (config)    |
| raevent        | Event processing   | `-e` (event type)               |

### 5. Visualization & Reporting

| Tool           | Primary Use        | Key Options                     |
|----------------|--------------------|---------------------------------|
| ragraph        | Graph generation   | `-t` (type), `-o` (output)      |
| raplot         | Plot data          | `-f` (format), `-o` (output)    |
| rahisto        | Histograms         | `-k` (field), `-n` (buckets)    |
| raports        | Port analysis      | `-p` (ports), `-s` (summary)    |

### 6. Storage & Management

| Tool           | Primary Use        | Key Options                     |
|----------------|--------------------|---------------------------------|
| ramanage       | Archive management | `-a` (archive), `-r` (rotate)   |
| rasql          | SQL record reader  | `-r` (URI), `-M sql=` (filter)  |
| rasqlinsert    | SQL record writer  | `-w` (URI), `-m` (flow key)     |
| rastream       | Stream processing  | `-S` (socket), `-w` (write)     |
| radbaserollup  | DB aggregation     | `-t` (table), `-i` (interval)   |

### 7. Specialized Analysis

| Tool           | Primary Use        | Key Options                     |
|----------------|--------------------|---------------------------------|
| rapolicy       | Policy enforcement | `-p` (policy), `-a` (action)    |
| rascore        | Anomaly scoring    | `-m` (model), `-t` (threshold)  |
| rapath         | Path analysis      | `-i` (interface), `-n` (nodes)  |
| rarpwatch      | ARP monitoring     | `-i` (interface), `-w` (write)  |
| radium         | Record distribution| `-a` (auth), `-r` (req)         |
| rabins         | Binary analysis    | `-b` (binary), `-s` (stats)     |

---

## Language Bindings

### From a sensor record to client output

The shared reader validates a native record and decodes its data segment records (DSRs) into an in-memory flow. The two representations can differ. For example, direction correction can exchange endpoints and their counters in the decoded flow. The C and Python inspectors expose that decoded view alongside the original input bytes. The fidelity label `exact_native_v3_v5` describes those input bytes.

Relay output follows the configured processing policy. In the qualified ARP reply example, `radium` forwarded the original 128-byte record with correction off and wrote a 124-byte corrected record with correction on. Both inspectors could still return the original 128 bytes when reading the input. [Original-input and relay verification](https://github.com/openargus/clients/blob/17e6b796a28aaaebbf7581c6c9ca5527d29ada5a/development/releases/5.2.0/phase3-modified-raw.md#original-input-acceptance)

### Python Library

[`argusPython.Reader`](pythonlib/argusPython.i) uses the shared C client parser
for native files, stdin, and Argus TCP connections. There is one decode path:
`RaProcessRecord` in [argusPython.c](pythonlib/argusPython.c) passes each
accepted `ArgusRecordStruct` to `ArgusPythonReaderProcessRecord` in the
[native reader](pythonlib/argusPython_reader.c). The run method selects what
crosses into Python:

- **`run_batches(callback)` — typed columns.** `ArgusPythonReaderAppendBatch`
  reads the canonical flow and metric DSRs and writes the selected values
  directly into preallocated NumPy arrays through the NumPy C API. It sets
  `flow_valid` for a classic IPv4 tuple and `metrics_valid` independently for
  a metric DSR. If `raw` is selected, it also copies available wire bytes into
  one `uint8` array, with a validity mask and an offset for each row plus a
  final end offset. The batch path performs no JSON serialization.
- **`run(callback)` — record inspection.** `ArgusPythonReaderDeliverRecord`
  copies the available raw bytes and calls the [shared `radsrs` serializer](common/argus_radsrs.c).
  The callback receives a `Record` with the bytes, their fidelity label, the
  sequence number, and the JSON sequence entry. This is the path used by
  [the Python `radsrs` client](examples/radsrs/radsrs.py).
- **`aggregate(*keys)` and `start_live(*keys)`** maintain independent
  directed aggregation caches in C. The [OpenTUI worker](examples/opentui/worker.py)
  requests pages with `snapshot()` and uses `follow()` for live reports.
  For PostgreSQL and MySQL the worker reads native `rasql` output into a
  seekable capture so model changes can replay the same data.

On a batch flush, Python receives array views covering the populated rows and
raw bytes. The next batch gets fresh backing arrays, so previously delivered
views remain usable after the callback returns. `batch_size` bounds the row
count; `max_bytes` applies to the raw byte buffer rather than total memory.
The reader flushes a partial batch at the end of the run. A retained batch
keeps its backing arrays alive.

See the [Python library guide](pythonlib/README.md) to process a bundled capture
or a live feed, look up column types, and inspect fields without NumPy columns.

### Perl Library

```
perllib/
├── qosient/           # Perl module
│   └── argus.pm       # Argus Perl API
├── swig_ArgusParseTime.c  # SWIG bindings
└── swig_ArgusParseTime.i  # SWIG interface
```

---

## Build System

### Directory Structure

```
clients/
├── clients/           # Client tool source
│   ├── ra.c          # Main viewer
│   ├── racluster.c   # Aggregation
│   ├── radump.c      # File inspection
│   └── ...           # Other tools
├── common/            # Shared libraries
│   ├── argus_client.c    # Core client library
│   ├── argus_util.c      # Utilities
│   ├── argus_output.c    # Output formatting
│   ├── argus_label.c     # Labeling
│   ├── grammar.y         # Filter parser
│   └── scanner.l         # Filter lexer
├── include/           # Header files
│   ├── argus/         # Client-specific headers
│   └── *.h            # Protocol headers
├── bin/               # Compiled binaries
├── man/               # Manual pages
├── examples/          # Example configurations
│   ├── raconvert/     # Conversion examples
│   ├── radump/        # Inspection examples
│   └── ...            # Tool-specific examples
├── pythonlib/         # Python bindings
├── perllib/           # Perl bindings
└── pkg/               # Package files
```

### Build Process

```bash
./configure              # Detect system capabilities
make                     # Build all components
sudo make install        # Install to system
```

There is no `make check` target — this project does not have an automated test suite runnable via
the standard Autotools `check:` convention. Changes are verified via functional smoke testing against
real capture data (e.g. `ra`/`radump`/`radns` against a known-good `.argus` file) and, for the
`common/` record-parsing code, the fuzz-regression corpus under `security-review/fuzz/`.

---

## Configuration Architecture

### Common Configuration Files

The shared client startup code begins with compiled-in defaults and reads configuration files in this order:

1. Read the system configuration, `/etc/ra.conf`, if it exists.
2. If `ARGUSHOME` is set, also read `$ARGUSHOME/ra.conf` if it exists.
3. Read at most one personal configuration file, named `.rarc`. By default, look first for `$HOME/.rarc` (normally `~/.rarc`), then for `$ARGUSHOME/.rarc` if the first file is absent and `ARGUSHOME` is set. Setting `ARGUSPATH` replaces this search: its value is a colon-separated list of directories, searched from left to right for the first `.rarc`. To include the home directory in that search, include `$HOME` in the list.

The client then processes command-line options. For an isolated run, use `ra -X -F ./analysis.conf -r flows.argus`. The `-X` skips automatic configuration and clears settings at that point in argument processing. The following `-F` loads the specified file. Using `-F` alone loads the file after the automatic configuration.

[Shared startup code](common/argus_util.c) · [Personal configuration search order](include/argus_util.h) · [Example client configuration](support/Config/rarc)

---

## Performance Characteristics

### Tool Performance

| Tool           | Throughput    | Memory    | Notes                    |
|----------------|---------------|--------------------------------------|
| ra             | 100K+ r/s     |  50-500MB | Depends on filters       |
| radump         | 50K+ r/s      |  10-100MB | Raw format parsing       |
| racluster      | 50K+ r/s      | 100MB-2GB | Depends on aggregation   |
| rasum          | 200K+ r/s     |  50-200MB | Simple aggregation       |
| raconvert      | 100K+ r/s     |  50-100MB | Format conversion        |

### Optimization Strategies

1. Streaming Processing
   - Process records one at a time
   - Minimize memory footprint
   - Pipeline tools with pipes

2. Indexing
   - Use time-based indexes for random access
   - Pre-compute aggregations

3. Parallel Processing
   - Multiple tools can run in parallel
   - Split large files for concurrent processing

---

## Integration Points

### With Argus Daemon

```
┌───────────────┐          ┌──────────────┐
│     argus     │─────────►│      ra      │
│      (C)      │  stream  │   (Clients)  │
│               │          │              │
│  File Output  │─────────►│    radump    │
└───────────────┘          └──────────────┘
```

### With External Systems

- Database clients include rasql and rasqlinsert with MySQL and [PostgreSQL](examples/ramysql/POSTGRESQL.md) drivers.
- Graphing: gnuplot via ragraph/raplot
- SIEM: Syslog, CEF output via raconvert
- Python: Data analysis via Python bindings
- Perl: Custom processing via Perl bindings

---

## Related Documentation

- [Argus sensor architecture](https://github.com/openargus/argus/blob/main/ARCHITECTURE.md)
- [Client release notes and upgrade guidance](RELEASE_NOTES.md)
- [Build instructions](INSTALL)
- [Python Reader API and examples](pythonlib/README.md)
- [Endpoint locality and migration](docs/locality.md)
- [Record inspector usage](examples/radsrs/README)
