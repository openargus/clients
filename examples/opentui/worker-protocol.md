# OpenTUI worker interface

Start `python3 worker.py [--input-filter EXPR] -- FILE ...` for files or `python3 worker.py -S HOST[:PORT] [--input-filter EXPR]` for one server. The worker owns one process-global parser and all native aggregate records until session close. Standard input and output carry one UTF-8 JSON object per line; diagnostics go to stderr. Close stdin to end the session. The terminal also terminates its child on quit during a blocked connection attempt.

* **`ready`** arrives after file EOF or after live model allocation, before the first connection attempt. `sources`, `source_type`, `models` (ID → native key), `input_filter`, `correction`, `idle_seconds`, and `capacity` describe the observation. `records` counts accepted flow inputs once, regardless of model count. `fields` is the native print vocabulary. `startup_fields` and `startup_warning` are optional presentation defaults. The `flows` and `host-pairs` model IDs refer to caches, not tabs.
* **Page request:** `{"op":"page","model":"flows","filter":"udp","sort":"pkts","offset":0,"limit":20,"fields":["saddr","daddr","spkts"]}`. `filter` is applied to aggregate records. `op` defaults to `page`; a legacy numeric `index` can be used instead of `model`. The response has `type:"page"`, `cached`, `matched`, ordered `rows` of field/value objects, and optional `colors` aligned with the rows. Values are native-formatted strings, including counters. A page contains at most 1,024 rows. A bad request returns `type:"error"` with `message` and leaves the models intact.
* **Live status:** `{"op":"status"}` requests the same metadata included on every live page: `records`, `reported_at` (Unix wall-clock seconds), `state`, `connections` (successful handshakes), `detail`, `local_filter_fallback`, `expired`, and `evicted`. The last two count entries removed across all models. Row timestamps describe record event time. Idle age uses the native queue's last update time. A reconnect can leave a gap or redeliver records; the reader retains caches and does not deduplicate observations.

Requests and replies are ordered. A consumer sends one request and reads its reply before sending another. There is no per-record NDJSON stream. The native Argus read loop calls the report handler on connection and on its 500 ms timer (also during silence; socket polling can add up to 500 ms). The reader thread snapshots at most one request at a boundary; ingestion resumes as soon as that owned page has been constructed. A separate pipe thread writes the reply, so a slow terminal cannot accumulate reports or stall ingest on an output write. During backoff, requests are serviced against the surviving cache. A blocking native handshake may delay the next reply.

### Model control and selection

`ready.sort_fields` lists the native sorter vocabulary. A page accepts a space-separated `sort` list and `reverse`. With `identify:true`, the reply includes its actual `offset` and `top_key`, an opaque hex encoding of the native key bytes. Send `anchor:top_key` to move the start of the page with that key as its rank changes. If the key is absent the requested offset is used. Keys are scoped to one model and generation.

`{"op":"model","model":"flows","key":"sid saddr"}` replaces only that model; it does not name a visual tab. File replay finishes before the new cache is installed; a live replacement starts with the next observation. `ready.model_config`, subsequent page `config`, and the control `result` identify the key, generation, time of change, and accepted input count before this generation began (`from_record`). `{"op":"export","model":"flows","path":"out.argus","filter":"udp","sort":"bytes"}` atomically publishes a new capture. Both commands return `result` or `error` and are executed once per request. Explicit file replay, projection sorting, and export are synchronous operations at the reader boundary; a large export can delay ingestion.

### Stored source capabilities

Model requests accept optional `key`, `filter` and `label`; omitted settings keep their values. The native aggregator filters input before merging and labels its own record copies. Its full configuration appears in `model_config` and each page's `config`. Page requests accept optional `search` and `backwards`: search native-formatted values one row beyond `anchor` (or `offset`), wrap once, return `found` and the resulting page. A miss leaves the start unchanged.

Stored sessions accept `-t RANGE` at startup and `{"op":"time","range":"2024/01/09.10:00+1h"}` after startup. An empty range clears the selection. All model generations are rebuilt together in input order using the native `ra -t` intersection test before aggregation. Changes take effect only after successful replay. `time_window` in `ready`, pages and time results is null or contains the original expression, resolved `start_us` and `end_us` (Unix microseconds), and the native `wildcard_mask`. Relative expressions resolve at selection time; changing a single model retains those resolved bounds.

`ready.source_info` describes each source in input order: `type` (`file`, `gzip`, `bzip2`, `xz`, `mysql`, or `server`), `name`, and `replayable`. File-backed inputs include byte size and modification time in nanoseconds. Materialized inputs include the SHA-256 of the native capture supplied to the reader. Database names omit user information. SQL uses the native Argus `rasql -M nocreate` reader; Python does not parse or synthesize binary records. Compression uses the Python standard library codecs. `Reader.add_fd()` retains a seekable descriptor so temporary captures survive view/model changes but disappear when the worker closes. A zero-length staged SQL result represents an empty table.

`python3 examples/opentui/test_sources.py` compares mixed compressed/plain collections and model replay. `ARGUS_TEST_MYSQL=1 python3 examples/opentui/test_sources.py` also creates a disposable socket-only MySQL instance and verifies both model pages and replay against equivalent files using a SELECT-only account. This optional integration test requires `mysqld`, `mysql` and `rasql`.

## Live checkpoint validation

`make -C pythonlib test` checks two bursts on one loopback connection against both complete file models, bounded capacity and expiry during silence. File parity is independently checked with `racluster -M nocorrect`. `bun test` in this directory checks typed input during live updates, display pause, continued acquisition and recovery, as well as the original file workflows.

On the development macOS host, each fresh worker received `pythonlib/test/argus.2024.01.09.out` 100 times over one loopback connection (1,096,800 accepted flows). Idle expiry was off; capacity was 65,536 per model. Each report requested a 50-row page of the flow model. Peak RSS includes the Python interpreter, native caches, and loopback sender in the benchmark process.

| Models | Flows/s | Peak RSS (MiB) | Slowest page construction (ms) |
| ---: | ---: | ---: | ---: |
| 1 | 247,548 | 913.0 | 1.15 |
| 2 | 139,492 | 930.8 | 1.18 |
| 4 | 77,036 | 939.0 | 1.30 |

Reproduce from the repository root: `PYTHONPATH=pythonlib python3 pythonlib/test/bench_live.py 2` (also run with `1` and `4`). On the one-model run, one pass peaked at 910.6 MiB versus 913.0 MiB after 100 passes over the same key set. These are record-count bounds and sample measurements, not a byte limit or an end-to-end latency guarantee.

On the same development host, a stored two-model read of the sample took 144 ms; a missing literal searched across all eight default fields on 10,968 flow aggregates in 21 ms. Replaying the `2024/01/09.10:00+1h` selection took 27 ms (383 inputs in the development timezone). These timings include projection or replay work in `Reader`, not terminal rendering.
