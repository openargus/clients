# OpenTUI worker interface

Start `python3 worker.py [--input-filter EXPR] -- FILE ...` for files or `python3 worker.py -S HOST[:PORT] [--input-filter EXPR]` for one server. The worker owns one process-global parser and all native aggregate records until session close. Standard input and output carry one UTF-8 JSON object per line; diagnostics go to stderr. Close stdin to end the session. The terminal also terminates its child on quit during a blocked connection attempt.

* **`ready`** arrives after file EOF or after live model allocation, before the first connection attempt. `sources`, `source_type`, `models` (ID → native key), `input_filter`, `correction`, `idle_seconds`, and `capacity` describe the observation. `records` counts accepted flow inputs once, regardless of model count. `fields` is the native print vocabulary. `startup_fields` and `startup_warning` are optional presentation defaults. The `flows` and `host-pairs` model IDs refer to caches, not tabs.
* **Page request:** `{"op":"page","model":"flows","filter":"udp","sort":"pkts","offset":0,"limit":20,"fields":["saddr","daddr","spkts"]}`. `filter` is applied to aggregate records. `op` defaults to `page`; a legacy numeric `index` can be used instead of `model`. The response has `type:"page"`, `cached`, `matched`, ordered `rows` of field/value objects, and optional `colors` aligned with the rows. Values are native-formatted strings, including counters. A page contains at most 1,024 rows. A bad request returns `type:"error"` with `message` and leaves the models intact.
* **Live status:** `{"op":"status"}` requests the same metadata included on every live page: `records`, `reported_at` (Unix wall-clock seconds), `state`, `connections` (successful handshakes), `detail`, `local_filter_fallback`, `expired`, and `evicted`. The last two count entries removed across all models. Row timestamps describe record event time. Idle age uses the native queue's last update time. A reconnect can leave a gap or redeliver records; the reader retains caches and does not deduplicate observations.

Requests and replies are ordered. A consumer sends one request and reads its reply before sending another. There is no per-record NDJSON stream. The native Argus read loop calls the report handler on connection and on its 500 ms timer (also during silence; socket polling can add up to 500 ms). The reader thread snapshots at most one request at a boundary; ingestion resumes as soon as that owned page has been constructed. A separate pipe thread writes the reply, so a slow terminal cannot accumulate reports or stall ingest on an output write. During backoff, requests are serviced against the surviving cache. A blocking native handshake may delay the next reply.

### Model control and selection

[`rabehave-tui`](rabehave.md) uses this protocol with a single model named
`comparison`. Page and export requests add a `view` of `all`, `baseline`, `missing`,
`new`, `anomalous` or `normal`. The ready reply and successful model changes
include `baseline_info`. A new key reloads the original baseline sources
before replacing the model. Page replies include the number of baseline keys
in `baseline`, the original reference record count in `inputs`, global
`counts` by state, `profiled` coverage and per-row `details`. The native
cache supplies the selected record for sorting, filtering and binary export.

`all` includes every distinct key from either cache and defaults to
`state pkts`. The comparison worker accepts `state` or `compare` to order
normal, new, anomalous and missing, and `score` for descending numeric
scores. `flowstate` and `flowscore` select the underlying Argus print fields.
The other tabs default to `pkts`. Supply `-X` to either worker to skip
`~/.rarc`.

`ready.flow_options` lists the ordered locality and direction settings as
`[name, value]` pairs. `ready.correction` reports the resulting native
correction flag. Both workers use the same input policy. Loading and
reloading a comparison reference skips that policy and socket correlation.
Site locality and group lookup also skip reference rows on mixed pages.

For `ratop-tui`, `ready.color_support` reports whether record colors are
active. When enabled, `ready.color_config` is the loaded path or `null`
for address defaults alone. Each `page.colors` string contains address
defaults followed by matched [color rules](README.md#color-rules), in
application order, e.g. `saddr:CYAN;proto,sport:WHITE;sport:BLUE+DIM`.
An empty string uses the neutral palette. With colors disabled the worker
omits `page.colors`. `-M nocolor` disables colors independently of `-X`.

`ready.correlate_events` reports the session's `RA_CORRELATE_EVENTS` setting. Pages include `lsof_reports` (recognized reports after native source/time filtering) and `socket_entries` (distinct retained sockets across both directions). Neither events nor socket rows count toward `records`, flow packet/byte counts, or flow idle time. Socket matching uses the native `sid saddr daddr proto sport dport` key. Only models retaining that full key receive task labels. Events may precede or follow flows, including across stored files. No synthetic flows enter a model. Changes invalidate the display projection, so searches, colors, filters, and exports read the enriched native record.

Live event state uses the session's original `idle_seconds` and `capacity` and survives reconnect with the same expiry rules. `:T` affects a flow model only. Stored replay and model replacement rebuild event state from the selected input; a failed read retains the prior results. Stored socket matches span the selected window; flow labels describe observed owners rather than a time-resolved process history.

`ready.sort_fields` lists the native sorter vocabulary. A page accepts a space-separated `sort` list and `reverse`. With `identify:true`, the reply includes its actual `offset` and `top_key`, an opaque hex encoding of the native key bytes. A nonempty identified page also includes `top_time.start_us` and `top_time.end_us` (native event timestamps in Unix microseconds, shown in record inspection). Send `anchor:top_key` to move the start of the page with that key as its rank changes. If the key is absent the requested offset is used. Keys are scoped to one model and generation.

`{"op":"model","model":"flows","key":"sid saddr"}` replaces only that model; it does not name a visual tab. File replay finishes before the new cache is installed; a live replacement starts with the next observation. `ready.model_config`, subsequent page `config`, and the control `result` identify the key, generation, time of change, and accepted input count before this generation began (`from_record`). `{"op":"export","model":"flows","path":"out.argus","filter":"udp","sort":"bytes"}` atomically publishes a new capture. Both commands return `result` or `error` and are executed once per request. Explicit file replay, projection sorting, and export are synchronous operations at the reader boundary; a large export can delay ingestion.

Model requests accept optional `key`, `filter` and `label`; omitted settings keep their values. The native aggregator filters input before merging and labels its own record copies. Its full configuration appears in `model_config` and each page's `config`. Page requests accept optional `search` and `backwards`: search native-formatted values one row beyond `anchor` (or `offset`), wrap once, return `found` and the resulting page. A miss leaves the start unchanged.

`{"op":"retention","model":"host-pairs","idle_seconds":120,"capacity":32768}` changes live limits without replacing the cache or advancing the model generation. Omitted values retain their current settings; zero idle disables expiry. Eviction to a lower limit happens before the reply. Live model configurations include the effective limits, `retention_changed_at`, and `retention_from_record`. Policies survive key changes and reconnect. `ready.idle_seconds` and `ready.capacity` are the session defaults. Exact replay of a live session requires a separately captured stream and its arrival timing; the bounded model cache is not an input journal.

### Stored source capabilities

Stored sessions accept `-t RANGE` at startup and `{"op":"time","range":"2024/01/09.10:00+1h"}` after startup. An empty range clears the selection. All model generations are rebuilt together in input order using the native `ra -t` intersection test before aggregation. Changes take effect only after successful replay. `time_window` in `ready`, pages and time results is null or contains the original expression, resolved `start_us` and `end_us` (Unix microseconds), and the native `wildcard_mask`. Relative expressions resolve at selection time; changing a single model retains those resolved bounds.

`{"op":"play","rate":10}` starts replay of the already resolved window (or changes speed in flight). The start reply reports new model generations; `status` and page replies include `replay_state` (`Playing`, `Complete` or `Failed`), accepted `records`, and during playback `event_time_us` and `rate`. Read any number of pages between speed changes. Zero disables further pacing. The native `RaScheduleRecord` loop reports during event-time gaps, and a single pipe exchange buffers at most one reply. A read failure restores the prior complete cache and configuration. Playback uses sequential source order and native timestamps, not an index or a synthetic timeline. Cached SQL bytes are reused; queries are never reissued for playback or a time change.

`ready.source_info` describes each source in input order: `type` (`file`, `gzip`, `bzip2`, `xz`, `mysql`, `postgres`, or `server`), `name`, and `replayable`. File-backed inputs include byte size and modification time in nanoseconds. Materialized inputs include the SHA-256 of the native capture supplied to the reader. Database names omit user information and connection options. Both `postgres://` and `postgresql://` yield type `postgres`. SQL uses the native Argus `rasql -M nocreate` reader; Python does not parse or synthesize binary records. Compression uses the Python standard library codecs. `Reader.add_fd()` retains a seekable descriptor so temporary captures survive view/model changes but disappear when the worker closes. A zero-length staged SQL result represents an empty table.

Run `python3 examples/opentui/test_sources.py` to check mixed compressed/plain collections, model replay and SQL source validation. Set either or both flags to include disposable socket-only servers with SELECT-only readers.

| Flag | Required tools | Native input |
| --- | --- | --- |
| `ARGUS_TEST_POSTGRES=1` | `initdb`, `pg_ctl`, `psql`, `rasqlinsert`, `rasql` | PostgreSQL `bytea` with default and explicit schemas |
| `ARGUS_TEST_MYSQL=1` | `mysqld`, `mysql`, `rasql` | MySQL `BLOB` |

The unfiltered day sample produces 10,968 rows for `sid saddr daddr proto sport dport` and 986 for `sid saddr daddr`. Each SQL test compares every page against the file, then repeats the comparison after a time-window change. The native suite independently compares file projections with live loopback and `racluster -M nocorrect`.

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

With independently configurable live retention enabled, the 1/2/4-model rerun handled 213,531 / 131,180 / 76,957 flows/s at 913.8 / 930.8 / 938.9 MiB peak RSS. Worst 50-row snapshot construction was 2.54 / 1.45 / 1.57 ms. For the actual NDJSON boundary run `PYTHONPATH=pythonlib python3 pythonlib/test/bench_live.py worker`: over 1,096,800 observations, 17 alternating two-model page requests took 499.5 ms median and 500.7 ms maximum from flush through decoded reply. This includes waiting for the next native report, but not the terminal's own refresh interval.
