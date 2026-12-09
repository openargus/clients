# `ratop` workflow coverage

Status describes the operator-visible OpenTUI implementation. References: [`ratop(1)`](../../man/man1/ratop.1), the [command handlers and built-in help](../ratop/racurses.c), and the [native client](../ratop/raclient.c). Git checkpoint `bb49622` preserves the original matrix for the file-only `ab932aa` baseline.

| Workflow | Status | Operator-visible behavior and remaining differences |
| --- | --- | --- |
| Read completed captures | Supported | Positional files or `-r`; plain, gzip, bzip2 and xz captures may be mixed in argument order. Both models see each input in a single pass. |
| Read database records | Supported for MySQL BLOB tables | `-r mysql://host/db/table` retrieves native records through the Argus SQL client. The resulting capture is replayable. No arbitrary SQL, table rotation, or live database tailing. |
| Manage live sources | Partial | `-S host[:port]` uses the native reader, with connection state, retries and continuous caches. No interactive connect/drop or simultaneous servers. |
| Browse independent models | Supported | Flow and host-pair caches share one input; Flows and Flow volume share one model. Each view has independent columns, filter, ranking and position. |
| Change aggregation (`:m`, `-M`) | Partial | `:m` replaces one model and updates its generation for all referencing views. Stored input replays; live input starts at the next observation. Six directed key components are supported. Matrix, address masks, reverse-flow correction and other parser-wide modes are not exposed. |
| Apply display, local and remote filters | Partial | `:f display` or `/` changes only the view. `:f model` changes one model's input filter. `-- EXPR` is a source input filter: on a server it is also requested remotely with native local fallback. No interactive replacement of the remote filter. |
| Choose fields and formatting | Partial | `:s`/`:F` replace, append, insert, remove or set display widths. Values use native printers. Custom printf formats, field index expressions and interactive name/precision controls are absent. |
| Rank records | Supported for native sort keywords | `:P` takes ordered sort keys, `:v` reverses order; `s` remains a packet/byte shortcut. No sort address-prefix modifiers. |
| Load operator defaults | Partial | Opening Flows honors `RA_FIELD_SPECIFIER` in `~/.rarc`. Other directives such as `RA_SORT_ALGORITHMS` are not loaded. |
| Color and label records | Partial | Ordered native `~/.racolor.conf` matches include `cont` and visible-field overrides. `:label` enriches a model's records before merging; labels survive export. Local-address coloring and event correlation are absent. |
| Navigate and inspect | Partial | Arrows, `j`/`k`, pages, native-key anchoring and Enter/Esc detail inspection. `:search`, `?` and `n`/`N` find literal text in displayed fields. `/` remains the display filter; regex search is not supported. |
| Monitor status and use help | Partial | Source, connection state, counts, visible range and retention losses. `:info` shows model settings, generation and source provenance. `:h` opens paged help. No interactive debug levels. |
| Expire, refresh and pause | Supported for live caches | `:T` changes a model's arrival-idle timeout and optional entry bound at a native report boundary. `\` pauses automatic display refresh only. `:u` changes the display cadence independently of reporting. |
| Historical time controls | Supported for replayable sources | `-t` and `:t` select before modeling. `:U` starts native event-time playback, changes speed in flight, or finishes unpaced at zero. `:u` changes display cadence. Seek is a sequential replay over the captured sources; SQL time predicates are not pushed to the database. |
| Write native Argus records | Supported | `:w FILE` exports the complete filtered, sorted projection as native records. Atomically creates a new capture; never overwrites an existing file. |

## Native binding decisions and evidence

The baseline `Reader.run()` could stream raw records from a server, but `aggregate()` rejected servers and `snapshot()` retained a sorted array of pointers into a completed cache. The live increment added `start_live()`/`follow()` and reused the native Argus timeout to publish consistent pages. Cache mutation invalidates the projection. The model-change increment replays into a replacement *before* releasing the previous cache, and uses the native key bytes for selection. The source increment added a seekable descriptor to `Reader`; this allows compressed and SQL sources to replay without a second query or a second parser.

The [worker interface and benchmark](worker-protocol.md) specify model identity, provenance, event versus arrival time, and retention bounds. The [native suite](../../pythonlib/test/test_reader.py) compares file models with `racluster -M nocorrect`, reopens binary exports with `ra`, and compares both live models before/after EOF with file results. The [terminal suite](client.test.ts) exercises interaction during live changes and pause. The [stored-source suite](test_sources.py) checks equivalent rows after decompression, SQL materialization, and model replay.

In a controlling terminal, `bin/ratop -X -n -s saddr daddr proto pkts bytes -r security-review/regression-tests/fixtures/valid_v5_record.argus` displayed one UDP flow. Its interactive `:w` capture and the OpenTUI `flows` export both reopened with `ra -X -n -L -1 -c , -s saddr daddr proto pkts bytes` as `30.0.0.2,1.1.1.1,udp,1,60`. This checks an operator round trip; it does not imply byte-identical capture headers or parity for every curses command.
