# `ratop` workflow coverage

Baseline: `opentui` at `ab932aa`. Status describes what an operator can do **in the OpenTUI client**. A feature available only in C or Python does not count as UI support. References: [`ratop(1)`](../../man/man1/ratop.1), the [command handlers and built-in help](../ratop/racurses.c), and the [native client](../ratop/raclient.c).

**Changes since this baseline:** `-S` now connects one server to both models, with periodic reports, arrival-idle expiry, a per-model capacity, automatic reconnect, and display pause. `-- EXPR` selects input records for files or a server. Native model IDs, provenance, and report boundaries are documented in the [worker interface](worker-protocol.md). Interactive connect/drop, changing the input filter on a running live session, and arbitrary reporting policies remain open.

The operator-command increment adds `:P`, `:v`, `:f display`, `:h`, native-key record inspection, `:m` model replacement, and native `:w` export. The baseline rows below are retained for comparison. Model edits support the six independent directed key fields in the binding; direction correction, matrix modes, and custom print formats remain differences from `ratop`.

| Workflow | Status | Operator-visible behavior or gap |
| --- | --- | --- |
| Read one or more completed, uncompressed captures | Supported | Supply positional paths in order. One reader feeds both native aggregations; the first page appears after the last file reaches EOF. |
| Change files, open a directory recursively, or replay | Missing | No interactive `:r`/`:R`, time-range selection (`:t`), or playback rate (`:U`). |
| Connect to and manage a live source (`-S`, `:S`/`:c`, `:d`) | Missing | The Python reader can stream native records from a server, but the UI accepts only file paths. There is no connection, reconnect, or disconnect workflow. |
| Process compressed captures or database records | Missing | The reader explicitly rejects compressed files. `ratop` has a conditional MySQL path that passes binary records to `ArgusHandleRecord`; the Python reader exposes no database source. |
| Browse cumulative flow and host-pair aggregates | Supported | Directed flow and host-pair keys share one input pass. Two flow tabs share one cache. Each tab retains its columns, filter, ranking, and scroll offset. |
| Configure the model (`-m`, `:m`, `-M`) | Partial | The two keys are fixed in the worker. The native binding accepts combinations of six key fields; the UI cannot change them, choose direction correction, or rebuild a model by replaying a capture. |
| Apply display, local input, and remote filters (`:f`) | Partial | `/` applies a native **display** filter to the active view's aggregates. It does not alter either cache. The UI has no pre-aggregation input filter or remote-filter control. |
| Select and format fields (`:s`, `:F`) | Partial | Replace, insert, append, remove, set width, or edit the current list. Field values come from native printers. Custom printf formats, index expressions, and interactive precision/name-format controls are absent. |
| Rank records (`:P`, `:v`) | Partial | `s` toggles descending packet/byte ranking per view. No general sort field list or reverse-order control. |
| Load operator defaults | Partial | The opening Flows view honors `RA_FIELD_SPECIFIER` in `~/.rarc`. Other directives, including `RA_SORT_ALGORITHMS`, are not loaded. |
| Color and label records | Partial | The native color labeler evaluates ordered `~/.racolor.conf` rules against aggregates, including `cont` and field overrides. Existing labels can be displayed. Interactive enrichment, `RA_LOCAL` address coloring, and event correlation are absent. |
| Navigate, search, select, and inspect | Partial | Arrow and page keys move the view. There is no selected record identity, detail view, or forward/backward text search. `ratop` uses `/` for search; OpenTUI currently uses it for display filtering. |
| Monitor session state and consult help | Partial | Sidebar shows files, counts, visible range, sort, and filter; the command area shows key hints. No live input rate, connection state, or `:h` help screen. |
| Refresh, expire, and pause | Missing | File caches live until reader close. No periodic native reports, configurable refresh (`:u`) or idle timeout (`:T`), or pause/resume control. |
| Write native Argus records (`:w`) | Missing | Pages contain formatted cells. `ratop` writes binary aggregates using `ArgusGenerateRecord` and `ArgusWriteNewLogfile`; the UI has no export command. |

## Implementation order and verification

1. **Live processing (M3): prove two models update before disconnect.** [`ArgusPythonReaderRunServer`](../../pythonlib/argusPython_reader.c) already handles a native server connection and remote-filter rejection. `aggregate()` rejects servers, and `snapshot()` requires aggregation to have finished. Its sorted view retains pointers into the aggregate queue. Live reporting needs a consistent page while records merge, reorder, or expire; the file projection cannot simply be reused across mutations. The Python client's `ArgusClientTimeout` and `RaSendArgusRecord` are currently stubs in [`argusPython.c`](../../pythonlib/argusPython.c).

   First acceptance case: send a capture through **one** loopback connection in two bursts, keeping the server open between bursts. Observe both models before EOF, then compare their final rows with file processing using the same keys, correction mode, and expiration policy. The existing [reader tests](../../pythonlib/test/test_reader.py) separately establish file aggregation parity with `racluster -M nocorrect` and raw TCP delivery; neither proves live aggregation. Also exercise a quiet connection, display pause while ingestion continues, slow rendering, expiry under key churn, and disconnect/reconnect. Measure resident record counts and queued reports; the 1,024-row page limit only bounds one response.

2. **Operational parity (M4): preserve filter scope and record identity.** Prioritize `:f display` and input-filter controls, native sort selection, and stable selection across reordering before text search and inspection. Verify that display edits leave cache totals unchanged. For a model change, compare replay of a seekable capture with a fresh native run; a non-replayable source cannot reconstruct an earlier key from a coarser aggregate. Verify binary export by reopening the output with a native Argus client.

3. **Source parity (M5): use one reference capture across input types.** Compare the same native records as one file, an ordered file collection, a compressed capture, a server stream, and database record blobs. Hold keys, filters, time range, and expiry policy fixed. Check complete aggregate rows and counts, not just the displayed page. Test EOF, replay/seek availability, and source failures separately for each source.
