%module argusPython

%include "typemaps.i"
%apply int *OUTPUT {int *start, int *end};

%{
#define SWIG_FILE_WITH_INIT
#define PY_ARRAY_UNIQUE_SYMBOL ARGUS_PYTHON_ARRAY_API
#include "argusPython.h"
#include "argusPython_reader.h"
int argusInit (void);
int readArgusData (char *datafile);
int setArgusSchema (char *titles);
int setArgusBaseline (char *baseline);
PyObject *argus_critic (PyObject *y_true, PyObject *y_pred);
PyObject *argus_match (PyObject *y_true);
int argustime (char *time_string, int *start, int *end);
PyObject *argus_reader_open(char *filter, PyObject *fields, unsigned long batch_size, unsigned long max_bytes);
int argus_reader_close(PyObject *reader);
int argus_reader_set_filter(PyObject *reader, char *filter);
int argus_reader_add_file(PyObject *reader, char *path);
int argus_reader_add_stdin(PyObject *reader);
int argus_reader_add_server(PyObject *reader, char *server);
PyObject *argus_reader_run(PyObject *reader, PyObject *callback);
PyObject *argus_reader_run_batches(PyObject *reader, PyObject *callback);
int argus_reader_remote_filter_fallback(PyObject *reader);
%}

%include "numpy.i"

%init %{
    if (_import_array() < 0)
        return -1;
%}

%exception {
    $action
    if (PyErr_Occurred())
        SWIG_fail;
}

int argusInit (void);
int readArgusData (char *datafile);
int setArgusSchema (char *titles);
int setArgusBaseline (char *baseline);
PyObject *argus_critic (PyObject *y_true, PyObject *y_pred);
PyObject *argus_match (PyObject *y_true);
int argustime (char *time_string, int *start, int *end);

%rename(_argus_reader_open) argus_reader_open;
%rename(_argus_reader_close) argus_reader_close;
%rename(_argus_reader_set_filter) argus_reader_set_filter;
%rename(_argus_reader_add_file) argus_reader_add_file;
%rename(_argus_reader_add_fd) argus_reader_add_fd;
%rename(_argus_reader_add_stdin) argus_reader_add_stdin;
%rename(_argus_reader_add_server) argus_reader_add_server;
%rename(_argus_reader_run) argus_reader_run;
%rename(_argus_reader_run_keyed) argus_reader_run_keyed;
%rename(_argus_reader_run_batches) argus_reader_run_batches;
%rename(_argus_reader_remote_filter_fallback) argus_reader_remote_filter_fallback;
%rename(_argus_reader_baseline) argus_reader_baseline;
%rename(_argus_reader_latest) argus_reader_latest;
%rename(_argus_reader_select) argus_reader_select;
%rename(_argus_reader_aggregate) argus_reader_aggregate;
%rename(_argus_reader_replay) argus_reader_replay;
%rename(_argus_reader_time_window) argus_reader_time_window;
%rename(_argus_reader_correction) argus_reader_correction;
%rename(_argus_reader_start_live) argus_reader_start_live;
%rename(_argus_reader_follow) argus_reader_follow;
%rename(_argus_reader_replace_model) argus_reader_replace_model;
%rename(_argus_reader_live_status) argus_reader_live_status;
%rename(_argus_reader_set_retention) argus_reader_set_retention;
%rename(_argus_reader_set_color_config) argus_reader_set_color_config;
%rename(_argus_reader_print_fields) argus_reader_print_fields;
%rename(_argus_reader_sort_fields) argus_reader_sort_fields;
%rename(_argus_reader_export) argus_reader_export;
%rename(_argus_reader_snapshot) argus_reader_snapshot;

PyObject *argus_reader_open(char *filter, PyObject *fields, unsigned long batch_size, unsigned long max_bytes);
int argus_reader_close(PyObject *reader);
int argus_reader_set_filter(PyObject *reader, char *filter);
int argus_reader_add_file(PyObject *reader, char *path);
int argus_reader_add_fd(PyObject *reader, int fd, char *label);
int argus_reader_add_stdin(PyObject *reader);
int argus_reader_add_server(PyObject *reader, char *server);
PyObject *argus_reader_run(PyObject *reader, PyObject *callback);
PyObject *argus_reader_run_keyed(PyObject *reader, PyObject *key, PyObject *names, PyObject *callback);
PyObject *argus_reader_run_batches(PyObject *reader, PyObject *callback);
int argus_reader_remote_filter_fallback(PyObject *reader);

PyObject *argus_reader_baseline(PyObject *reader, PyObject *key, PyObject *names);
PyObject *argus_reader_latest(PyObject *reader);
int argus_reader_select(PyObject *reader, PyObject *keys, int reference, PyObject *ranks);
PyObject *argus_reader_aggregate(PyObject *reader, PyObject *keys, char *range, int correlate_events, PyObject *flow_options);
PyObject *argus_reader_replay(PyObject *reader, char *range, PyObject *report, double rate);
PyObject *argus_reader_time_window(PyObject *reader);
int argus_reader_correction(PyObject *reader);
int argus_reader_start_live(PyObject *reader, PyObject *keys, int idle, int capacity, int correlate_events, PyObject *flow_options);
int argus_reader_follow(PyObject *reader, PyObject *callback, int interval_ms);
int argus_reader_replace_model(PyObject *reader, int index, PyObject *key, char *filter, char *label, PyObject *sources);
PyObject *argus_reader_live_status(PyObject *reader);
int argus_reader_set_retention(PyObject *reader, int index, int idle, int capacity);
int argus_reader_set_color_config(PyObject *reader, char *path, int address_colors);
PyObject *argus_reader_print_fields(void);
PyObject *argus_reader_sort_fields(void);
PyObject *argus_reader_export(PyObject *reader, int index, char *filter, char *sort, int reverse, int fd);
PyObject *argus_reader_snapshot(PyObject *reader, int index, char *filter, int offset, int limit, char *sort, PyObject *fields, int reverse, PyObject *anchor, int identify, PyObject *search, int backwards);

%pythoncode %{
import warnings as _warnings

_legacy_argus_critic = argus_critic
_legacy_argus_match = argus_match

def argus_critic(y_true, y_pred):
    _warnings.warn(
        "argus_critic() is deprecated; use Reader.run_batches() for native Argus input",
        DeprecationWarning,
        stacklevel=2,
    )
    return _legacy_argus_critic(y_true, y_pred)

def argus_match(y_true):
    _warnings.warn(
        "argus_match() is deprecated; use Reader.run_batches() for native Argus input",
        DeprecationWarning,
        stacklevel=2,
    )
    return _legacy_argus_match(y_true)

class Record:
    """An owned native Argus record and its exact radsrs JSON text sequence."""

    __slots__ = ("sequence", "fidelity", "raw", "json_seq")

    def __init__(self, sequence, fidelity, raw, json_seq):
        self.sequence = sequence
        self.fidelity = fidelity
        self.raw = raw
        self.json_seq = json_seq

    @classmethod
    def _from_native(cls, payload):
        return cls(
            payload["sequence"],
            payload["fidelity"],
            payload["raw"],
            payload["json_seq"],
        )

class RecordBatch:
    """A bounded, columnar batch with NumPy arrays and raw byte offsets."""

    schema = "argus.python/1"
    fidelity_labels = (
        "no_raw",
        "exact_native_v3_v5",
        "derived_current_format",
        "derived_or_legacy",
    )

    def __init__(self, columns, count):
        self.columns = columns
        self.count = count

    def raw(self, index):
        if "raw_offsets" not in self.columns or "raw_data" not in self.columns or "raw_valid" not in self.columns:
            raise KeyError("raw column was not requested")
        if isinstance(index, bool) or not isinstance(index, int):
            raise TypeError("row index must be an integer")
        if index < 0 or index >= self.count:
            raise IndexError("row index out of range")
        if not bool(self.columns["raw_valid"][index]):
            return None
        offsets = self.columns["raw_offsets"]
        data = self.columns["raw_data"]
        start = int(offsets[index])
        end = int(offsets[index + 1])
        if start < 0 or start > end or end > len(data):
            raise ValueError("corrupt raw_offsets slice bounds")
        return memoryview(data[start:end])

class Reader:
    """Single-process native Argus reader for records, NumPy batches, or file aggregations."""

    default_fields = (
        "sequence", "record_type", "version", "start_time_ns", "end_time_ns",
        "flow_valid", "src_addr", "dst_addr", "protocol", "src_port", "dst_port",
        "metrics_valid", "src_packets", "dst_packets", "src_bytes", "dst_bytes",
        "raw", "fidelity",
    )

    def __init__(self, filter="", fields=None, batch_size=65536, max_bytes=8 * 1024 * 1024):
        if fields is None:
            fields = self.default_fields
        elif isinstance(fields, str):
            fields = (fields,)
        self._reader = _argus_reader_open(filter or "", fields, batch_size, max_bytes)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()

    def _require_open(self):
        if self._reader is None:
            raise RuntimeError("Reader is closed")
        return self._reader

    def close(self):
        if self._reader is not None:
            _argus_reader_close(self._reader)
            self._reader = None

    def set_filter(self, expression):
        _argus_reader_set_filter(self._require_open(), expression or "")
        return self

    def add_file(self, path):
        _argus_reader_add_file(self._require_open(), path)
        return self

    def add_fd(self, fd, label="capture"):
        """Retain a duplicate of a seekable native capture; reads share its file offset."""
        _argus_reader_add_fd(self._require_open(), fd, label)
        return self

    def add_stdin(self):
        _argus_reader_add_stdin(self._require_open())
        return self

    def add_server(self, server):
        _argus_reader_add_server(self._require_open(), server)
        return self

    @property
    def remote_filter_fallback(self):
        return bool(_argus_reader_remote_filter_fallback(self._require_open()))

    def run(self, callback):
        reader = self._require_open()
        def deliver(payload):
            return callback(Record._from_native(payload))
        return _argus_reader_run(reader, deliver)

    stream = run

    def run_keyed(self, key, callback, fields="sid saddr sport daddr dport proto pkts bytes"):
        """Call callback(native_key, field_tuple, raw_or_none) once per unmerged flow."""
        if isinstance(fields, str):
            fields = fields.split()
        return _argus_reader_run_keyed(self._require_open(), key, tuple(fields), callback)

    def run_batches(self, callback):
        reader = self._require_open()
        def deliver(payload):
            columns, count = payload
            return callback(RecordBatch(columns, count))
        return _argus_reader_run_batches(reader, deliver)

    batches = run_batches

    def load_baseline(self, key, fields):
        """Freeze stored inputs, then accept observation sources under the same key."""
        if isinstance(fields, str):
            fields = fields.split()
        return _argus_reader_baseline(self._require_open(), key, tuple(fields))

    def latest(self):
        """Return latest original measurements and current aggregate counters by key."""
        return _argus_reader_latest(self._require_open())

    def select_keys(self, keys=None, *, reference=False, ranks=None):
        """Select a comparison subset for snapshot and export, optionally reference only."""
        _argus_reader_select(self._require_open(), None if keys is None else frozenset(keys), reference, ranks)

    def aggregate(self, *keys, time_range="", correlate_events=False, flow_options=()):
        """Read files once into independently keyed native caches; retain until close()."""
        return _argus_reader_aggregate(self._require_open(), keys, time_range, bool(correlate_events), tuple(flow_options))

    def replay(self, time_range=""):
        """Rebuild all models from stored input with a new native event-time selection."""
        return _argus_reader_replay(self._require_open(), time_range, None, 0.)

    def play(self, rate, report):
        """Replay the resolved window at native event-time speed. report(count, event_us)
        may snapshot, return a new speed (zero finishes unpaced), or False to stop."""
        return _argus_reader_replay(self._require_open(), None, report, rate)

    @property
    def time_window(self):
        return _argus_reader_time_window(self._require_open())

    @property
    def correction(self):
        """Whether the active parser applies record correction."""
        return bool(_argus_reader_correction(self._require_open()))

    snapshot_fields = ("sid", "saddr", "sport", "daddr", "dport", "proto", "pkts", "bytes")

    def start_live(self, *keys, idle_seconds=60, capacity=65536, correlate_events=False, flow_options=()):
        """Allocate directed models for one server; retention is by last arrival per key."""
        _argus_reader_start_live(self._require_open(), keys, idle_seconds, capacity, bool(correlate_events), tuple(flow_options))
        return self

    def follow(self, report, interval_ms=500):
        """Connect until disconnect or report() returns False. Reconnect with the same caches."""
        _argus_reader_follow(self._require_open(), report, interval_ms)

    def live_status(self):
        """Report flow inputs and removals across models at this arrival-time boundary."""
        return _argus_reader_live_status(self._require_open())

    def set_retention(self, index, *, idle_seconds, capacity):
        """Apply arrival-idle and entry limits immediately to one existing live model."""
        _argus_reader_set_retention(self._require_open(), index, idle_seconds, capacity)

    def replace_model(self, index, key, *, filter=None, label=None, baseline=None):
        """Replay files into a replacement cache, or start it empty on a live source."""
        _argus_reader_replace_model(self._require_open(), index, key, filter, label,
                                    baseline._require_open() if baseline is not None else None)

    def export(self, path, index=0, filter="", sort="pkts", reverse=False):
        """Publish a new native capture of all matching aggregates; never overwrite a file."""
        import os
        from tempfile import NamedTemporaryFile
        with NamedTemporaryFile(dir=os.path.dirname(os.path.abspath(path))) as stage:
            count = _argus_reader_export(self._require_open(), index, filter, sort, reverse, stage.fileno())
            os.link(stage.name, path)
        return count

    print_fields = tuple(_argus_reader_print_fields())
    sort_fields = tuple(dict.fromkeys(_argus_reader_sort_fields()))

    def set_color_config(self, path, *, address_colors=False):
        """Load racolor rules after aggregate() or start_live(); None clears the rules.

        With address_colors, prepend ratop's local and multicast address colors
        to the matched directives, even when there is no rules file.
        """
        _argus_reader_set_color_config(self._require_open(), path or "", address_colors)
        return self

    def snapshot(self, index=0, filter="", offset=0, limit=50, sort="pkts", fields=None,
                 reverse=False, anchor=None, identify=False, search=None, backwards=False):
        """Return counts, rows in requested print-field order (default: snapshot_fields), and optional colors."""
        if fields is None:
            fields = self.snapshot_fields
        elif isinstance(fields, str):
            fields = fields.split()
        if anchor is not None:
            anchor = bytes.fromhex(anchor)
        page = _argus_reader_snapshot(self._require_open(), index, filter, offset, limit, sort,
                                      tuple(fields), reverse, anchor, identify, search, backwards)
        if page.get("top_key") is not None:
            page["top_key"] = page["top_key"].hex()
        return page
%}
