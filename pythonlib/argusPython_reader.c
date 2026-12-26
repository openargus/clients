/*
 * Binary-first reader implementation for the argusPython extension.
 *
 * The Argus parser remains process-global.  A reader therefore owns it only
 * during a run (and through close() for aggregate caches). Records are copied
 * before the parser reuses its input buffer.
 */

#define NPY_NO_DEPRECATED_API NPY_1_7_API_VERSION
#define PY_ARRAY_UNIQUE_SYMBOL ARGUS_PYTHON_ARRAY_API
#define NO_IMPORT_ARRAY

#include <Python.h>
#include <numpy/arrayobject.h>

#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <argus_compat.h>
#include <argus_util.h>
#include <argus_main.h>
#include <argus_client.h>
#include <argus_metric.h>
#include <argus_filter.h>
#include <argus_threads.h>
#include <argus_radsrs.h>
#include <argus_sort.h>
#include <argus_label.h>
#include <argus_lsof.h>

#include "argusPython_reader.h"

#define ARGUS_PYTHON_READER_CAPSULE "argusPython.Reader"
#define ARGUS_PYTHON_DEFAULT_BATCH_SIZE 65536UL
#define ARGUS_PYTHON_MAX_BATCH_SIZE     (1UL << 20)
#define ARGUS_PYTHON_DEFAULT_MAX_BYTES  (8UL * 1024UL * 1024UL)
#define ARGUS_PYTHON_MAX_RAW_BYTES      (512UL * 1024UL * 1024UL)
#define ARGUS_PYTHON_MAX_MODELS         16

#define READER_FIELD_SEQUENCE       (1U << 0)
#define READER_FIELD_RECORD_TYPE    (1U << 1)
#define READER_FIELD_VERSION        (1U << 2)
#define READER_FIELD_START_TIME     (1U << 3)
#define READER_FIELD_END_TIME       (1U << 4)
#define READER_FIELD_FLOW_VALID     (1U << 5)
#define READER_FIELD_SRC_ADDR       (1U << 6)
#define READER_FIELD_DST_ADDR       (1U << 7)
#define READER_FIELD_PROTOCOL       (1U << 8)
#define READER_FIELD_SRC_PORT       (1U << 9)
#define READER_FIELD_DST_PORT       (1U << 10)
#define READER_FIELD_METRICS_VALID  (1U << 11)
#define READER_FIELD_SRC_PACKETS    (1U << 12)
#define READER_FIELD_DST_PACKETS    (1U << 13)
#define READER_FIELD_SRC_BYTES      (1U << 14)
#define READER_FIELD_DST_BYTES      (1U << 15)
#define READER_FIELD_RAW            (1U << 16)
#define READER_FIELD_FIDELITY       (1U << 17)
#define READER_FIELD_ALL            ((1U << 18) - 1U)

enum ArgusPythonReaderSourceType {
   ARGUS_PYTHON_SOURCE_FILE,
   ARGUS_PYTHON_SOURCE_STDIN,
   ARGUS_PYTHON_SOURCE_SERVER
};

enum ArgusPythonReaderMode {
   ARGUS_PYTHON_READER_IDLE,
   ARGUS_PYTHON_READER_RECORDS,
   ARGUS_PYTHON_READER_KEYED,
   ARGUS_PYTHON_READER_BATCHES,
   ARGUS_PYTHON_READER_AGGREGATING,
   ARGUS_PYTHON_READER_REFERENCE,
   ARGUS_PYTHON_READER_CACHED
};

enum ArgusPythonFidelity {
   ARGUS_PYTHON_FIDELITY_NO_RAW,
   ARGUS_PYTHON_FIDELITY_EXACT_NATIVE,
   ARGUS_PYTHON_FIDELITY_DERIVED_CURRENT,
   ARGUS_PYTHON_FIDELITY_DERIVED_LEGACY
};

struct ArgusPythonReaderSource {
   struct ArgusPythonReaderSource *next;
   enum ArgusPythonReaderSourceType type;
   char *value;
   int fd;  /* optional retained, seekable capture (including anonymous archives) */
   struct stat identity;  /* regular file first read into this cache */
};

struct ArgusPythonRetention {
   int idle_seconds;
   unsigned int capacity;
};

struct ArgusPythonEvents {
   struct ArgusAggregatorStruct *sockets;
   unsigned long reports;
};

struct ArgusPythonReaderBatch {
   npy_intp capacity;
   npy_intp count;
   size_t raw_length;
   PyArrayObject *sequence;
   PyArrayObject *record_type;
   PyArrayObject *version;
   PyArrayObject *start_time_ns;
   PyArrayObject *end_time_ns;
   PyArrayObject *flow_valid;
   PyArrayObject *src_addr;
   PyArrayObject *dst_addr;
   PyArrayObject *protocol;
   PyArrayObject *src_port;
   PyArrayObject *dst_port;
   PyArrayObject *metrics_valid;
   PyArrayObject *src_packets;
   PyArrayObject *dst_packets;
   PyArrayObject *src_bytes;
   PyArrayObject *dst_bytes;
   PyArrayObject *raw_data;
   PyArrayObject *raw_offsets;
   PyArrayObject *raw_valid;
   PyArrayObject *fidelity;
};

struct ArgusPythonProjection {
   struct ArgusPrintFieldStruct *fields[ARGUS_MAX_PRINT_ALG];
   Py_ssize_t count;
   char *buffer;
};

/* The baseline is independent of the observation cache. Only observations are subject
 * to model filters, labels, time windows and live retention. */
struct ArgusPythonComparison {
   unsigned long records;
   struct ArgusAggregatorStruct *baseline;
   struct ArgusPythonProjection measurements;
   PyObject *latest, *selection, *ranks;
   int reference_only;
};

struct ArgusPythonReader {
   struct ArgusParserStruct *parser;
   struct ArgusParserStruct *saved_parser;
   struct ArgusPythonReaderSource *sources;
   struct ArgusPythonReaderSource *sources_tail;
   struct ArgusPythonReaderBatch batch;
   PyObject *callback;
   struct ArgusPythonProjection *projection;
   struct ArgusPythonComparison *comparison;
   char *filter;
   /* Cached ordering; invalidated before live records change or expire. */
   struct ArgusAggregatorStruct *view_aggregation;
   char *view_filter;
   char *view_sort;
   int view_reverse;
   struct ArgusRecordStruct **view_rows;
   unsigned int view_count;
   unsigned int fields;
   unsigned long batch_size;
   unsigned long max_bytes;
   unsigned long sequence;
   unsigned long records;
   int live;
   struct ArgusPythonEvents events;
   struct ArgusPythonRetention event_retention;
   struct ArgusPythonRetention retention[ARGUS_PYTHON_MAX_MODELS];
   int playback_stopped;
   unsigned long expired, evicted;
   unsigned long reporting_thread;
   enum ArgusPythonReaderMode mode;
   int closed;
   int remote_filter_fallback;
};

static struct ArgusPythonReader *ArgusPythonActiveReader;

static void
ArgusPythonClearEvents(struct ArgusParserStruct *parser, struct ArgusPythonEvents *events)
{
   if (events->sockets)
      ArgusDeleteAggregator(parser, events->sockets);
   *events = (struct ArgusPythonEvents){0};
}

extern struct ArgusParserStruct *ArgusParser;

static void
ArgusPythonReaderBatchClear(struct ArgusPythonReaderBatch *batch)
{
   Py_CLEAR(batch->sequence);
   Py_CLEAR(batch->record_type);
   Py_CLEAR(batch->version);
   Py_CLEAR(batch->start_time_ns);
   Py_CLEAR(batch->end_time_ns);
   Py_CLEAR(batch->flow_valid);
   Py_CLEAR(batch->src_addr);
   Py_CLEAR(batch->dst_addr);
   Py_CLEAR(batch->protocol);
   Py_CLEAR(batch->src_port);
   Py_CLEAR(batch->dst_port);
   Py_CLEAR(batch->metrics_valid);
   Py_CLEAR(batch->src_packets);
   Py_CLEAR(batch->dst_packets);
   Py_CLEAR(batch->src_bytes);
   Py_CLEAR(batch->dst_bytes);
   Py_CLEAR(batch->raw_data);
   Py_CLEAR(batch->raw_offsets);
   Py_CLEAR(batch->raw_valid);
   Py_CLEAR(batch->fidelity);
   batch->count = 0;
   batch->raw_length = 0;
}

static PyArrayObject *
ArgusPythonReaderNewArray(int type, npy_intp length)
{
   npy_intp dimensions[1];

   dimensions[0] = length;
   return (PyArrayObject *)PyArray_SimpleNew(1, dimensions, type);
}

static int
ArgusPythonReaderBatchReset(struct ArgusPythonReader *reader)
{
   struct ArgusPythonReaderBatch *batch = &reader->batch;
   npy_intp capacity = (npy_intp)reader->batch_size;

   ArgusPythonReaderBatchClear(batch);
   batch->capacity = capacity;

#define ARGUS_PYTHON_ALLOCATE(member, bit, type, length) \
   do { \
      if ((reader->fields & (bit)) != 0) { \
         batch->member = ArgusPythonReaderNewArray((type), (length)); \
         if (batch->member == NULL) \
            goto failed; \
      } \
   } while (0)

   ARGUS_PYTHON_ALLOCATE(sequence, READER_FIELD_SEQUENCE, NPY_UINT64, capacity);
   ARGUS_PYTHON_ALLOCATE(record_type, READER_FIELD_RECORD_TYPE, NPY_UINT8, capacity);
   ARGUS_PYTHON_ALLOCATE(version, READER_FIELD_VERSION, NPY_UINT8, capacity);
   ARGUS_PYTHON_ALLOCATE(start_time_ns, READER_FIELD_START_TIME, NPY_INT64, capacity);
   ARGUS_PYTHON_ALLOCATE(end_time_ns, READER_FIELD_END_TIME, NPY_INT64, capacity);
   ARGUS_PYTHON_ALLOCATE(flow_valid, READER_FIELD_FLOW_VALID, NPY_BOOL, capacity);
   ARGUS_PYTHON_ALLOCATE(src_addr, READER_FIELD_SRC_ADDR, NPY_UINT32, capacity);
   ARGUS_PYTHON_ALLOCATE(dst_addr, READER_FIELD_DST_ADDR, NPY_UINT32, capacity);
   ARGUS_PYTHON_ALLOCATE(protocol, READER_FIELD_PROTOCOL, NPY_UINT8, capacity);
   ARGUS_PYTHON_ALLOCATE(src_port, READER_FIELD_SRC_PORT, NPY_UINT16, capacity);
   ARGUS_PYTHON_ALLOCATE(dst_port, READER_FIELD_DST_PORT, NPY_UINT16, capacity);
   ARGUS_PYTHON_ALLOCATE(metrics_valid, READER_FIELD_METRICS_VALID, NPY_BOOL, capacity);
   ARGUS_PYTHON_ALLOCATE(src_packets, READER_FIELD_SRC_PACKETS, NPY_INT64, capacity);
   ARGUS_PYTHON_ALLOCATE(dst_packets, READER_FIELD_DST_PACKETS, NPY_INT64, capacity);
   ARGUS_PYTHON_ALLOCATE(src_bytes, READER_FIELD_SRC_BYTES, NPY_INT64, capacity);
   ARGUS_PYTHON_ALLOCATE(dst_bytes, READER_FIELD_DST_BYTES, NPY_INT64, capacity);
   ARGUS_PYTHON_ALLOCATE(fidelity, READER_FIELD_FIDELITY, NPY_UINT8, capacity);
   if ((reader->fields & READER_FIELD_RAW) != 0) {
      batch->raw_data = ArgusPythonReaderNewArray(NPY_UINT8,
                                                   (npy_intp)reader->max_bytes);
      batch->raw_offsets = ArgusPythonReaderNewArray(NPY_UINT64, capacity + 1);
      batch->raw_valid = ArgusPythonReaderNewArray(NPY_BOOL, capacity);
      if ((batch->raw_data == NULL) || (batch->raw_offsets == NULL) ||
          (batch->raw_valid == NULL))
         goto failed;
      *(npy_uint64 *)PyArray_GETPTR1(batch->raw_offsets, 0) = 0;
   }

#undef ARGUS_PYTHON_ALLOCATE
   return 0;

failed:
   ArgusPythonReaderBatchClear(batch);
   return -1;
}

static int
ArgusPythonReaderAddSlice(PyObject *columns, const char *name,
                          PyArrayObject *array, npy_intp end)
{
   PyObject *start = NULL;
   PyObject *stop = NULL;
   PyObject *slice = NULL;
   PyObject *view = NULL;
   int result = -1;

   if (array == NULL)
      return 0;
   start = PyLong_FromLong(0);
   stop = PyLong_FromSsize_t((Py_ssize_t)end);
   if ((start == NULL) || (stop == NULL))
      goto done;
   slice = PySlice_New(start, stop, NULL);
   if (slice == NULL)
      goto done;
   view = PyObject_GetItem((PyObject *)array, slice);
   if (view == NULL)
      goto done;
   if (PyDict_SetItemString(columns, name, view) < 0)
      goto done;
   result = 0;

done:
   Py_XDECREF(view);
   Py_XDECREF(slice);
   Py_XDECREF(stop);
   Py_XDECREF(start);
   return result;
}

static int
ArgusPythonReaderFlushBatch(struct ArgusPythonReader *reader)
{
   struct ArgusPythonReaderBatch *batch = &reader->batch;
   PyObject *columns = NULL;
   PyObject *count = NULL;
   PyObject *payload = NULL;
   PyObject *result = NULL;
   int status = -1;

   if (batch->count == 0)
      return 0;

   columns = PyDict_New();
   if (columns == NULL)
      goto done;

#define ARGUS_PYTHON_ADD_SLICE(name, member, end) \
   do { \
      if (ArgusPythonReaderAddSlice(columns, (name), batch->member, (end)) < 0) \
         goto done; \
   } while (0)

   ARGUS_PYTHON_ADD_SLICE("sequence", sequence, batch->count);
   ARGUS_PYTHON_ADD_SLICE("record_type", record_type, batch->count);
   ARGUS_PYTHON_ADD_SLICE("version", version, batch->count);
   ARGUS_PYTHON_ADD_SLICE("start_time_ns", start_time_ns, batch->count);
   ARGUS_PYTHON_ADD_SLICE("end_time_ns", end_time_ns, batch->count);
   ARGUS_PYTHON_ADD_SLICE("flow_valid", flow_valid, batch->count);
   ARGUS_PYTHON_ADD_SLICE("src_addr", src_addr, batch->count);
   ARGUS_PYTHON_ADD_SLICE("dst_addr", dst_addr, batch->count);
   ARGUS_PYTHON_ADD_SLICE("protocol", protocol, batch->count);
   ARGUS_PYTHON_ADD_SLICE("src_port", src_port, batch->count);
   ARGUS_PYTHON_ADD_SLICE("dst_port", dst_port, batch->count);
   ARGUS_PYTHON_ADD_SLICE("metrics_valid", metrics_valid, batch->count);
   ARGUS_PYTHON_ADD_SLICE("src_packets", src_packets, batch->count);
   ARGUS_PYTHON_ADD_SLICE("dst_packets", dst_packets, batch->count);
   ARGUS_PYTHON_ADD_SLICE("src_bytes", src_bytes, batch->count);
   ARGUS_PYTHON_ADD_SLICE("dst_bytes", dst_bytes, batch->count);
   ARGUS_PYTHON_ADD_SLICE("fidelity", fidelity, batch->count);
   if (batch->raw_data != NULL) {
      ARGUS_PYTHON_ADD_SLICE("raw_data", raw_data, (npy_intp)batch->raw_length);
      ARGUS_PYTHON_ADD_SLICE("raw_offsets", raw_offsets, batch->count + 1);
      ARGUS_PYTHON_ADD_SLICE("raw_valid", raw_valid, batch->count);
   }

#undef ARGUS_PYTHON_ADD_SLICE

   count = PyLong_FromSsize_t((Py_ssize_t)batch->count);
   if (count == NULL)
      goto done;
   payload = PyTuple_Pack(2, columns, count);
   if (payload == NULL)
      goto done;
   result = PyObject_CallOneArg(reader->callback, payload);
   if (result == NULL)
      goto done;
   Py_CLEAR(result);

   if (ArgusPythonReaderBatchReset(reader) < 0)
      goto done;
   status = 0;

done:
   Py_XDECREF(result);
   Py_XDECREF(payload);
   Py_XDECREF(count);
   Py_XDECREF(columns);
   if (status < 0 && reader->parser != NULL)
      reader->parser->RaParseDone = 1;
   return status;
}

static long long
ArgusPythonReaderUsecToNsec(long long usec)
{
   if (usec > (LLONG_MAX / 1000LL))
      return LLONG_MAX;
   if (usec < (LLONG_MIN / 1000LL))
      return LLONG_MIN;
   return usec * 1000LL;
}

static unsigned char
ArgusPythonReaderFidelity(const char *fidelity)
{
   if (fidelity == NULL)
      return ARGUS_PYTHON_FIDELITY_NO_RAW;
   if (!strcmp(fidelity, "exact_native_v3_v5"))
      return ARGUS_PYTHON_FIDELITY_EXACT_NATIVE;
   if (!strcmp(fidelity, "derived_current_format"))
      return ARGUS_PYTHON_FIDELITY_DERIVED_CURRENT;
   if (!strcmp(fidelity, "derived_or_legacy"))
      return ARGUS_PYTHON_FIDELITY_DERIVED_LEGACY;
   return ARGUS_PYTHON_FIDELITY_NO_RAW;
}

static int
ArgusPythonReaderAppendBatch(struct ArgusPythonReader *reader,
                             struct ArgusRecordStruct *record)
{
   struct ArgusPythonReaderBatch *batch = &reader->batch;
   const unsigned char *raw = NULL;
   size_t raw_length = 0;
   int have_raw;
   npy_intp row;
   struct ArgusFlow *flow;
   struct ArgusMetricStruct *metric;
   int flow_is_ipv4 = 0;
   const char *fidelity;

   have_raw = ArgusRadsrsGetInputRecord(record, &raw, &raw_length);
   if (batch->count == batch->capacity ||
       ((batch->raw_data != NULL) && (batch->count > 0) && have_raw &&
        (raw_length > (reader->max_bytes - batch->raw_length)))) {
      if (ArgusPythonReaderFlushBatch(reader) < 0)
         return -1;
      batch = &reader->batch;
   }

   if ((batch->raw_data != NULL) && have_raw && (raw_length > reader->max_bytes)) {
      PyErr_Format(PyExc_ValueError,
                   "record raw data (%zu bytes) exceeds max_bytes (%lu)",
                   raw_length, reader->max_bytes);
      if (reader->parser != NULL)
         reader->parser->RaParseDone = 1;
      return -1;
   }

   row = batch->count;
   flow = (struct ArgusFlow *)record->dsrs[ARGUS_FLOW_INDEX];
   metric = (struct ArgusMetricStruct *)record->dsrs[ARGUS_METRIC_INDEX];
   if ((flow != NULL) &&
       ((flow->hdr.subtype & 0x3f) == ARGUS_FLOW_CLASSIC5TUPLE) &&
       ((flow->hdr.argus_dsrvl8.qual & 0x1f) == ARGUS_TYPE_IPV4))
      flow_is_ipv4 = 1;
   fidelity = ArgusRadsrsRecordFidelity(record, raw, raw_length);

#define ARGUS_PYTHON_SET(member, type, value) \
   do { \
      if (batch->member != NULL) \
         *(type *)PyArray_GETPTR1(batch->member, row) = (value); \
   } while (0)

   ARGUS_PYTHON_SET(sequence, npy_uint64, (npy_uint64)reader->sequence);
   ARGUS_PYTHON_SET(record_type, npy_uint8, (npy_uint8)record->hdr.type);
   ARGUS_PYTHON_SET(version, npy_uint8, (npy_uint8)(record->hdr.type & ARGUS_VERSION_MASK));
   ARGUS_PYTHON_SET(start_time_ns, npy_int64,
                    (npy_int64)ArgusPythonReaderUsecToNsec(ArgusFetchStartuSecTime(record)));
   ARGUS_PYTHON_SET(end_time_ns, npy_int64,
                    (npy_int64)ArgusPythonReaderUsecToNsec(ArgusFetchLastuSecTime(record)));
   ARGUS_PYTHON_SET(flow_valid, npy_bool, (npy_bool)flow_is_ipv4);
   ARGUS_PYTHON_SET(src_addr, npy_uint32,
                    flow_is_ipv4 ? (npy_uint32)flow->ip_flow.ip_src : 0);
   ARGUS_PYTHON_SET(dst_addr, npy_uint32,
                    flow_is_ipv4 ? (npy_uint32)flow->ip_flow.ip_dst : 0);
   ARGUS_PYTHON_SET(protocol, npy_uint8,
                    flow_is_ipv4 ? (npy_uint8)flow->ip_flow.ip_p : 0);
   ARGUS_PYTHON_SET(src_port, npy_uint16,
                    flow_is_ipv4 ? (npy_uint16)flow->ip_flow.sport : 0);
   ARGUS_PYTHON_SET(dst_port, npy_uint16,
                    flow_is_ipv4 ? (npy_uint16)flow->ip_flow.dport : 0);
   ARGUS_PYTHON_SET(metrics_valid, npy_bool, (npy_bool)(metric != NULL));
   ARGUS_PYTHON_SET(src_packets, npy_int64,
                    metric != NULL ? (npy_int64)metric->src.pkts : 0);
   ARGUS_PYTHON_SET(dst_packets, npy_int64,
                    metric != NULL ? (npy_int64)metric->dst.pkts : 0);
   ARGUS_PYTHON_SET(src_bytes, npy_int64,
                    metric != NULL ? (npy_int64)metric->src.bytes : 0);
   ARGUS_PYTHON_SET(dst_bytes, npy_int64,
                    metric != NULL ? (npy_int64)metric->dst.bytes : 0);
   ARGUS_PYTHON_SET(fidelity, npy_uint8, ArgusPythonReaderFidelity(fidelity));

#undef ARGUS_PYTHON_SET

   if (batch->raw_data != NULL) {
      *(npy_bool *)PyArray_GETPTR1(batch->raw_valid, row) = (npy_bool)have_raw;
      *(npy_uint64 *)PyArray_GETPTR1(batch->raw_offsets, row) =
         (npy_uint64)batch->raw_length;
      if (have_raw && raw_length > 0) {
         memcpy(PyArray_BYTES(batch->raw_data) + batch->raw_length, raw, raw_length);
         batch->raw_length += raw_length;
      }
      *(npy_uint64 *)PyArray_GETPTR1(batch->raw_offsets, row + 1) =
         (npy_uint64)batch->raw_length;
   }

   batch->count++;
   reader->sequence++;
   reader->records++;
   if (batch->count == batch->capacity)
      return ArgusPythonReaderFlushBatch(reader);
   return 0;
}

static int
ArgusPythonReaderDeliverRecord(struct ArgusPythonReader *reader,
                               struct ArgusRecordStruct *record)
{
   const unsigned char *raw = NULL;
   size_t raw_length = 0;
   int have_raw;
   char *jsonseq = NULL;
   size_t jsonseq_length = 0;
   const char *fidelity;
   PyObject *payload = NULL;
   PyObject *value = NULL;
   PyObject *callback_result = NULL;
   int result = -1;

   have_raw = ArgusRadsrsGetInputRecord(record, &raw, &raw_length);
   if (ArgusRadsrsSerializeRecord(record, reader->sequence, &jsonseq,
                                  &jsonseq_length) < 0) {
      PyErr_SetFromErrno(PyExc_OSError);
      goto done;
   }

   payload = PyDict_New();
   if (payload == NULL)
      goto done;
   value = PyLong_FromUnsignedLong(reader->sequence);
   if ((value == NULL) || PyDict_SetItemString(payload, "sequence", value) < 0)
      goto done;
   Py_CLEAR(value);
   fidelity = ArgusRadsrsRecordFidelity(record, raw, raw_length);
   value = PyUnicode_FromString(fidelity);
   if ((value == NULL) || PyDict_SetItemString(payload, "fidelity", value) < 0)
      goto done;
   Py_CLEAR(value);
   if (have_raw)
      value = PyBytes_FromStringAndSize((const char *)raw, (Py_ssize_t)raw_length);
   else {
      value = Py_None;
      Py_INCREF(value);
   }
   if ((value == NULL) || PyDict_SetItemString(payload, "raw", value) < 0)
      goto done;
   Py_CLEAR(value);
   value = PyBytes_FromStringAndSize(jsonseq, (Py_ssize_t)jsonseq_length);
   if ((value == NULL) || PyDict_SetItemString(payload, "json_seq", value) < 0)
      goto done;
   Py_CLEAR(value);

   callback_result = PyObject_CallOneArg(reader->callback, payload);
   if (callback_result == NULL)
      goto done;
   Py_CLEAR(callback_result);
   reader->sequence++;
   reader->records++;
   result = 0;

done:
   Py_XDECREF(callback_result);
   Py_XDECREF(value);
   Py_XDECREF(payload);
   ArgusRadsrsFreeSerializedRecord(jsonseq);
   if (result < 0 && reader->parser != NULL)
      reader->parser->RaParseDone = 1;
   return result;
}

/* The event cache is ordered by last socket report, independently of traffic. */
static void
ArgusPythonTrimEvents(struct ArgusPythonReader *reader, const struct timeval *now)
{
   struct ArgusAggregatorStruct *sockets = reader->events.sockets;
   if (!sockets) return;
   struct ArgusQueueStruct *q = sockets->queue;
   struct timeval cutoff = *now;
   cutoff.tv_sec -= reader->event_retention.idle_seconds;
   while (q->start && reader->event_retention.idle_seconds && timercmp(&q->start->lasttime, &cutoff, <=))
      ArgusDeleteRecordStruct(reader->parser, (struct ArgusRecordStruct *)q->start);
}

static void
ArgusPythonLabelMatchingModels(struct ArgusPythonReader *reader, struct ArgusHashStruct *key,
                              struct ArgusRecordStruct *socket)
{
   for (struct ArgusAggregatorStruct *agg = reader->parser->ArgusAggregator; agg; agg = agg->nxt) {
      /* A host pair (or a key without sid) cannot establish socket ownership. */
      if (agg->mask == reader->events.sockets->mask) {
         struct ArgusRecordStruct *flow = ArgusFindRecord(agg->htable, key);
         if (flow && ArgusCorrelateLsofLabel(flow, socket))
            reader->view_aggregation = NULL;
      }
   }
}

static void
ArgusPythonRememberSocket(struct ArgusParserStruct *parser, struct ArgusRecordStruct *socket)
{
   struct ArgusPythonReader *reader = ArgusPythonActiveReader;
   if (!reader->events.sockets)
      reader->events.sockets = ArgusNewAggregator(parser, "sid saddr daddr proto sport dport", ARGUS_RECORD_AGGREGATOR);
   struct ArgusAggregatorStruct *sockets = reader->events.sockets;
   struct ArgusHashStruct *key = ArgusGenerateHashStruct(sockets, socket, NULL);
   ArgusPythonLabelMatchingModels(reader, key, socket);
   struct ArgusRecordStruct *cached = ArgusFindRecord(sockets->htable, key);
   key = ArgusGenerateReverseHashStruct(sockets, socket, NULL);
   ArgusPythonLabelMatchingModels(reader, key, socket);
   if (!cached) cached = ArgusFindRecord(sockets->htable, key);
   if (cached) {
      ArgusCorrelateLsofLabel(cached, socket);
      ArgusRemoveFromQueue(sockets->queue, &cached->qhdr, ARGUS_NOLOCK);
   } else {
      cached = ArgusCopyRecordStruct(socket);
      key = ArgusGenerateHashStruct(sockets, socket, NULL);
      cached->htblhdr = ArgusAddHashEntry(sockets->htable, cached, key);
   }
   ArgusAddToQueue(sockets->queue, &cached->qhdr, ARGUS_NOLOCK);
   if (reader->live && sockets->queue->count > reader->event_retention.capacity)
      ArgusDeleteRecordStruct(parser, (struct ArgusRecordStruct *)sockets->queue->start);
}

static void
ArgusPythonProcessEvent(struct ArgusPythonReader *reader, struct ArgusRecordStruct *event)
{
   char text[ARGUS_EVENT_TEXT_SIZE];
   if (ArgusReadEventText(event, text, sizeof(text)) && ArgusIsLsofEvent(text)) {
      reader->events.reports++;
      ArgusParseLsofEvent(reader->parser, text, event, ArgusPythonRememberSocket);
   }
}

static void
ArgusPythonCorrelateFlow(struct ArgusPythonReader *reader, struct ArgusRecordStruct *record)
{
   struct ArgusAggregatorStruct *sockets = reader->events.sockets;
   if (!sockets->queue->count) return;
   struct ArgusFlow *flow = (void *)record->dsrs[ARGUS_FLOW_INDEX];
   if (!flow || (flow->hdr.subtype & 0x3f) != ARGUS_FLOW_CLASSIC5TUPLE) return;
   unsigned int proto;
   switch (flow->hdr.argus_dsrvl8.qual & 0x1f) {
      case ARGUS_TYPE_IPV4: proto = flow->ip_flow.ip_p; break;
      case ARGUS_TYPE_IPV6: proto = flow->ipv6_flow.ip_p; break;
      default: return;
   }
   if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) return;
   struct ArgusDSRHeader *transport = record->dsrs[ARGUS_TRANSPORT_INDEX];
   if (!transport || !(transport->subtype & ARGUS_SRCID)) return;
   struct ArgusHashStruct *key = ArgusGenerateHashStruct(sockets, record, NULL);
   struct ArgusRecordStruct *socket = ArgusFindRecord(sockets->htable, key);
   if (!socket) {
      socket = ArgusFindRecord(sockets->htable, ArgusGenerateReverseHashStruct(sockets, record, NULL));
      if (!socket) return;
      key = ArgusGenerateHashStruct(sockets, record, NULL);
   }
   ArgusPythonLabelMatchingModels(reader, key, socket);
}

static PyObject *
ArgusPythonKeyBytes(struct ArgusRecordStruct *record)
{
   if (!record->htblhdr) {
      PyErr_SetString(PyExc_ValueError, "comparison requires a native flow key");
      return NULL;
   }
   struct ArgusHashStruct *hash = &record->htblhdr->hstruct;
   return PyBytes_FromStringAndSize((char *)hash->buf, hash->len);
}

static void ArgusPythonMeasure(struct ArgusPythonReader *, struct ArgusRecordStruct *, struct ArgusRecordStruct *);

/* Aggregation moves each touched record to the tail of its native queue. */
static void
ArgusPythonTrimModels(struct ArgusPythonReader *reader, const struct timeval *now)
{
   if (now) ArgusPythonTrimEvents(reader, now);
   struct ArgusPythonRetention *policy = reader->retention;
   for (struct ArgusAggregatorStruct *agg = reader->parser->ArgusAggregator; agg; agg = agg->nxt, policy++) {
      struct timeval cutoff;
      if (now) {
         cutoff = *now;
         cutoff.tv_sec -= policy->idle_seconds;
      }
      struct ArgusQueueStruct *queue = agg->queue;
      while (queue->start) {
         if (now && policy->idle_seconds && timercmp(&queue->start->lasttime, &cutoff, <=))
            reader->expired++;
         else if (queue->count > policy->capacity)
            reader->evicted++;
         else
            break;
         reader->view_aggregation = NULL;
         if (reader->comparison) {
            PyGILState_STATE gil = PyGILState_Ensure();
            PyObject *key = ArgusPythonKeyBytes((void *)queue->start);
            if (key) PyDict_DelItem(reader->comparison->latest, key);
            Py_XDECREF(key);
            PyGILState_Release(gil);
         }
         ArgusDeleteRecordStruct(reader->parser, (struct ArgusRecordStruct *)queue->start);
      }
   }
}

static void ArgusPythonDeliverKeyed(struct ArgusPythonReader *, struct ArgusRecordStruct *);

int
ArgusPythonReaderProcessRecord(struct ArgusParserStruct *parser,
                               struct ArgusRecordStruct *record)
{
   struct ArgusPythonReader *reader = ArgusPythonActiveReader;
   PyGILState_STATE gil_state;

   if ((reader == NULL) || (reader->parser != parser))
      return 0;
   if (reader->mode == ARGUS_PYTHON_READER_AGGREGATING) {
      /* ArgusCheckTime updates the wall clock before dispatching this input. */
      if (reader->live && reader->events.sockets)
         ArgusPythonTrimEvents(reader, &parser->ArgusRealTime);
      switch (record->hdr.type & 0xf0) {
         case ARGUS_EVENT:
            if (parser->ArgusCorrelateEvents) ArgusPythonProcessEvent(reader, record);
            break;
         case ARGUS_FAR:
         case ARGUS_AFLOW:
         case ARGUS_NETFLOW: {
            /* Anchor the relative-time printer to input order, independently of paging. */
            if (!parser->ArgusStartTimeVal.tv_sec) {
               struct ArgusTimeObject *time = (void *)record->dsrs[ARGUS_TIME_INDEX];
               if (time != NULL) {
                  parser->ArgusStartTimeVal.tv_sec = time->src.start.tv_sec;
                  parser->ArgusStartTimeVal.tv_usec = time->src.start.tv_usec;
               }
            }
            /* As in ratop, orient the input once, before any model masks
             * its key or takes per-flow measurements. */
            ArgusProcessDirection(parser, record);
            /* The cache contains derived records and outlives this input. */
            struct ArgusRecordStruct source = *record;
            source.input = NULL;
            reader->view_aggregation = NULL;
            struct ArgusRecordStruct *updated = ArgusPythonAggregateRecord(parser, parser->ArgusAggregator, &source);
            if (reader->comparison && updated)
               ArgusPythonMeasure(reader, &source, updated);
            if (reader->events.sockets) ArgusPythonCorrelateFlow(reader, &source);
            if (reader->live)
               ArgusPythonTrimModels(reader, NULL);
            reader->records++;
            break;
         }
      }
      return 1;
   }
   gil_state = PyGILState_Ensure();
   if (reader->mode == ARGUS_PYTHON_READER_RECORDS)
      (void)ArgusPythonReaderDeliverRecord(reader, record);
   else if (reader->mode == ARGUS_PYTHON_READER_KEYED)
      ArgusPythonDeliverKeyed(reader, record);
   else if (reader->mode == ARGUS_PYTHON_READER_BATCHES)
      (void)ArgusPythonReaderAppendBatch(reader, record);
   PyGILState_Release(gil_state);
   return 1;
}

int
ArgusPythonReaderIsActive(void)
{
   return ArgusPythonActiveReader != NULL;
}

static struct ArgusPythonReader *
ArgusPythonReaderGet(PyObject *capsule)
{
   return (struct ArgusPythonReader *)PyCapsule_GetPointer(
      capsule, ARGUS_PYTHON_READER_CAPSULE);
}

static void
ArgusPythonReaderFreeSources(struct ArgusPythonReader *reader)
{
   struct ArgusPythonReaderSource *source = reader->sources;

   while (source != NULL) {
      struct ArgusPythonReaderSource *next = source->next;

      if (source->fd >= 0)
         close(source->fd);
      free(source->value);
      free(source);
      source = next;
   }
   reader->sources = NULL;
   reader->sources_tail = NULL;
}

static void
ArgusPythonReaderFinish(struct ArgusPythonReader *reader)
{
   struct ArgusParserStruct *parser = reader->parser;

   if (ArgusPythonActiveReader == reader)
      ArgusPythonActiveReader = NULL;
   Py_CLEAR(reader->callback);
   struct ArgusPythonComparison *cmp = reader->comparison;
   if (cmp) {
      if (cmp->baseline) ArgusDeleteAggregator(parser, cmp->baseline);
      PyMem_Free(cmp->measurements.buffer);
      Py_XDECREF(cmp->latest);
      Py_XDECREF(cmp->selection);
      Py_XDECREF(cmp->ranks);
      free(cmp);
      reader->comparison = NULL;
   }
   free(reader->view_rows);
   free(reader->view_filter);
   free(reader->view_sort);
   reader->view_rows = NULL;
   reader->view_filter = NULL;
   reader->view_sort = NULL;
   reader->view_aggregation = NULL;
   reader->live = 0;
   for (struct ArgusPythonReaderSource *s = reader->sources; s; s = s->next)
      s->identity.st_mode = 0;
   reader->expired = reader->evicted = 0;
   ArgusPythonReaderBatchClear(&reader->batch);
   if (parser != NULL) {
      ArgusPythonClearEvents(parser, &reader->events);
      free(parser->timearg);
      parser->timearg = NULL;
      free(parser->ArgusFilterCode.bf_insns);
      parser->ArgusFilterCode.bf_insns = NULL;
      free(parser->ArgusLocalFilter);
      parser->ArgusLocalFilter = NULL;
      ArgusCloseParser(parser);
      if (ArgusParser == parser)
         ArgusParser = reader->saved_parser;
      reader->saved_parser = NULL;
      reader->parser = NULL;
   }
   reader->mode = ARGUS_PYTHON_READER_IDLE;
}

static void
ArgusPythonReaderDestroy(struct ArgusPythonReader *reader)
{
   if (reader == NULL)
      return;
   ArgusPythonReaderFinish(reader);
   ArgusPythonReaderFreeSources(reader);
   free(reader->filter);
   free(reader);
}

static void
ArgusPythonReaderCapsuleDestructor(PyObject *capsule)
{
   struct ArgusPythonReader *reader = (struct ArgusPythonReader *)
      PyCapsule_GetPointer(capsule, ARGUS_PYTHON_READER_CAPSULE);

   if (reader != NULL)
      ArgusPythonReaderDestroy(reader);
   else
      PyErr_Clear();
}

static int
ArgusPythonReaderSetFilter(struct ArgusPythonReader *reader, const char *filter)
{
   char *copy;

   if (ArgusPythonActiveReader == reader) {
      PyErr_SetString(PyExc_RuntimeError,
                      "cannot change the input filter while Reader owns the parser");
      return -1;
   }
   copy = strdup(filter != NULL ? filter : "");
   if (copy == NULL) {
      PyErr_NoMemory();
      return -1;
   }
   free(reader->filter);
   reader->filter = copy;
   return 0;
}

static int
ArgusPythonReaderAddSource(struct ArgusPythonReader *reader,
                           enum ArgusPythonReaderSourceType type,
                           const char *value)
{
   struct ArgusPythonReaderSource *source;

   if (reader->closed) {
      PyErr_SetString(PyExc_RuntimeError, "Reader is closed");
      return -1;
   }
   if (ArgusPythonActiveReader == reader && reader->mode != ARGUS_PYTHON_READER_REFERENCE) {
      PyErr_SetString(PyExc_RuntimeError,
                      "cannot add sources while Reader owns the parser");
      return -1;
   }
   source = calloc(1, sizeof(*source));
   if (source == NULL) {
      PyErr_NoMemory();
      return -1;
   }
   if (value != NULL) {
      source->value = strdup(value);
      if (source->value == NULL) {
         free(source);
         PyErr_NoMemory();
         return -1;
      }
   }
   source->type = type;
   source->fd = -1;
   if (reader->sources_tail == NULL)
      reader->sources = source;
   else
      reader->sources_tail->next = source;
   reader->sources_tail = source;
   return 0;
}

static int
ArgusPythonReaderParseFields(PyObject *fields, unsigned int *field_mask)
{
   PyObject *sequence = NULL;
   Py_ssize_t index;
   Py_ssize_t length;
   unsigned int mask = 0;

   if ((fields == NULL) || (fields == Py_None)) {
      *field_mask = READER_FIELD_ALL;
      return 0;
   }
   sequence = PySequence_Fast(fields, "fields must be a sequence of field names");
   if (sequence == NULL)
      return -1;
   length = PySequence_Fast_GET_SIZE(sequence);
   for (index = 0; index < length; index++) {
      PyObject *item = PySequence_Fast_GET_ITEM(sequence, index);
      const char *name;

      if (!PyUnicode_Check(item)) {
         PyErr_SetString(PyExc_TypeError, "field names must be strings");
         goto failed;
      }
      name = PyUnicode_AsUTF8(item);
      if (name == NULL)
         goto failed;
      if (!strcmp(name, "sequence")) mask |= READER_FIELD_SEQUENCE;
      else if (!strcmp(name, "record_type")) mask |= READER_FIELD_RECORD_TYPE;
      else if (!strcmp(name, "version")) mask |= READER_FIELD_VERSION;
      else if (!strcmp(name, "start_time_ns")) mask |= READER_FIELD_START_TIME;
      else if (!strcmp(name, "end_time_ns")) mask |= READER_FIELD_END_TIME;
      else if (!strcmp(name, "flow_valid")) mask |= READER_FIELD_FLOW_VALID;
      else if (!strcmp(name, "src_addr")) mask |= READER_FIELD_SRC_ADDR;
      else if (!strcmp(name, "dst_addr")) mask |= READER_FIELD_DST_ADDR;
      else if (!strcmp(name, "protocol")) mask |= READER_FIELD_PROTOCOL;
      else if (!strcmp(name, "src_port")) mask |= READER_FIELD_SRC_PORT;
      else if (!strcmp(name, "dst_port")) mask |= READER_FIELD_DST_PORT;
      else if (!strcmp(name, "metrics_valid")) mask |= READER_FIELD_METRICS_VALID;
      else if (!strcmp(name, "src_packets")) mask |= READER_FIELD_SRC_PACKETS;
      else if (!strcmp(name, "dst_packets")) mask |= READER_FIELD_DST_PACKETS;
      else if (!strcmp(name, "src_bytes")) mask |= READER_FIELD_SRC_BYTES;
      else if (!strcmp(name, "dst_bytes")) mask |= READER_FIELD_DST_BYTES;
      else if (!strcmp(name, "raw")) mask |= READER_FIELD_RAW;
      else if (!strcmp(name, "fidelity")) mask |= READER_FIELD_FIDELITY;
      else {
         PyErr_Format(PyExc_ValueError, "unsupported batch field: %s", name);
         goto failed;
      }
   }
   Py_DECREF(sequence);
   *field_mask = mask;
   return 0;

failed:
   Py_DECREF(sequence);
   return -1;
}

static int
ArgusPythonReaderRejectCompressed(FILE *file, const char *path)
{
   unsigned char magic[6];
   size_t count;

   count = fread(magic, 1, sizeof(magic), file);
   if (ferror(file)) {
      PyErr_SetFromErrnoWithFilename(PyExc_OSError, path);
      return -1;
   }
   rewind(file);
   if ((count >= 2 && magic[0] == 0x1f &&
        (magic[1] == 0x8b || magic[1] == 0x9d || magic[1] == 0x1e)) ||
       (count >= 3 && magic[0] == 'B' && magic[1] == 'Z' && magic[2] == 'h') ||
       (count >= 6 && magic[0] == 0xfd && magic[1] == 0x37 &&
        magic[2] == 0x7a && magic[3] == 0x58 && magic[4] == 0x5a &&
        magic[5] == 0x00)) {
      PyErr_SetString(PyExc_ValueError,
                      "compressed files are not supported by the in-process Reader");
      return -1;
   }
   return 0;
}

static int
ArgusPythonCheckStoredFile(struct ArgusPythonReaderSource *source, FILE *file)
{
   struct stat st;
   if (fstat(fileno(file), &st) < 0) {
      PyErr_SetFromErrnoWithFilename(PyExc_OSError, source->value);
      return -1;
   }
   if (!S_ISREG(st.st_mode)) {
      PyErr_Format(PyExc_ValueError, "stored capture is not a regular file: %s", source->value);
      return -1;
   }
   if (source->identity.st_mode) {
      const struct stat *old = &source->identity;
#ifdef __APPLE__
      int changed_nsec = old->st_mtimespec.tv_nsec != st.st_mtimespec.tv_nsec;
#else
      int changed_nsec = old->st_mtim.tv_nsec != st.st_mtim.tv_nsec;
#endif
      if (old->st_dev != st.st_dev || old->st_ino != st.st_ino || old->st_size != st.st_size ||
          old->st_mtime != st.st_mtime || changed_nsec) {
         PyErr_Format(PyExc_ValueError, "stored capture changed since the first read: %s", source->value);
         return -1;
      }
   } else
      source->identity = st;
   return 0;
}

static int
ArgusPythonReaderRunFile(struct ArgusPythonReader *reader, struct ArgusPythonReaderSource *source)
{
   const int is_stdin = source->type == ARGUS_PYTHON_SOURCE_STDIN;
   const char *path = is_stdin ? "-" : source->value;
   struct ArgusParserStruct *parser = reader->parser;
   struct ArgusFileInput file;
   struct ArgusInput *input;
   int fd;
   int read_status;
   int status = -1;
   int verify = !is_stdin && source->fd < 0 && reader->mode == ARGUS_PYTHON_READER_AGGREGATING;

   if (source->fd >= 0) {
      struct stat st;
      if (fstat(source->fd, &st) < 0) {
         PyErr_SetFromErrno(PyExc_OSError);
         return -1;
      }
      if (st.st_size == 0)
         return 0;  /* a successful database query with no record blobs */
   }
   memset(&file, 0, sizeof(file));
   file.filename = (char *)(is_stdin ? "-" : path);
   file.ostart = -1;
   file.ostop = -1;
   file.type = ARGUS_DATA_SOURCE;
   file.fd = -1;
   input = ArgusCalloc(1, sizeof(*input));
   if (input == NULL) {
      PyErr_NoMemory();
      return -1;
   }
   ArgusInputFromFile(input, &file);
   if (is_stdin || source->fd >= 0) {
      /* Start each replay at the beginning. Argus owns only the duplicate. */
      if (source->fd >= 0 && lseek(source->fd, 0, SEEK_SET) == -1) {
         PyErr_SetFromErrnoWithFilename(PyExc_OSError, path);
         goto done;
      }
      fd = dup(is_stdin ? fileno(stdin) : source->fd);
      if (fd < 0) {
         PyErr_SetFromErrno(PyExc_OSError);
         goto done;
      }
      input->file = fdopen(fd, "rb");
      if (input->file == NULL) {
         int saved_errno = errno;

         close(fd);
         errno = saved_errno;
         PyErr_SetFromErrno(PyExc_OSError);
         goto done;
      }
   } else {
      input->file = fopen(path, "rb");
      if (input->file == NULL) {
         PyErr_SetFromErrnoWithFilename(PyExc_OSError, path);
         goto done;
      }
      if ((verify && ArgusPythonCheckStoredFile(source, input->file) < 0) ||
          ArgusPythonReaderRejectCompressed(input->file, path) < 0)
         goto done;
   }

   parser->ArgusCurrentInput = input;
   Py_BEGIN_ALLOW_THREADS
   read_status = ArgusReadConnection(parser, input, ARGUS_FILE);
   Py_END_ALLOW_THREADS
   if (read_status < 0) {
      PyErr_Format(PyExc_ValueError, "unable to read Argus input: %s", path);
      goto done;
   }
   parser->ArgusTotalMarRecords++;
   parser->ArgusTotalRecords++;
   ArgusHandleRecord(parser, input, &input->ArgusInitCon, 0,
                     &parser->ArgusFilterCode);
   if (PyErr_Occurred())
      goto done;
   Py_BEGIN_ALLOW_THREADS
   ArgusReadFileStream(parser, input);
   Py_END_ALLOW_THREADS
   if (!PyErr_Occurred())
      status = verify ? ArgusPythonCheckStoredFile(source, input->file) : 0;

done:
   RaArgusInputComplete(input);
   parser->ArgusCurrentInput = NULL;
   ArgusDeleteInput(parser, input);
   return status;
}

static void
ArgusPythonReaderDeleteQueueInputs(struct ArgusParserStruct *parser,
                                   struct ArgusQueueStruct *queue)
{
   struct ArgusInput *input;

   while ((input = (struct ArgusInput *)ArgusPopQueue(queue, ARGUS_LOCK)) != NULL)
      ArgusDeleteInput(parser, input);
}

static int
ArgusPythonReaderRunServerAttempt(struct ArgusPythonReader *reader,
                                  const char *server)
{
   struct ArgusParserStruct *parser = reader->parser;
   struct ArgusInput *input = NULL;
   int connection_status;
   int flags;
   int status = -1;

   if (!ArgusAddServerList(parser, (char *)server, ARGUS_DATA_SOURCE, IPPROTO_TCP)) {
      PyErr_Format(PyExc_ValueError, "unable to resolve Argus server: %s", server);
      return -1;
   }
   input = (struct ArgusInput *)ArgusPopQueue(parser->ArgusRemoteHosts, ARGUS_LOCK);
   if (input == NULL) {
      PyErr_Format(PyExc_ValueError, "unable to create Argus server input: %s", server);
      return -1;
   }
   Py_BEGIN_ALLOW_THREADS
   input->fd = ArgusGetServerSocket(input, 5);
   Py_END_ALLOW_THREADS
   if (input->fd < 0) {
      PyErr_SetFromErrno(PyExc_ConnectionError);
      goto done;
   }
   Py_BEGIN_ALLOW_THREADS
   connection_status = ArgusReadConnection(parser, input, ARGUS_SOCKET);
   Py_END_ALLOW_THREADS
   if (connection_status < 0) {
      if (connection_status == ARGUS_READ_CONNECTION_FILTER_REJECTED) {
         status = ARGUS_READ_CONNECTION_FILTER_REJECTED;
         PyErr_Format(PyExc_ConnectionError,
                      "Argus server rejected the remote filter: %s", server);
      } else {
         PyErr_Format(PyExc_ConnectionError,
                      "Argus server closed the connection: %s", server);
      }
      goto done;
   }
   flags = fcntl(input->fd, F_GETFL, 0L);
   if (flags < 0 || fcntl(input->fd, F_SETFL, flags | O_NONBLOCK) < 0) {
      PyErr_SetFromErrno(PyExc_OSError);
      goto done;
   }
   parser->ArgusTotalMarRecords++;
   parser->ArgusTotalRecords++;
   ArgusHandleRecord(parser, input, &input->ArgusInitCon, 0,
                     &parser->ArgusFilterCode);
   if (PyErr_Occurred())
      goto done;
   ArgusAddToQueue(parser->ArgusActiveHosts, &input->qhdr, ARGUS_LOCK);
   input = NULL;
   if (reader->live)
      ArgusPythonReaderTimeout(); /* handshake completed; includes a quiet server */
   Py_BEGIN_ALLOW_THREADS
   ArgusReadStream(parser, parser->ArgusActiveHosts);
   Py_END_ALLOW_THREADS
   status = PyErr_Occurred() ? -1 : 0;

done:
   if (input != NULL)
      ArgusDeleteInput(parser, input);
   ArgusPythonReaderDeleteQueueInputs(parser, parser->ArgusActiveHosts);
   ArgusPythonReaderDeleteQueueInputs(parser, parser->ArgusRemoteHosts);
   parser->ArgusCurrentInput = NULL;
   return status;
}

static int
ArgusPythonReaderRunServer(struct ArgusPythonReader *reader, const char *server)
{
   struct ArgusParserStruct *parser = reader->parser;
   char *remote_filter;
   int status;

   status = ArgusPythonReaderRunServerAttempt(reader, server);
   if ((status != ARGUS_READ_CONNECTION_FILTER_REJECTED) ||
       (parser->ArgusRemoteFilter == NULL))
      return status;

   PyErr_Clear();
   remote_filter = parser->ArgusRemoteFilter;
   parser->ArgusRemoteFilter = NULL;
   free(remote_filter);
   parser->RaParseDone = 0;
   reader->remote_filter_fallback = 1;
   return ArgusPythonReaderRunServerAttempt(reader, server);
}

static int
ArgusPythonReaderBegin(struct ArgusPythonReader *reader, PyObject *callback,
                       enum ArgusPythonReaderMode mode)
{
   struct ArgusParserStruct *parser = NULL;
   char *filter = NULL;

   if (reader->closed) {
      PyErr_SetString(PyExc_RuntimeError, "Reader is closed");
      return -1;
   }
   if (ArgusPythonActiveReader != NULL) {
      PyErr_SetString(PyExc_RuntimeError,
                      "only one Argus reader may run at a time");
      return -1;
   }
   if (mode != ARGUS_PYTHON_READER_AGGREGATING && !PyCallable_Check(callback)) {
      PyErr_SetString(PyExc_TypeError, "callback must be callable");
      return -1;
   }
   if (reader->sources == NULL) {
      PyErr_SetString(PyExc_ValueError, "Reader has no input sources");
      return -1;
   }
   if ((parser = ArgusNewParser("argusPython")) == NULL) {
      PyErr_NoMemory();
      return -1;
   }
   reader->saved_parser = ArgusParser;
   ArgusParser = parser;
   reader->parser = parser;
   parser->RaWriteOut = 0;
   parser->ArgusNoPopen = 1;
   parser->RaInitialized = 1;
   parser->uid = getuid();
   parser->pid = getpid();
   parser->ArgusGlobalTime = parser->ArgusRealTime;
   parser->ArgusFilterFiledes[0] = -1;
   parser->ArgusFilterFiledes[1] = -1;
   parser->ArgusControlFiledes[0] = -1;
   parser->ArgusControlFiledes[1] = -1;

   if (reader->filter[0] != '\0') {
      parser->ArgusLocalFilter = strdup(reader->filter);
      parser->ArgusRemoteFilter = strdup(reader->filter);
      if ((parser->ArgusLocalFilter == NULL) || (parser->ArgusRemoteFilter == NULL)) {
         PyErr_NoMemory();
         goto failed;
      }
      filter = strdup(reader->filter);
      if (filter == NULL) {
         PyErr_NoMemory();
         goto failed;
      }
      if (ArgusFilterCompile(&parser->ArgusFilterCode, filter, parser->Oflag) < 0) {
         PyErr_SetString(PyExc_ValueError, "invalid Argus filter expression");
         goto failed;
      }
      free(filter);
      filter = NULL;
   }
   if (mode == ARGUS_PYTHON_READER_BATCHES &&
       ArgusPythonReaderBatchReset(reader) < 0)
      goto failed;
   reader->sequence = 0;
   reader->records = 0;
   reader->remote_filter_fallback = 0;
   reader->mode = mode;
   reader->callback = callback;
   Py_XINCREF(callback);
   ArgusPythonActiveReader = reader;
   return 0;

failed:
   free(filter);
   ArgusPythonReaderFinish(reader);
   return -1;
}

static int
ArgusPythonReaderReadSources(struct ArgusPythonReader *reader)
{
   struct ArgusPythonReaderSource *source;
   int status = 0;

   for (source = reader->sources; source != NULL && status == 0;
        source = source->next) {
      if (source->type == ARGUS_PYTHON_SOURCE_SERVER)
         status = ArgusPythonReaderRunServer(reader, source->value);
      else
         status = ArgusPythonReaderRunFile(reader, source);
      if (reader->playback_stopped)
         break;
      if (reader->parser != NULL && !PyErr_Occurred())
         reader->parser->RaParseDone = 0;
   }
   return status;
}

static PyObject *
ArgusPythonReaderRun(struct ArgusPythonReader *reader, PyObject *callback,
                     enum ArgusPythonReaderMode mode)
{
   unsigned long records;
   int status;

   if (ArgusPythonReaderBegin(reader, callback, mode) < 0)
      return NULL;
   status = ArgusPythonReaderReadSources(reader);
   if (status == 0 && mode == ARGUS_PYTHON_READER_BATCHES)
      status = ArgusPythonReaderFlushBatch(reader);
   records = reader->records;
   ArgusPythonReaderFinish(reader);
   if (status < 0 || PyErr_Occurred())
      return NULL;
   return PyLong_FromUnsignedLong(records);
}

PyObject *
argus_reader_open(char *filter, PyObject *fields, unsigned long batch_size,
                  unsigned long max_bytes)
{
   struct ArgusPythonReader *reader;
   PyObject *capsule;

   if (batch_size == 0)
      batch_size = ARGUS_PYTHON_DEFAULT_BATCH_SIZE;
   if (max_bytes == 0)
      max_bytes = ARGUS_PYTHON_DEFAULT_MAX_BYTES;
   if (batch_size > ARGUS_PYTHON_MAX_BATCH_SIZE ||
       batch_size >= (unsigned long)PY_SSIZE_T_MAX) {
      PyErr_Format(PyExc_ValueError,
                   "batch_size (%lu) exceeds maximum (%lu)",
                   batch_size, ARGUS_PYTHON_MAX_BATCH_SIZE);
      return NULL;
   }
   if (max_bytes > ARGUS_PYTHON_MAX_RAW_BYTES ||
       max_bytes > (unsigned long)PY_SSIZE_T_MAX) {
      PyErr_Format(PyExc_ValueError,
                   "max_bytes (%lu) exceeds maximum (%lu)",
                   max_bytes, ARGUS_PYTHON_MAX_RAW_BYTES);
      return NULL;
   }
   reader = calloc(1, sizeof(*reader));
   if (reader == NULL) {
      PyErr_NoMemory();
      return NULL;
   }
   reader->batch_size = batch_size;
   reader->max_bytes = max_bytes;
   if (ArgusPythonReaderParseFields(fields, &reader->fields) < 0)
      goto failed;
   if (ArgusPythonReaderSetFilter(reader, filter) < 0)
      goto failed;
   capsule = PyCapsule_New(reader, ARGUS_PYTHON_READER_CAPSULE,
                           ArgusPythonReaderCapsuleDestructor);
   if (capsule == NULL)
      goto failed;
   return capsule;

failed:
   ArgusPythonReaderDestroy(reader);
   return NULL;
}

int
argus_reader_close(PyObject *capsule)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);

   if (reader == NULL)
      return -1;
   if (reader->mode == ARGUS_PYTHON_READER_CACHED || reader->mode == ARGUS_PYTHON_READER_REFERENCE)
      ArgusPythonReaderFinish(reader);
   if (ArgusPythonActiveReader == reader) {
      PyErr_SetString(PyExc_RuntimeError, "cannot close Reader while it is active");
      return -1;
   }
   if (!reader->closed) {
      ArgusPythonReaderFreeSources(reader);
      free(reader->filter);
      reader->filter = NULL;
      reader->closed = 1;
   }
   return 0;
}

int
argus_reader_set_filter(PyObject *capsule, char *filter)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);

   if (reader == NULL)
      return -1;
   if (reader->closed) {
      PyErr_SetString(PyExc_RuntimeError, "Reader is closed");
      return -1;
   }
   return ArgusPythonReaderSetFilter(reader, filter);
}

int
argus_reader_add_file(PyObject *capsule, char *path)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);

   if (reader == NULL)
      return -1;
   if ((path == NULL) || (path[0] == '\0')) {
      PyErr_SetString(PyExc_ValueError, "file path must not be empty");
      return -1;
   }
   return ArgusPythonReaderAddSource(reader, ARGUS_PYTHON_SOURCE_FILE, path);
}

int
argus_reader_add_fd(PyObject *capsule, int fd, char *label)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   if (!reader)
      return -1;
   if (lseek(fd, 0, SEEK_CUR) == -1) {
      PyErr_SetFromErrno(PyExc_OSError);
      return -1;
   }
   int copy = fcntl(fd, F_DUPFD_CLOEXEC, 0);
   if (copy < 0) {
      PyErr_SetFromErrno(PyExc_OSError);
      return -1;
   }
   if (ArgusPythonReaderAddSource(reader, ARGUS_PYTHON_SOURCE_FILE, label) < 0) {
      close(copy);
      return -1;
   }
   reader->sources_tail->fd = copy;
   return 0;
}

int
argus_reader_add_stdin(PyObject *capsule)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);

   if (reader == NULL)
      return -1;
   return ArgusPythonReaderAddSource(reader, ARGUS_PYTHON_SOURCE_STDIN, NULL);
}

int
argus_reader_add_server(PyObject *capsule, char *server)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);

   if (reader == NULL)
      return -1;
   if ((server == NULL) || (server[0] == '\0')) {
      PyErr_SetString(PyExc_ValueError, "server must not be empty");
      return -1;
   }
   return ArgusPythonReaderAddSource(reader, ARGUS_PYTHON_SOURCE_SERVER, server);
}

PyObject *
argus_reader_run(PyObject *capsule, PyObject *callback)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);

   if (reader == NULL)
      return NULL;
   return ArgusPythonReaderRun(reader, callback, ARGUS_PYTHON_READER_RECORDS);
}

PyObject *
argus_reader_run_batches(PyObject *capsule, PyObject *callback)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);

   if (reader == NULL)
      return NULL;
   return ArgusPythonReaderRun(reader, callback, ARGUS_PYTHON_READER_BATCHES);
}

int
argus_reader_remote_filter_fallback(PyObject *capsule)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);

   if (reader == NULL)
      return -1;
   return reader->remote_filter_fallback;
}

/* Some -m modes change parser-wide state. Accept only independent key fields. */
static const char *
ArgusPythonAggregationKey(PyObject *value)
{
   static const char *const fields[] = {"sid", "srcid", "inf", "smac", "dmac", "saddr", "daddr",
                                        "proto", "sport", "dport", NULL};
   const char *separators = " ,\t";
   Py_ssize_t length;
   const char *key = PyUnicode_AsUTF8AndSize(value, &length);
   if (key == NULL)
      return NULL;
   const char *field = key + strspn(key, separators);
   if (*field == '\0' || strlen(key) != (size_t)length) {
      PyErr_SetString(PyExc_ValueError, "aggregation key must be nonempty and contain no NUL");
      return NULL;
   }
   while (*field) {
      size_t n = strcspn(field, separators);
      const char *const *name = fields;
      while (*name && (strlen(*name) != n || strncmp(field, *name, n)))
         name++;
      if (!*name) {
         PyErr_SetString(PyExc_ValueError, "supported key fields: sid srcid inf smac dmac saddr daddr proto sport dport");
         return NULL;
      }
      field += n;
      field += strspn(field, separators);
   }
   return key;
}

static struct ArgusAggregatorStruct *
ArgusPythonNewModel(struct ArgusPythonReader *reader, const char *key, const char *filter, const char *label)
{
   if (!key)
      return NULL;
   if (label && strlen(label) > 254 * 4) {
      PyErr_SetString(PyExc_ValueError, "model label exceeds the native label DSR size");
      return NULL;
   }
   struct ArgusAggregatorStruct *agg = ArgusNewAggregator(reader->parser, (char *)key, ARGUS_RECORD_AGGREGATOR);
   if (!agg) {
      PyErr_NoMemory();
      return NULL;
   }
   free(agg->correct);
   agg->correct = NULL;
   agg->cont = 1;
   agg->modelstr = strdup(key);
   if (filter && *filter) agg->filterstr = strdup(filter);
   if (label && *label) agg->labelstr = strdup(label);
   if (!agg->modelstr || (filter && *filter && !agg->filterstr) || (label && *label && !agg->labelstr)) {
      ArgusDeleteAggregator(reader->parser, agg);
      PyErr_NoMemory();
      return NULL;
   }
   if (agg->filterstr && ArgusFilterCompile(&agg->filter, agg->filterstr, reader->parser->Oflag) < 0) {
      ArgusDeleteAggregator(reader->parser, agg);
      PyErr_SetString(PyExc_ValueError, "invalid Argus model filter");
      return NULL;
   }
   return agg;
}

static int
ArgusPythonPrepareModels(struct ArgusPythonReader *reader, PyObject *keys, PyObject *flow_options)
{
   struct ArgusAggregatorStruct **tail;

   if (!PyTuple_Check(keys) || PyTuple_GET_SIZE(keys) < 1 || PyTuple_GET_SIZE(keys) > ARGUS_PYTHON_MAX_MODELS) {
      PyErr_SetString(PyExc_ValueError, "specify between 1 and 16 aggregation keys");
      return -1;
   }
   if (reader->mode == ARGUS_PYTHON_READER_REFERENCE) {
      const char *key = ArgusPythonAggregationKey(PyTuple_GET_ITEM(keys, 0));
      if (!key) return -1;
      if (PyTuple_GET_SIZE(keys) != 1 || strcmp(key, reader->comparison->baseline->modelstr)) {
         PyErr_SetString(PyExc_ValueError, "use the same single key for baseline and observations");
         return -1;
      }
      reader->mode = ARGUS_PYTHON_READER_AGGREGATING;
      reader->records = 0;
      timerclear(&reader->parser->ArgusStartTimeVal);
   } else if (ArgusPythonReaderBegin(reader, NULL, ARGUS_PYTHON_READER_AGGREGATING) < 0)
      return -1;
   if (flow_options) {
      Py_ssize_t count = PyTuple_Size(flow_options);
      if (count < 0) goto failed;
      for (Py_ssize_t i = 0; i < count; i++) {
         const char *name, *value;
         if (!PyArg_ParseTuple(PyTuple_GET_ITEM(flow_options, i), "ss", &name, &value))
            goto failed;
         if (RaApplyFlowOption(reader->parser, name, value) < 0) {
            PyErr_Format(PyExc_ValueError, "invalid Argus flow option: %s", name);
            goto failed;
         }
      }
   }
   tail = &reader->parser->ArgusAggregator;
   for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(keys); i++) {
      *tail = ArgusPythonNewModel(reader, ArgusPythonAggregationKey(PyTuple_GET_ITEM(keys, i)), NULL, NULL);
      if (*tail == NULL)
         goto failed;
      tail = &(*tail)->nxt;
   }
   reader->parser->RaCumulativeMerge = 1;
   reader->parser->nflag = 2;
   reader->parser->RaFieldWidth = RA_VARIABLE_WIDTH;
   ArgusInitAddrtoname(reader->parser);
   return 0;

failed:
   ArgusPythonReaderFinish(reader);
   return -1;
}

/* Parse relative times once, using the same local clock and intersection test as ra -t. */
static int
ArgusPythonApplyTime(struct ArgusParserStruct *parser, const char *range)
{
   parser->timearg = NULL;
   parser->RaWildCardDate = 0;
   parser->tflag = range && *range;
   if (!parser->tflag)
      return 0;
   time_t now = time(NULL);
   struct tm reference;
   localtime_r(&now, &reference);
   parser->RaStartFilter = parser->RaLastFilter = reference;
   if (ArgusParseTimeWindow(&reference, (char *)range) != 0) {
      PyErr_SetString(PyExc_ValueError, "invalid Argus time range");
      return -1;
   }
   parser->timearg = strdup(range);
   if (!parser->timearg) {
      PyErr_NoMemory();
      return -1;
   }
   return 0;
}

PyObject *
argus_reader_aggregate(PyObject *capsule, PyObject *keys, char *range, int correlate_events, PyObject *flow_options)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   if (!reader)
      return NULL;
   for (struct ArgusPythonReaderSource *s = reader->sources; s; s = s->next) {
      if (s->type == ARGUS_PYTHON_SOURCE_SERVER) {
         PyErr_SetString(PyExc_ValueError, "aggregate() requires finite file or stdin input");
         return NULL;
      }
   }
   if (ArgusPythonPrepareModels(reader, keys, flow_options) < 0)
      return NULL;
   reader->parser->ArgusCorrelateEvents = correlate_events;
   if (ArgusPythonApplyTime(reader->parser, range) < 0 || ArgusPythonReaderReadSources(reader) < 0 || PyErr_Occurred()) {
      ArgusPythonReaderFinish(reader);
      return NULL;
   }
   reader->mode = ARGUS_PYTHON_READER_CACHED;
   return PyLong_FromUnsignedLong(reader->records);
}

int
argus_reader_start_live(PyObject *capsule, PyObject *keys, int idle, int capacity, int correlate_events, PyObject *flow_options)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   if (!reader)
      return -1;
   if (!reader->sources || reader->sources->next || reader->sources->type != ARGUS_PYTHON_SOURCE_SERVER) {
      PyErr_SetString(PyExc_ValueError, "start_live() requires one server source");
      return -1;
   }
   if (idle < 0 || capacity < 1) {
      PyErr_SetString(PyExc_ValueError, "idle_seconds must be nonnegative and capacity positive");
      return -1;
   }
   if (ArgusPythonPrepareModels(reader, keys, flow_options) < 0)
      return -1;
   reader->live = 1;
   reader->parser->ArgusCorrelateEvents = correlate_events;
   reader->event_retention = (struct ArgusPythonRetention){idle, (unsigned)capacity};
   for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(keys); i++)
      reader->retention[i] = (struct ArgusPythonRetention){idle, (unsigned)capacity};
   reader->mode = ARGUS_PYTHON_READER_CACHED;
   return 0;
}

static int
ArgusPythonCanSnapshot(struct ArgusPythonReader *reader)
{
   return reader->mode == ARGUS_PYTHON_READER_CACHED ||
          (reader->reporting_thread && reader->reporting_thread == PyThread_get_thread_ident());
}

static struct ArgusAggregatorStruct **
ArgusPythonModelSlot(struct ArgusPythonReader *reader, int index)
{
   struct ArgusAggregatorStruct **slot = &reader->parser->ArgusAggregator;
   while (index > 0 && *slot) {
      slot = &(*slot)->nxt;
      index--;
   }
   if (index || !*slot) {
      PyErr_SetString(PyExc_IndexError, "unknown aggregation index");
      return NULL;
   }
   return slot;
}

/* Mark the completed cache before publishing it. Even when both sides
 * share a page, locality lookups must respect the stored reference. */
static struct ArgusAggregatorStruct *
ArgusPythonDetachBaseline(struct ArgusParserStruct *parser)
{
   struct ArgusAggregatorStruct *baseline = parser->ArgusAggregator;
   struct ArgusQueueHeader *node = baseline->queue->start;
   for (unsigned int i = 0; i < baseline->queue->count; i++, node = node->nxt)
      ((struct ArgusRecordStruct *)node)->status |= ARGUS_RECORD_BASELINE;
   parser->ArgusAggregator = NULL;
   return baseline;
}

/* Only called at a report boundary. The new reference has its own parser
 * so observation filters, clocks and live retention never apply to it. */
static struct ArgusAggregatorStruct *
ArgusPythonReadReference(struct ArgusPythonReader *reader, PyObject *sources,
                         PyObject *key, unsigned long *records)
{
   struct ArgusPythonReader *input = sources != Py_None ? ArgusPythonReaderGet(sources) : NULL;
   if (!input || input == reader || input->mode != ARGUS_PYTHON_READER_IDLE || !input->sources) {
      PyErr_SetString(PyExc_ValueError, "changing a comparison key requires fresh baseline sources");
      return NULL;
   }
   PyObject *keys = PyTuple_Pack(1, key);
   if (!keys) return NULL;

   struct ArgusParserStruct *saved = ArgusParser;
   struct ArgusAggregatorStruct *baseline = NULL;
   ArgusPythonActiveReader = NULL;
   PyObject *count = argus_reader_aggregate(sources, keys, "", 0, NULL);
   if (count) {
      *records = input->records;
      baseline = ArgusPythonDetachBaseline(input->parser);
      ArgusPythonReaderFinish(input);
      Py_DECREF(count);
   }
   ArgusParser = saved;
   ArgusPythonActiveReader = reader;
   Py_DECREF(keys);
   return baseline;
}

int
argus_reader_replace_model(PyObject *capsule, int index, PyObject *key, char *filter, char *label, PyObject *sources)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   if (!reader)
      return -1;
   if (!ArgusPythonCanSnapshot(reader)) {
      PyErr_SetString(PyExc_RuntimeError, "model change requires a cache at a report boundary");
      return -1;
   }
   if (reader->mode == ARGUS_PYTHON_READER_AGGREGATING && !reader->live) {
      PyErr_SetString(PyExc_ValueError, "finish playback before replacing a model (:U 0)");
      return -1;
   }
   struct ArgusAggregatorStruct **slot = ArgusPythonModelSlot(reader, index);
   if (!slot)
      return -1;
   if (!reader->live) {
      for (struct ArgusPythonReaderSource *s = reader->sources; s; s = s->next) {
         if (s->type != ARGUS_PYTHON_SOURCE_FILE) {
            PyErr_SetString(PyExc_ValueError, "model replay requires stored files");
            return -1;
         }
      }
   }
   struct ArgusAggregatorStruct *old = *slot;
   struct ArgusAggregatorStruct *replacement = ArgusPythonNewModel(reader, ArgusPythonAggregationKey(key),
                                        filter ? filter : old->filterstr, label ? label : old->labelstr);
   if (!replacement)
      return -1;
   struct ArgusPythonComparison *cmp = reader->comparison;
   struct ArgusAggregatorStruct *baseline = NULL;
   unsigned long baseline_count = 0;
   PyObject *previous = NULL;
   if (cmp) {
      if (sources != Py_None || strcmp(replacement->modelstr, cmp->baseline->modelstr)) {
         baseline = ArgusPythonReadReference(reader, sources, key, &baseline_count);
         if (!baseline) {
            ArgusDeleteAggregator(reader->parser, replacement);
            return -1;
         }
      }
      previous = cmp->latest;
      if (!(cmp->latest = PyDict_New())) {
         cmp->latest = previous;
         if (baseline) ArgusDeleteAggregator(reader->parser, baseline);
         ArgusDeleteAggregator(reader->parser, replacement);
         return -1;
      }
   }
   if (!reader->live) {
      /* Replay into only the replacement. On error all published caches survive. */
      struct ArgusAggregatorStruct *head = reader->parser->ArgusAggregator;
      struct ArgusPythonEvents previous_events = reader->events;
      reader->events = (struct ArgusPythonEvents){0};
      unsigned long records = reader->records;
      reader->parser->ArgusAggregator = replacement;
      reader->mode = ARGUS_PYTHON_READER_AGGREGATING;
      int result = ArgusPythonReaderReadSources(reader);
      ArgusPythonClearEvents(reader->parser, &reader->events);
      reader->events = previous_events;
      reader->mode = ARGUS_PYTHON_READER_CACHED;
      reader->parser->ArgusAggregator = head;
      reader->records = records;
      if (result < 0 || PyErr_Occurred()) {
         if (cmp) Py_SETREF(cmp->latest, previous);
         if (baseline) ArgusDeleteAggregator(reader->parser, baseline);
         reader->view_aggregation = NULL;
         ArgusDeleteAggregator(reader->parser, replacement);
         return -1;
      }
   }
   Py_XDECREF(previous);
   if (baseline) {
      ArgusDeleteAggregator(reader->parser, cmp->baseline);
      cmp->baseline = baseline;
      cmp->records = baseline_count;
      cmp->reference_only = 0;
      Py_CLEAR(cmp->selection);
      Py_CLEAR(cmp->ranks);
   }
   replacement->nxt = old->nxt;
   old->nxt = NULL;
   *slot = replacement;
   reader->view_aggregation = NULL;
   ArgusDeleteAggregator(reader->parser, old);
   return 0;
}

int
argus_reader_correction(PyObject *capsule)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   if (!reader) return -1;
   return reader->parser && reader->parser->ArgusPerformCorrection;
}

PyObject *
argus_reader_time_window(PyObject *capsule)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   if (!reader) return NULL;
   if (!ArgusPythonCanSnapshot(reader)) {
      PyErr_SetString(PyExc_RuntimeError, "time_window requires an available cache");
      return NULL;
   }
   struct ArgusParserStruct *p = reader->parser;
   if (!p->tflag) Py_RETURN_NONE;
   return Py_BuildValue("{s:s,s:L,s:L,s:i}", "expression", p->timearg,
                        "start_us", p->startime_t.tv_sec * 1000000LL + p->startime_t.tv_usec,
                        "end_us", p->lasttime_t.tv_sec * 1000000LL + p->lasttime_t.tv_usec,
                        "wildcard_mask", (int)p->RaWildCardDate);
}

PyObject *
argus_reader_replay(PyObject *capsule, char *range, PyObject *report, double rate)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   if (!reader) return NULL;
   if (reader->mode != ARGUS_PYTHON_READER_CACHED || reader->live) {
      PyErr_SetString(PyExc_ValueError, "time selection requires a completed stored cache");
      return NULL;
   }
   int paced = report != Py_None;
   if (paced && (!PyCallable_Check(report) || !isfinite(rate) || rate < 0.001 || rate > 1000000)) {
      PyErr_SetString(PyExc_ValueError, "playback needs a report callback and rate from 0.001 to 1000000");
      return NULL;
   }
   for (struct ArgusPythonReaderSource *s = reader->sources; s; s = s->next) {
      if (s->type != ARGUS_PYTHON_SOURCE_FILE) {
         PyErr_SetString(PyExc_ValueError, "replay requires seekable stored sources");
         return NULL;
      }
   }
   struct ArgusParserStruct *p = reader->parser;
   struct ArgusAggregatorStruct *old = p->ArgusAggregator, *models = NULL, **tail = &models;
   for (struct ArgusAggregatorStruct *a = old; a; a = a->nxt) {
      *tail = ArgusPythonNewModel(reader, a->modelstr, a->filterstr, a->labelstr);
      if (!*tail) {
         if (models) ArgusDeleteAggregator(p, models);
         return NULL;
      }
      tail = &(*tail)->nxt;
   }
   PyObject *previous = NULL;
   if (reader->comparison) {
      previous = reader->comparison->latest;
      if (!(reader->comparison->latest = PyDict_New())) {
         reader->comparison->latest = previous;
         ArgusDeleteAggregator(p, models);
         return NULL;
      }
   }
   char *previous_range = p->timearg;
   struct timeval start = p->startime_t, end = p->lasttime_t;
   struct timeval origin = p->ArgusStartTimeVal, offset = p->ArgusTimeOffset;
   char wildcard = p->RaWildCardDate;
   unsigned long records = reader->records;
   p->ArgusAggregator = models;
   struct ArgusPythonEvents previous_events = reader->events;
   reader->events = (struct ArgusPythonEvents){0};
   reader->mode = ARGUS_PYTHON_READER_AGGREGATING;
   reader->records = 0;
   timerclear(&p->ArgusStartTimeVal);
   timerclear(&p->ArgusTimeOffset);
   if (paced) {
      timerclear(&p->ArgusLastTime);
      timerclear(&p->ArgusCurrentTime);
      timerclear(&p->RaClientTimeoutAbs);
      p->RaClientTimeout = (struct timeval){0, 250000};
      p->ProcessRealTime = rate;
      reader->callback = Py_NewRef(report);
   }
   int ok = (!range || ArgusPythonApplyTime(p, range) == 0) && ArgusPythonReaderReadSources(reader) == 0 && !PyErr_Occurred();
   if (paced) {
      Py_CLEAR(reader->callback);
      p->ProcessRealTime = 0;
      p->RaParseDone = 0;
      reader->playback_stopped = 0;
   }
   reader->mode = ARGUS_PYTHON_READER_CACHED;
   reader->view_aggregation = NULL;
   if (!ok) {
      if (previous) Py_SETREF(reader->comparison->latest, previous);
      ArgusPythonClearEvents(p, &reader->events);
      reader->events = previous_events;
      ArgusDeleteAggregator(p, models);
      p->ArgusAggregator = old;
      if (range) free(p->timearg);
      p->timearg = previous_range;
      p->tflag = previous_range != NULL;
      p->RaWildCardDate = wildcard;
      p->startime_t = start;
      p->lasttime_t = end;
      p->ArgusStartTimeVal = origin;
      p->ArgusTimeOffset = offset;
      p->RaParseDone = 0;
      reader->records = records;
      return NULL;
   }
   Py_XDECREF(previous);
   if (range) free(previous_range);
   ArgusPythonClearEvents(p, &previous_events);
   ArgusDeleteAggregator(p, old);
   return PyLong_FromUnsignedLong(reader->records);
}

PyObject *
argus_reader_live_status(PyObject *capsule)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   struct timeval now;
   if (!reader)
      return NULL;
   if (!reader->live || !ArgusPythonCanSnapshot(reader)) {
      PyErr_SetString(PyExc_RuntimeError, "live_status() requires a live cache at a report boundary");
      return NULL;
   }
   gettimeofday(&now, NULL);
   ArgusPythonTrimModels(reader, &now);
   return Py_BuildValue("{s:k,s:k,s:k,s:d}", "records", reader->records,
                        "expired", reader->expired, "evicted", reader->evicted,
                        "reported_at", now.tv_sec + now.tv_usec / 1000000.0);
}

int
argus_reader_set_retention(PyObject *capsule, int index, int idle, int capacity)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   if (!reader) return -1;
   if (!reader->live || !ArgusPythonCanSnapshot(reader)) {
      PyErr_SetString(PyExc_ValueError, "retention requires a live cache at a report boundary");
      return -1;
   }
   if (!ArgusPythonModelSlot(reader, index)) return -1;
   if (idle < 0 || capacity < 1) {
      PyErr_SetString(PyExc_ValueError, "idle_seconds must be nonnegative and capacity positive");
      return -1;
   }
   reader->retention[index] = (struct ArgusPythonRetention){idle, (unsigned)capacity};
   struct timeval now;
   gettimeofday(&now, NULL);
   ArgusPythonTrimModels(reader, &now);
   return 0;
}

void
ArgusPythonReaderTimeout(void)
{
   struct ArgusPythonReader *reader = ArgusPythonActiveReader;
   if (!reader || reader->mode != ARGUS_PYTHON_READER_AGGREGATING || !reader->callback || reader->parser->RaParseDone)
      return;
   PyGILState_STATE gil = PyGILState_Ensure();
   reader->reporting_thread = PyThread_get_thread_ident();
   PyObject *result;
   if (reader->live) {
      struct timeval now;
      gettimeofday(&now, NULL);
      ArgusPythonTrimModels(reader, &now);
      result = PyObject_CallNoArgs(reader->callback);
   } else {
      struct timeval event = reader->parser->ArgusCurrentTime;
      result = PyObject_CallFunction(reader->callback, "kL", reader->records, event.tv_sec * 1000000LL + event.tv_usec);
      if (result && result != Py_None && result != Py_False) {
         double speed = PyFloat_AsDouble(result);
         if (!isfinite(speed) || speed < 0 || speed > 1000000 || (speed && speed < 0.001)) {
            PyErr_SetString(PyExc_ValueError, "invalid playback rate");
            Py_CLEAR(result);
         } else
            reader->parser->ProcessRealTime = speed;
      }
      if (!result || result == Py_False)
         reader->playback_stopped = 1;
   }
   reader->reporting_thread = 0;
   if (!result || result == Py_False)
      reader->parser->RaParseDone = 1;
   Py_XDECREF(result);
   PyGILState_Release(gil);
}

int
argus_reader_follow(PyObject *capsule, PyObject *callback, int interval_ms)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   if (!reader)
      return -1;
   if (!reader->live || reader->mode != ARGUS_PYTHON_READER_CACHED) {
      PyErr_SetString(PyExc_RuntimeError, "follow() requires an inactive live cache");
      return -1;
   }
   if (!PyCallable_Check(callback) || interval_ms < 1) {
      PyErr_SetString(PyExc_ValueError, "provide a report callback and positive interval_ms");
      return -1;
   }
   reader->callback = Py_NewRef(callback);
   reader->mode = ARGUS_PYTHON_READER_AGGREGATING;
   reader->parser->RaParseDone = 0;
   timerclear(&reader->parser->RaClientTimeoutAbs);
   reader->parser->RaClientTimeout.tv_sec = interval_ms / 1000;
   reader->parser->RaClientTimeout.tv_usec = (interval_ms % 1000) * 1000;
   int status = ArgusPythonReaderRunServer(reader, reader->sources->value);
   Py_CLEAR(reader->callback);
   reader->mode = ARGUS_PYTHON_READER_CACHED;
   return status;
}

PyObject *
argus_reader_sort_fields(void)
{
   PyObject *names = PyList_New(0);
   if (names == NULL)
      return NULL;
   for (int i = 0; i < MAX_SORT_ALG_TYPES; i++) {
      if (!ArgusSortKeyWords[i] || !ArgusSortAlgorithmTable[i])
         continue;
      PyObject *name = PyUnicode_FromString(ArgusSortKeyWords[i]);
      if (!name || PyList_Append(names, name) < 0) {
         Py_XDECREF(name);
         Py_DECREF(names);
         return NULL;
      }
      Py_DECREF(name);
   }
   return names;
}

/* Comparison ranks belong to a report, never to the cached Argus records.
 * Resolve them once per row before sorting, outside the qsort comparator. */
struct ArgusPythonRankedRow {
   struct ArgusRecordStruct *record;
   int state, score;
};

static int
ArgusPythonSortRanked(const void *left, const void *right)
{
   const struct ArgusPythonRankedRow *a = left, *b = right;
   for (int i = 0; i < ARGUS_MAX_SORT_ALG; i++) {
      int (*compare)(struct ArgusRecordStruct *, struct ArgusRecordStruct *) =
         ArgusSorter->ArgusSortAlgorithms[i];
      if (!compare) break;
      int result;
      if (compare == ArgusSortCompare || compare == ArgusSortScore) {
         /* State order is ascending. ArgusSortScore ranks high scores first. */
         result = compare == ArgusSortCompare ?
            (a->state > b->state) - (a->state < b->state) :
            (b->score > a->score) - (b->score < a->score);
         if (ArgusReverseSortDir) result = -result;
      } else {
         /* ArgusSortRoutine passes the second record first. */
         result = compare(b->record, a->record);
      }
      if (result) return result;
   }
   return 0;
}

static int
ArgusPythonProject(struct ArgusPythonReader *reader, struct ArgusAggregatorStruct *agg,
                   const char *filter, const char *sort, int reverse)
{
   struct nff_program code = {0};
   struct ArgusRecordStruct **rows = NULL;
   struct ArgusPythonComparison *cmp = reader->comparison;
   struct ArgusPythonRankedRow *ranked = NULL;
   int use_ranks = 0;
   struct ArgusQueueStruct *queue = agg->queue;
   struct ArgusQueueHeader *node;
   unsigned int count = 0;
   struct ArgusSorterStruct sorter = {0};
   char *expression, *ordering;

   if (reader->view_aggregation == agg && reader->view_reverse == reverse &&
       !strcmp(reader->view_filter, filter) && !strcmp(reader->view_sort, sort))
       return 0;
   expression = strdup(filter);
   ordering = strdup(sort);
   if (!expression || !ordering) {
      PyErr_NoMemory();
      goto failed;
   }
   const char *p = sort;
   int nsort = 0;
   while (*(p += strspn(p, " ,\t"))) {
      size_t len = strcspn(p, " ,\t");
      int state = cmp && cmp->ranks && len == 5 && !strncmp(p, "state", len);
      const char *name = state ? "compare" : p;
      size_t length = state ? strlen(name) : len;
      int i;
      for (i = 0; i < MAX_SORT_ALG_TYPES; i++) {
         if (ArgusSortKeyWords[i] && ArgusSortAlgorithmTable[i] &&
             strlen(ArgusSortKeyWords[i]) == length && !strncmp(ArgusSortKeyWords[i], name, length))
            break;
      }
      if (i == MAX_SORT_ALG_TYPES || nsort == ARGUS_MAX_SORT_ALG) {
         PyErr_SetString(PyExc_ValueError, "invalid Argus sort field list");
         goto failed;
      }
      sorter.ArgusSortAlgorithms[nsort++] = ArgusSortAlgorithmTable[i];
      if (cmp && cmp->ranks && (ArgusSortAlgorithmTable[i] == ArgusSortCompare ||
                                ArgusSortAlgorithmTable[i] == ArgusSortScore))
         use_ranks = 1;
      p += len;
   }
   if (nsort == 0) {
      PyErr_SetString(PyExc_ValueError, "empty Argus sort field list");
      goto failed;
   }
   if (*expression && ArgusFilterCompile(&code, expression, reader->parser->Oflag) < 0) {
      PyErr_SetString(PyExc_ValueError, "invalid Argus display filter");
      goto failed;
   }
   size_t capacity = queue->count;
   if (cmp) capacity += cmp->baseline->queue->count;
   if (capacity) {
      rows = calloc(capacity, sizeof(*rows));
      if (use_ranks) ranked = calloc(capacity, sizeof(*ranked));
      if (!rows || (use_ranks && !ranked)) {
         PyErr_NoMemory();
         goto failed;
      }
      int passes = cmp ? 2 : 1;
      for (int base = 0; base < passes; base++) {
         if (base) queue = cmp->baseline->queue;
         else if (cmp && cmp->reference_only) continue;
         node = queue->start;
         for (unsigned int i = 0; i < queue->count; i++, node = node->nxt) {
            struct ArgusRecordStruct *record = (void *)node;
            /* A seen key contributes its observation, an unseen key its
             * reference. Filter and rank the resulting native records once. */
            if (cmp && (ranked || cmp->selection || (base && !cmp->reference_only))) {
               PyObject *key = ArgusPythonKeyBytes(record);
               if (!key) goto failed;
               int include = cmp->selection ? PySet_Contains(cmp->selection, key) : 1;
               if (include > 0 && base && !cmp->reference_only) {
                  int seen = PyDict_Contains(cmp->latest, key);
                  include = seen < 0 ? -1 : !seen;
               }
               if (include > 0 && ranked) {
                  PyObject *rank = PyDict_GetItemWithError(cmp->ranks, key);
                  if (!rank || !PyTuple_Check(rank) ||
                      !PyArg_ParseTuple(rank, "ii", &ranked[count].state, &ranked[count].score)) {
                     if (!PyErr_Occurred())
                        PyErr_SetString(PyExc_ValueError, "expected a (state, score) rank for each comparison key");
                     include = -1;
                  }
               }
               Py_DECREF(key);
               if (include < 0) goto failed;
               if (!include) continue;
            }
            if (!code.bf_insns || ArgusFilterRecord(code.bf_insns, record)) {
               if (ranked) ranked[count].record = record;
               rows[count++] = record;
            }
         }
      }
      struct ArgusSorterStruct *saved = ArgusSorter;
      int direction = ArgusReverseSortDir;
      ArgusSorter = &sorter;
      ArgusReverseSortDir = reverse;
      if (ranked) {
         qsort(ranked, count, sizeof(*ranked), ArgusPythonSortRanked);
         for (unsigned int i = 0; i < count; i++) rows[i] = ranked[i].record;
         free(ranked);
      } else {
         qsort(rows, count, sizeof(*rows), ArgusSortRoutine);
      }
      ArgusSorter = saved;
      ArgusReverseSortDir = direction;
   }
   free(code.bf_insns);
   free(reader->view_filter);
   free(reader->view_rows);
   reader->view_filter = expression;
   free(reader->view_sort);
   reader->view_sort = ordering;
   reader->view_rows = rows;
   reader->view_aggregation = agg;
   reader->view_reverse = reverse;
   reader->view_count = count;
   return 0;

failed:
   free(code.bf_insns);
   free(ranked);
   free(rows);
   free(expression);
   free(ordering);
   return -1;
}

/* Keep user-provided format strings out of the native printf calls. */
static struct ArgusPrintFieldStruct ArgusPythonLocalityNames[] = {
   {.field = "sloc::%s", .format = "%s", .length = 3, .print = ArgusPrintSrcLocal},
   {.field = "dloc::%s", .format = "%s", .length = 3, .print = ArgusPrintDstLocal},
};

static struct ArgusPrintFieldStruct *
ArgusPythonPrintField(size_t index)
{
   if (index < MAX_PRINT_ALG_TYPES)
      return &RaPrintAlgorithmTable[index];
   index -= MAX_PRINT_ALG_TYPES;
   if (index < sizeof(ArgusPythonLocalityNames) / sizeof(ArgusPythonLocalityNames[0]))
      return &ArgusPythonLocalityNames[index];
   return NULL;
}

PyObject *
argus_reader_print_fields(void)
{
   PyObject *names = PyList_New(0);
   if (names == NULL)
      return NULL;
   struct ArgusPrintFieldStruct *field;
   for (size_t i = 0; (field = ArgusPythonPrintField(i)); i++) {
      if (field->print && field->field && *field->field) {
         PyObject *name = PyUnicode_FromString(field->field);
         if (name == NULL || PyList_Append(names, name) < 0) {
            Py_XDECREF(name);
            Py_DECREF(names);
            return NULL;
         }
         Py_DECREF(name);
      }
   }
   return names;
}

static Py_ssize_t
ArgusPythonResolvePrintFields(PyObject *names, struct ArgusPrintFieldStruct **fields)
{
   Py_ssize_t count = PyTuple_Size(names);
   if (count < 0)
      return -1;
   if (count < 1 || count > ARGUS_MAX_PRINT_ALG) {
      PyErr_Format(PyExc_ValueError, "specify between 1 and %d print fields", ARGUS_MAX_PRINT_ALG);
      return -1;
   }
   for (Py_ssize_t i = 0; i < count; i++) {
      PyObject *value = PyTuple_GET_ITEM(names, i);
      Py_ssize_t length;
      const char *name = PyUnicode_AsUTF8AndSize(value, &length);
      if (name == NULL)
         return -1;
      struct ArgusPrintFieldStruct *field;
      for (size_t j = 0; (field = ArgusPythonPrintField(j)); j++) {
         if (field->print && field->field && length > 0 &&
             strlen(field->field) == (size_t)length && !memcmp(field->field, name, length)) {
            fields[i] = field;
            break;
         }
      }
      if (!field) {
         PyErr_Format(PyExc_ValueError, "unknown Argus print field: %R", value);
         return -1;
      }
   }
   return count;
}

/* Write a complete native capture to a caller-owned, empty staging file. */
PyObject *
argus_reader_export(PyObject *capsule, int index, char *filter, char *sort, int reverse, int fd)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   if (!reader)
      return NULL;
   if (!ArgusPythonCanSnapshot(reader)) {
      PyErr_SetString(PyExc_RuntimeError, "export requires a cache at a report boundary");
      return NULL;
   }
   struct ArgusAggregatorStruct **slot = ArgusPythonModelSlot(reader, index);
   if (!slot || ArgusPythonProject(reader, *slot, filter ? filter : "", sort ? sort : "pkts", reverse) < 0)
      return NULL;
   struct ArgusInput *input = calloc(1, sizeof(*input));
   char *buffer = malloc(ARGUS_MAXRECORDSIZE + 4);
   struct ArgusWfileStruct out = {0};
   PyObject *result = NULL;
   if (!input || !buffer) {
      PyErr_NoMemory();
      goto done;
   }
   int copy = dup(fd);
   if (copy < 0 || !(out.fd = fdopen(copy, "wb"))) {
      PyErr_SetFromErrno(PyExc_OSError);
      if (copy >= 0) close(copy);
      goto done;
   }
   /* The same writer as :w emits the initial MAR, including for an empty result. */
   out.firstWrite = 1;
   input->ArgusInitCon.hdr.type = ARGUS_MAR | ARGUS_VERSION;
   ArgusWriteNewLogfile(reader->parser, input, &out, &input->ArgusInitCon);
   for (unsigned int i = 0; i < reader->view_count; i++) {
      struct ArgusRecord *record = ArgusGenerateRecord(reader->view_rows[i], 0, buffer, ARGUS_VERSION);
      if (!record) {
         PyErr_SetString(PyExc_ValueError, "cannot serialize native aggregate");
         goto done;
      }
#ifdef _LITTLE_ENDIAN
      ArgusHtoN(record);
#endif
      if (ArgusWriteNewLogfile(reader->parser, input, &out, record) < 0 || ferror(out.fd)) {
         PyErr_SetFromErrno(PyExc_OSError);
         goto done;
      }
   }
   if (ferror(out.fd))
      PyErr_SetFromErrno(PyExc_OSError);
   else
      result = PyLong_FromUnsignedLong(reader->view_count);
done:
   if (out.fd && fclose(out.fd) && result) {
      Py_CLEAR(result);
      PyErr_SetFromErrno(PyExc_OSError);
   }
   free(buffer);
   free(input);
   return result;
}

static PyObject *
ArgusPythonFormatRow(struct ArgusParserStruct *parser, struct ArgusRecordStruct *record,
                     struct ArgusPrintFieldStruct **fields, Py_ssize_t count, char *buf)
{
   PyObject *row = PyTuple_New(count);
   if (row == NULL)
      return NULL;
   for (Py_ssize_t i = 0; i < count; i++) {
      /* Native printers consult the current field for its format (e.g. dir vs ndir). */
      struct ArgusPrintFieldStruct **current = &parser->RaPrintAlgorithmList[parser->RaPrintIndex];
      struct ArgusPrintFieldStruct *saved = *current;
      *current = fields[i];
      *buf = '\0';
      fields[i]->print(parser, buf, record, fields[i]->length);
      *current = saved;
      char *start = buf + strspn(buf, " \t");
      size_t n = strlen(start);
      while (n && start[n - 1] == ' ')
         n--;
      PyObject *cell = PyUnicode_DecodeUTF8(start, n, "replace");
      if (cell == NULL) {
         Py_DECREF(row);
         return NULL;
      }
      PyTuple_SET_ITEM(row, i, cell);
   }
   return row;
}

/* Individual measurements use the unmasked input. The aggregate supplies
 * its native identity and totals, including the current observation. */
static void
ArgusPythonMeasure(struct ArgusPythonReader *reader, struct ArgusRecordStruct *source,
                   struct ArgusRecordStruct *aggregate)
{
   struct ArgusPythonComparison *cmp = reader->comparison;
   struct ArgusPythonProjection *p = &cmp->measurements;
   struct ArgusMetricStruct *m = (void *)aggregate->dsrs[ARGUS_METRIC_INDEX];
   PyGILState_STATE gil = PyGILState_Ensure();
   PyObject *key = ArgusPythonKeyBytes(aggregate);
   PyObject *row = key ? ArgusPythonFormatRow(reader->parser, source, p->fields, p->count, p->buffer) : NULL;
   PyObject *value = row ? Py_BuildValue("(NKK)", row,
      m ? (unsigned long long)m->src.pkts + m->dst.pkts : 0ULL,
      m ? (unsigned long long)m->src.bytes + m->dst.bytes : 0ULL) : NULL;
   if (!value || PyDict_SetItem(cmp->latest, key, value) < 0)
      reader->parser->RaParseDone = 1;
   Py_XDECREF(value);
   Py_XDECREF(key);
   PyGILState_Release(gil);
}

PyObject *
argus_reader_baseline(PyObject *capsule, PyObject *key, PyObject *names)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   if (!reader) return NULL;
   if (reader->mode != ARGUS_PYTHON_READER_IDLE) {
      PyErr_SetString(PyExc_RuntimeError, "load a baseline before starting the observation model");
      return NULL;
   }
   PyObject *keys = PyTuple_Pack(1, key);
   if (!keys) return NULL;
   PyObject *count = argus_reader_aggregate(capsule, keys, "", 0, NULL);
   Py_DECREF(keys);
   if (!count) return NULL;
   struct ArgusPythonComparison *cmp = reader->comparison = calloc(1, sizeof(*cmp));
   if (!cmp || !(cmp->latest = PyDict_New()) ||
       !(cmp->measurements.buffer = PyMem_Malloc(ARGUS_MAXRECORDSIZE + 2))) {
      PyErr_NoMemory();
      goto failed;
   }
   cmp->measurements.count = ArgusPythonResolvePrintFields(names, cmp->measurements.fields);
   if (cmp->measurements.count < 0) goto failed;
   cmp->baseline = ArgusPythonDetachBaseline(reader->parser);
   cmp->records = reader->records;
   ArgusPythonReaderFreeSources(reader);
   reader->mode = ARGUS_PYTHON_READER_REFERENCE;
   return count;
failed:
   Py_DECREF(count);
   ArgusPythonReaderFinish(reader);
   return NULL;
}

PyObject *
argus_reader_latest(PyObject *capsule)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   if (!reader) return NULL;
   if (!reader->comparison || !ArgusPythonCanSnapshot(reader)) {
      PyErr_SetString(PyExc_RuntimeError, "comparison requires a completed cache or report boundary");
      return NULL;
   }
   PyObject *copy = PyDict_Copy(reader->comparison->latest);
   return copy ? Py_BuildValue("(kN)", reader->comparison->records, copy) : NULL;
}

int
argus_reader_select(PyObject *capsule, PyObject *keys, int reference, PyObject *ranks)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   if (!reader) return -1;
   struct ArgusPythonComparison *cmp = reader->comparison;
   if (!cmp || !ArgusPythonCanSnapshot(reader) || (keys != Py_None && !PyFrozenSet_Check(keys))) {
      PyErr_SetString(PyExc_ValueError, "select comparison keys at a report boundary");
      return -1;
   }
   if (keys == Py_None) keys = NULL;
   if (ranks == Py_None) ranks = NULL;
   if (ranks && !PyDict_Check(ranks)) {
      PyErr_SetString(PyExc_TypeError, "comparison ranks must be a dictionary");
      return -1;
   }
   if (cmp->reference_only != reference || cmp->selection != keys || cmp->ranks != ranks) {
      cmp->reference_only = reference;
      Py_XINCREF(keys);
      Py_XSETREF(cmp->selection, keys);
      Py_XINCREF(ranks);
      Py_XSETREF(cmp->ranks, ranks);
      reader->view_aggregation = NULL;
   }
   return 0;
}

/* Use the same directed key as aggregate(), without inserting into an
 * aggregator. Masking is destructive, so only apply it to a scratch copy. */
static void
ArgusPythonDeliverKeyed(struct ArgusPythonReader *reader, struct ArgusRecordStruct *record)
{
   struct ArgusParserStruct *parser = reader->parser;
   struct ArgusAggregatorStruct *agg = parser->ArgusAggregator;
   struct ArgusPythonProjection *p = reader->projection;
   const unsigned char *wire = NULL;
   size_t length = 0;
   PyObject *key = NULL, *raw = NULL, *row = NULL, *result = NULL;

   switch (record->hdr.type & 0xf0) {
      case ARGUS_FAR: case ARGUS_AFLOW: case ARGUS_NETFLOW: break;
      default: return;
   }
   if (PyErr_Occurred())
      return;
   struct ArgusRecordStruct *copy = ArgusCopyRecordStruct(record);
   if (!copy) {
      PyErr_NoMemory();
      goto done;
   }
   raw = ArgusRadsrsGetInputRecord(record, &wire, &length)
       ? PyBytes_FromStringAndSize((const char *)wire, length) : Py_NewRef(Py_None);
   if (!raw) goto done;
   row = ArgusPythonFormatRow(parser, copy, p->fields, p->count, p->buffer);
   if (!row) goto done;
   struct ArgusHashStruct *hash = ArgusPythonFlowKey(agg, copy);
   if (!hash || !hash->len) {
      PyErr_SetString(PyExc_ValueError, "cannot construct an Argus flow key");
      goto done;
   }
   key = PyBytes_FromStringAndSize((const char *)hash->buf, hash->len);
   if (key)
      result = PyObject_CallFunctionObjArgs(reader->callback, key, row, raw, NULL);
done:
   if (copy) ArgusDeleteRecordStruct(parser, copy);
   Py_XDECREF(key);
   Py_XDECREF(row);
   Py_XDECREF(raw);
   if (!result)
      parser->RaParseDone = 1;
   else {
      Py_DECREF(result);
      reader->records++;
   }
}

PyObject *
argus_reader_run_keyed(PyObject *capsule, PyObject *key, PyObject *names, PyObject *callback)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   struct ArgusPythonProjection projection;
   if (!reader) return NULL;
   if (!PyCallable_Check(callback)) {
      PyErr_SetString(PyExc_TypeError, "callback must be callable");
      return NULL;
   }
   projection.count = ArgusPythonResolvePrintFields(names, projection.fields);
   if (projection.count < 0) return NULL;
   PyObject *keys = PyTuple_Pack(1, key);
   if (!keys) return NULL;
   int status = ArgusPythonPrepareModels(reader, keys, NULL);
   Py_DECREF(keys);
   if (status < 0) return NULL;
   projection.buffer = PyMem_Malloc(ARGUS_MAXRECORDSIZE + 2);
   if (!projection.buffer) {
      ArgusPythonReaderFinish(reader);
      return PyErr_NoMemory();
   }
   reader->mode = ARGUS_PYTHON_READER_KEYED;
   reader->projection = &projection;
   reader->callback = Py_NewRef(callback);
   status = ArgusPythonReaderReadSources(reader);
   unsigned long records = reader->records;
   reader->projection = NULL;
   PyMem_Free(projection.buffer);
   ArgusPythonReaderFinish(reader);
   if (status < 0 || PyErr_Occurred()) return NULL;
   return PyLong_FromUnsignedLong(records);
}

/* Search the requested native fields in display order, wrapping at most once. */
static int
ArgusPythonFindText(struct ArgusPythonReader *reader, struct ArgusPrintFieldStruct **fields,
                    Py_ssize_t nfields, PyObject *needle, int backwards, int *offset)
{
   unsigned int count = reader->view_count;
   if (!count) return 0;
   unsigned int pos = Py_MIN((unsigned int)*offset, count - 1);
   char *buf = PyMem_Malloc(ARGUS_MAXRECORDSIZE + 2);
   PyObject *space = PyUnicode_FromString(" ");
   int found = 0;
   if (!buf || !space) {
      PyErr_NoMemory();
      found = -1;
   }
   for (unsigned int i = 0; !found && i < count; i++) {
      pos = backwards ? (pos ? pos - 1 : count - 1) : (pos + 1) % count;
      struct ArgusRecordStruct record = *reader->view_rows[pos];
      record.rank = pos + 1;
      PyObject *row = ArgusPythonFormatRow(reader->parser, &record, fields, nfields, buf);
      PyObject *line = row ? PyUnicode_Join(space, row) : NULL;
      Py_XDECREF(row);
      found = line ? PyUnicode_Contains(line, needle) : -1;
      Py_XDECREF(line);
      if (found > 0) *offset = pos;
   }
   PyMem_Free(buf);
   Py_XDECREF(space);
   return found;
}

int
argus_reader_set_color_config(PyObject *capsule, char *path, int address_colors)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   struct ArgusLabelerStruct *labeler = NULL;

   if (reader == NULL)
      return -1;
   if (reader->mode != ARGUS_PYTHON_READER_CACHED) {
      PyErr_SetString(PyExc_RuntimeError, "set_color_config() requires an inactive cache");
      return -1;
   }
   if (path && *path) {
      labeler = ArgusNewLabeler(reader->parser, 0);
      if (labeler == NULL) {
         PyErr_NoMemory();
         return -1;
      }
      if (RaReadFlowLabels(reader->parser, labeler, path) != 0) {
         ArgusDeleteLabeler(reader->parser, labeler);
         PyErr_Format(PyExc_ValueError, "could not load Argus color rules from %s", path);
         return -1;
      }
   }
   ArgusDeleteLabeler(reader->parser, reader->parser->ArgusColorLabeler);
   reader->parser->ArgusColorLabeler = labeler;
   reader->parser->ArgusColorSupport = !!address_colors;
   return 0;
}

static PyObject *
ArgusPythonRowColors(struct ArgusParserStruct *parser, struct ArgusRecordStruct *record)
{
   static const char *const colors[] = {
      [ARGUS_ADDR_LOCAL_HOST] = "BLUE", [ARGUS_ADDR_LOCAL_NET] = "CYAN",
      [ARGUS_ADDR_MULTICAST_V4] = "VIOLET", [ARGUS_ADDR_MULTICAST_V6] = "BASE00"
   };
   const char *src = NULL, *dst = NULL;
   if (parser->ArgusColorSupport && !(record->status & ARGUS_RECORD_BASELINE)) {
      src = colors[ArgusClassifyAddress(parser, record, ARGUS_SRC)];
      dst = colors[ArgusClassifyAddress(parser, record, ARGUS_DST)];
   }
   /* RaFlowColor returns scratch storage reused on the next record. Copy it
    * last so a matching field or whole-row rule overrides address defaults. */
   const char *paint = RaFlowColor(parser, record);
   const char *sep = paint ? ";" : "";
   if (!paint) paint = "";
   if (src && dst)
      return PyUnicode_FromFormat("saddr:%s;daddr:%s%s%s", src, dst, sep, paint);
   if (src || dst)
      return PyUnicode_FromFormat("%s:%s%s%s", src ? "saddr" : "daddr", src ? src : dst, sep, paint);
   return PyUnicode_FromString(paint);
}

PyObject *
argus_reader_snapshot(PyObject *capsule, int index, char *filter, int offset, int limit, char *sort,
                      PyObject *names, int reverse, PyObject *anchor, int identify, PyObject *search, int backwards)
{
   struct ArgusPythonReader *reader = ArgusPythonReaderGet(capsule);
   struct ArgusAggregatorStruct *agg;
   struct ArgusPrintFieldStruct *fields[ARGUS_MAX_PRINT_ALG];

   if (reader == NULL)
      return NULL;
   if (!ArgusPythonCanSnapshot(reader)) {
      PyErr_SetString(PyExc_RuntimeError, "snapshot() requires a completed cache or a live report callback");
      return NULL;
   }
   if (index < 0 || offset < 0 || limit < 1 || limit > 1024) {
      PyErr_SetString(PyExc_ValueError, "negative index/offset or page size outside 1..1024");
      return NULL;
   }
   struct ArgusAggregatorStruct **slot = ArgusPythonModelSlot(reader, index);
   if (!slot)
      return NULL;
   agg = *slot;
   if (!sort || (anchor != Py_None && !PyBytes_Check(anchor))) {
      PyErr_SetString(PyExc_ValueError, "invalid sort or anchor");
      return NULL;
   }
   Py_ssize_t nfields = ArgusPythonResolvePrintFields(names, fields);
   if (nfields < 0 || ArgusPythonProject(reader, agg, filter ? filter : "", sort, reverse) < 0)
      return NULL;
   if (anchor != Py_None) {
      for (unsigned int i = 0; i < reader->view_count; i++) {
         struct ArgusHashTableHdr *entry = reader->view_rows[i]->htblhdr;
         if (entry && entry->hstruct.len == PyBytes_GET_SIZE(anchor) &&
             !memcmp(entry->hstruct.buf, PyBytes_AS_STRING(anchor), entry->hstruct.len)) {
            offset = i;
            break;
         }
      }
   }
   int found = 0;
   if (search != Py_None) {
      if (!PyUnicode_Check(search) || !PyUnicode_GET_LENGTH(search)) {
         PyErr_SetString(PyExc_ValueError, "provide nonempty search text");
         return NULL;
      }
      found = ArgusPythonFindText(reader, fields, nfields, search, backwards, &offset);
      if (found < 0) return NULL;
   }
   unsigned int count = 0;
   if ((unsigned int)offset < reader->view_count)
      count = Py_MIN((unsigned int)limit, reader->view_count - (unsigned int)offset);
   PyObject *rows = PyList_New(count);
   if (rows == NULL)
      return NULL;
   PyObject *page = Py_BuildValue("{s:I,s:I,s:N,s:k,s:I}", "cached", agg->queue->count,
                                  "matched", reader->view_count, "rows", rows, "lsof_reports", reader->events.reports,
                                  "socket_entries", reader->events.sockets ? reader->events.sockets->queue->count : 0U);
   if (page == NULL)
      return NULL;
   if (search != Py_None && PyDict_SetItemString(page, "found", found ? Py_True : Py_False) < 0) {
      Py_DECREF(page);
      return NULL;
   }
   if (identify) {
      struct ArgusHashTableHdr *entry = count ? reader->view_rows[offset]->htblhdr : NULL;
      PyObject *key = entry ? PyBytes_FromStringAndSize((char *)entry->hstruct.buf, entry->hstruct.len) : Py_NewRef(Py_None);
      PyObject *pos = PyLong_FromLong(offset);
      if (!key || !pos || PyDict_SetItemString(page, "top_key", key) < 0 || PyDict_SetItemString(page, "offset", pos) < 0) {
         Py_XDECREF(key);
         Py_XDECREF(pos);
         Py_DECREF(page);
         return NULL;
      }
      Py_DECREF(key);
      Py_DECREF(pos);
      if (count) {
         struct ArgusRecordStruct *record = reader->view_rows[offset];
         PyObject *times = Py_BuildValue("{s:L,s:L}", "start_us", (long long)ArgusFetchStartuSecTime(record),
                                        "end_us", (long long)ArgusFetchLastuSecTime(record));
         if (!times || PyDict_SetItemString(page, "top_time", times) < 0) {
            Py_XDECREF(times);
            Py_DECREF(page);
            return NULL;
         }
         Py_DECREF(times);
      }
   }
   if (reader->comparison) {
      PyObject *keys = PyList_New(count);
      if (!keys || PyDict_SetItemString(page, "keys", keys) < 0) {
         Py_XDECREF(keys);
         Py_DECREF(page);
         return NULL;
      }
      Py_DECREF(keys);
      for (unsigned int i = 0; i < count; i++) {
         PyObject *key = ArgusPythonKeyBytes(reader->view_rows[offset + i]);
         if (!key) { Py_DECREF(page); return NULL; }
         PyList_SET_ITEM(keys, i, key);
      }
   }
   PyObject *colors = NULL;
   if (reader->parser->ArgusColorSupport || reader->parser->ArgusColorLabeler != NULL) {
      colors = PyList_New(count);
      if (colors == NULL || PyDict_SetItemString(page, "colors", colors) < 0) {
         Py_XDECREF(colors);
         Py_DECREF(page);
         return NULL;
      }
      Py_DECREF(colors); /* page owns colors and rows. */
   }
   if (!count)
      return page;
   /* Variable-width printers may emit a full label plus a space and NUL. */
   char *buf = PyMem_Malloc(ARGUS_MAXRECORDSIZE + 2);
   if (buf == NULL) {
      Py_DECREF(page);
      return PyErr_NoMemory();
   }
   for (unsigned int i = 0; i < count; i++) {
      struct ArgusRecordStruct record = *reader->view_rows[offset + i];
      record.rank = offset + i + 1;
      PyObject *row = ArgusPythonFormatRow(reader->parser, &record, fields, nfields, buf);
      if (row == NULL)
         goto failed;
      PyList_SET_ITEM(rows, i, row);
      if (colors) {
         PyObject *value = ArgusPythonRowColors(reader->parser, &record);
         if (value == NULL)
            goto failed;
         PyList_SET_ITEM(colors, i, value);
      }
   }
   PyMem_Free(buf);
   return page;

failed:
   PyMem_Free(buf);
   Py_DECREF(page);
   return NULL;
}
