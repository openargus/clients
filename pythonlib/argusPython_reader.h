/*
 * Argus Python reader API.
 */

#ifndef ARGUS_PYTHON_READER_H
#define ARGUS_PYTHON_READER_H

#include <Python.h>

struct ArgusParserStruct;
struct ArgusRecordStruct;
struct ArgusAggregatorStruct;
struct ArgusHashStruct;

struct ArgusHashStruct *ArgusPythonFlowKey(struct ArgusAggregatorStruct *agg,
                                          struct ArgusRecordStruct *copy);

struct ArgusRecordStruct *ArgusPythonAggregateRecord(struct ArgusParserStruct *parser,
                                struct ArgusAggregatorStruct *agg,
                                struct ArgusRecordStruct *record);

int ArgusPythonReaderProcessRecord(struct ArgusParserStruct *parser,
                                   struct ArgusRecordStruct *record);
int ArgusPythonReaderIsActive(void);
void ArgusPythonReaderTimeout(void);

PyObject *argus_reader_open(char *filter, PyObject *fields,
                            unsigned long batch_size,
                            unsigned long max_bytes);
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
PyObject *argus_reader_snapshot(PyObject *reader, int index, char *filter,
                                int offset, int limit, char *sort, PyObject *fields,
                                int reverse, PyObject *anchor, int identify, PyObject *search, int backwards);

#endif
