/* PostgreSQL transport for Argus record tables. No libpq types escape this file. */
#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif
#ifdef ARGUS_POSTGRESQL
#include <ctype.h>
#include <limits.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <libpq-fe.h>
#include <argus_util.h>
#include <argus_client.h>
#include <argus_main.h>
#include <argus_cluster.h>
#include <argus_metric.h>
#include <argus_filter.h>
#include <argus_db.h>

#define PG_NAME_SIZE 64
#define PG_TABLE_SIZE (PG_NAME_SIZE * 4 + 8)
#define PG_MAX_TABLES 4096

struct PgTarget {
   PGconn *conn;
   struct ArgusParserStruct *parser;
   char schema[PG_NAME_SIZE], pattern[256];
   int implicit_schema;
   int step;
   char unit;
};

static int
pg_error(const char *what)
{
   fprintf(stderr, "Argus PostgreSQL: %s\n", what);
   return -1;
}

static int
pg_failure(struct PgTarget *db, PGresult *res)
{
   const char *msg = res ? PQresultErrorField(res, PG_DIAG_MESSAGE_PRIMARY) : NULL;
   return pg_error(msg ? msg : PQerrorMessage(db->conn));
}

static int
command(struct PgTarget *db, const char *sql)
{
   PGresult *r = PQexec(db->conn, sql);
   int rc = PQresultStatus(r) == PGRES_COMMAND_OK ? 0 : pg_failure(db, r);
   PQclear(r);
   return rc;
}

static int
time_mode(struct PgTarget *db)
{
   struct ArgusModeStruct *m;
   for (m = db->parser->ArgusModeList; m; m = m->nxt) {
      if (!strcasecmp(m->mode, "time") && m->nxt) {
         char *end;
         long n = strtol(m->nxt->mode, &end, 10);
         if (n < 1 || n > 60 || !*end || end[1])
            break;
         db->unit = *end;
         db->step = (int)n;
         if ((strchr("sm", *end) && 60 % n == 0) ||
             (*end == 'h' && 24 % n == 0) ||
             (strchr("dwMy", *end) && n == 1))
            return 0;
         break;
      }
   }
   return pg_error("time table requires -M time with a calendar interval (e.g. 1d)");
}

/* libpq expands the first dbname as a URI. A second, non-null dbname
 * overrides only the database, preserving the role and connection options. */
static PGconn *
database_connection(struct ArgusParserStruct *parser, const char *uri, const char *override)
{
   const char *keys[] = {"host", "port", "user", "password", "application_name",
                         "dbname", "dbname", NULL};
   const char *values[] = {parser->dbhoststr, parser->dbportstr, parser->dbuserstr,
                           parser->dbpassstr, parser->ArgusProgramName, uri, override, NULL};
   return PQconnectdbParams(keys, values, 1);
}

static int
connection_error(PGconn *conn)
{
   if (!conn)
      return pg_error("cannot allocate a PostgreSQL connection");
   /* URI parsing errors can include fragments of the supplied credentials. */
   if (!PQdb(conn) || !*PQdb(conn))
      return pg_error("invalid PostgreSQL connection URI or options");
   const char *msg = PQerrorMessage(conn);
   size_t len = strlen(msg);
   fprintf(stderr, "Argus PostgreSQL: %s%s", msg, len && msg[len - 1] == '\n' ? "" : "\n");
   return -1;
}

/* Failed connections have no PGresult with a SQLSTATE. Check the catalog
 * instead of matching localized libpq text. CREATE DATABASE must run outside
 * a transaction, so hold a session lock until the maintenance session ends. */
static int
ensure_database(struct PgTarget *db, const char *uri)
{
   const char *name = PQdb(db->conn);
   const char *maintenance = !strcmp(name, "postgres") ? "template1" : "postgres";
   struct PgTarget admin = {0};
   PGresult *r = NULL;
   int rc = -1;

   if (strlen(name) >= PG_NAME_SIZE)
      return pg_error("database name is too long");
   admin.conn = database_connection(db->parser, uri, maintenance);
   if (!admin.conn || PQstatus(admin.conn) != CONNECTION_OK) {
      connection_error(db->conn);
      fprintf(stderr, "Argus PostgreSQL: cannot connect to maintenance database \"%s\"\n",
              maintenance);
      goto out;
   }
   if (!PQhost(db->conn) || !PQport(db->conn) ||
       strcmp(PQhost(db->conn), PQhost(admin.conn)) ||
       strcmp(PQport(db->conn), PQport(admin.conn))) {
      pg_error("maintenance connection reached a different host or port");
      goto out;
   }
   if (command(&admin, "SET search_path = pg_catalog") < 0)
      goto out;
   r = PQexecParams(admin.conn, "SELECT pg_advisory_lock(hashtextextended($1,0))",
                    1, NULL, &name, NULL, NULL, 0);
   if (PQresultStatus(r) != PGRES_TUPLES_OK) {
      pg_failure(&admin, r);
      goto out;
   }
   PQclear(r);
   r = PQexecParams(admin.conn, "SELECT 1 FROM pg_database WHERE datname::text = $1",
                    1, NULL, &name, NULL, NULL, 0);
   if (PQresultStatus(r) != PGRES_TUPLES_OK) {
      pg_failure(&admin, r);
      goto out;
   }
   if (PQntuples(r) == 0) {
      char sql[PG_NAME_SIZE * 2 + 32];
      char *quoted = PQescapeIdentifier(admin.conn, name, strlen(name));
      if (!quoted) {
         pg_failure(&admin, NULL);
         goto out;
      }
      snprintf(sql, sizeof(sql), "CREATE DATABASE %s", quoted);
      PQfreemem(quoted);
      if (command(&admin, sql) < 0) {
         fprintf(stderr, "Argus PostgreSQL: could not create database \"%s\". "
                 "Ask the database administrator to create it.\n", name);
         goto out;
      }
   }
   rc = 0; /* Another writer may already have created the database. */
out:
   PQclear(r);
   PQfinish(admin.conn);
   return rc;
}

/* The relation is an Argus path component, not a libpq connection option.
 * Remove it before handing libpq the URI so %Y and friends survive. */
static int
connect_target(struct PgTarget *db, struct ArgusParserStruct *parser, const char *url,
               int allow_create)
{
   char *uri, *path, *table, *options, *dot;

   db->parser = parser;
   if (!ArgusPostgresURL(url) || !(uri = strdup(url)))
      return pg_error("expected " ARGUS_PG_URI_SYNTAX);
   options = strchr(uri, '?');
   if (options)
      *options = 0;
   path = strchr(strstr(uri, "://") + 3, '/');
   if (!path || !path[1] || !(table = strchr(path + 1, '/')) || table == path + 1 ||
       !table[1] || strchr(table + 1, '/'))
      goto invalid;
   *table++ = 0;
   dot = strchr(table, '.');
   if (dot) {
      *dot++ = 0;
      if (!*table || strlen(table) >= sizeof(db->schema))
         goto invalid;
      strcpy(db->schema, table);
      table = dot;
   } else {
      strcpy(db->schema, "argus");
      db->implicit_schema = 1;
   }
   if (!*table || strchr(table, '.') || strlen(table) >= sizeof(db->pattern))
      goto invalid;
   strcpy(db->pattern, table);
   if (options) {
      size_t n = strlen(uri);
      uri[n] = '?';
      memmove(uri + n + 1, options + 1, strlen(options + 1) + 1);
   }
   if (strchr(db->pattern, '%') && time_mode(db) < 0) {
      free(uri);
      return -1;
   }
   db->conn = database_connection(parser, uri, NULL);
   if (allow_create && db->conn && PQstatus(db->conn) == CONNECTION_BAD &&
       PQdb(db->conn) && *PQdb(db->conn) && !PQconnectionNeedsPassword(db->conn)) {
      if (ensure_database(db, uri) < 0) {
         free(uri);
         return -1;
      }
      PQfinish(db->conn);
      db->conn = database_connection(parser, uri, NULL);
   }
   free(uri);
   if (!db->conn || PQstatus(db->conn) != CONNECTION_OK)
      return connection_error(db->conn);
   return command(db, "SET search_path = pg_catalog");
invalid:
   free(uri);
   return pg_error("expected " ARGUS_PG_URI_SYNTAX);
}

static int
qualified(struct PgTarget *db, const char *name, char *out)
{
   char *schema, *table;
   if (!*name || strlen(name) >= PG_NAME_SIZE)
      return pg_error("empty or oversized PostgreSQL table name");
   schema = PQescapeIdentifier(db->conn, db->schema, strlen(db->schema));
   table = PQescapeIdentifier(db->conn, name, strlen(name));
   int valid = schema && table;
   if (valid)
      snprintf(out, PG_TABLE_SIZE, "%s.%s", schema, table);
   PQfreemem(schema);
   PQfreemem(table);
   return valid ? 0 : pg_error("invalid schema or table name");
}

/* Return the bucket containing t and the first instant in its successor.
 * Use local calendar days so a day can contain 23 or 25 hours. */
static int
bucket(struct PgTarget *db, time_t t, char *name, time_t *next)
{
   struct tm tm;
   int n = db->step;
   if (!localtime_r(&t, &tm))
      return pg_error("invalid table timestamp");
   if (strchr("yMwd", db->unit)) {
      if (db->unit == 'y')
         tm.tm_mon = 0;
      if (db->unit == 'y' || db->unit == 'M')
         tm.tm_mday = 1;
      if (db->unit == 'w')
         tm.tm_mday -= tm.tm_wday;
      tm.tm_hour = tm.tm_min = tm.tm_sec = 0;
      tm.tm_isdst = -1;
      if (mktime(&tm) == (time_t)-1)
         return pg_error("invalid table date");
   } else {
      int seconds = n * (db->unit == 'h' ? 3600 : db->unit == 'm' ? 60 : 1);
      t -= (tm.tm_hour * 3600 + tm.tm_min * 60 + tm.tm_sec) % seconds;
      if (!localtime_r(&t, &tm))
         return pg_error("invalid table time");
      *next = t + seconds;
   }
   if (!strftime(name, PG_NAME_SIZE, db->pattern, &tm))
      return pg_error("time table name is too long");
   switch (db->unit) {
      case 'y': tm.tm_year++; break;
      case 'M': tm.tm_mon++; break;
      case 'w': tm.tm_mday += 7; break;
      case 'd': tm.tm_mday++; break;
      default: return 0;
   }
   tm.tm_isdst = -1;
   *next = mktime(&tm);
   return *next > t ? 0 : pg_error("table interval did not advance");
}

static int
table_exists(struct PgTarget *db, const char *table)
{
   PGresult *r = PQexecParams(db->conn, "SELECT to_regclass($1)", 1,
                              NULL, &table, NULL, NULL, 0);
   int rc = PQresultStatus(r) == PGRES_TUPLES_OK ? !PQgetisnull(r, 0, 0) :
            pg_failure(db, r);
   PQclear(r);
   return rc;
}

typedef int (*TableAction)(struct PgTarget *, const char *, void *);

static int
each_table(struct PgTarget *db, TableAction action, void *ctx)
{
   struct ArgusParserStruct *p = db->parser;
   char table[PG_TABLE_SIZE], name[PG_NAME_SIZE];
   char **seen = NULL;
   int count = 0, rc = 0;

   if (strchr(db->pattern, '$'))
      return pg_error("specify the expanded table name for field-based tables");
   if (!db->unit) {
      if (qualified(db, db->pattern, table) < 0)
         return -1;
      return action(db, table, ctx);
   }
   if (!p->tflag || p->RaWildCardDate)
      return pg_error("time table scan requires an explicit -t range");
   seen = calloc(PG_MAX_TABLES, sizeof(*seen));
   if (!seen)
      return pg_error("cannot allocate table list");
   time_t t = p->startime_t.tv_sec, next;
   for (int i = 0; t < p->lasttime_t.tv_sec ||
        (t == p->lasttime_t.tv_sec && p->lasttime_t.tv_usec); ++i, t = next) {
      int j, exists;
      if (i == PG_MAX_TABLES) {
         rc = pg_error("too many time intervals, narrow -t");
         break;
      }
      if (bucket(db, t, name, &next) < 0 || qualified(db, name, table) < 0) {
         rc = -1;
         break;
      }
      for (j = 0; j < count; ++j)
         if (!strcmp(seen[j], name))
            break;
      if (j < count)
         continue;
      if (!(seen[count++] = strdup(name))) {
         rc = pg_error("cannot save time table name");
         break;
      }
      exists = table_exists(db, table);
      if (exists < 0 || (exists && (rc = action(db, table, ctx)) != 0)) {
         if (exists < 0)
            rc = -1;
         break;
      }
   }
   for (int i = 0; i < count; ++i)
      free(seen[i]);
   free(seen);
   return rc;
}

struct PgScan {
   struct ArgusInput *input;
   struct ArgusRecord *wire;
   ArgusDBConsumer consume;
   void *ctx;
   int autoid;
};

static int
scan_table(struct PgTarget *db, const char *table, void *context)
{
   struct PgScan *scan = context;
   struct ArgusParserStruct *p = db->parser;
   const char *predicate = p->ArgusSQLStatement;
   int filtered = predicate && *predicate;
   size_t len = strlen(table) + (filtered ? strlen(predicate) : 0) + 96;
   char *sql = malloc(len);
   PGresult *r;
   int done = 0, rc = 0;
   unsigned long row = 0;

   if (!sql)
      return pg_error("cannot allocate SELECT statement");
   snprintf(sql, len, "SELECT record%s FROM %s%s%s%s",
            scan->autoid ? ",autoid::text" : "", table,
            filtered ? " WHERE (" : "", filtered ? predicate : "", filtered ? ")" : "");
   /* sql= is trusted PostgreSQL syntax. Extended query protocol accepts one
    * command only. The Argus handler applies the time and flow filters. */
   int sent = PQsendQueryParams(db->conn, sql, 0, NULL, NULL, NULL, NULL, 1);
   free(sql);
   if (!sent || !PQsetSingleRowMode(db->conn))
      return pg_failure(db, NULL);

   while ((r = PQgetResult(db->conn)) != NULL) {
      ExecStatusType status = PQresultStatus(r);
      if (status != PGRES_SINGLE_TUPLE && status != PGRES_TUPLES_OK)
         rc = pg_failure(db, r);
      else if (PQnfields(r) != 1 + scan->autoid || PQftype(r, 0) != 17 ||
               PQfformat(r, 0) != 1)
         rc = pg_error("expected record bytea");
      else if (status == PGRES_TUPLES_OK)
         done = 1;
      else {
         const char *bytes = PQgetvalue(r, 0, 0);
         int n = PQgetlength(r, 0, 0);
         ++row;
         if (p->RaParseDone || (p->eNflag >= 0 && p->ArgusTotalRecords >= p->eNflag))
            rc = 1;
         else if (PQgetisnull(r, 0, 0) || !ArgusDBValidRecord(bytes, n))
            rc = pg_error("invalid or incomplete Argus record");
         else {
            memcpy(scan->wire, bytes, n);
            if (scan->autoid) {
               char *end, *id = PQgetvalue(r, 0, 1);
               unsigned long value = strtoul(id, &end, 10);
               if (end == id || *end || !value || value > INT_MAX)
                  rc = pg_error("autoid outside printable Argus range");
               else
                  scan->input->ArgusGenerateRecordStructBuf.autoid = (unsigned)value;
            }
            if (!rc && scan->consume)
               rc = scan->consume(p, scan->input, scan->wire, n, scan->ctx);
            else if (!rc) {
               int handled = ArgusHandleRecord(p, scan->input, scan->wire, n,
                                               &p->ArgusFilterCode);
               if (handled == -2 || !p->eNflag)
                  rc = 1;
               else if (handled < 0)
                  rc = pg_error("record decode failed");
            }
         }
      }
      PQclear(r);
      if (rc) {
         if (rc < 0)
            fprintf(stderr, "Argus PostgreSQL: %s row %lu\n", table, row);
         return rc; /* caller closes the session, discarding pending rows */
      }
   }
   return done ? 0 : pg_error("incomplete result stream");
}

int
ArgusPgRead(struct ArgusParserStruct *parser, const char *url,
            ArgusDBConsumer consumer, void *context)
{
   struct PgTarget db = {0};
   struct PgScan scan = {0};
   int rc = -1;

   if (connect_target(&db, parser, url, 0) < 0)
      goto out;
   for (int i = 0; i < MAX_PRINT_ALG_TYPES; ++i) {
      struct ArgusPrintFieldStruct *f = parser->RaPrintAlgorithmList[i];
      if (!consumer && f && !strcmp(f->field, "autoid"))
         scan.autoid = 1;
   }
   scan.input = ArgusDBInput(parser, parser->ver3flag ? ARGUS_VERSION_3 : ARGUS_VERSION);
   scan.wire = calloc(1, ARGUS_MAXRECORDSIZE);
   scan.consume = consumer;
   scan.ctx = context;
   if (!scan.input || !scan.wire || command(&db, "BEGIN READ ONLY") < 0)
      goto out;
   /* ArgusShutDown uses the management count to distinguish a connected
    * input from a failed open. The synthetic start header consumes no row. */
   ++parser->ArgusTotalMarRecords;
   rc = each_table(&db, scan_table, &scan);
   if (!rc)
      rc = command(&db, "COMMIT");
out:
   if (scan.input)
      ArgusDeleteInput(parser, scan.input);
   free(scan.wire);
   PQfinish(db.conn);
   return rc;
}

/* Columns are ordered key first. This gives lookup, insert and update the
 * same parameter positions. Identity columns are never supplied by inserts. */
#define NPARAMS (MAX_PRINT_ALG_TYPES + 1)
struct Column {
   struct ArgusPrintFieldStruct *field;
   const char *type;
   int index;
};

struct PgTable {
   char name[PG_TABLE_SIZE];
   char insert[32], update[32], lookup[32];
   struct PgTable *next;
};

struct ArgusPgWriter {
   struct PgTarget db;
   struct PgTable *tables;
   struct ArgusInput *input;
   struct Column cols[MAX_PRINT_ALG_TYPES];
   int count, nkeys, version, cache, drop, autoid, record, ntables, pending;
   int nocreate;
   char model[192];
   char *wire, *scratch;
};

struct Params {
   char *values[NPARAMS];
   int lengths[NPARAMS], formats[NPARAMS];
};

struct Query {
   char sql[32768];
   size_t len;
};

static void
append(struct Query *q, const char *fmt, ...)
{
   va_list ap;
   int n;
   va_start(ap, fmt);
   n = vsnprintf(q->sql + q->len, sizeof(q->sql) - q->len, fmt, ap);
   va_end(ap);
   if (n < 0 || (size_t)n >= sizeof(q->sql) - q->len) {
      pg_error("generated SQL exceeds limit");
      exit(EXIT_FAILURE);
   }
   q->len += n;
}

static struct ArgusPrintFieldStruct *
field_by_name(const char *name)
{
   for (int i = 0; i < MAX_PRINT_ALG_TYPES; ++i)
      if (RaPrintAlgorithmTable[i].field && !strcmp(name, RaPrintAlgorithmTable[i].field))
         return &RaPrintAlgorithmTable[i];
   return NULL;
}

static const char *
column_type(struct ArgusPrintFieldStruct *f)
{
   const char *s = f->field;
   if (!strcmp(s, "stime") || !strcmp(s, "ltime") || !strcmp(s, "dur"))
      return "numeric(20,6)";
   if (!strcmp(s, "sloc") || !strcmp(s, "dloc") || !strcmp(s, "loc"))
      return "smallint";
   if (!strcmp(s, "suser") || !strcmp(s, "duser"))
      return "bytea";
   if (f->type == ARGUS_PTYPE_INT || f->type == ARGUS_PTYPE_UINT)
      return "bigint";
   if (f->type == ARGUS_PTYPE_DOUBLE)
      return "double precision";
   return "text";
}

static int
add_column(struct ArgusPgWriter *w, const char *name, int index)
{
   struct ArgusPrintFieldStruct *field = field_by_name(name);
   if (!field || !field->print || w->count >= MAX_PRINT_ALG_TYPES)
      return pg_error("unsupported Argus column");
   for (int i = 0; i < w->count; ++i)
      if (w->cols[i].field == field)
         return pg_error("duplicate Argus column");
   w->cols[w->count++] = (struct Column){field, column_type(field), index};
   return 0;
}

static int
projection(struct ArgusPgWriter *w)
{
   struct ArgusParserStruct *p = w->db.parser;
   struct ArgusAggregatorStruct *agg = p->ArgusAggregator;
   int used[MAX_PRINT_ALG_TYPES] = {0};
   extern int ArgusSOptionRecord;
   w->record = ArgusSOptionRecord;

   if (!agg || agg->nxt)
      return pg_error("one aggregation model per PostgreSQL target is required");
   for (int bit = 0; bit < ARGUS_MAX_MASK_LIST; ++bit) {
      if (!(agg->mask & (1LL << bit)))
         continue;
      const char *name = ArgusIpV4MaskDefs[bit].name;
      int i;
      if (!name)
         return pg_error("unsupported flow key");
      for (i = 0; i < MAX_PRINT_ALG_TYPES; ++i) {
         struct ArgusPrintFieldStruct *f = p->RaPrintAlgorithmList[i];
         if (f && !strcmp(f->field, name)) {
            used[i] = 1;
            break;
         }
      }
      if (i == MAX_PRINT_ALG_TYPES && p->sflag) {
         fprintf(stderr, "Argus PostgreSQL: key field '%s' missing from -s\n", name);
         return -1;
      }
      if (add_column(w, name, i == MAX_PRINT_ALG_TYPES ? 0 : i) < 0)
         return -1;
   }
   w->nkeys = w->count;
   /* PostgreSQL catalogs describe keys but cannot distinguish a network
    * mask from a host mask, or a matrix from directed observations. */
   if (w->nkeys)
      snprintf(w->model, sizeof(w->model),
               "Argus v1 mask=%lld prefixes=%d,%d,%d matrix=%d monitor=%d correct=%d",
               (long long)agg->mask, agg->saddrlen, agg->daddrlen, agg->iaddrlen,
               agg->ArgusMatrixMode, !!p->RaMonMode, agg->correct != NULL);
   for (int i = 0; i < MAX_PRINT_ALG_TYPES; ++i) {
      struct ArgusPrintFieldStruct *f = p->RaPrintAlgorithmList[i];
      if (!f || used[i])
         continue;
      if (!strcmp(f->field, "autoid"))
         w->autoid = 1;
      else if (add_column(w, f->field, i) < 0)
         return -1;
   }
   if (w->cache && (!w->nkeys || !w->record))
      return pg_error("-M cache requires a flow key and record column");
   return w->count || w->record ? 0 : pg_error("empty projection");
}

static void
column_list(struct Query *q, struct ArgusPgWriter *w, int n, int types)
{
   for (int i = 0; i < n; ++i) {
      append(q, "%s\"%s\"", i ? "," : "", w->cols[i].field->field);
      if (types)
         append(q, " %s", w->cols[i].type);
   }
}

static void
key_where(struct Query *q, struct ArgusPgWriter *w)
{
   for (int i = 0; i < w->nkeys; ++i)
      append(q, "%s\"%s\"=$%d", i ? " AND " : " WHERE ",
             w->cols[i].field->field, i + 1);
}

/* Run inside the first table's DDL transaction. Writers creating different
 * tables need a common lock when the schema is missing. Skip CREATE SCHEMA
 * entirely for existing schemas so table creators need no database CREATE. */
static int
ensure_default_schema(struct PgTarget *db)
{
   PGresult *r = PQexec(db->conn,
      "SELECT pg_advisory_xact_lock(hashtextextended('argus',0)) "
      "WHERE to_regnamespace('argus') IS NULL");
   int missing = PQresultStatus(r) == PGRES_TUPLES_OK ? PQntuples(r) : pg_failure(db, r);
   PQclear(r);
   if (missing <= 0)
      return missing;
   if (command(db, "CREATE SCHEMA IF NOT EXISTS argus") < 0)
      return pg_error("cannot create default schema \"argus\". Specify an existing "
                      "schema or ask the database owner to create \"argus\".");
   return 0;
}

static int
create_table(struct ArgusPgWriter *w, const char *name)
{
   struct Query q = {0};
   if (w->db.implicit_schema && !w->ntables && ensure_default_schema(&w->db) < 0)
      return -1;
   append(&q, "CREATE TABLE IF NOT EXISTS %s (", name);
   column_list(&q, w, w->count, 1);
   if (w->record)
      append(&q, "%srecord bytea NOT NULL CHECK (octet_length(record) >= 4"
             " AND octet_length(record) %% 4 = 0)", w->count ? "," : "");
   if (w->autoid)
      append(&q, ",autoid bigint GENERATED ALWAYS AS IDENTITY %s",
             w->nkeys ? "UNIQUE" : "PRIMARY KEY");
   if (w->nkeys) {
      append(&q, ",PRIMARY KEY (");
      column_list(&q, w, w->nkeys, 0);
      append(&q, ")");
   }
   append(&q, ")");
   if (command(&w->db, q.sql) < 0)
      return -1;
   if (*w->model) {
      /* The model contains only the fixed format and integers above. */
      snprintf(q.sql, sizeof(q.sql), "COMMENT ON TABLE %s IS '%s'", name, w->model);
      if (command(&w->db, q.sql) < 0)
         return -1;
   }
   for (int i = 0; i < w->count; ++i) {
      const char *s = w->cols[i].field->field;
      if (!strcmp(s, "stime") || !strcmp(s, "saddr") || !strcmp(s, "daddr") ||
          !strcmp(s, "smac") || !strcmp(s, "dmac")) {
         snprintf(q.sql, sizeof(q.sql), "CREATE INDEX ON %s (\"%s\")", name, s);
         if (command(&w->db, q.sql) < 0)
            return -1;
      }
   }
   return 0;
}

/* Catalog order is independent of physical column order. Verify every
 * selected column and every key, including on an empty destination. */
static PGresult *
describe(struct PgTarget *db, const char *table)
{
   const char *sql =
      "SELECT a.attname,format_type(a.atttypid,a.atttypmod),"
      "coalesce(array_position(c.conkey,a.attnum),0),a.attidentity,"
      "obj_description(a.attrelid,'pg_class'),a.attnotnull "
      "FROM pg_attribute a LEFT JOIN pg_constraint c "
      "ON c.conrelid=a.attrelid AND c.contype='p' "
      "WHERE a.attrelid=$1::regclass AND a.attnum>0 AND NOT a.attisdropped "
      "ORDER BY 3 DESC, a.attnum";
   PGresult *r = PQexecParams(db->conn, sql, 1, NULL, &table, NULL, NULL, 0);
   if (PQresultStatus(r) != PGRES_TUPLES_OK) {
      pg_failure(db, r);
      PQclear(r);
      return NULL;
   }
   return r;
}

static int
check_table(struct ArgusPgWriter *w, const char *name)
{
   PGresult *r = describe(&w->db, name);
   if (!r)
      return -1;
   int ok = PQntuples(r) == w->count + w->record + w->autoid;
   if (ok && w->nkeys) {
      const char *model = PQgetvalue(r, 0, 4);
      if (!strncmp(model, "Argus ", 6) && strcmp(model, w->model)) {
         PQclear(r);
         return pg_error("incompatible Argus aggregation model");
      }
   }
   for (int j = 0; ok && j < PQntuples(r); ++j) {
      const char *field = PQgetvalue(r, j, 0), *type = PQgetvalue(r, j, 1);
      int key = atoi(PQgetvalue(r, j, 2));
      if (!strcmp(field, "record"))
         ok = w->record && !key && !strcmp(type, "bytea") &&
              !strcmp(PQgetvalue(r, j, 5), "t");
      else if (!strcmp(field, "autoid"))
         ok = w->autoid && key == !w->nkeys && !strcmp(type, "bigint") &&
              *PQgetvalue(r, j, 3);
      else {
         int i;
         for (i = 0; i < w->count; ++i)
            if (!strcmp(w->cols[i].field->field, field))
               break;
         ok = i < w->count && !strcmp(type, w->cols[i].type) &&
              key == (i < w->nkeys ? i + 1 : 0);
      }
   }
   PQclear(r);
   if (!ok)
      fprintf(stderr, "Argus PostgreSQL: incompatible columns or primary key for %s\n", name);
   return ok ? 0 : -1;
}

static int
prepare(struct PgTarget *db, const char *name, struct Query *q)
{
   PGresult *r = PQprepare(db->conn, name, q->sql, 0, NULL);
   int rc = PQresultStatus(r) == PGRES_COMMAND_OK ? 0 : pg_failure(db, r);
   PQclear(r);
   q->len = 0;
   return rc;
}

static int
prepare_table(struct ArgusPgWriter *w, struct PgTable *table)
{
   struct Query q = {0};
   const int n = w->count + w->record;
   snprintf(table->insert, sizeof(table->insert), "insert_%d", w->ntables);
   append(&q, "INSERT INTO %s (", table->name);
   column_list(&q, w, w->count, 0);
   if (w->record)
      append(&q, "%srecord", w->count ? "," : "");
   append(&q, ") VALUES (");
   for (int i = 0; i < n; ++i)
      append(&q, "%s$%d", i ? "," : "", i + 1);
   append(&q, ")");
   if (w->cache) {
      append(&q, " ON CONFLICT (");
      column_list(&q, w, w->nkeys, 0);
      append(&q, ") DO NOTHING");
   }
   if (prepare(&w->db, table->insert, &q) < 0)
      return -1;
   if (w->nkeys && n > w->nkeys) {
      snprintf(table->update, sizeof(table->update), "update_%d", w->ntables);
      append(&q, "UPDATE %s SET ", table->name);
      for (int i = w->nkeys; i < n; ++i)
         append(&q, "%s\"%s\"=$%d", i > w->nkeys ? "," : "",
                i < w->count ? w->cols[i].field->field : "record", i + 1);
      key_where(&q, w);
      if (prepare(&w->db, table->update, &q) < 0)
         return -1;
   }
   if (w->cache) {
      snprintf(table->lookup, sizeof(table->lookup), "lookup_%d", w->ntables);
      append(&q, "SELECT record FROM %s", table->name);
      key_where(&q, w);
      append(&q, " FOR UPDATE");
      if (prepare(&w->db, table->lookup, &q) < 0)
         return -1;
   }
   return 0;
}

static char *
field_value(struct ArgusPgWriter *w, struct Column *col, struct ArgusRecordStruct *ns)
{
   struct ArgusParserStruct *p = w->db.parser;
   const char *name = col->field->field;
   char *s = w->scratch;
   *s = 0;
   if (!strcmp(name, "stime") || !strcmp(name, "ltime") || !strcmp(name, "dur")) {
      long long usec = !strcmp(name, "stime") ? ArgusFetchStartuSecTime(ns)
                                              : ArgusFetchLastuSecTime(ns);
      if (!strcmp(name, "dur"))
         usec -= ArgusFetchStartuSecTime(ns);
      snprintf(s, 64, "%s%lld.%06lld", usec < 0 ? "-" : "",
               llabs(usec / 1000000), llabs(usec % 1000000));
   } else if (!strcmp(col->type, "smallint")) {
      int sides = !strcmp(name, "sloc") ? ARGUS_SRC_LOCAL :
                  !strcmp(name, "dloc") ? ARGUS_DST_LOCAL : ARGUS_SRC_LOCAL | ARGUS_DST_LOCAL;
      int loc = ArgusResolveLocality(p, ns, sides);
      if (loc >= 0)
         snprintf(s, 64, "%d", loc);
   } else {
      struct ArgusPrintFieldStruct *saved = p->RaPrintAlgorithm;
      int index = p->RaPrintIndex, nflag = p->nflag, uflag = p->uflag;
      p->RaPrintAlgorithm = col->field;
      p->RaPrintIndex = col->index;
      p->nflag = 2;
      p->uflag = 1;
      col->field->print(p, s, ns, !strcmp(name, "label") ? 8192 : 256);
      p->RaPrintAlgorithm = saved;
      p->RaPrintIndex = index;
      p->nflag = nflag;
      p->uflag = uflag;
      s = ArgusTrimString(s);
   }
   return s ? s : "";
}

static int
bind_row(struct ArgusPgWriter *w, struct Params *args, struct ArgusRecordStruct *ns)
{
   for (int i = 0; i < w->count; ++i) {
      struct Column *col = &w->cols[i];
      if (!strcmp(col->type, "bytea")) {
         int idx = !strcmp(col->field->field, "suser") ? ARGUS_SRCUSERDATA_INDEX :
                                                        ARGUS_DSTUSERDATA_INDEX;
         struct ArgusDataStruct *d = (void *)ns->dsrs[idx];
         if (d) {
            if (d->count > d->size ||
                (size_t)d->count + 8 > 4u * d->hdr.argus_dsrvl16.len)
               return pg_error("invalid user data length");
            args->values[i] = d->array;
            args->lengths[i] = d->count;
            args->formats[i] = 1;
         }
         continue;
      }
      char *value = field_value(w, col, ns);
      if (!*value && i < w->nkeys) {
         fprintf(stderr, "Argus PostgreSQL: empty key field '%s'\n", col->field->field);
         return -1;
      }
      if (!*value && strcmp(col->type, "text"))
         continue;
      if (!(args->values[i] = strdup(value)))
         return pg_error("cannot allocate parameter");
   }
   if (w->record) {
      int len = ArgusDBEncode(ns, w->version, w->wire);
      if (len < 0 || !ArgusDBValidRecord(w->wire, len))
         return pg_error("cannot serialize Argus record");
      args->values[w->count] = w->wire;
      args->lengths[w->count] = len;
      args->formats[w->count] = 1;
   }
   return 0;
}

static void
release_params(struct ArgusPgWriter *w, struct Params *args)
{
   for (int i = 0; i < w->count; ++i)
      if (!args->formats[i])
         free(args->values[i]);
}

static int
table_name(struct ArgusPgWriter *w, struct ArgusRecordStruct *ns, char *out)
{
   char buf[PG_NAME_SIZE], expanded[PG_NAME_SIZE];
   const char *s = w->db.pattern;
   time_t next;
   size_t pos = 0;
   if (w->db.unit) {
      if (bucket(&w->db, ArgusFetchStartuSecTime(ns) / 1000000, buf, &next) < 0)
         return -1;
      s = buf;
   }
   while (*s) {
      if (pos >= sizeof(expanded) - 1)
         return pg_error("expanded table name is too long");
      if (*s != '$') {
         expanded[pos++] = *s++;
         continue;
      }
      ++s;
      size_t best = 0;
      struct Column *col = NULL;
      for (int i = 0; i < w->count; ++i) {
         const char *field = w->cols[i].field->field;
         size_t len = strlen(field);
         if (len > best && !strncmp(s, field, len)) {
            best = len;
            col = &w->cols[i];
         }
      }
      if (!col || !ns || !strcmp(col->type, "bytea"))
         return pg_error("table substitution requires a selected scalar field");
      char *value = field_value(w, col, ns);
      size_t len = strlen(value);
      if (!len || len >= sizeof(expanded) - pos)
         return pg_error("invalid table substitution");
      memcpy(expanded + pos, value, len);
      pos += len;
      s += best;
   }
   expanded[pos] = 0;
   return qualified(&w->db, expanded, out);
}

static int
flush(struct ArgusPgWriter *w)
{
   if (!w->pending)
      return 0;
   w->pending = 0;
   if (command(&w->db, "COMMIT") < 0)
      return pg_error("batch commit failed, check stored rows before replay");
   return 0;
}

static struct PgTable *
get_table(struct ArgusPgWriter *w, struct ArgusRecordStruct *ns)
{
   struct PgTable *t;
   char name[PG_TABLE_SIZE], sql[PG_TABLE_SIZE + 32];
   int exists;
   if (table_name(w, ns, name) < 0)
      return NULL;
   for (t = w->tables; t; t = t->next)
      if (!strcmp(t->name, name))
         return t;
   if (w->ntables >= PG_MAX_TABLES) {
      pg_error("too many destination tables");
      return NULL;
   }
   if (flush(w) < 0 || command(&w->db, "BEGIN") < 0)
      return NULL;
   /* Serialize first-use DDL across independent writers. CREATE TABLE IF
    * NOT EXISTS alone can lose a race on the table's composite type. */
   const char *param = name;
   PGresult *lock = PQexecParams(w->db.conn,
      "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", 1,
      NULL, &param, NULL, NULL, 0);
   int locked = PQresultStatus(lock) == PGRES_TUPLES_OK;
   if (!locked)
      pg_failure(&w->db, lock);
   PQclear(lock);
   if (!locked)
      return NULL;
   exists = table_exists(&w->db, name);
   if (exists < 0)
      return NULL;
   if (!exists && w->nocreate) {
      pg_error("table is missing and -M nocreate was specified");
      return NULL;
   }
   if (exists && w->drop) {
      snprintf(sql, sizeof(sql), "DROP TABLE %s", name);
      if (command(&w->db, sql) < 0)
         return NULL;
      exists = 0;
   }
   if ((!exists && create_table(w, name) < 0) || check_table(w, name) < 0)
      return NULL;
   if (!(t = calloc(1, sizeof(*t))))
      return NULL;
   strcpy(t->name, name);
   t->next = w->tables;
   w->tables = t;
   w->ntables++;
   if (prepare_table(w, t) < 0 || command(&w->db, "COMMIT") < 0)
      return NULL;
   return t;
}

static int
execute_write(struct ArgusPgWriter *w, const char *statement, struct Params *args)
{
   PGresult *r = PQexecPrepared(w->db.conn, statement, w->count + w->record,
                                (const char *const *)args->values,
                                args->lengths, args->formats, 0);
   int rc = PQresultStatus(r) == PGRES_COMMAND_OK ? atoi(PQcmdTuples(r)) :
            pg_failure(&w->db, r);
   PQclear(r);
   return rc;
}

static struct ArgusRecordStruct *
decode(struct ArgusPgWriter *w, const char *bytes, int n)
{
   struct ArgusRecord *wire = w->input->ArgusOriginal;
   if (!ArgusDBValidRecord(bytes, n))
      return NULL;
   memcpy(wire, bytes, n);
#ifdef _LITTLE_ENDIAN
   ArgusNtoH(wire);
#endif
   struct ArgusRecordStruct *ns =
      ArgusGenerateRecordStruct(w->db.parser, w->input, wire);
   return ns && ns->relayValidatedLen == (unsigned)n ? ns : NULL;
}

/* The lock and the write must use one transaction. A missing row cannot
 * be locked. If another writer gets there first, re-read its committed
 * value in a fresh READ COMMITTED statement. Never retry a lost COMMIT. */
static int
cache_write(struct ArgusPgWriter *w, struct PgTable *t,
            struct ArgusRecordStruct *ns, struct Params *args)
{
   if (command(&w->db, "BEGIN ISOLATION LEVEL READ COMMITTED") < 0)
      return -1;
   for (int attempt = 0; attempt < 4; ++attempt) {
      PGresult *r = PQexecPrepared(w->db.conn, t->lookup, w->nkeys,
                                   (const char *const *)args->values, NULL, NULL, 1);
      if (PQresultStatus(r) != PGRES_TUPLES_OK) {
         pg_failure(&w->db, r);
         PQclear(r);
         return -1;
      }
      if (PQntuples(r) == 0) {
         PQclear(r);
         int inserted = execute_write(w, t->insert, args);
         if (inserted < 0)
            return -1;
         if (!inserted)
            continue;
      } else {
         struct ArgusRecordStruct *stored = decode(w, PQgetvalue(r, 0, 0),
                                                   PQgetlength(r, 0, 0));
         PQclear(r);
         if (!stored || !stored->dsrs[ARGUS_FLOW_INDEX])
            return pg_error("invalid cache record");
         struct ArgusRecordStruct *merged = ArgusCopyRecordStruct(ns);
         struct Params values = {0};
         if (!merged)
            return pg_error("cannot allocate aggregate");
         ArgusMergeRecords(w->db.parser->ArgusAggregator, merged, stored);
         int rc = bind_row(w, &values, merged);
         for (int i = 0; !rc && i < w->nkeys; ++i)
            if (strcmp(args->values[i], values.values[i]))
               rc = pg_error("merge changed the primary key");
         if (!rc && execute_write(w, t->update, &values) != 1)
            rc = pg_error("cache update failed");
         release_params(w, &values);
         ArgusDeleteRecordStruct(w->db.parser, merged);
         if (rc < 0)
            return -1;
      }
      if (command(&w->db, "COMMIT") < 0)
         return pg_error("cache commit failed, check stored totals before replay");
      return 0;
   }
   return pg_error("cache key changed repeatedly");
}

int
ArgusPgWrite(struct ArgusPgWriter *w, struct ArgusRecordStruct *ns, int insert)
{
   struct Params values = {0};
   struct PgTable *t = get_table(w, ns);
   int rc = -1;
   if (!t || bind_row(w, &values, ns) < 0)
      goto out;
   if (w->cache) {
      rc = cache_write(w, t, ns, &values);
      goto out;
   }
   if (!insert && !*t->update) {
      rc = 0;
      goto out;
   }
   if (!w->pending && command(&w->db, "BEGIN") < 0)
      goto out;
   if (execute_write(w, insert ? t->insert : t->update, &values) != 1) {
      pg_error("write failed, use -M cache to merge with existing keys");
      goto out;
   }
   ++w->pending;
   rc = (w->pending >= 256 || w->db.parser->Sflag) ? flush(w) : 0;
out:
   release_params(w, &values);
   if (rc < 0 && PQtransactionStatus(w->db.conn) != PQTRANS_IDLE) {
      command(&w->db, "ROLLBACK");
      w->pending = 0;
   }
   return rc;
}

int
ArgusPgClose(struct ArgusPgWriter *w)
{
   int rc = flush(w);
   while (w->tables) {
      struct PgTable *t = w->tables;
      w->tables = t->next;
      free(t);
   }
   if (w->input)
      ArgusDeleteInput(w->db.parser, w->input);
   PQfinish(w->db.conn);
   free(w->wire);
   free(w->scratch);
   free(w);
   return rc;
}

static struct ArgusPgWriter *
new_writer(struct ArgusParserStruct *p)
{
   struct ArgusPgWriter *w = calloc(1, sizeof(*w));
   if (!w)
      return NULL;
   w->db.parser = p;
   if (!(w->wire = calloc(1, ARGUS_MAXRECORDSIZE)) ||
       !(w->scratch = calloc(1, ARGUS_MAXRECORDSIZE)) ||
       !(w->input = ArgusDBInput(p, ARGUS_VERSION))) {
      ArgusPgClose(w);
      return NULL;
   }
   return w;
}

struct ArgusPgWriter *
ArgusPgOpen(struct ArgusParserStruct *p, int version, int cache, int drop)
{
   struct ArgusPgWriter *w = new_writer(p);
   if (!w)
      return NULL;
   w->version = version;
   w->cache = cache;
   w->drop = drop;
   for (struct ArgusModeStruct *m = p->ArgusModeList; m; m = m->nxt)
      if (!strcasecmp(m->mode, "nocreate"))
         w->nocreate = 1;
   if (drop && w->nocreate) {
      pg_error("drop and nocreate modes are mutually exclusive");
      ArgusPgClose(w);
      return NULL;
   }
   if (projection(w) < 0 || connect_target(&w->db, p, p->writeDbstr, !w->nocreate) < 0 ||
       (!w->db.unit && !strchr(w->db.pattern, '$') && !get_table(w, NULL))) {
      ArgusPgClose(w);
      return NULL;
   }
   return w;
}

/* Lock a cursor row before decoding. A positioned update cannot accidentally
 * rewrite all records sharing the same projection. Each table is atomic. */
static int
rewrite_table(struct PgTarget *db, const char *table, void *ctx)
{
   struct ArgusPgWriter *w = ctx;
   struct Query q = {0};
   struct ArgusParserStruct *p = db->parser;
   extern int ArgusTimeRangeStrategy;
   int rc = -1, identity = 0;
   PGresult *r;
   w->count = w->nkeys = w->record = 0;
   if (command(db, "BEGIN") < 0)
      return -1;
   r = describe(db, table);
   if (!r)
      goto fail;
   for (int j = 0; j < PQntuples(r); ++j) {
      char *field = PQgetvalue(r, j, 0);
      int iskey = atoi(PQgetvalue(r, j, 2));
      if (!strcmp(field, "record")) {
         w->record = !strcmp(PQgetvalue(r, j, 1), "bytea") && !iskey;
      } else if (!strcmp(field, "autoid")) {
         identity = iskey;
      } else {
         if (add_column(w, field, 0) < 0)
            goto fail;
         w->nkeys += !!iskey;
      }
   }
   PQclear(r);
   r = NULL;
   if (!w->record || !(w->nkeys || identity)) {
      pg_error("rewrite requires record bytea and a stable primary key");
      goto fail;
   }
   append(&q, "DECLARE argus_rows NO SCROLL CURSOR FOR SELECT record");
   for (int i = 0; i < w->nkeys; ++i)
      append(&q, ",\"%s\"::text", w->cols[i].field->field);
   append(&q, " FROM %s", table);
   if (p->ArgusSQLStatement && *p->ArgusSQLStatement)
      append(&q, " WHERE (%s)", p->ArgusSQLStatement);
   append(&q, " FOR UPDATE");
   r = PQexecParams(db->conn, q.sql, 0, NULL, NULL, NULL, NULL, 0);
   if (PQresultStatus(r) != PGRES_COMMAND_OK) {
      pg_failure(db, r);
      goto fail;
   }
   PQclear(r);
   q.len = 0;
   append(&q, "UPDATE %s SET ", table);
   for (int i = w->nkeys; i < w->count; ++i)
      append(&q, "\"%s\"=$%d,", w->cols[i].field->field, i - w->nkeys + 1);
   append(&q, "record=$%d WHERE CURRENT OF argus_rows", w->count - w->nkeys + 1);
   for (;;) {
      r = PQexecParams(db->conn, "FETCH NEXT FROM argus_rows", 0, NULL,
                       NULL, NULL, NULL, 1);
      if (PQresultStatus(r) != PGRES_TUPLES_OK) {
         pg_failure(db, r);
         goto fail;
      }
      if (!PQntuples(r))
         break;
      struct ArgusRecordStruct *ns = decode(w, PQgetvalue(r, 0, 0), PQgetlength(r, 0, 0));
      if (!ns) {
         pg_error("cannot decode record for rewrite");
         goto fail;
      }
      if (ArgusCheckTime(p, ns, ArgusTimeRangeStrategy) &&
          ArgusFilterRecord(p->ArgusFilterCode.bf_insns, ns)) {
         struct Params args = {0};
         int start = w->nkeys;
         w->version = p->ver3flag ? ARGUS_VERSION_3 : ns->hdr.type & ARGUS_VERSION_MASK;
         int status = bind_row(w, &args, ns);
         for (int i = 0; !status && i < start; ++i)
            if (strcmp(args.values[i], PQgetvalue(r, 0, i + 1)))
               status = pg_error("rewrite would change a key");
         if (!status) {
            PGresult *u = PQexecParams(db->conn, q.sql, w->count - start + 1,
                                       NULL, (const char *const *)(args.values + start),
                                       args.lengths + start, args.formats + start, 0);
            if (PQresultStatus(u) != PGRES_COMMAND_OK || strcmp(PQcmdTuples(u), "1"))
               status = pg_failure(db, u);
            PQclear(u);
         }
         release_params(w, &args);
         if (status)
            goto fail;
      }
      PQclear(r);
   }
   rc = command(db, "COMMIT");
fail:
   PQclear(r);
   if (rc < 0)
      command(db, "ROLLBACK");
   return rc;
}

int
ArgusPgRewrite(struct ArgusParserStruct *parser)
{
   struct ArgusPgWriter *w = new_writer(parser);
   if (!w)
      return -1;
   int rc = connect_target(&w->db, parser, parser->writeDbstr, 0);
   if (!rc)
      rc = each_table(&w->db, rewrite_table, w);
   ArgusPgClose(w);
   return rc;
}

/* The archive contains the bytes. Keep one covering interval per file,
 * probe and start second. lastsec also includes flows spanning the query
 * boundary. Re-index a file atomically so stale ranges never accumulate. */
struct ArgusPgIndex {
   struct PgTarget db;
   char table[PG_TABLE_SIZE], *path;
   struct stat st;
};

void
ArgusPgIndexClose(struct ArgusPgIndex *idx)
{
   PQfinish(idx->db.conn);
   free(idx->path);
   free(idx);
}

struct ArgusPgIndex *
ArgusPgIndexOpen(struct ArgusParserStruct *p)
{
   struct ArgusPgIndex *idx = calloc(1, sizeof(*idx));
   struct Query q = {0};
   if (!idx)
      return NULL;
   if (!p->ArgusInputFileList || p->tflag || p->eNflag >= 0 || p->sNflag > 0 ||
       p->ArgusFilterCode.bf_insns || p->ArgusGrepSource || p->ArgusGrepDestination ||
       p->ArgusMatchLabel || p->ArgusStripFields) {
      pg_error("index whole local archive files without filters or record limits");
      goto fail;
   }
   for (struct ArgusFileInput *f = p->ArgusInputFileList; f; f = (void *)f->qhdr.nxt) {
      struct stat st;
      if (f->type != ARGUS_DATA_SOURCE || f->ostart != -1 || f->ostop != -1 ||
          stat(f->filename, &st) || !S_ISREG(st.st_mode)) {
         pg_error("index requires local, seekable Argus files");
         goto fail;
      }
   }
   if (connect_target(&idx->db, p, p->writeDbstr, 0) < 0 ||
       qualified(&idx->db, idx->db.pattern, idx->table) < 0)
      goto fail;
   append(&q, "CREATE TABLE IF NOT EXISTS %s (filename text, size bigint NOT NULL,"
          "mtime bigint NOT NULL, probe text, second bigint, lastsec bigint NOT NULL,"
          "ostart bigint NOT NULL, ostop bigint NOT NULL, PRIMARY KEY(filename,probe,second),"
          "CHECK (ostart>=0 AND ostart<ostop AND ostop<=size))", idx->table);
   int exists = table_exists(&idx->db, idx->table);
   if (exists < 0)
      goto fail;
   if (!exists) {
      if (command(&idx->db, "BEGIN") < 0 || command(&idx->db, q.sql) < 0)
         goto fail;
      snprintf(q.sql, sizeof(q.sql), "CREATE INDEX ON %s (second, lastsec)", idx->table);
      if (command(&idx->db, q.sql) < 0 || command(&idx->db, "COMMIT") < 0)
         goto fail;
   }
   q.len = 0;
   append(&q, "INSERT INTO %s AS old (filename,size,mtime,probe,second,lastsec,ostart,ostop)"
          " VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (filename,probe,second)"
          " DO UPDATE SET lastsec=greatest(old.lastsec,excluded.lastsec),"
          "ostart=least(old.ostart,excluded.ostart),ostop=greatest(old.ostop,excluded.ostop)",
          idx->table);
   if (prepare(&idx->db, "index_row", &q) < 0)
      goto fail;
   return idx;
fail:
   ArgusPgIndexClose(idx);
   return NULL;
}

static int
index_begin(struct ArgusPgIndex *idx, struct ArgusInput *input)
{
   char sql[PG_TABLE_SIZE + 48];
   if (!input || !input->file || !input->filename ||
       !(idx->path = realpath(input->filename, NULL)) ||
       fstat(fileno(input->file), &idx->st) || !S_ISREG(idx->st.st_mode))
      return pg_error("cannot open archive file");
   if (command(&idx->db, "BEGIN") < 0)
      return -1;
   snprintf(sql, sizeof(sql), "DELETE FROM %s WHERE filename=$1", idx->table);
   const char *value = idx->path;
   PGresult *r = PQexecParams(idx->db.conn, sql, 1, NULL, &value, NULL, NULL, 0);
   int rc = PQresultStatus(r) == PGRES_COMMAND_OK ? 0 : pg_failure(&idx->db, r);
   PQclear(r);
   return rc;
}

int
ArgusPgIndexRecord(struct ArgusPgIndex *idx, struct ArgusRecordStruct *ns)
{
   struct ArgusInput *input = ns->input;
   char probe[256] = {0}, numbers[6][32];
   if (ns->status & ARGUS_INIT_MAR)
      return 0;
   if (!idx->path && index_begin(idx, input) < 0)
      return -1;
   if (!ns->relayValidatedLen)
      return pg_error("incomplete archive record");
   ArgusPrintSourceID(idx->db.parser, probe, ns, sizeof(probe));
   char *source = ArgusTrimString(probe);
   long long start = ArgusFetchStartuSecTime(ns) / 1000000;
   long long end = ArgusFetchLastuSecTime(ns) / 1000000;
   long long fields[] = {idx->st.st_size, idx->st.st_mtime, start, end > start ? end : start,
                         input->offset, input->offset + ns->relayValidatedLen};
   for (int i = 0; i < 6; ++i)
      snprintf(numbers[i], sizeof(numbers[i]), "%lld", fields[i]);
   const char *values[] = {idx->path, numbers[0], numbers[1], source ? source : "",
                           numbers[2], numbers[3], numbers[4], numbers[5]};
   PGresult *r = PQexecPrepared(idx->db.conn, "index_row", 8, values, NULL, NULL, 0);
   int rc = PQresultStatus(r) == PGRES_COMMAND_OK ? 0 : pg_failure(&idx->db, r);
   PQclear(r);
   return rc;
}

int
ArgusPgIndexFinish(struct ArgusPgIndex *idx, struct ArgusInput *input)
{
   struct stat st;
   if (!idx->path && index_begin(idx, input) < 0)
      return -1;
   if (stat(idx->path, &st) || st.st_size != idx->st.st_size ||
       st.st_mtime != idx->st.st_mtime || input->offset != st.st_size)
      return pg_error("incomplete or changing archive, index rolled back");
   free(idx->path);
   idx->path = NULL;
   return command(&idx->db, "COMMIT");
}

int
ArgusPgArchiveFiles(struct ArgusParserStruct *p)
{
   struct PgTarget db = {0};
   char table[PG_TABLE_SIZE], sql[PG_TABLE_SIZE + 256], start[32], stop[32];
   PGresult *r = NULL;
   int rc = -1;
   if (!p->tflag || p->RaWildCardDate || p->ArgusSQLStatement)
      return pg_error("-M archive requires a concrete -t range without sql=");
   if (connect_target(&db, p, p->readDbstr, 0) < 0 ||
       qualified(&db, db.pattern, table) < 0 || command(&db, "BEGIN READ ONLY") < 0)
      goto out;
   snprintf(start, sizeof(start), "%lld", (long long)p->startime_t.tv_sec);
   snprintf(stop, sizeof(stop), "%lld", (long long)p->lasttime_t.tv_sec +
            (p->lasttime_t.tv_usec != 0));
   const char *values[] = {start, stop};
   snprintf(sql, sizeof(sql), "SELECT filename,size,mtime,min(ostart),max(ostop) FROM %s"
            " WHERE lastsec >= $1 AND second < $2 GROUP BY filename,size,mtime ORDER BY filename",
            table);
   r = PQexecParams(db.conn, sql, 2, NULL, values, NULL, NULL, 0);
   if (PQresultStatus(r) != PGRES_TUPLES_OK) {
      pg_failure(&db, r);
      goto out;
   }
   ArgusDeleteFileList(p);
   for (int i = 0; i < PQntuples(r); ++i) {
      struct stat st;
      const char *file = PQgetvalue(r, i, 0);
      long long lo = atoll(PQgetvalue(r, i, 3)), hi = atoll(PQgetvalue(r, i, 4));
      if (*file != '/' || stat(file, &st) || !S_ISREG(st.st_mode) ||
          st.st_size != atoll(PQgetvalue(r, i, 1)) ||
          st.st_mtime != atoll(PQgetvalue(r, i, 2)) ||
          lo < 0 || lo >= hi || hi > st.st_size || lo % 4 || hi % 4) {
         pg_error("stale or invalid archive file range, reindex the file");
         goto out;
      }
      if (!ArgusAddFileList(p, (char *)file, ARGUS_DATA_SOURCE, lo, hi))
         goto out;
   }
   rc = command(&db, "COMMIT");
out:
   PQclear(r);
   PQfinish(db.conn);
   return rc;
}
#endif
