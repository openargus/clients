/* Argus record database interface. Driver handles stay private. */
#ifndef ARGUS_DB_H
#define ARGUS_DB_H

#include <string.h>

struct ArgusInput;
struct ArgusParserStruct;
struct ArgusRecordStruct;
struct ArgusRecord;
struct ArgusAggregatorStruct;

#define ARGUS_PG_URI_PREFIX "postgres://"

static inline int
ArgusPostgresURL(const char *s)
{
   return s && (!strncmp(s, ARGUS_PG_URI_PREFIX, sizeof(ARGUS_PG_URI_PREFIX) - 1) ||
                !strncmp(s, "postgresql://", sizeof("postgresql://") - 1));
}

/* Plain targets can be edited or reused in a curses input field. Never
 * echo user information or connection options into the status line. */
static inline const char *
ArgusDBDisplayName(const char *s)
{
   return ArgusPostgresURL(s) && (strchr(s, '@') || strchr(s, '?')) ?
          ARGUS_PG_URI_PREFIX "..." : s;
}

struct ArgusInput *ArgusDBInput(struct ArgusParserStruct *, int);
char *ArgusDBDriverError(const char *);
int ArgusDBEncode(struct ArgusRecordStruct *, int, char *);
int ArgusDBValidRecord(const void *, size_t);

#ifdef ARGUS_POSTGRESQL
#define ARGUS_PG_URI_SYNTAX ARGUS_PG_URI_PREFIX "[user@][host][:port]/database/[schema.]table[?options]"

struct ArgusPgWriter;
typedef int (*ArgusDBConsumer)(struct ArgusParserStruct *, struct ArgusInput *,
                              struct ArgusRecord *, size_t, void *);

/* The consumer sees a writable network-order record valid for one call.
 * A null consumer uses the normal Argus filter and record handler. */
int ArgusPgRead(struct ArgusParserStruct *, const char *, ArgusDBConsumer, void *);
struct ArgusPgWriter *ArgusPgOpen(struct ArgusParserStruct *, int, int, int);
int ArgusPgWrite(struct ArgusPgWriter *, struct ArgusRecordStruct *, int);
int ArgusPgClose(struct ArgusPgWriter *);
int ArgusPgRewrite(struct ArgusParserStruct *);

/* Local archive ranges are independent of the bytea table protocol. */
struct ArgusPgIndex;
struct ArgusPgIndex *ArgusPgIndexOpen(struct ArgusParserStruct *);
int ArgusPgIndexRecord(struct ArgusPgIndex *, struct ArgusRecordStruct *);
int ArgusPgIndexFinish(struct ArgusPgIndex *, struct ArgusInput *);
void ArgusPgIndexClose(struct ArgusPgIndex *);
int ArgusPgArchiveFiles(struct ArgusParserStruct *);
#endif
#endif
