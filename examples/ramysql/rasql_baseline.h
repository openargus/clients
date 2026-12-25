/* Adapter for the existing scoring callbacks in rascore, rasrvs and rabehave. */
#ifndef RASQL_BASELINE_H
#define RASQL_BASELINE_H
#include <argus_db.h>

#ifdef ARGUS_POSTGRESQL
static int
RaPgScore(struct ArgusParserStruct *p, struct ArgusInput *input,
          struct ArgusRecord *wire, size_t len, void *process)
{
   int rc = ArgusScoreHandleRecord(p, input, process, wire, &p->ArgusFilterCode);
   (void)len;
   return rc == -2 ? 1 : rc < 0 ? -1 : 0;
}

/* Explicit baseline targets in annual, monthly, daily order. Never use
 * the live SQL predicate or consume the live record limit on a baseline. */
static void
RaPgBaselines(struct ArgusParserStruct *p, struct RaOutputProcessStruct ***slots,
              size_t count)
{
   int start = p->sNflag, end = p->eNflag;
   long long total = p->ArgusTotalRecords, mar = p->ArgusTotalMarRecords;
   long long far = p->ArgusTotalFarRecords, events = p->ArgusTotalEventRecords;
   char *predicate = p->ArgusSQLStatement;
   struct ArgusFileInput *file = p->ArgusBaselineList;
   p->sNflag = 0;
   p->eNflag = -1;
   p->ArgusSQLStatement = NULL;
   for (size_t i = 0; file; ++i, file = (void *)file->qhdr.nxt) {
      if (i >= count || !ArgusPostgresURL(file->filename))
         ArgusLog(LOG_ERR, "expected at most %d PostgreSQL baseline tables", (int)count);
      *slots[i] = RaScoreNewProcess(p);
      if (!*slots[i] || ArgusPgRead(p, file->filename, RaPgScore, *slots[i]) < 0)
         ArgusLog(LOG_ERR, "cannot load PostgreSQL baseline %d", (int)i + 1);
   }
   p->ArgusSQLStatement = predicate;
   p->sNflag = start;
   p->eNflag = end;
   p->ArgusTotalRecords = total;
   p->ArgusTotalMarRecords = mar;
   p->ArgusTotalFarRecords = far;
   p->ArgusTotalEventRecords = events;
}
#endif
#endif
