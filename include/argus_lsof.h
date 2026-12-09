/* Native Argus event payload and lsof socket decoding, shared with ratop. */
#ifndef ARGUS_LSOF_H
#define ARGUS_LSOF_H

#include <stddef.h>

struct ArgusRecordStruct;
struct ArgusParserStruct;

#define ARGUS_EVENT_TEXT_SIZE 65537 /* 64 KiB of text plus a terminator */
int ArgusReadEventText(struct ArgusRecordStruct *, char *, size_t);
int ArgusIsLsofEvent(const char *);
/* Text is writable. The socket record and its DSRs are borrowed until the callback returns. */
void ArgusParseLsofEvent(struct ArgusParserStruct *, char *, struct ArgusRecordStruct *,
                         void (*)(struct ArgusParserStruct *, struct ArgusRecordStruct *));
int ArgusCorrelateLsofLabel(struct ArgusRecordStruct *flow, struct ArgusRecordStruct *socket);

#endif
