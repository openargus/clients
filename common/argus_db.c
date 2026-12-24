/* Shared Argus wire format and synthetic file input for record databases. */
#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif
#include <argus_util.h>
#include <argus_client.h>
#include <argus_main.h>
#include <argus_db.h>
#include <argus_legacy_out.h>

struct ArgusInput *
ArgusDBInput(struct ArgusParserStruct *parser, int version)
{
   struct ArgusInput *input = ArgusCalloc(1, sizeof(*input));
   struct timeval now;

   if (!input)
      return NULL;
   input->fd = input->index = input->ostart = input->ostop = -1;
   input->mode = input->status = ARGUS_DATA_SOURCE;
   input->ArgusOriginal = (struct ArgusRecord *)input->ArgusOriginalBuffer;
#ifdef ARGUS_THREADS
   pthread_mutex_init(&input->lock, NULL);
#endif
   input->ArgusInitCon.hdr.type = ARGUS_MAR | version;
   input->ArgusInitCon.hdr.cause = ARGUS_START;
   input->ArgusInitCon.hdr.len = htons(sizeof(struct ArgusRecord) / 4);
   input->ArgusInitCon.argus_mar.argusid =
      htonl(version == ARGUS_VERSION_3 ? ARGUS_V3_COOKIE : ARGUS_COOKIE);
   gettimeofday(&now, NULL);
   input->ArgusInitCon.argus_mar.now.tv_sec = now.tv_sec;
   input->ArgusInitCon.argus_mar.now.tv_usec = now.tv_usec;
   input->ArgusInitCon.argus_mar.major_version = VERSION_MAJOR;
   input->ArgusInitCon.argus_mar.minor_version = VERSION_MINOR;
   parser->ArgusInitCon = input->ArgusInitCon;
   return input;
}

/* Caller supplies an aligned ARGUS_MAXRECORDSIZE buffer. */
int
ArgusDBEncode(struct ArgusRecordStruct *ns, int version, char *buf)
{
   struct ArgusRecord *wire = ArgusGenerateRecord(ns, 0, buf, version);
   if (!wire)
      return -1;
#ifdef _LITTLE_ENDIAN
   ArgusHtoN(wire);
#endif
   return ntohs(wire->hdr.len) * 4;
}

int
ArgusDBValidRecord(const void *data, size_t size)
{
   struct ArgusRecordHeader hdr;
   int version;

   if (!data || size < sizeof(hdr) || size >= ARGUS_MAXRECORDSIZE)
      return 0;
   memcpy(&hdr, data, sizeof(hdr));
   version = hdr.type & ARGUS_VERSION_MASK;
   if ((version != ARGUS_VERSION_3 && version != ARGUS_VERSION_5) ||
       ntohs(hdr.len) * 4u != size)
      return 0;

   switch (hdr.type & 0xf0) {
      case ARGUS_MAR:
         return size == sizeof(struct ArgusRecord) ||
                size == sizeof(struct ArgusV3Record);
      case ARGUS_EVENT:
      case ARGUS_FAR:
      case ARGUS_AFLOW:
      case ARGUS_NETFLOW:
         /* Validate all DSR boundaries before converting a writable copy.
          * The regular file reader can recover partial records, a database
          * row must represent a complete one. */
         if (size == sizeof(hdr))
            return 0;
         for (size_t off = sizeof(hdr); off < size;) {
            const unsigned char *dsr = (const unsigned char *)data + off;
            unsigned int words = dsr[0] & ARGUS_IMMEDIATE_DATA ? 1 :
               dsr[1] & ARGUS_LEN_16BITS ? ((unsigned)dsr[2] << 8) | dsr[3] : dsr[3];
            if (!words || words * 4 > size - off)
               return 0;
            off += words * 4;
         }
         return 1;
      default:
         return 0;
   }
}
