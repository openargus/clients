#!/bin/sh
# Build a read-only callback probe for the two B005 inputs. Run from the
# directory containing the configured, built src/ described in the report.
set -eu
test "$(git hash-object src/common/argus_client.c)" = e9583e805a643980580b42bc19dcb120e3b28c9f
test "$(git hash-object src/common/argus_util.c)" = 0f554f5095d80f4adfc9d721d98f908d0a732f16
test "$(git hash-object src/common/argus_radsrs.c)" = b7424488d5e70a7809a1238a3851b84146858103
mkdir probe
cat > probe/trace.h <<'EOF'
struct ArgusRecordStruct;
void snapshot(const char *, const struct ArgusRecordStruct *);
EOF

# Insert observations immediately around the two writes and the ARP caller's
# save/reverse/restore. The source hashes above pin these line numbers.
awk '
  NR == 2905 { print "snapshot(\"net-before\", retn);" }
  NR == 2907 { print "snapshot(\"net-after\", retn);" }
  NR == 4335 { print "snapshot(\"arp-before\", retn);" }
  NR == 4337 { print "snapshot(\"arp-restored\", retn);" }
  { print }
' src/common/argus_client.c > probe/client.c
awk '
  NR == 5739 { print "snapshot(\"reverse-before-flag\", argus);" }
  { print }
  NR == 5739 { print "snapshot(\"reverse-after-flag\", argus);" }
' src/common/argus_util.c > probe/util.c

cat > probe/callback.c <<'EOF'
#define RaProcessRecord StockCallback
#include "radsrs.c"
#undef RaProcessRecord

void snapshot(const char *stage, const struct ArgusRecordStruct *r)
{
   const struct ArgusFlow *f = (const void *)r->dsrs[ARGUS_FLOW_INDEX];
   const struct ArgusMetricStruct *m = (const void *)r->dsrs[ARGUS_METRIC_INDEX];
   const struct ArgusNetspatialStruct *l = (const void *)r->dsrs[ARGUS_LOCAL_INDEX];
   const struct ArgusDSRHeader *net = r->dsrs[ARGUS_NETWORK_INDEX];
   fprintf(stderr, "%lu %lld %s modified=%d networds=%u", RadsrsRecordCount,
           (long long)r->input->offset, stage, !!(r->status & ARGUS_RECORD_MODIFIED),
           net ? net->argus_dsrvl8.len : 0);
   if (f && (f->hdr.subtype & 0x3f) == ARGUS_FLOW_ARP)
      fprintf(stderr, " flow=%02x spa=%08x tpa=%08x", f->hdr.subtype,
              f->arp_flow.arp_spa, f->arp_flow.arp_tpa);
   if (m)
      fprintf(stderr, " pkts=%lld/%lld bytes=%lld/%lld", (long long)m->src.pkts,
              (long long)m->dst.pkts, (long long)m->src.bytes, (long long)m->dst.bytes);
   if (l)
      fprintf(stderr, " qual=%u loc=%d/%d", l->hdr.argus_dsrvl8.qual, l->sloc, l->dloc);
   fputc('\n', stderr);
}

void RaProcessRecord(struct ArgusParserStruct *parser, struct ArgusRecordStruct *r)
{
   const struct ArgusInput *in = r->input;
   if (r != &in->ArgusGenerateRecordStructBuf ||
       (const void *)in->ArgusOriginal != (const void *)in->ArgusOriginalBuffer)
      abort();
   size_t n = 4U * ntohs(in->ArgusOriginal->hdr.len);
   if (n < 4 || n >= sizeof(in->ArgusOriginalBuffer) || n != r->relayValidatedLen)
      abort();
   if (r->status & ARGUS_RECORD_MODIFIED) {
      snapshot("callback", r);
      fprintf(stderr, "  validated=%zu correction=%d\n", n, parser->ArgusPerformCorrection);
   }
   if (fwrite(in->ArgusOriginal, 1, n, stdout) != n)
      abort();
   ++RadsrsRecordCount;
}
EOF

make -s -C src/common -f Makefile -f - trace-objects <<'EOF'
trace-objects:
	$(CC) $(CFLAGS) -include ../../probe/trace.h -c ../../probe/client.c -o ../../probe/client.o
	$(CC) $(CFLAGS) -include ../../probe/trace.h -c ../../probe/util.c -o ../../probe/util.o
EOF
make -s -C src/examples/radsrs -f Makefile -f - trace-inspector <<'EOF'
trace-inspector:
	$(CC) $(CFLAGS) -o ../../../probe/radsrs ../../../probe/callback.c ../../../probe/client.o ../../../probe/util.o $(LIB) $(COMPATLIB)
EOF
