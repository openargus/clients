#!/bin/sh
# C unit regression tests for common/argus_json.c, common/argus_code.c
# (ArgusFilterCompile), common/argus_radsrs.c (ArgusRadsrsGetRawRecord,
# ArgusRadsrsRecordFidelity, RadsrsPrintCountryCode), common/argus_grep.c
# (ArgusGrepUserData bounds), and common/argus_util.c (ArgusNoPopen gate).
#
# Compiles and executes a small standalone C test binary linked against the
# built static archives in lib/, verifying:
# 1. JSON parsing of escaped strings, literals, malformed/unterminated inputs,
#    duplicate keys, odd-sized/empty objects, and bounds-checked accessors.
# 2. JSON merge ownership invariants (scalar+scalar, array+array, object+object,
#    scalar+array) so freeing both trees causes neither leaks nor double-frees.
# 3. ArgusFilterCompile pipe/FD cleanup and error sentinel handling on empty,
#    valid, and invalid filter expressions without leaking file descriptors.
# 4. ArgusRadsrsGetRawRecord / ArgusRadsrsRecordFidelity validation of modified
#    records, relayValidatedLen mismatches, and non-NUL-terminated country codes.
# 5. ArgusGrepUserData bounded scanning of non-NUL-terminated user-data DSRs
#    and parser->ArgusNoPopen rejection of external decompression in
#    ArgusReadConnection.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib.sh"

REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CLIENTS_MAKEFILE="$REPO_ROOT/clients/Makefile"

REGRESSION_FAIL_MARKER="$(mktemp -t argus_regress_c_units.XXXXXX)"
TMPDIR_TEST="$(mktemp -d -t argus_regress_c_units_dir.XXXXXX)"
trap 'rm -rf "$TMPDIR_TEST"; rm -f "$REGRESSION_FAIL_MARKER"' EXIT HUP INT TERM

if [ ! -f "$REPO_ROOT/lib/argus_common.a" ] || [ ! -f "$REPO_ROOT/lib/argus_client.a" ]; then
   echo "error: lib/argus_common.a and lib/argus_client.a must be built first (make -j4)" >&2
   exit 2
fi

# Extract COMPATLIB from configured clients/Makefile so optional platform
# dependencies (maxminddb, sasl2, pthread, zlib, etc.) match the build.
COMPATLIB="-lm -lz"
if [ -f "$CLIENTS_MAKEFILE" ]; then
   MK_COMPAT="$(sed -n 's/^COMPATLIB[[:space:]]*=[[:space:]]*//p' "$CLIENTS_MAKEFILE" | head -n 1)"
   if [ -n "$MK_COMPAT" ]; then
      COMPATLIB="$MK_COMPAT"
   fi
fi

CC_BIN="${CC:-cc}"
SRC_FILE="$TMPDIR_TEST/unit_hardening.c"
BIN_FILE="$TMPDIR_TEST/unit_hardening"

cat >"$SRC_FILE" <<'EOF'
#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "argus_compat.h"
#include "argus_def.h"
#include "argus_out.h"
#include "argus_util.h"
#include "argus_parser.h"
#include "argus_client.h"
#include "argus_filter.h"
#include "argus_grep.h"
#include "argus_json.h"
#include "argus_main.h"
#include "argus_radsrs.h"

/* Client callbacks required by libargus_common.a / libargus_client.a */
void ArgusClientInit(struct ArgusParserStruct *parser) { (void)parser; }
void RaArgusInputComplete(struct ArgusInput *input) { (void)input; }
void ArgusClientTimeout(void) {}
void RaParseComplete(int sig) { (void)sig; }
void usage(void) {}
int RaSendArgusRecord(struct ArgusRecordStruct *argus) { (void)argus; return 0; }
void ArgusWindowClose(void) {}
void RaProcessRecord(struct ArgusParserStruct *parser, struct ArgusRecordStruct *argus)
{
   (void)parser;
   (void)argus;
}

extern struct ArgusParserStruct *ArgusParser;

static int
count_open_fds(void)
{
   int count = 0;
   int fd;

   for (fd = 0; fd < 256; fd++) {
      if (fcntl(fd, F_GETFD) != -1)
         count++;
   }
   return count;
}

static int
test_json_hardening(void)
{
   ArgusJsonValue v1, v2;
   char buf[512];

   /* 1. Escaped quotes and backslashes + bounds-checked accessors */
   memset(&v1, 0, sizeof(v1));
   if (ArgusJsonParse("{\"msg\":\"a\\\"b\\\\\",\"arr\":[10,20],\"ok\":true}", &v1) == NULL) {
      fprintf(stderr, "FAIL: ArgusJsonParse rejected valid escaped object\n");
      return 1;
   }
   if (json_value_with_key(&v1, "msg") == NULL ||
       json_value_with_key(&v1, "missing") != NULL ||
       json_value_with_key(&v1, NULL) != NULL ||
       json_value_at(&v1, 0) != NULL) {
      fprintf(stderr, "FAIL: json_value_with_key / json_value_at type/bounds check failed\n");
      json_free_value(&v1);
      return 1;
   }
   {
      ArgusJsonValue *arr = json_value_with_key(&v1, "arr");
      if (arr == NULL || json_value_at(arr, 0) == NULL ||
          json_value_to_integer(json_value_at(arr, 1)) != 20 ||
          json_value_at(arr, 2) != NULL) {
         fprintf(stderr, "FAIL: json_value_at array bounds check failed\n");
         json_free_value(&v1);
         return 1;
      }
   }
   if (ArgusJsonPrint(&v1, buf, 8) == NULL || strlen(buf) >= 8) {
      fprintf(stderr, "FAIL: ArgusJsonPrint did not honor tight buffer bound\n");
      json_free_value(&v1);
      return 1;
   }
   json_free_value(&v1);

   /* 2. Malformed / truncated JSON inputs must fail cleanly without leaking/crashing */
   {
      const char *bad_inputs[] = {
         "",
         "{\"unterminated\": \"abc\\\"",
         "{\"missing_colon\" 1}",
         "[1, 2, ",
         "{123: 456}",
         NULL
      };
      int i;
      for (i = 0; bad_inputs[i] != NULL; i++) {
         memset(&v1, 0, sizeof(v1));
         (void)ArgusJsonParse(bad_inputs[i], &v1);
         json_free_value(&v1);
      }
   }

   /* 3. Object + Object merge ownership: overlapping scalars, arrays, strings, and disjoint keys */
   memset(&v1, 0, sizeof(v1));
   memset(&v2, 0, sizeof(v2));
   if (ArgusJsonParse("{\"host\":\"plc1\",\"port\":502,\"tags\":[\"ot\",\"l1\"]}", &v1) == NULL ||
       ArgusJsonParse("{\"host\":\"plc2\",\"port\":502,\"tags\":[\"ot\",\"l2\"],\"zone\":\"cell_a\"}", &v2) == NULL) {
      fprintf(stderr, "FAIL: ArgusJsonParse failed on merge test objects\n");
      json_free_value(&v1);
      json_free_value(&v2);
      return 1;
   }
   ArgusJsonMergeValues(&v1, &v2);
   json_free_value(&v2);
   if (ArgusJsonPrint(&v1, buf, sizeof(buf)) == NULL ||
       strstr(buf, "\"plc1\"") == NULL ||
       strstr(buf, "\"plc2\"") == NULL ||
       strstr(buf, "\"cell_a\"") == NULL ||
       strstr(buf, "\"l2\"") == NULL) {
      fprintf(stderr, "FAIL: merged JSON output missing expected values: %s\n", buf);
      json_free_value(&v1);
      return 1;
   }
   json_free_value(&v1);

   /* 4. Scalar + Array merge ownership (p1 scalar, p2 array with duplicate & unique items) */
   memset(&v1, 0, sizeof(v1));
   memset(&v2, 0, sizeof(v2));
   if (ArgusJsonParse("{\"k\":\"alpha\"}", &v1) == NULL ||
       ArgusJsonParse("{\"k\":[\"alpha\",\"beta\"]}", &v2) == NULL) {
      fprintf(stderr, "FAIL: ArgusJsonParse failed on scalar+array objects\n");
      json_free_value(&v1);
      json_free_value(&v2);
      return 1;
   }
   ArgusJsonMergeValues(&v1, &v2);
   json_free_value(&v2);
   if (ArgusJsonPrint(&v1, buf, sizeof(buf)) == NULL ||
       strstr(buf, "\"alpha\"") == NULL ||
       strstr(buf, "\"beta\"") == NULL) {
      fprintf(stderr, "FAIL: scalar+array JSON merge corrupted output: %s\n", buf);
      json_free_value(&v1);
      return 1;
   }
   json_free_value(&v1);

   return 0;
}

static int
test_filter_compile_hardening(void)
{
   struct nff_program prog;
   int fds_before, fds_after;
   int i;

   if ((ArgusParser = ArgusNewParser("unit_hardening")) == NULL) {
      fprintf(stderr, "FAIL: ArgusNewParser returned NULL\n");
      return 1;
   }
   if (ArgusParser->ArgusFilterFiledes[0] != -1 ||
       ArgusParser->ArgusFilterFiledes[1] != -1 ||
       ArgusParser->ArgusControlFiledes[0] != -1 ||
       ArgusParser->ArgusControlFiledes[1] != -1) {
      fprintf(stderr, "FAIL: ArgusNewParser did not initialize filter pipe FDs to -1\n");
      ArgusCloseParser(ArgusParser);
      ArgusParser = NULL;
      return 1;
   }

   fds_before = count_open_fds();

   /* Valid empty filter */
   memset(&prog, 0, sizeof(prog));
   if (ArgusFilterCompile(&prog, "", 1) < 0) {
      fprintf(stderr, "FAIL: ArgusFilterCompile failed on empty expression\n");
      ArgusCloseParser(ArgusParser);
      ArgusParser = NULL;
      return 1;
   }
   free(prog.bf_insns);

   /* Valid compound filter */
   memset(&prog, 0, sizeof(prog));
   if (ArgusFilterCompile(&prog, "tcp and port 502", 1) < 0 || prog.bf_len == 0) {
      fprintf(stderr, "FAIL: ArgusFilterCompile failed on valid expression\n");
      ArgusCloseParser(ArgusParser);
      ArgusParser = NULL;
      return 1;
   }
   free(prog.bf_insns);

   /* Repeated invalid syntax filters must return < 0, set bf_insns=NULL, and leak 0 FDs */
   for (i = 0; i < 5; i++) {
      memset(&prog, 0, sizeof(prog));
      if (ArgusFilterCompile(&prog, "tcp and (((not_a_valid_token", 1) >= 0) {
         fprintf(stderr, "FAIL: ArgusFilterCompile accepted invalid syntax\n");
         ArgusCloseParser(ArgusParser);
         ArgusParser = NULL;
         return 1;
      }
      if (prog.bf_insns != NULL || prog.bf_len != 0) {
         fprintf(stderr, "FAIL: failed ArgusFilterCompile left non-empty nff_program\n");
         ArgusCloseParser(ArgusParser);
         ArgusParser = NULL;
         return 1;
      }
   }

   fds_after = count_open_fds();
   if (fds_after != fds_before) {
      fprintf(stderr, "FAIL: ArgusFilterCompile leaked file descriptors (before=%d after=%d)\n",
              fds_before, fds_after);
      ArgusCloseParser(ArgusParser);
      ArgusParser = NULL;
      return 1;
   }

   ArgusCloseParser(ArgusParser);
   ArgusParser = NULL;
   return 0;
}

static int
test_radsrs_raw_and_cocode_hardening(void)
{
   struct ArgusInput *input;
   struct ArgusRecordStruct *rec;
   struct ArgusCountryCodeStruct cocode;
   const unsigned char *raw = NULL;
   size_t raw_len = 0;
   char *json = NULL;
   size_t json_len = 0;

   input = (struct ArgusInput *)calloc(1, sizeof(*input));
   if (input == NULL)
      return 1;
   input->fd = -1;
   input->type = ARGUS_DATA_SOURCE;
   input->ArgusOriginal = (struct ArgusRecord *)&input->ArgusOriginalBuffer;

   /* Craft a minimal 4-word (16-byte) V5 flow header in ArgusOriginalBuffer */
   {
      unsigned char *orig = (unsigned char *)input->ArgusOriginal;
      orig[0] = ARGUS_FAR | ARGUS_VERSION_5;
      orig[1] = ARGUS_STATUS;
      orig[2] = 0;
      orig[3] = 4; /* 16 bytes */
   }

   rec = &input->ArgusGenerateRecordStructBuf;
   memset(rec, 0, sizeof(*rec));
   rec->hdr.type = ARGUS_FAR | ARGUS_VERSION_5;
   rec->hdr.cause = ARGUS_STATUS;
   rec->hdr.len = 4;
   rec->input = input;
   rec->relayValidatedLen = 16;

   /* Exact unmodified decode buffer -> raw record available, exact_native_v3_v5 */
   if (!ArgusRadsrsGetRawRecord(rec, &raw, &raw_len) || raw_len != 16) {
      fprintf(stderr, "FAIL: ArgusRadsrsGetRawRecord rejected valid unmodified record\n");
      free(input);
      return 1;
   }
   if (strcmp(ArgusRadsrsRecordFidelity(rec, raw, raw_len), "exact_native_v3_v5") != 0) {
      fprintf(stderr, "FAIL: unexpected fidelity for valid unmodified record\n");
      free(input);
      return 1;
   }

   /* The same modified native input is ineligible for relay, but exact for inspection. */
   rec->status |= ARGUS_RECORD_MODIFIED;
   if (ArgusRadsrsGetRawRecord(rec, &raw, &raw_len) != 0) {
      fprintf(stderr, "FAIL: ArgusRadsrsGetRawRecord exposed stale raw bytes on modified record\n");
      free(input);
      return 1;
   }
   if (!ArgusRadsrsGetInputRecord(rec, &raw, &raw_len) ||
       raw != (const unsigned char *)input->ArgusOriginalBuffer || raw_len != 16 ||
       strcmp(ArgusRadsrsRecordFidelity(rec, raw, raw_len), "exact_native_v3_v5") != 0) {
      fprintf(stderr, "FAIL: modified native input lost its original bytes\n");
      free(input);
      return 1;
   }

   unsigned char copy[16];
   memcpy(copy, raw, sizeof(copy));
   if (!strcmp(ArgusRadsrsRecordFidelity(rec, copy, raw_len), "exact_native_v3_v5") ||
       !strcmp(ArgusRadsrsRecordFidelity(rec, raw, raw_len - 4), "exact_native_v3_v5")) {
      fprintf(stderr, "FAIL: substituted or partial view claimed original provenance\n");
      free(input);
      return 1;
   }

   input->type = ARGUS_DOMAIN_SOURCE;
   input->ArgusOriginalBuffer[0] = ARGUS_FAR | ARGUS_VERSION_3;
   if (!ArgusRadsrsGetInputRecord(rec, &raw, &raw_len) ||
       strcmp(ArgusRadsrsRecordFidelity(rec, raw, raw_len), "exact_native_v3_v5") != 0) {
      fprintf(stderr, "FAIL: modified native v3 input lost its original bytes\n");
      free(input);
      return 1;
   }
   input->ArgusOriginalBuffer[0] = ARGUS_FAR | ARGUS_VERSION_5;

   input->type = ARGUS_V2_DATA_SOURCE; /* Converted v2 can have a v5 header. */
   if (ArgusRadsrsGetInputRecord(rec, &raw, &raw_len) || raw != NULL || raw_len != 0) {
      fprintf(stderr, "FAIL: inspector exposed modified converted input\n");
      free(input);
      return 1;
   }
   rec->status &= ~ARGUS_RECORD_MODIFIED;
   if (!ArgusRadsrsGetInputRecord(rec, &raw, &raw_len) ||
       strcmp(ArgusRadsrsRecordFidelity(rec, raw, raw_len), "derived_current_format") != 0) {
      fprintf(stderr, "FAIL: unmodified converted input lost its derived provenance\n");
      free(input);
      return 1;
   }
   input->type = ARGUS_DATA_SOURCE;

   /* relayValidatedLen mismatch -> raw record rejected */
   rec->status |= ARGUS_RECORD_MODIFIED;
   rec->relayValidatedLen = 12;
   if (ArgusRadsrsGetInputRecord(rec, &raw, &raw_len) != 0) {
      fprintf(stderr, "FAIL: inspector accepted mismatched relayValidatedLen\n");
      free(input);
      return 1;
   }
   rec->status &= ~ARGUS_RECORD_MODIFIED;
   if (ArgusRadsrsGetRawRecord(rec, &raw, &raw_len) != 0) {
      fprintf(stderr, "FAIL: relay accepted mismatched relayValidatedLen\n");
      free(input);
      return 1;
   }
   rec->relayValidatedLen = 16;

   /* Copied/cloned record struct outside input->ArgusGenerateRecordStructBuf -> rejected */
   {
      struct ArgusRecordStruct clone = *rec;
      if (ArgusRadsrsGetRawRecord(&clone, &raw, &raw_len) || ArgusRadsrsGetInputRecord(&clone, &raw, &raw_len)) {
         fprintf(stderr, "FAIL: accepted borrowed input buffer on cloned struct\n");
         free(input);
         return 1;
      }
   }

   /* Non-NUL-terminated 2-byte country codes must serialize bounded to 2 chars */
   memset(&cocode, 0, sizeof(cocode));
   cocode.hdr.type = ARGUS_COCODE_DSR;
   cocode.hdr.subtype = 0x01;
   cocode.hdr.argus_dsrvl8.len = 2;
   cocode.src[0] = 'U';
   cocode.src[1] = 'S';
   cocode.dst[0] = 'D';
   cocode.dst[1] = 'E';
   rec->dsrs[ARGUS_COCODE_INDEX] = (struct ArgusDSRHeader *)&cocode;
   rec->dsrindex |= (1U << ARGUS_COCODE_INDEX);

   if (ArgusRadsrsSerializeRecord(rec, 1, &json, &json_len) != 0 || json == NULL) {
      fprintf(stderr, "FAIL: ArgusRadsrsSerializeRecord failed on country-code record\n");
      free(input);
      return 1;
   }
   if (strstr(json, "\"src\": \"US\"") == NULL || strstr(json, "\"dst\": \"DE\"") == NULL) {
      fprintf(stderr, "FAIL: RadsrsPrintCountryCode did not bound 2-char country codes: %s\n", json);
      ArgusRadsrsFreeSerializedRecord(json);
      free(input);
      return 1;
   }
   ArgusRadsrsFreeSerializedRecord(json);
   free(input);
   return 0;
}

static int
test_grep_userdata_and_nopopen_hardening(void)
{
   struct ArgusParserStruct *parser;
   struct ArgusRecordStruct rec;
   struct {
      struct ArgusDataStruct base;
      char tail[32];
   } ubuf;

   if ((parser = ArgusNewParser("unit_grep")) == NULL)
      return 1;
   ArgusParser = parser;

   /* Non-NUL-terminated user-data buffer followed immediately by canary text
    * outside user->count: ArgusGrepUserData must match inside count and must NOT
    * read past count into tail. */
   memset(&ubuf, 'X', sizeof(ubuf));
   ubuf.base.hdr.type = ARGUS_DATA_DSR;
   ubuf.base.hdr.subtype = 0;
   ubuf.base.hdr.argus_dsrvl8.len = 4; /* (4 - 2) * 4 = 8 payload bytes */
   ubuf.base.size = 8;
   ubuf.base.count = 6;
   memcpy(ubuf.base.array, "MODBUS", 6);
   memcpy(ubuf.base.array + 6, "SECRET_CANARY", 13);

   memset(&rec, 0, sizeof(rec));
   rec.dsrs[ARGUS_SRCUSERDATA_INDEX] = (struct ArgusDSRHeader *)&ubuf.base;
   rec.dsrindex |= (1U << ARGUS_SRCUSERDATA_INDEX);

   parser->ArgusGrepSource = 1;
   parser->ArgusGrepDestination = 0;
   parser->estr = strdup("SECRET");
   ArgusInitializeGrep(parser);

   if (ArgusGrepUserData(parser, &rec) != 0) {
      fprintf(stderr, "FAIL: ArgusGrepUserData read past user->count into trailing bytes\n");
      ArgusCloseParser(parser);
      ArgusParser = NULL;
      return 1;
   }

   free(parser->estr);
   parser->estr = strdup("MODBUS");
   ArgusInitializeGrep(parser);
   if (ArgusGrepUserData(parser, &rec) == 0) {
      fprintf(stderr, "FAIL: ArgusGrepUserData missed valid bounded payload match\n");
      ArgusCloseParser(parser);
      ArgusParser = NULL;
      return 1;
   }

   /* Verify parser->ArgusNoPopen blocks external popen decompression on magic bytes */
   {
      const char *tdir = getenv("TMPDIR");
      char tmppath[512];
      int fd;
      unsigned char gz_hdr[16] = { 0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0x03, 0, 0, 0, 0, 0, 0 };
      struct ArgusInput *input;

      snprintf(tmppath, sizeof(tmppath), "%s/argus_nopopen_XXXXXX",
               (tdir != NULL && *tdir != '\0') ? tdir : "/tmp");
      fd = mkstemp(tmppath);

      if (fd < 0) {
         ArgusCloseParser(parser);
         ArgusParser = NULL;
         return 1;
      }
      if (write(fd, gz_hdr, sizeof(gz_hdr)) != (ssize_t)sizeof(gz_hdr)) {
         close(fd);
         unlink(tmppath);
         ArgusCloseParser(parser);
         ArgusParser = NULL;
         return 1;
      }
      close(fd);

      input = (struct ArgusInput *)calloc(1, sizeof(*input));
      if (input == NULL) {
         unlink(tmppath);
         ArgusCloseParser(parser);
         ArgusParser = NULL;
         return 1;
      }
      input->fd = -1;
      input->type = ARGUS_DATA_SOURCE;
      input->filename = strdup(tmppath);
      input->file = fopen(tmppath, "rb");
      parser->ArgusNoPopen = 1;

      if (ArgusReadConnection(parser, input, ARGUS_FILE) >= 0 || input->pipe != NULL) {
         fprintf(stderr, "FAIL: ArgusReadConnection did not block popen when ArgusNoPopen=1\n");
         if (input->pipe != NULL)
            pclose(input->pipe);
         if (input->file != NULL)
            fclose(input->file);
         free(input->filename);
         free(input);
         unlink(tmppath);
         ArgusCloseParser(parser);
         ArgusParser = NULL;
         return 1;
      }
      if (input->file != NULL)
         fclose(input->file);
      free(input->filename);
      free(input);
      unlink(tmppath);
   }

   ArgusCloseParser(parser);
   ArgusParser = NULL;
   return 0;
}

int
main(void)
{
   if (test_json_hardening() != 0)
      return 1;
   printf("UNIT_PASS: argus_json parser, bounds, and merge ownership\n");

   if (test_filter_compile_hardening() != 0)
      return 1;
   printf("UNIT_PASS: ArgusFilterCompile pipe/FD cleanup and error sentinel\n");

   if (test_radsrs_raw_and_cocode_hardening() != 0)
      return 1;
   printf("UNIT_PASS: radsrs raw-record fidelity guards and bounded country codes\n");

   if (test_grep_userdata_and_nopopen_hardening() != 0)
      return 1;
   printf("UNIT_PASS: ArgusGrepUserData bounds and ArgusNoPopen decompression gate\n");

   return 0;
}
EOF

SAN_FLAGS=""
if $CC_BIN -fsanitize=address,undefined -fno-sanitize=alignment -x c - -o "$TMPDIR_TEST/san_probe" >/dev/null 2>&1 <<'PROBE'
int main(void) { return 0; }
PROBE
then
   SAN_FLAGS="-fsanitize=address,undefined -fno-sanitize=alignment"
   rm -f "$TMPDIR_TEST/san_probe"
fi

if $CC_BIN -O1 -g $SAN_FLAGS -DHAVE_CONFIG_H -I"$REPO_ROOT/include" -I"$REPO_ROOT/common" \
   "$SRC_FILE" "$REPO_ROOT/lib/argus_common.a" "$REPO_ROOT/lib/argus_client.a" \
   $COMPATLIB -o "$BIN_FILE" >"$TMPDIR_TEST/compile.log" 2>&1; then
   pass "compiled C hardening unit tests against libargus_common.a and libargus_client.a"
else
   fail "failed to compile C hardening unit tests (see $TMPDIR_TEST/compile.log)"
   cat "$TMPDIR_TEST/compile.log" >&2
   exit 1
fi

if "$BIN_FILE" >"$TMPDIR_TEST/run.log" 2>&1; then
   pass "argus_json parser, bounds, and merge ownership checks passed"
   pass "ArgusFilterCompile pipe/FD cleanup and error sentinel checks passed"
   pass "radsrs raw-record fidelity and country-code bounds checks passed"
   pass "ArgusGrepUserData bounds and ArgusNoPopen decompression gate checks passed"
else
   fail "C hardening unit tests failed"
   cat "$TMPDIR_TEST/run.log" >&2
fi

if [ -s "$REGRESSION_FAIL_MARKER" ]; then
   exit 1
fi
exit 0
