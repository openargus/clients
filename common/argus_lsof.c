/* Decode the connected sockets reported by the argus-lsof sensor event. */
#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif
#include <arpa/inet.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <argus_util.h>
#include <argus_client.h>
#include <argus_label.h>
#include <argus_lsof.h>
#ifdef HAVE_ZLIB_H
#include <zlib.h>
#endif

/* A label DSR has a one-word header and an 8-bit length in words. */
#define TASK_LABEL_MAX (254 * 4)

int
ArgusCorrelateLsofLabel(struct ArgusRecordStruct *flow, struct ArgusRecordStruct *socket)
{
   struct ArgusLabelStruct *src = (void *)socket->dsrs[ARGUS_LABEL_INDEX];
   struct ArgusLabelStruct *dst = (void *)flow->dsrs[ARGUS_LABEL_INDEX];
   if (!src || !src->l_un.label) return 0;
   char *text = src->l_un.label;
   /* One extra byte beyond a representable label distinguishes overflow from an exact fit. */
   char merged[TASK_LABEL_MAX + 2];
   if (dst && dst->l_un.label) {
      if (!strcmp(dst->l_un.label, text)) return 0;
      merged[0] = '\0';
      text = ArgusMergeLabel(dst->l_un.label, text, merged, sizeof(merged), ARGUS_UNION);
      if (!text || !strcmp(dst->l_un.label, text)) return 0;
   }
   size_t len = strlen(text);
   if (len > TASK_LABEL_MAX) return 0; /* Keep the previous complete label. */
   size_t words = (len + 3)/4;
   char *copy = calloc(1, words * 4 + 1);
   if (!copy) ArgusLog(LOG_ERR, "ArgusCorrelateLsofLabel: out of memory");
   memcpy(copy, text, len);
   if (!dst) {
      dst = ArgusCalloc(1, sizeof(*dst));
      if (!dst) ArgusLog(LOG_ERR, "ArgusCorrelateLsofLabel: out of memory");
      dst->hdr = src->hdr;
      flow->dsrs[ARGUS_LABEL_INDEX] = &dst->hdr;
      flow->dsrindex |= 1U << ARGUS_LABEL_INDEX;
   }
   free(dst->l_un.label);
   dst->l_un.label = copy;
   dst->hdr.subtype &= ~ARGUS_LEN_16BITS;
   dst->hdr.argus_dsrvl8.len = 1 + words;
   flow->status |= ARGUS_RECORD_MODIFIED;
   return 1;
}

int
ArgusReadEventText(struct ArgusRecordStruct *event, char *text, size_t capacity)
{
   struct ArgusDataStruct *data = (void *)event->dsrs[ARGUS_SRCUSERDATA_INDEX];
   if (!data || !capacity)
      return 0;
   size_t bytes = 4 * (data->hdr.subtype & ARGUS_LEN_16BITS ? data->hdr.argus_dsrvl16.len : data->hdr.argus_dsrvl8.len);
   size_t count = data->count;
   if (bytes < 8 || !count || count > bytes - 8)
      return 0;
   if (data->hdr.subtype & ARGUS_DATA_COMPRESS) {
#ifdef HAVE_ZLIB_H
      unsigned long size = capacity - 1;
      if (uncompress((Bytef *)text, &size, (const Bytef *)data->array, count) != Z_OK)
         return 0;
      count = size;
#else
      return 0;
#endif
   } else {
      if (count >= capacity)
         return 0;
      memcpy(text, data->array, count);
   }
   text[count] = '\0';
   return 1;
}

int
ArgusIsLsofEvent(const char *text)
{
   /* Some captures contain only the script's <ArgusEventData Type="Program: ...">. */
   return strstr(text, "argus-lsof") || (strstr(text, "<ArgusEventData") && strstr(text, "lsof -i -n -P"));
}

static int
parse_endpoint(char *text, int family, void *address, unsigned short *port)
{
   char *number = strrchr(text, ':');
   if (!number || !number[1]) return 0;
   *number++ = '\0';
   if (number[strspn(number, "0123456789")]) return 0;
   unsigned long value = strtoul(number, NULL, 10);
   if (!value || value > 65535) return 0;
   if (family == AF_INET6) {
      size_t n = strlen(text);
      if (n < 3 || text[0] != '[' || text[n-1] != ']') return 0;
      text[n-1] = '\0';
      text++;
   }
   if (inet_pton(family, text, address) != 1) return 0;
   *port = value;
   return 1;
}

static int
parse_socket(struct ArgusFlow *flow, char *name, int proto)
{
   char *peer = strstr(name, "->");
   if (!peer) return 0; /* No remote endpoint on a listener or wildcard. */
   *peer = '\0';
   peer += 2;
   flow->hdr.type = ARGUS_FLOW_DSR;
   flow->hdr.subtype = ARGUS_FLOW_CLASSIC5TUPLE;
   if (*name == '[') {
      struct ArgusIPv6Flow *ip = &flow->ipv6_flow;
      flow->hdr.argus_dsrvl8.qual = ARGUS_TYPE_IPV6;
      flow->hdr.argus_dsrvl8.len = 1 + sizeof(*ip)/4;
      ip->ip_p = proto;
      ip->smask = ip->dmask = 128;
      return parse_endpoint(name, AF_INET6, ip->ip_src, &ip->sport) &&
             parse_endpoint(peer, AF_INET6, ip->ip_dst, &ip->dport);
   }
   struct ArgusIPFlow *ip = &flow->ip_flow;
   flow->hdr.argus_dsrvl8.qual = ARGUS_TYPE_IPV4;
   flow->hdr.argus_dsrvl8.len = 1 + sizeof(*ip)/4;
   ip->ip_p = proto;
   ip->smask = ip->dmask = 32;
   if (!parse_endpoint(name, AF_INET, &ip->ip_src, &ip->sport) ||
       !parse_endpoint(peer, AF_INET, &ip->ip_dst, &ip->dport)) return 0;
   ip->ip_src = ntohl(ip->ip_src);
   ip->ip_dst = ntohl(ip->ip_dst);
   return 1;
}

/* lsof escapes whitespace in names. Quote its literal backslashes and quotes for the task label. */
static int
quote_name(char *out, size_t capacity, const char *name)
{
   size_t n = 0;
   for (; *name; name++) {
      if ((unsigned char)*name < ' ' || n + 2 >= capacity) return 0;
      if (*name == '"' || *name == '\\') out[n++] = '\\';
      out[n++] = *name;
   }
   out[n] = '\0';
   return 1;
}

void
ArgusParseLsofEvent(struct ArgusParserStruct *parser, char *text, struct ArgusRecordStruct *event,
                    void (*visit)(struct ArgusParserStruct *, struct ArgusRecordStruct *))
{
   struct ArgusDSRHeader *transport = event->dsrs[ARGUS_TRANSPORT_INDEX];
   if (!transport || !(transport->subtype & ARGUS_SRCID) || !event->dsrs[ARGUS_TIME_INDEX]) return;
   int pid = -1, user = -1, node = -1, name = -1;
   char *line;
   while ((line = strsep(&text, "\n")) != NULL) {
      char *fields[32], *word;
      int n = 0;
      while (n < 32 && (word = strsep(&line, " \t\r")) != NULL)
         if (*word) fields[n++] = word;
      if (!n) continue;
      if (!strcmp(fields[0], "COMMAND")) {
         pid = user = node = name = -1;
         for (int i = 1; i < n; i++) {
            if (!strcmp(fields[i], "PID")) pid = i;
            if (!strcmp(fields[i], "USER")) user = i;
            if (!strcmp(fields[i], "NODE")) node = i;
            if (!strcmp(fields[i], "NAME")) name = i;
         }
         continue;
      }
      if (pid < 0 || user < 0 || node < 0 || name < 0 || pid >= n || user >= n || node >= n || name >= n) continue;
      int proto = !strcmp(fields[node], "TCP") ? IPPROTO_TCP : !strcmp(fields[node], "UDP") ? IPPROTO_UDP : 0;
      struct ArgusFlow flow = {0};
      if (!proto || !parse_socket(&flow, fields[name], proto)) continue;
      if (fields[pid][strspn(fields[pid], "0123456789")]) continue;
      unsigned long process = strtoul(fields[pid], NULL, 10);
      char app[TASK_LABEL_MAX+1], usr[TASK_LABEL_MAX+1], task[TASK_LABEL_MAX+1];
      if (process > INT_MAX || !quote_name(app, sizeof(app), fields[0]) || !quote_name(usr, sizeof(usr), fields[user])) continue;
      int len = snprintf(task, sizeof(task), "\"task\":{\"pid\":%lu,\"usr\":\"%s\",\"app\":\"%s\"}", process, usr, app);
      if (len < 0 || (size_t)len >= sizeof(task)) continue;

      struct ArgusLabelStruct label = {0};
      label.hdr.type = ARGUS_LABEL_DSR;
      label.hdr.subtype = ARGUS_PROC_LABEL;
      label.hdr.argus_dsrvl8.len = 1 + (len + 3)/4;
      label.l_un.label = task;
      struct ArgusRecordStruct socket = {0};
      socket.hdr.type = ARGUS_FAR | ARGUS_VERSION;
      socket.hdr.cause = ARGUS_STATUS;
      socket.dsrs[ARGUS_FLOW_INDEX] = &flow.hdr;
      socket.dsrs[ARGUS_TRANSPORT_INDEX] = transport;
      socket.dsrs[ARGUS_TIME_INDEX] = event->dsrs[ARGUS_TIME_INDEX];
      socket.dsrs[ARGUS_LABEL_INDEX] = &label.hdr;
      socket.dsrindex = (1U << ARGUS_FLOW_INDEX) | (1U << ARGUS_TRANSPORT_INDEX) | (1U << ARGUS_TIME_INDEX) | (1U << ARGUS_LABEL_INDEX);
      struct ArgusNetworkStruct net = {0};
      if (proto == IPPROTO_TCP && name + 1 < n) {
         char *state = fields[name + 1];
         net.hdr.type = ARGUS_NETWORK_DSR;
         net.hdr.subtype = ARGUS_TCP_STATUS;
         net.hdr.argus_dsrvl8.len = 3;
         if (!strcmp(state, "(ESTABLISHED)")) net.net_union.tcp.status = ARGUS_CON_ESTABLISHED;
         else if (!strcmp(state, "(CLOSED)")) net.net_union.tcp.status = ARGUS_NORMAL_CLOSE;
         else if (!strcmp(state, "(CLOSE_WAIT)") || !strcmp(state, "(TIME_WAIT)")) net.net_union.tcp.status = ARGUS_CLOSE_WAITING;
         socket.dsrs[ARGUS_NETWORK_INDEX] = &net.hdr;
         socket.dsrindex |= 1U << ARGUS_NETWORK_INDEX;
      }
      visit(parser, &socket);
   }
}
