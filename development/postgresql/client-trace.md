# What reaches the SQL driver

Supporting evidence for the [PostgreSQL proposal](README.md), 2026-12-24.
This is a client-side experiment. MySQL 26.10.0 stopped during initialization
of an isolated temporary data directory. No live server, PostgreSQL driver
or MariaDB server was exercised.

I built clients `4b805f8b90a8f91db09d6bf86e16b1fde6e5547d` from a clean
archive on macOS 27.3 arm64 with Homebrew MySQL, threads and XDR enabled.
The input was the tracked [January 2024 archive](../../pythonlib/test/argus.2024.01.09.out)
with SHA-256 `f3282451d129c5e137a3a1db2b2e6a8107c72a8a78d30a3fcee594c11b95e8ad`.
No sensor was run. All commands used the temporary build with `-X` and UTC.

I relinked the writer and reader with a test double that captures the
buffer passed to `mysql_real_escape_string` and supplies captured records
as query results. This tests Argus processing, SQL generation and replay.
It does not test escaping, server metadata, SQL execution, transaction
isolation, durability or performance. A supplied result is returned regardless
of the SQL predicate. Only the trailing Argus filter was evaluated.

## Findings

| Case | Expected and observed |
| --- | --- |
| Append, `-m none` | Two inserts, no flow key. Source ports 58707 and 57429, destination port 445. The generated buffers were 824 bytes each, containing 351 and 356 zero bytes. Each input flow was 792 bytes. The jitter DSR (`0x46`) changed from 21 to 29 words. |
| Read and filter | `-M sql="dport='445'"` generated `SELECT record from flows WHERE dport='445'`. Both rows were supplied. `-- src port 58707` printed only `58707,445,20208520,24191491187`. Binary output after its start management record matched both supplied buffers byte for byte. |
| No explicit mask | The manual suggests a five-tuple. With the default projection the writer exited 1 before table DDL. Adding `-s +sid` produced `PRIMARY KEY (sid,proto,saddr,sport,daddr,dport)`. |
| Explicit source ID | `-m srcid saddr daddr` with only those key fields projected exited 1. Adding `inf` produced `PRIMARY KEY (srcid,inf,saddr,daddr)`. The emitted `srcid` included the interface suffix. |
| Cache, `-m sid inf saddr daddr` | With the first row supplied from a previous invocation, the second invocation selected by all four key fields and generated one update. A single invocation over both flows generated one aggregate insert. Both decoded to the totals below. |
| Optional fields and time tables | `-m none -s -record` omitted the blob. Adding `autoid` to a keyed projection put it first in the composite primary key. With `-M time 1d` both append rows targeted `daily_2024_01_09`. |

The second flow starts earlier. The new aggregate's `stime` changed from
`1704838144.266106` to `1704796892.614705`. This is why a mutable start
time is a poor persistent cache key.

| Record | Source packets | Destination packets | Total packets | Total bytes |
| --- | ---: | ---: | ---: | ---: |
| 58707 → 445 | 12,515,309 | 7,693,211 | 20,208,520 | 24,191,491,187 |
| 57429 → 445 | 7,468,421 | 3,309,209 | 10,777,630 | 13,169,291,315 |
| Matrix, both runs | 19,983,730 | 11,002,420 | 30,986,150 | 37,360,782,502 |

The two aggregate buffers differed in other bytes, including transport
and network DSRs. Compare each database round trip with its own pre-bind
buffer. Check merge semantics separately, including direction and the
order of the arguments to `ArgusMergeRecords`.

## Reproduce the offline check

Run the following blocks in order in one shell from the repository root.
This recipe uses the macOS build paths above. The test executables stay
in a fresh private directory. No installed command or database is used.

```sh
set -eu
d=$(mktemp -d /private/tmp/argus-sql-trace.XXXXXX)
mkdir "$d/source" "$d/home"
git archive 4b805f8b90a8f91db09d6bf86e16b1fde6e5547d | tar -xf - -C "$d/source"
cd "$d/source"
./configure --with-mysql=/opt/homebrew/opt/mysql
make -j4 -C common
make -j4 -C clients
make -j4 -C examples/ramysql ../../bin/rasqlinsert ../../bin/rasql
cd "$d"
```

These local substitutes suppress connections, capture the bytes before
escaping and simulate a one-column result using the Argus header lengths.

```sh
cat > mock.c <<'EOF'
#include <mysql.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static MYSQL_RES result;
static FILE *in;
static char buf[262144], *row[] = {buf, NULL};
static unsigned long length;

MYSQL *mysql_real_connect(MYSQL *m, const char *host, const char *user,
    const char *pass, const char *db, unsigned int port,
    const char *socket, unsigned long flags) { return m; }
int mysql_real_query(MYSQL *m, const char *q, unsigned long n) {
    fprintf(stderr, "%.*s\n", (int)n, q);
    if (!strncmp(q, "SELECT record", 13) && getenv("ROWS")) {
        in = fopen(getenv("ROWS"), "rb");
        if (!in) abort();
    }
    return 0;
}
MYSQL_RES *mysql_store_result(MYSQL *m) { return in ? &result : NULL; }
MYSQL_RES *mysql_list_tables(MYSQL *m, const char *s) { return NULL; }
unsigned int mysql_num_fields(MYSQL_RES *r) { return 1; }
unsigned long *mysql_fetch_lengths(MYSQL_RES *r) { return &length; }
MYSQL_ROW mysql_fetch_row(MYSQL_RES *r) {
    if (fread(buf, 1, 4, in) != 4) return NULL;
    length = 4ul * ((unsigned char)buf[2] * 256 + (unsigned char)buf[3]);
    if (length < 4 || length >= sizeof(buf) ||
        fread(buf + 4, 1, length - 4, in) != length - 4) abort();
    return row;
}
void mysql_free_result(MYSQL_RES *r) { fclose(in); in = NULL; }
unsigned long mysql_real_escape_string(MYSQL *m, char *dst,
    const char *src, unsigned long len) {
    FILE *f = fopen(getenv("RECORDS"), "ab");
    if (!f || fwrite(src, 1, len, f) != len || fclose(f)) abort();
    return sprintf(dst, "<%lu bytes>", len);
}
EOF
cd "$d/source/examples/ramysql"
for name in rasql rasqlinsert; do
    objs="$name.o rasql_common.o"
    if [ "$name" = rasqlinsert ]; then objs="$objs raclient.o"; fi
    cc -std=gnu23 -I/opt/homebrew/opt/mysql/include/mysql -o "$d/$name" \
        "$d/mock.c" $objs ../../lib/argus_parse.a ../../lib/argus_common.a \
        ../../lib/argus_client.a -L/opt/homebrew/opt/mysql/lib -lmysqlclient \
        -lm -lz -lncurses -L/opt/homebrew/opt/readline/lib -lreadline
done
cd "$d"
export HOME="$d/home" TZ=UTC
unset ROWS
src=source/pythonlib/test/argus.2024.01.09.out
RECORDS=flows.bin ./rasqlinsert -X -n -N 2 -r "$src" -m none \
    -s stime sid inf saddr daddr proto sport dport pkts bytes \
    -w mysql:///plan/flows -- ip
ROWS=flows.bin ./rasql -X -nn -r mysql:///plan/flows -c, \
    -s sport dport spkts dpkts sbytes dbytes pkts bytes -- ip
ROWS=flows.bin ./rasql -X -nn -r mysql:///plan/flows -M sql="dport='445'" \
    -c, -s sport dport pkts bytes -- src port 58707
ROWS=flows.bin ./rasql -X -n -r mysql:///plan/flows -w readback.argus -- ip
```

Split the original file at record boundaries. Keep its start management
record on each half. Compare the writer's bytes with the reader output
after removing the reader's start record.

```sh
python3 - "$src" <<'PY'
from pathlib import Path
from hashlib import sha256
import sys

def frames(data):
    pos = 0
    while pos < len(data):
        size = 4 * int.from_bytes(data[pos+2:pos+4], 'big')
        assert 4 <= size <= len(data) - pos
        yield data[pos:pos+size]
        pos += size

def jitter_words(frame):
    pos = 4
    while pos < len(frame):
        kind, subtype, hi, lo = frame[pos:pos+4]
        words = 1 if kind & 128 else (hi * 256 + lo if subtype & 128 else lo)
        assert words and pos + 4 * words <= len(frame)
        if kind == 0x46:
            return words
        pos += 4 * words

archive = Path(sys.argv[1]).read_bytes()
assert sha256(archive).hexdigest() == 'f3282451d129c5e137a3a1db2b2e6a8107c72a8a78d30a3fcee594c11b95e8ad'
records = frames(archive)
start = next(records)
for name in ('first', 'second'):
    flow = next(records)
    assert (len(flow), jitter_words(flow)) == (792, 21)
    Path(name + '.argus').write_bytes(start + flow)
saved = list(frames(Path('flows.bin').read_bytes()))
assert [(len(x), jitter_words(x), x.count(0)) for x in saved] == [(824, 29, 351), (824, 29, 356)]
assert list(frames(Path('readback.argus').read_bytes()))[1:] == saved
PY
write_matrix() {
    ./rasqlinsert -X -n -N 2 -r "$1" -M cache -m sid inf saddr daddr \
        -s stime sid inf saddr daddr pkts bytes -w mysql:///plan/matrix -- ip
}
RECORDS=single.bin write_matrix "$src"
RECORDS=prior.bin write_matrix first.argus
RECORDS=restart.bin ROWS=prior.bin write_matrix second.argus
for rows in single.bin restart.bin; do
    ROWS="$rows" ./rasql -X -nn -u -r mysql:///plan/matrix \
        -c, -s stime spkts dpkts pkts bytes -- ip
done
```

Both runs should end with the data row
`1704796892.614705,19983730,11002420,30986150,37360782502`.
For the key and projection checks, repeat the first insert with the
following options. The two intentionally incomplete projections should
exit with status 1.

```sh
trace_schema() {
    RECORDS=extra.bin ./rasqlinsert -X -n -N 2 -r "$src" "$@" -- ip
}
trace_schema -w mysql:///plan/default || test "$?" -eq 1
trace_schema -s +sid -w mysql:///plan/withsid
trace_schema -m srcid saddr daddr -s stime srcid saddr daddr pkts bytes \
    -w mysql:///plan/srcid || test "$?" -eq 1
trace_schema -m srcid saddr daddr -s stime srcid inf saddr daddr pkts bytes \
    -w mysql:///plan/srcidinf
trace_schema -m none -s -record -w mysql:///plan/nocopy
trace_schema -m sid inf saddr daddr -s autoid stime sid inf saddr daddr \
    proto sport dport pkts bytes -w mysql:///plan/ids
trace_schema -m none -s stime sid inf saddr daddr proto sport dport pkts bytes \
    -M time 1d -w mysql:///plan/daily_%Y_%m_%d
```
