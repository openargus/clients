#!/bin/sh
# CLI regression tests for pre-5.2.0 client signal, grep, and radium relay hardening.
#
# Verifies:
# 1. bin/ratimerange prints no range for an initial MAR alone and exits
#    cleanly on SIGTERM when reading an idle live stream.
# 2. bin/ragrep -f <expression-file> handles multi-line backslash-continued
#    patterns, comments, and oversized lines (> ARGUS_GREP_BUFFER) cleanly.
# 3. bin/radium with RADIUM_CLASSIFIER_FILE (ralabel/ralocality) merges
#    client-malleable metadata DSRs (LABEL, LOCAL) while preserving immutable
#    sensor flow/metric fields.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib.sh"

REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
RA_BIN="$REPO_ROOT/bin/ra"
RADIUM_BIN="$REPO_ROOT/bin/radium"
RAGREP_BIN="$REPO_ROOT/bin/ragrep"
RATIMERANGE_BIN="$REPO_ROOT/bin/ratimerange"
FIXTURE="$SCRIPT_DIR/fixtures/valid_v5_record.argus"

REGRESSION_FAIL_MARKER="$(mktemp -t argus_regress_cli_hardening.XXXXXX)"
TMPDIR_TEST="$(mktemp -d -t argus_regress_cli_hardening_dir.XXXXXX)"
HOME_TEST="$TMPDIR_TEST/home"
mkdir -p "$HOME_TEST"

SERVER_PID=""
CLIENT_PID=""

cleanup() {
   if [ -n "$CLIENT_PID" ]; then
      kill "$CLIENT_PID" 2>/dev/null || true
      wait "$CLIENT_PID" 2>/dev/null || true
   fi
   if [ -n "$SERVER_PID" ]; then
      kill "$SERVER_PID" 2>/dev/null || true
      wait "$SERVER_PID" 2>/dev/null || true
   fi
   rm -rf "$TMPDIR_TEST"
   rm -f "$REGRESSION_FAIL_MARKER"
}
trap cleanup EXIT HUP INT TERM

for b in "$RA_BIN" "$RADIUM_BIN" "$RAGREP_BIN" "$RATIMERANGE_BIN"; do
   if [ ! -x "$b" ]; then
      echo "error: $b must be built first (make -j4)" >&2
      exit 2
   fi
done
if [ ! -f "$FIXTURE" ]; then
   echo "error: $FIXTURE not found" >&2
   exit 2
fi

# ---------------------------------------------------------------------------
# 1. ratimerange with an initial MAR alone, on disk and on a live stream
# ---------------------------------------------------------------------------
HOLD_READY="$TMPDIR_TEST/hold.port"
TR_OUT="$TMPDIR_TEST/ratimerange.out"
TR_ERR="$TMPDIR_TEST/ratimerange.err"

MAR_ONLY="$TMPDIR_TEST/initial-mar.argus"
python3 - "$FIXTURE" "$MAR_ONLY" <<'PY' || exit 1
from pathlib import Path
import sys

blob = Path(sys.argv[1]).read_bytes()
length = 4 * int.from_bytes(blob[2:4], "big")
assert blob[:2] == b"\x85\x10" and 4 < length <= len(blob)
Path(sys.argv[2]).write_bytes(blob[:length])
PY

if HOME="$HOME_TEST" "$RATIMERANGE_BIN" -X -u -r "$MAR_ONLY" >"$TR_OUT" 2>"$TR_ERR" && [ ! -s "$TR_OUT" ]; then
   pass "ratimerange returned success without printing a range for an initial MAR alone"
else
   fail "ratimerange should exit 0 with empty stdout for an initial MAR alone"
fi

python3 - "$MAR_ONLY" "$HOLD_READY" <<'PY' >"$TMPDIR_TEST/server.log" 2>&1 &
import socket
import sys
import time

mar_path, ready_path = sys.argv[1:]
mar_only = open(mar_path, "rb").read()

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)
    with open(ready_path, "w", encoding="ascii") as ready:
        ready.write("%d\n" % listener.getsockname()[1])

    conn, _ = listener.accept()
    with conn:
        conn.settimeout(10)
        conn.sendall(mar_only)
        try:
            while conn.recv(4096):
                time.sleep(0.05)
        except (ConnectionResetError, BrokenPipeError, socket.timeout):
            pass
PY
SERVER_PID=$!

i=0
while [ "$i" -lt 50 ] && [ ! -s "$HOLD_READY" ]; do
   sleep 0.1
   i=$((i + 1))
done

if [ ! -s "$HOLD_READY" ]; then
   fail "MAR-only server did not publish a port"
else
   read HOLD_PORT < "$HOLD_READY"
   HOME="$HOME_TEST" "$RATIMERANGE_BIN" -X -S "127.0.0.1:$HOLD_PORT" </dev/null >"$TR_OUT" 2>"$TR_ERR" &
   CLIENT_PID=$!
   sleep 0.4
   kill -TERM "$CLIENT_PID" 2>/dev/null

   if wait_for_exit "$CLIENT_PID" 50; then
      wait "$CLIENT_PID"
      RC=$?
      CLIENT_PID=""
      # With 0 FAR records, ArgusExitStatus may be 0 or 1 depending on MAR state,
      # but ratimerange must terminate promptly without hanging or crashing on signal.
      if [ "$RC" -lt 128 ]; then
         pass "ratimerange exited promptly on SIGTERM with no flow records"
      else
         fail "ratimerange died with signal exit status $RC"
      fi
   else
      kill -9 "$CLIENT_PID" 2>/dev/null
      wait "$CLIENT_PID" 2>/dev/null
      CLIENT_PID=""
      fail "ratimerange hung after SIGTERM with no flow records"
   fi
fi

if [ -n "$SERVER_PID" ]; then
   wait_for_exit "$SERVER_PID" 30 || kill -9 "$SERVER_PID" 2>/dev/null
   wait "$SERVER_PID" 2>/dev/null || true
   SERVER_PID=""
fi

# ---------------------------------------------------------------------------
# 2. ragrep -f multi-line & oversized expression file bounds
# ---------------------------------------------------------------------------
GREP_EXPR="$TMPDIR_TEST/expressions.txt"
python3 - "$GREP_EXPR" <<'PY'
import sys

path = sys.argv[1]
with open(path, "w", encoding="ascii") as fp:
    fp.write("# comment line\n")
    fp.write("! another comment\n")
    fp.write("MOD\\\nBUS_TCP\n")
    # Oversized line exceeding 16 KiB ARGUS_GREP_BUFFER to verify bounded copy
    fp.write("PREFIX_" + ("A" * 20000) + "\n")
PY

if HOME="$HOME_TEST" "$RAGREP_BIN" -X -f "$GREP_EXPR" -r "$FIXTURE" -c </dev/null >"$TMPDIR_TEST/ragrep.out" 2>"$TMPDIR_TEST/ragrep.err"; then
   RC=0
else
   RC=$?
fi

if [ "$RC" -lt 128 ]; then
   pass "ragrep -f handled multi-line continuation and >16KiB expression line cleanly"
else
   fail "ragrep crashed with exit status $RC on expression file"
fi

# ---------------------------------------------------------------------------
# 3. radium classifier metadata merge preserves sensor flow/metric fields
# ---------------------------------------------------------------------------
LOCALITY_CONF="$TMPDIR_TEST/ralocality.conf"
ADDR_CONF="$TMPDIR_TEST/iana_addr.conf"
FLOW_LABEL_CONF="$TMPDIR_TEST/flow_labels.conf"
RALABEL_CONF="$TMPDIR_TEST/ralabel.conf"
RADIUM_CONF="$TMPDIR_TEST/radium.conf"
RADIUM_OUT="$TMPDIR_TEST/radium_out.argus"

BASE_ADDRS="$(HOME="$HOME_TEST" "$RA_BIN" -X -nn -L-1 -r "$FIXTURE" -s saddr daddr spkts dpkts sbytes dbytes -c , </dev/null | head -n 1)"
SRC_IP="$(printf '%s' "$BASE_ADDRS" | cut -d, -f1 | tr -d ' ')"
DST_IP="$(printf '%s' "$BASE_ADDRS" | cut -d, -f2 | tr -d ' ')"

cat >"$LOCALITY_CONF" <<EOF
RALABEL_LOCALITY_OVERWRITE=yes
$SRC_IP/32   85   ot_sensor
$DST_IP/32   35   hist_srv
EOF

printf '%s/32\tOT_ZONE\n%s/32\tHIST_ZONE\n' "$SRC_IP" "$DST_IP" >"$ADDR_CONF"

cat >"$FLOW_LABEL_CONF" <<EOF
   filter="src host $SRC_IP and dst host $DST_IP" label="OT_TO_HIST"
EOF

cat >"$RALABEL_CONF" <<EOF
   RALABEL_IANA_ADDRESS=yes
   RALABEL_IANA_ADDRESS_FILE="$ADDR_CONF"
   RALABEL_ARGUS_FLOW=yes
   RALABEL_ARGUS_FLOW_FILE="$FLOW_LABEL_CONF"
   RALABEL_LOCALITY=yes
   RALABEL_LOCALITY_FILE="$LOCALITY_CONF"
EOF

cat >"$RADIUM_CONF" <<EOF
RADIUM_CLASSIFIER_FILE="$RALABEL_CONF"
EOF

if HOME="$HOME_TEST" "$RADIUM_BIN" -X -f "$RADIUM_CONF" -r "$FIXTURE" -w "$RADIUM_OUT" </dev/null >"$TMPDIR_TEST/radium.log" 2>&1; then
   AFTER_LINE="$(HOME="$HOME_TEST" "$RA_BIN" -X -nn -L-1 -r "$RADIUM_OUT" -s saddr daddr spkts dpkts sbytes dbytes sloc dloc label -c , </dev/null | head -n 1)"
   AFTER_METRICS="$(printf '%s' "$AFTER_LINE" | cut -d, -f1-6)"
   if [ "$AFTER_METRICS" = "$BASE_ADDRS" ] && \
      printf '%s' "$AFTER_LINE" | grep -q ",85,35," && \
      printf '%s' "$AFTER_LINE" | grep -q "OT_ZONE" && \
      printf '%s' "$AFTER_LINE" | grep -q "HIST_ZONE" && \
      printf '%s' "$AFTER_LINE" | grep -q "OT_TO_HIST"; then
      pass "radium classifier merged LOCAL/LABEL DSRs while preserving sensor flow and metric fields"
   else
      fail "radium output mismatch: before='$BASE_ADDRS' after='$AFTER_LINE'"
   fi
else
   fail "radium classifier run failed (see $TMPDIR_TEST/radium.log)"
   cat "$TMPDIR_TEST/radium.log" >&2
fi

if [ -s "$REGRESSION_FAIL_MARKER" ]; then
   exit 1
fi
exit 0
