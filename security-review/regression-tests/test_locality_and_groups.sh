#!/bin/sh
# Regression tests for 5.2.0 netspatial locality, group (sgrp/dgrp),
# ARP destination locality, and fill-if-empty labeling semantics.
#
# Verifies:
# 1. RaInsertLocalityTree parses 'IP  Locality  Group // comment' cleanly and
#    RaLocalityLabel populates ARGUS_LOCAL_DSR (sloc/dloc, loc = min(sloc, dloc))
#    without writing ARGUS_ASN_DSR or redundant sloc=/dloc= label strings.
# 2. Fill-if-empty semantics preserve pre-existing local scores when
#    RALABEL_LOCALITY_OVERWRITE=no, while filling missing directions and
#    honoring RALABEL_LOCALITY_OVERWRITE=yes when requested.
# 3. ARP flow records resolve dloc from arp_tpa rather than arp_spa.
# 4. ':'-delimited sgrp=/dgrp= label fields print cleanly and '-M group=...'
#    regex matching handles src-only, dst-only, and combined src+dst filters.
# 5. ra prints stored and configured locality scores, and rasort sorts by loc.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib.sh"

REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
RA_BIN="$REPO_ROOT/bin/ra"
RALABEL_BIN="$REPO_ROOT/bin/ralabel"
FIXTURE="$SCRIPT_DIR/fixtures/valid_v5_record.argus"

REGRESSION_FAIL_MARKER="$(mktemp -t argus_regress_locality_group.XXXXXX)"
TMPDIR_TEST="$(mktemp -d -t argus_regress_locality_group_dir.XXXXXX)"
trap 'rm -rf "$TMPDIR_TEST"; rm -f "$REGRESSION_FAIL_MARKER"' EXIT HUP INT TERM

if [ ! -x "$RA_BIN" ] || [ ! -x "$RALABEL_BIN" ] || [ ! -x "$REPO_ROOT/bin/rasort" ] || [ ! -x "$REPO_ROOT/bin/radium" ]; then
   echo "error: bin/ra, bin/ralabel, bin/rasort and bin/radium must be built first (make -j4)" >&2
   exit 2
fi
if [ ! -f "$FIXTURE" ]; then
   echo "error: $FIXTURE not found" >&2
   exit 2
fi

IPV4_FLOWS="$TMPDIR_TEST/ipv4_flows.argus"
PRESET_LOCAL="$TMPDIR_TEST/preset_local.argus"
ARP_FLOW="$TMPDIR_TEST/arp_flow.argus"
COLON_LABELS="$TMPDIR_TEST/colon_labels.argus"

if ! python3 - "$FIXTURE" "$IPV4_FLOWS" "$PRESET_LOCAL" "$ARP_FLOW" "$COLON_LABELS" <<'PY'
import socket
import struct
import sys

fixture_path, ipv4_out, preset_out, arp_out, colon_out = sys.argv[1:]
blob = bytearray(open(fixture_path, "rb").read())

mar_words = struct.unpack_from("!H", blob, 2)[0]
mar_end = mar_words * 4
mar = bytes(blob[:mar_end])
far = bytearray(blob[mar_end:])
record_type, _, far_words = struct.unpack_from("!BBH", far, 0)
assert record_type == 0x15 and far_words * 4 == len(far)


def build_far(flow_override=None, extra_dsrs=b""):
    rebuilt = bytearray(far[:4])
    offset = 4
    while offset < len(far):
        dsr_type, _, _, dsr_words = struct.unpack_from("!BBBB", far, offset)
        dsr_end = offset + dsr_words * 4
        assert dsr_words and dsr_end <= len(far)
        dsr = bytearray(far[offset:dsr_end])
        if dsr_type == 0x02 and flow_override is not None:
            dsr = bytearray(flow_override(dsr))
        rebuilt += dsr
        offset = dsr_end
    rebuilt += extra_dsrs
    assert len(rebuilt) % 4 == 0
    struct.pack_into("!H", rebuilt, 2, len(rebuilt) // 4)
    return bytes(rebuilt)


def set_ipv4_addrs(src_ip, dst_ip):
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)

    def patch(dsr):
        assert dsr[2] == 0x01
        dsr[1] &= 0x3F
        dsr[4:8] = src_b
        dsr[8:12] = dst_b
        struct.pack_into("!HH", dsr, 14, 51234, 502)
        return dsr

    return patch


# 1. Three IPv4 flows for locality + sgrp/dgrp matching:
#    flow 1: 192.0.2.3   -> 198.51.100.10 (ot_plc -> dmz_web)
#    flow 2: 192.0.2.4   -> 203.0.113.4   (ot_plc -> corp_it)
#    flow 3: 203.0.113.5 -> 198.51.100.20 (corp_it -> dmz_web)
f1 = build_far(set_ipv4_addrs("192.0.2.3", "198.51.100.10"))
f2 = build_far(set_ipv4_addrs("192.0.2.4", "203.0.113.4"))
f3 = build_far(set_ipv4_addrs("203.0.113.5", "198.51.100.20"))
open(ipv4_out, "wb").write(mar + f1 + f2 + f3)

# 2. Pre-populated ARGUS_LOCAL_DSR (0x6a) with SRC_LOCAL only (sloc=200) and
#    pre-populated ARGUS_ASN_DSR (0x32) with src_as=64501, dst_as=64502.
#    Locality labeling must preserve sloc=200 and fill missing dloc=40 by
#    default, and leave ASN untouched.
local_src_only = struct.pack("!BBBBHbbI", 0x6A, 0x01, 0x01, 0x03, 0, -56, 0, 0)
asn_dsr = struct.pack("!BBBBIII", 0x32, 0x01, 0x03, 0x04, 64501, 64502, 0)
f_preset = build_far(set_ipv4_addrs("192.0.2.3", "198.51.100.10"), local_src_only + asn_dsr)
open(preset_out, "wb").write(mar + f_preset)

# 3. ARGUS_FLOW_ARP (subtype=0x06, qual=ARGUS_TYPE_ARP=0x04):
#    arp_spa = 192.0.2.3 (sloc=90), arp_tpa = 203.0.113.4 (dloc=60).
arp_dsr = bytearray(4 + 48)
arp_dsr[:4] = bytes((0x02, 0x06, 0x04, 13))
struct.pack_into(
    "!HHBBH4s4s6s",
    arp_dsr,
    4,
    1,
    0x0800,
    6,
    4,
    1,
    socket.inet_aton("192.0.2.3"),
    socket.inet_aton("203.0.113.4"),
    b"\x00\x11\x22\x33\x44\x55",
)
open(arp_out, "wb").write(mar + build_far(lambda _: arp_dsr))

# 4. ':'-delimited label DSR carrying sgrp= and dgrp= substrings alongside other tags.
label_text = b"app=modbus:sgrp=ot_zone_a:dgrp=hist_tier:env=prod"
padded_len = (len(label_text) + 4) & ~3
label_payload = label_text.ljust(padded_len, b"\x00")
label_dsr = bytes((0x66, 0x01, 0x00, 1 + len(label_payload) // 4)) + label_payload
open(colon_out, "wb").write(mar + build_far(set_ipv4_addrs("192.0.2.3", "203.0.113.4"), label_dsr))
PY
then
   echo "error: failed to construct locality/group fixtures" >&2
   exit 2
fi

LOCALITY_CONF="$TMPDIR_TEST/ralocality.conf"
cat >"$LOCALITY_CONF" <<'EOF'
RALABEL_LOCAL_INTERFACE_IS_ME=no
RALABEL_LOCALITY_OVERWRITE=no
192.0.2.0/24     90   ot_plc   // OT PLC subnet
203.0.113.0/24   60   corp_it  // Corporate IT subnet
198.51.100.0/24  40   dmz_web
EOF

LOCALITY_OVERWRITE_CONF="$TMPDIR_TEST/ralocality_overwrite.conf"
cat >"$LOCALITY_OVERWRITE_CONF" <<'EOF'
RALABEL_LOCAL_INTERFACE_IS_ME=no
RALABEL_LOCALITY_OVERWRITE=yes
192.0.2.0/24     90   ot_plc
198.51.100.0/24  40   dmz_web
EOF

RALABEL_NO_OVERWRITE="$TMPDIR_TEST/ralabel_no_overwrite.conf"
cat >"$RALABEL_NO_OVERWRITE" <<EOF
RALABEL_LOCALITY=yes
RALABEL_LOCALITY_FILE="$LOCALITY_CONF"
EOF

RALABEL_WITH_OVERWRITE="$TMPDIR_TEST/ralabel_with_overwrite.conf"
cat >"$RALABEL_WITH_OVERWRITE" <<EOF
RALABEL_LOCALITY=yes
RALABEL_LOCALITY_FILE="$LOCALITY_OVERWRITE_CONF"
EOF

RC_WITH_LOCAL="$TMPDIR_TEST/rarc"
cat >"$RC_WITH_LOCAL" <<EOF
RA_LOCAL="$LOCALITY_CONF"
EOF

# Test 1: RaLocalityLabel populates sloc/dloc and loc=min(sloc,dloc), without
# polluting ASN or appending sloc=/dloc= to label.
LABELED_IPV4="$TMPDIR_TEST/labeled_ipv4.argus"
OUT1="$TMPDIR_TEST/out1.csv"
if HOME=/tmp "$RALABEL_BIN" -f "$RALABEL_NO_OVERWRITE" -r "$IPV4_FLOWS" -w "$LABELED_IPV4" && \
   HOME=/tmp "$RA_BIN" -F "$RC_WITH_LOCAL" -n -c ',' \
      -s saddr,daddr,sloc,dloc,loc,sgrp,dgrp,sas,das,label -r "$LABELED_IPV4" >"$OUT1" 2>&1 && \
   grep -Fx '192.0.2.3,198.51.100.10,90,40,40,ot_plc,dmz_web,,,' "$OUT1" >/dev/null && \
   grep -Fx '192.0.2.4,203.0.113.4,90,60,60,ot_plc,corp_it,,,' "$OUT1" >/dev/null && \
   grep -Fx '203.0.113.5,198.51.100.20,60,40,40,corp_it,dmz_web,,,' "$OUT1" >/dev/null; then
   pass "RaLocalityLabel sets sloc/dloc and loc=min(sloc,dloc) without ASN or label side effects"
else
   fail "RaLocalityLabel output mismatch (see $OUT1)"
fi

# Test 2: Fill-if-empty preserves existing sloc=200 while filling missing dloc=40
# and preserving existing ASN DSR; RALABEL_LOCALITY_OVERWRITE=yes replaces sloc=200 with 90.
OUT_FILL="$TMPDIR_TEST/out_fill.csv"
OUT_OVER="$TMPDIR_TEST/out_over.csv"
if HOME=/tmp "$RALABEL_BIN" -f "$RALABEL_NO_OVERWRITE" -r "$PRESET_LOCAL" -w - | \
   HOME=/tmp "$RA_BIN" -n -c ',' -s sloc,dloc,loc,sas,das -r - >"$OUT_FILL" 2>&1 && \
   grep -Fx '200,40,40,64501,64502' "$OUT_FILL" >/dev/null && \
   HOME=/tmp "$RALABEL_BIN" -f "$RALABEL_WITH_OVERWRITE" -r "$PRESET_LOCAL" -w - | \
   HOME=/tmp "$RA_BIN" -n -c ',' -s sloc,dloc,loc,sas,das -r - >"$OUT_OVER" 2>&1 && \
   grep -Fx '90,40,40,64501,64502' "$OUT_OVER" >/dev/null; then
   pass "RaLocalityLabel honors fill-if-empty by default and RALABEL_LOCALITY_OVERWRITE=yes when configured"
else
   fail "RaLocalityLabel fill-if-empty / overwrite behavior failed (fill=$OUT_FILL over=$OUT_OVER)"
fi

# Test 3: ARP destination locality uses arp_tpa (dloc=60) rather than arp_spa (sloc=90).
OUT_ARP="$TMPDIR_TEST/out_arp.csv"
if HOME=/tmp "$RALABEL_BIN" -f "$RALABEL_NO_OVERWRITE" -r "$ARP_FLOW" -w - | \
   HOME=/tmp "$RA_BIN" -n -c ',' -s sloc,dloc,loc -r - >"$OUT_ARP" 2>&1 && \
   grep -Fx '90,60,60' "$OUT_ARP" >/dev/null; then
   pass "ARP locality labeling resolves sloc from arp_spa and dloc from arp_tpa"
else
   fail "ARP locality labeling failed to distinguish arp_spa and arp_tpa (see $OUT_ARP)"
fi

# Test 4: ':'-delimited sgrp=/dgrp= label extraction and '-M group=...' regex filtering.
OUT_COLON="$TMPDIR_TEST/out_colon.csv"
OUT_G_SRC="$TMPDIR_TEST/out_g_src.csv"
OUT_G_DST="$TMPDIR_TEST/out_g_dst.csv"
OUT_G_BOTH="$TMPDIR_TEST/out_g_both.csv"
if HOME=/tmp "$RA_BIN" -n -c ',' -s sgrp,dgrp -r "$COLON_LABELS" >"$OUT_COLON" 2>&1 && \
   grep -Fx 'ot_zone_a,hist_tier' "$OUT_COLON" >/dev/null && \
   HOME=/tmp "$RA_BIN" -F "$RC_WITH_LOCAL" -M 'group=src:^ot_' -n -c ',' -s saddr,daddr -r "$IPV4_FLOWS" >"$OUT_G_SRC" 2>&1 && \
   [ "$(grep -c '^[0-9]' "$OUT_G_SRC")" = "2" ] && \
   grep -Fx '192.0.2.3,198.51.100.10' "$OUT_G_SRC" >/dev/null && \
   grep -Fx '192.0.2.4,203.0.113.4' "$OUT_G_SRC" >/dev/null && \
   HOME=/tmp "$RA_BIN" -F "$RC_WITH_LOCAL" -M 'group=dst:^corp_' -n -c ',' -s saddr,daddr -r "$IPV4_FLOWS" >"$OUT_G_DST" 2>&1 && \
   [ "$(grep -c '^[0-9]' "$OUT_G_DST")" = "1" ] && \
   grep -Fx '192.0.2.4,203.0.113.4' "$OUT_G_DST" >/dev/null && \
   HOME=/tmp "$RA_BIN" -F "$RC_WITH_LOCAL" -M 'group=src:^ot_,dst:^dmz_' -n -c ',' -s saddr,daddr -r "$IPV4_FLOWS" >"$OUT_G_BOTH" 2>&1 && \
   [ "$(grep -c '^[0-9]' "$OUT_G_BOTH")" = "1" ] && \
   grep -Fx '192.0.2.3,198.51.100.10' "$OUT_G_BOTH" >/dev/null; then
   pass "sgrp/dgrp label parsing and -M group=... src/dst regex matching succeed"
else
   fail "sgrp/dgrp printing or -M group=... filtering failed"
fi

if python3 "$SCRIPT_DIR/test_locality.py"; then
   pass "ra displays locality scores and rasort orders sloc, dloc and loc in both directions"
else
   fail "locality score display or sorting failed"
fi

if [ -s "$REGRESSION_FAIL_MARKER" ]; then
   exit 1
fi
exit 0
