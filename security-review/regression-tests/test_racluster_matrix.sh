#!/bin/sh
# Read back aggregates of the compact IPv4 and IPv6 sensor matrix fixtures.
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d "${TMPDIR:-/tmp}/argus-matrix.XXXXXX")
trap 'rm -rf "$work"' EXIT
export HOME="$work" LC_ALL=C
fixtures=security-review/regression-tests/fixtures
counts=spkts,dpkts,sbytes,dbytes

check_rows() {
    if [ ! -s "$1" ]; then
        echo "racluster did not write $1" >&2
        exit 1
    fi
    bin/ra -X -nn -L-1 -c , -r "$1" -s "$2" -- "$3" > "$work/rows"
    sort "$work/rows" > "$work/sorted"
    diff -u - "$work/sorted"
}

# B013: two conversations between the same addresses, one on each VLAN.
bin/racluster -X -r "$fixtures/matrix4-vlan.argus" -m saddr daddr svlan -w "$work/split"
check_rows "$work/split" "saddr,daddr,sport,dport,svid,$counts" ip <<'ROWS'
192.0.2.1,198.51.100.2,,,7,1,1,46,46
192.0.2.1,198.51.100.2,,,8,1,1,46,46
ROWS

# Re-read the generated (masked) matrix. Without VLAN the rows merge;
# direction correction must keep the preferred source on readback.
printf '%s\n' 'RALABEL_LOCAL_INTERFACE_IS_ME=no' '192.0.2.1 1' '198.51.100.2 2' > "$work/locality"
cat > "$work/rarc" <<EOF
RA_RECORD_CORRECTION=yes
RA_LOCAL="$work/locality"
RA_LOCAL_DIRECTION=force:src
EOF
bin/racluster -X -F "$work/rarc" -r "$work/split" -m saddr daddr -w "$work/merged"
check_rows "$work/merged" "saddr,daddr,$counts" ip <<'ROWS'
198.51.100.2,192.0.2.1,2,2,92,92
ROWS

# The first IPv6 pair must reverse for -m matrix. Merging a second copy
# exercises the prefix fields without changing either pair of addresses.
v6="$fixtures/matrix6-Bidirectional.argus"
bin/racluster -X -r "$v6" "$v6" -m matrix -w "$work/ipv6"
check_rows "$work/ipv6" "saddr,daddr,$counts" ipv6 <<'ROWS'
2001:db8:1::10,2001:db8:1::99,2,4,128,256
2001:db8:1::10,2001:db8:2::99,2,0,128,0
ROWS

echo 'PASS: racluster preserves matrix endpoints, VLAN keys and directional counters'
