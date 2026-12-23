# C21 maximum ordinary idle timeout

Verified on macOS 27.2.1 arm64 with the B010 sensor build (47b2755,
GCC -O2) and the isolated C20 client build (c2c4de4c plus the shared
reader fix subsequently committed in 56c01a89, CPython 3.12).
The queue check used the configured sensor objects:

```sh
. security-review/regression-tests/lib.sh
run_sensor_fixture flow_cache_limit "$tmp"
```

The final timeout queue retained the flow at elapsed second 65,533.
For an end-to-end replay, write a little-endian Ethernet pcap with three
42-byte frames. Use the following hex for packets one and three. In packet
two change UDP source port 10000 to 10001. Set packet seconds to 1000,
1010 and 66533, with zero microseconds.

```
02000000000202000000000108004500001c0019000040110000c0000201c63364022710232800080000
```

Set ARGUS_IP_TIMEOUT=65534, ARGUS_FLOW_STATUS_INTERVAL=5 and
ARGUS_GENERATE_CREATION_TIME=yes in cfg, one setting per line. Using
build-tree commands and fresh output paths:

```sh
argus -X -F cfg -P 0 -M 0 -r in.pcap -w out
ra -X -n -u -r out -s stime ltime sport spkts sbytes
racluster -X -r out -w agg
ra -X -n -u -r agg -s stime ltime sport spkts sbytes
```

Each direct row held one packet and 42 bytes. Both port-10000 reports had
Context creation time 1000.000000, including the report at 66533.000000.
Port 10001 had creation time 1010.000000. Default aggregation produced
two rows: port 10000 spanned 1000–66533 with two packets and 84 bytes;
port 10001 retained one packet and 42 bytes at 1010. Both aggregates
retained the corresponding creation time.

For both out and agg, C radsrs (-X -r) and radsrs.py (-r with the matching
build-tree Python extension) emitted identical JSON sequences. Concatenated
decoded record.raw_base64 fields reproduced each corresponding file exactly.
Independent Linux qualification is pending.
