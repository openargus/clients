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

## Independent Linux qualification

**C21 passed on `arc-argus01`, 2026-12-23.** Ubuntu 24.04.5 LTS x86_64, kernel `7.0.0-34-generic`, GCC 13.3.0. The published client release branch at `0b7524155e1cde5cd0c6a84c17a7d6c63ef164d9` contained the macOS report. Reused the [B011 GCC `-O2` sensor build](phase3-icmpv6-direction.md#independent-linux-qualification--2026-12-23) at `7ee3d982bbff44f10501b993234f4e28da476c54` and the [C20 client build](phase3-output-limit.md#committed-revision-on-linux) at `56c01a89bf4f00ae8ccc0f5d5cfbf0e72aa2cae0` (`--with-pythonlib`, CPython 3.12.3). The client changes between that build and `0b752415` were confined to release documentation. No installed binaries or build-option changes were used.

From the configured sensor tree, ran `run_sensor_fixture flow_cache_limit "$tmp"` as above. The flow was active at elapsed second 65,533 and expired at 65,534, both for timeout 65,534 and for the fixture's 65,535 clamp control. Generated the three-frame pcap from the hex and timestamps above (SHA-256 prefix `a32446c8df4a`), then ran the documented replay and default-key `racluster` commands with an empty `HOME` and fresh files. All packets were UDP from `192.0.2.1` to `198.51.100.2:9000`.

| Input | Source port | Start–last (seconds) | Context creation time | Source packets / bytes |
| --- | ---: | --- | --- | ---: |
| Sensor | 10000 | 1000–1000 and 66533–66533 (two reports) | 1000.000000 on both | 1 / 42 each |
| Aggregate | 10000 | 1000–66533 | 1000.000000 | 2 / 84 |
| Sensor and aggregate | 10001 | 1010–1010 | 1010.000000 | 1 / 42 in each file |

All destination counters were zero. Checked `ra` readback on both files and compared each Context DSR's creation seconds and microseconds directly with the wire bytes and expected values. C and Python `radsrs` emitted identical JSON sequences; each inspector's `record.raw_base64` reproduced every record, including management records, in the 764-byte sensor file and 376-byte aggregate. Local evidence: `/tmp/argus-c21.LS1Db1` (`queue.log`, `generate.py`, `verify.py`, `verify.log`, and inputs and outputs in `data/`).
