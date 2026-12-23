# B010 · Transport boundaries and IPv6 capture accounting

**C08–C10 passed on macOS arm64.** Used clean Git exports of sensor `47b2755` and clients `708aa4e2` (includes relay fix `44245836`). Built the sensor with `CC=/opt/homebrew/bin/gcc-16 CFLAGS=-O2 ./configure && make -j8`. Configured clients with `--with-readline=/opt/homebrew --with-libmaxminddb --with-pythonlib` and built common, clients, examples/radsrs and pythonlib. Used the build-tree binaries and Python extension. SHA-256 prefixes were `46f2c15261d0` (sensor), `f5dac772689c` (ra), `2d9eca4a7eaa` (racluster), `d920b320533c` (radsrs) and `8df16b2a5c2e` (radium).

| Case | Input and observed result |
| --- | --- |
| C08 | Replayed the pinned sensor's babel.pcap by basename with monitor IDs 99, 99/ctl0 and 2001:db8::10. Across all 14 flows per replay, the Transport DSR declared four, four and seven words respectively. The following Flow DSR began at file offset 148 for the first flow in the two 32-bit cases and 160 for IPv6. All three carried the capture interface bcap and sequences 1–14. The first following flow decoded as IPv6 UDP to ff02::1:6, ports 6697/6697, one packet and 60 bytes. |
| C09 | Four interleaved ICMPv6 packets on Linux cooked link type 113. From fe80::5678 to fe80::1234, ID 4660 retained 2/1 packets and 96/48 bytes, and ID 22136 retained 1/0 and 48/0. Status deltas through the single final STOP gave 4 packets / 256 bytes / 2 flows. The difference between 256 capture bytes and 192 flow bytes is exactly four 16-byte cooked headers. |
| C10 | Raw IPv6 link type 229. The UDP flow from 2001:db8:1::99 port 12000 to 2001:db8:1::10 port 9000 retained 2/1 packets, 100/54 bytes and locality 1/0. Management deltas through STOP gave 3 packets / 154 bytes / 1 flow. |

C and Python radsrs emitted identical JSON sequences on every sensor stream. Concatenating each inspector record's original bytes reproduced the complete input, including management records. For C09/C10, ra file rewrite and default-key racluster aggregation also preserved the inspected endpoints, echo IDs, counters and scores; both inspectors agreed on each resulting file.

### Reproduction

Use the [sensor batch fixture](https://github.com/openargus/argus/blob/47b2755/security-review/regression-tests/test_replay_batches.sh) for the packet builders. C09 uses its cooked `replay6(58, [request, other, reply, again], cooked=True)` capture (SHA-256 prefix `2a3c5ecb1bb0`); C10 uses its three-packet DLT_IPV6 exchange (`cbcc61d7d141`). Retain the captures before the fixture reuses input.pcap. From their directory, with the build-tree clients on PATH and the matching pythonlib on PYTHONPATH:

```sh
for id in 99 99/ctl0 2001:db8::10; do
    name=$(echo "$id" | tr '/:' '__')
    "$sensor" -X -P 0 -e "$id" -r babel.pcap -H 1024 -w "$name.argus"
done
d=$(pwd -P)
for name in raw cooked; do
    addr=2001:db8:1::10
    if [ "$name" = cooked ]; then addr=fe80::1234; fi
    printf 'ARGUS_GENERATE_LOCALITY=yes\nARGUS_INTERFACE_ADDRESS=%s,%s/64\n' "$d/$name.pcap" "$addr" > "$name.conf"
    "$sensor" -X -F "$name.conf" -H 16 -S 60 -M 0 -P 0 -e 99 -r "$d/$name.pcap" -w "$name.argus"
    ra -X -r "$name.argus" -w "$name.copy"
    racluster -X -r "$name.argus" -w "$name.cluster"
    for ext in argus copy cluster; do
        ra -X -n -r "$name.$ext" -c , -s saddr,daddr,icmpid,spkts,dpkts,sbytes,dbytes,sloc,dloc -- ipv6
        radsrs -X -r "$name.$ext" > "$name.$ext.c.seq"
        python3 "$clients/examples/radsrs/radsrs.py" -r "$name.$ext" > "$name.$ext.py.seq"
        cmp "$name.$ext.c.seq" "$name.$ext.py.seq"
    done
done
```

Use the same capture pathname in ARGUS_INTERFACE_ADDRESS and -r. In the initial run, /tmp and /private/tmp resolved to the same input file but used different strings for the locality assignment; both endpoints scored 2. With matching physical paths the expected 1/0 scores appeared.

### Independent Linux qualification

**C08–C10 passed on `arc-argus01`, 2026-12-23.** Ubuntu 24.04.5 LTS, x86_64, kernel `7.0.0-34-generic`. Reused the [B011 clean Linux builds](phase3-icmpv6-direction.md#independent-linux-qualification--2026-12-23): sensor `7ee3d982bbff44f10501b993234f4e28da476c54`, GCC 13.3.0 with `CC=gcc CFLAGS=-O2`; clients `1638ee5648943ccbafcd274122b03d5a8695fd43`, `--with-pythonlib`, CPython 3.12.3. The checkout at test time (`98ed87e3`) differed from the client build only in release documentation. No installed `/usr/local` commands or extensions were used, and no build options changed for this run.

Ran the Reproduction commands with an empty `HOME`, fresh output files and matching absolute paths for the locality assignment and capture. Input SHA-256 prefixes: `babel.pcap` `90d5171df942` (sensor fixture), cooked `2a3c5ecb1bb0` and raw `cbcc61d7d141` (freshly generated; both match the macOS inputs). Used `ra -X -nn -L-1` for numeric, headerless CSV and included `sport,dport` for UDP. Independently walked the on-disk record headers rather than inferring wire lengths from canonical inspector fields.

| Case | Linux observations |
| --- | --- |
| C08 | All 14 flows in each of three babel replays had the requested monitor ID, `bcap` and sequences 1–14. For `99` and `99/ctl0`, the four-word Transport ended exactly where the Flow DSR began (first flow: byte 148, zero-based). For `2001:db8::10`, seven words put the first Flow at byte 160. In all three, the first flow decoded as UDP to `ff02::1:6`, ports 6697/6697, 1 packet / 60 bytes. |
| C09 | Direct read, `ra` rewrite and default `racluster` retained both echoes from `fe80::5678` to `fe80::1234`: ID 4660 had 2/1 packets and 96/48 bytes; ID 22136 had 1/0 and 48/0. Both scored 1/0. Sensor status plus one final STOP totaled 4 packets / 256 bytes / 2 flows: 192 flow bytes plus four 16-byte cooked headers. |
| C10 | All three paths retained `[2001:db8:1::99]:12000` → `[2001:db8:1::10]:9000` (IPv6 UDP), 2/1 packets, 100/54 bytes and locality 1/0. Sensor status plus one final STOP totaled 3 packets / 154 bytes / 1 flow. |

C and Python `radsrs` emitted identical JSON sequences on all nine files (five sensor streams, two rewrites and two aggregates). Each inspector's decoded `record.raw_base64` matched every original file record, including management records. Local captures, configs, streams, CSV and inspector outputs, `fixtures.py`, `replay.sh`, `verify.py` and `verify.log`: `/tmp/argus-b010.3RVC7o`.

### C01 relay verification on macOS

The committed one-flow regression (`sh security-review/regression-tests/test_radium_file_eof.sh`) passed all 32 fresh outputs. Separately relayed the original B008 inner-only, two-flow files using `radium -X -P 0 -r INPUT -w FRESH_OUTPUT`, 32 times for each exporter family. All 64 outputs contained both complete FARs, byte-identical and in input order. This supplements the [Ubuntu closure](phase3-linux-sflow-cache-hash.md#committed-fix-rerun).
