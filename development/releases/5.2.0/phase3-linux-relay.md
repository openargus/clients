# B004 · Linux live TCP locality relay · 2026-12-22

**Pass for delivery and endpoint locality.** On `arc-argus01` (Ubuntu 24.04.5, x86_64), used the [retained stock build and fixture](phase2-linux.md#reproduction): clients `f95d8420` (`--with-pythonlib`, Python 3.12.3), sensor `d1f50c1d`. The release checkout was `9c05d4b1`; only documentation changed between the client revisions. No installed commands or offline-build substitutes were used. Input: `default-locality/locality.argus`, 968 bytes, SHA-256 `bd4633be1f56bd9c415ab0618777fd868f7313011cb968e8e47fa1e38c4d7c04`.

## Method

Used the stock build's `bin` on `PATH`, its `pythonlib` on `PYTHONPATH`, the build venv's `python3`, and an isolated `HOME`. From the fixture directory, the equivalent commands were:

```sh
ra -X -F rarc -n -c , -s saddr,daddr,sloc,dloc -r locality.argus -- udp > direct.csv
python3 "$clients/examples/radsrs/radsrs.py" -r locality.argus > direct.seq
# Relay terminal: keep stdin open briefly so both clients attach before the first flow.
{ head -c 128 locality.argus; sleep 3; tail -c +129 locality.argus; sleep 2; } |
    radium -X -f radium.conf -r -
# Two other terminals, started during the pause:
ra -X -F rarc -n -c , -s saddr,daddr,sloc,dloc -S "$url" -- udp > live.csv
python3 "$clients/examples/radsrs/radsrs.py" -S "$url" > live.seq
```

The harness piped the initial 128-byte management record, started both clients after one second, then sent the remaining fixture bytes two seconds later. `radium.conf` set `RADIUM_BIND_IP=127.0.0.1`, `RADIUM_ACCESS_PORT=40721` (an unused port for this run) and `RADIUM_MAR_STATUS_INTERVAL=60`; `url=argus-tcp://127.0.0.1:40721`. `rarc` set only `RA_RECORD_CORRECTION=no`. After delivery the harness closed stdin and sent SIGTERM to the persistent relay. The relay and both readers exited 0.

## Results

`direct.csv` and `live.csv` were byte-identical, including the duplicate UDP exchange. Splitting each Python JSON sequence on `0x1e` and comparing its ordered flow records gave the same canonical flow and locality fields for all seven. Management records were counted separately (two file, three live).

| Fixture flows in order | Source → destination | Expected and observed source/destination scores |
| --- | --- | --- |
| UDP 1 and 3 | `192.0.2.10` → `192.0.2.77` | `0,1` |
| UDP 2 | `198.51.100.4` → `192.0.2.10` | `2,0` |
| UDP 4 | `2001:db8:1::99` → `2001:db8:1::10` | `1,0` |
| ARP 5 | `192.0.2.10` → `192.0.2.77` | `0,1` |
| ARP 6 | `192.0.2.10` → `198.51.100.4` | `0,2` |
| Ethernet 7 | `02:00:00:00:00:01` → `02:00:00:00:00:02` | Locality DSR absent, not `0,0` |

The six scored flows all had locality qualifier `3`. Independently split the fixture using the record header's big-endian word count and compared the decoded `record.raw_base64` to the corresponding input record. All six **available** flow raw records matched on both paths. For ARP flow 6 both readers' Python sequences reported `fidelity: unavailable` and `raw_base64: null`; its decoded endpoints and locality matched, but its wire bytes were not verified. This was not a full-stream byte-fidelity pass.
