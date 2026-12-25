# B011 · Classic ICMPv6 endpoints and echo direction

**C11 and C12 passed on macOS arm64.** Used the [B010 clean builds](phase3-transport-ipv6.md) of sensor `47b2755` (GCC -O2) and clients `708aa4e2`. Replayed fresh Ethernet captures using the sensor batch fixture's frame builder. For every case, compared direct reads, an ra file rewrite and racluster output. Both inspectors emitted identical JSON sequences and the raw records reconstructed each corresponding file byte for byte.

| Input | Direct client read and ra rewrite | Aggregation |
| --- | --- | --- |
| Two router solicitations to ff02::2 | Separate fe80::1234 and fe80::5678 senders, protocol 58, type 133, code 0. Each had 1 source packet / 62 bytes. With locality enabled their scores were 0/2 and 1/2; disabling locality removed the DSR and left both scores blank. | Default key kept both senders, with identical counts and scores, in both runs. |
| Echo request first | fe80::5678 → fe80::1234, type 128, ID 4660, 2/1 packets, 124/62 bytes, locality 1/0. | Same direction, counters, ID and scores. |
| Echo reply first | fe80::1234 → fe80::5678, type 128, ID 4660, 1/2 packets, 62/124 bytes, locality 0/1. The sensor set ARGUS_REVERSE (Flow subtype 0x41). | Same direction, counters, ID and scores. |
| Unidirectional sensor, request first | Separate type 128 request and type 129 reply. The request row had 2/0 packets, 124/0 bytes, locality 1/0; the reply had 1/0, 62/0 and 0/1. Both retained ID 4660. | With `-M nocorrect` the two rows stayed separate. Default bidirectional racluster intentionally combined them into one 2/1 row. |

An independent wire walk found 11-word sensor Flow DSRs in all five streams. Each ended with one STOP. Summed status and STOP deltas were 2 packets / 124 bytes / 2 flows for solicitations and 3 / 186 / 1 for bidirectional echoes or 3 / 186 / 2 for unidirectional echoes. The focused client regression `sh security-review/regression-tests/test_racluster_icmpv6_echo.sh` also passed.

## Reproduction

Use the Ethernet `frame6` builder and packet bodies from the [sensor replay fixture](https://github.com/openargus/argus/blob/47b2755/security-review/regression-tests/test_replay_batches.sh). Write one 62-byte frame per packet to a link-type-1 pcap. Use second 1000 with successive fractions of 0, 100 and 200 microseconds. The five cases are:

- Two solicitations from local and peer to routers (bodies `85006b0300000000` and `850026bf00000000`); run with locality yes and no.
- Echo packets in the fixture's order `request, reply, again`, then `reply, request, again`.
- Repeat `request, reply, again` with `ARGUS_FLOW_TYPE=Unidirectional`.

For each replay, set `ARGUS_GENERATE_LOCALITY=yes` (except the disabled control) and `ARGUS_INTERFACE_ADDRESS=PCAP,fe80::1234/64`. Use the same absolute path for PCAP in the configuration and command. Example commands with fresh output names:

```sh
argus -X -F case.conf -H 16 -S 60 -M 0 -e 99 -P 0 -r "$pcap" -w case.argus
ra -X -r case.argus -w case.copy
racluster -X -r case.argus -w case.cluster
racluster -X -M nocorrect -r case.argus -w case.nocorrect
ra -X -n -r case.argus -c , -s saddr,daddr,icmpid,spkts,dpkts,sbytes,dbytes,sloc,dloc -- ipv6
radsrs -X -r case.argus > c.seq
PYTHONPATH="$clients/pythonlib" python3 "$clients/examples/radsrs/radsrs.py" -r case.argus > py.seq
cmp c.seq py.seq
```

Repeat the reads on the rewritten files. Check canonical flow type/code and the original Flow DSR, since the ra columns above identify the endpoints and echo ID but do not distinguish request from reply by themselves.

## Independent Linux qualification · 2026-12-23

**C11 and C12 passed on `arc-argus01`**, Ubuntu 24.04.5 LTS x86_64, kernel `7.0.0-34-generic`, GCC 13.3.0. Built clean `git archive HEAD` exports of clients `1638ee5648943ccbafcd274122b03d5a8695fd43` and sensor `7ee3d982bbff44f10501b993234f4e28da476c54` (the Linux sensor release-branch head, not the macOS build). Used only the exported builds, not the installed `/usr/local` commands. Build commands from the respective archive roots:

```sh
# sensor
CC=gcc CFLAGS=-O2 ./configure && make -j8
# clients
py=/home/bullawc1/Saber.main/venv/bin/python  # CPython 3.12.3
export PATH="${py%/*}:$PATH"
PYTHON="$py" ./configure --with-pythonlib
for target in common clients examples/radsrs pythonlib; do make -C "$target" -j8 || exit 1; done
```

Generated the five Ethernet captures and configs described under Reproduction and ran those commands with an empty `HOME`, file input/output and the default racluster key (no `-m` override). Used `ra -X -nn -L-1` for numeric, headerless CSV; ran Python radsrs with the build interpreter and extension. The sandbox blocked the sensor's interface-status socket on the first offline replay; set aside its incomplete output and ran all five captures on the host without changing build or replay options.

| Linux input | Observed on direct read, ra rewrite and racluster |
| --- | --- |
| Solicitations, locality on / off | Both senders retained a type 133/code 0 row with 1 packet and 62 bytes to `ff02::2`. Scores were 0/2 for `fe80::1234` and 1/2 for `fe80::5678`. With locality off, both rows had blank CSV scores and no locality DSR. |
| Request first / reply first | Type 128, code 0, ID 4660 in both orders. Request first: `fe80::5678` first, 2/1 packets, 124/62 bytes, 1/0 locality. Reply first: `fe80::1234` first, 1/2 packets, 62/124 bytes, 0/1 locality; sensor wire subtype `0x41`. |
| Unidirectional | Direct, rewrite and `-M nocorrect` retained type 128 (2/0 packets, 124/0 bytes, 1/0 locality) and type 129 (1/0, 62/0, 0/1), both ID 4660. Default racluster combined them into the request-first row. |

Across **16 files** (five sensor outputs, five rewrites, five default aggregates and one `nocorrect` aggregate), C and Python radsrs emitted byte-identical JSON sequences. Decoded endpoint, protocol, type/code, ID, counters and locality matched the fixture expectations, and concatenated `record.raw_base64` payloads reconstructed each input exactly. An independent walk of the five sensor streams found 11-word Flow DSRs and one terminal STOP each. Status plus STOP totaled 2 packets / 124 bytes / 2 flows for each solicitation replay, 3/186/1 for each bidirectional echo and 3/186/2 for unidirectional echo. `sh security-review/regression-tests/test_racluster_icmpv6_echo.sh` passed in the clean client build. Local artifacts (captures, configs, streams, build logs and `verify.py` / `verify.log`): `/tmp/argus-b011.X5VgjQ`.
