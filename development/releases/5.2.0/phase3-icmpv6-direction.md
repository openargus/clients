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
