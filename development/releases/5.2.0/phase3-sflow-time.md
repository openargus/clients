# B008 · sFlow source identity and observation time

macOS arm64, clients checkout `ddcc6a20`, sensor checkout `239d2db`, existing binaries. SHA-256 prefixes: sensor `13d4782d5038c907`, ra `bd42de3ddebe73b0`, racluster `ae959c30f0550f2e`, radsrs `cb8c631663627e57`. Inputs came from the sensor's exporter registry and replay timing packet builders. Replayed each capture unpaced, at 0.5× and at 4×.

## C01 · Unsigned sub-agent IDs

The registry capture sends the same inner five-tuple from two sub-agents at the same exporter address. The exporter limit is two. The first sub-agent sends twice and the second once. The third sub-agent's over-quota sample did not appear in the inner flow results.

| Exporter | Transport interface slot, decoded as network-order uint32 | Source packets after grouping with srcid |
| --- | --- | --- |
| 192.0.2.10 | 1 and 2147483649 | 2 and 1 |
| 2001:db8::1 | 1936092208 and 4294967295 | 2 and 1 |

Verified both numeric IDs and counts from the original Transport DSRs after `ra -w` and after `racluster -m srcid saddr daddr proto sport dport`. Both rewrites retained the two distinct keys. Without srcid, the IPv4 flows merged into one three-packet aggregate as expected.

**Open display defect.** The sensor marks this transport subtype with ARGUS_SFLOW_SUBAGENT (0x04). Its inf slot is a network-order uint32. With `ra -X -n -c , -s srcid,inf`, ID 1 rendered as an empty inf, 0x80000001 produced a non-text byte, and 0x73666c30 rendered as the interface name sfl0. ArgusPrintInf copies four bytes to a C string. Acceptance: ra displays all four IDs as unsigned decimal for tagged records, including in the srcid suffix where displayed, and still displays ordinary interface names on untagged records.

## C02 · Capture time and aggregation

Direct ra reads with epoch timestamps agreed with the capture at every speed, including these controls:

- Ordinary UDP crossed a second boundary: first 1000.999500, last 1001.499500, two packets.
- For both exporter families, the repeated tuple on the first sub-agent covered 1.000000–1.003000. The second sub-agent's only sample was at 1.001000.
- In a separate two-datagram capture, the second datagram contained two different inner tuples. Its repeated tuple ended at 1.001000 and its new tuple started and ended at 1.001000. Both observations therefore matched the enclosing packet timestamp. The first datagram was at 1.000000.

**Separate aggregation defect.** The two IPv4 sub-agent inputs span [1.000000, 1.003000] (two packets) and [1.001000, 1.001000] (one packet). Dropping srcid from the key should retain [1.000000, 1.003000] in either input order. In the order above racluster reported last time 1.001000; reversing only the input flow records gave 1.003000. Both orders reported three packets. Source-aware aggregation retained the correct individual times. Direct replay qualifies the sensor handoff timing assertion; merged last-time accounting remains open.

## Reproduction

From the clients checkout, set `d` to an empty temporary directory. This uses the sensor fixture packet builders and the same two-sample datagram as the test.

```sh
d=$(mktemp -d)
python3 - "$d" <<'PY'
from pathlib import Path
import sys
root = Path('../argus/security-review/regression-tests')
out = Path(sys.argv[1])
source = (root/'test_sflow_exporter_registry.sh').read_text()
exec(source.split('python3 - "$WORKDIR" <<\'PY\'\n')[1].split('\nPY\n')[0])
one = sflow_v5(1, agent_v4, 1, headers[0], 1)
write_pcap('multi', [one, one[:24] + u32(2) + one[28:] + flow_sample(headers[1])])
source = (root/'test_replay_timing.sh').read_text()
exec(source.split("python3 - <<'PY'\n")[1].split('def replay(')[0])
(out/'udp.pcap').write_bytes(pcap([0, 500000]))
PY
printf 'ARGUS_HASHTABLE_SIZE=2\nARGUS_SFLOW_MAX_EXPORTERS=2\n' > "$d/argus.conf"
for name in subagents_1 subagents_2 multi udp; do
    input="$d/$name.pcap"
    if [ "$name" != udp ]; then input="sflow:$input"; fi
    for speed in unpaced 0.5 4; do
        set --
        if [ "$speed" != unpaced ]; then set -- -T "$speed"; fi
        ../argus/bin/argus -X -F "$d/argus.conf" -S 60 -P 0 "$@" -r "$input" -w "$d/$name.$speed.argus"
        bin/ra -X -u -n -r "$d/$name.$speed.argus" -c , -s srcid,inf,sport,stime,ltime,spkts -- udp
    done
done
bin/ra -X -r "$d/subagents_1.unpaced.argus" -w "$d/inner.argus" -- src net 10.0.0.0/8
bin/racluster -X -m srcid saddr daddr proto sport dport -r "$d/inner.argus" -w "$d/separate.argus"
bin/racluster -X -m saddr daddr proto sport dport -r "$d/inner.argus" -w "$d/merged.argus"
bin/ra -X -u -n -r "$d/merged.argus" -c , -s stime,ltime,spkts -- udp
```

For the order control, inner.argus contains a 128-byte initial MAR and two flow records of 104 and 96 bytes respectively. Keep the MAR first and exchange the two intact flow records before repeating the last two commands. To check identity independently of display, read the original Transport DSR (type 1) from each radsrs JSON sequence: the four sub-agent bytes begin at offset 8 for IPv4 and 20 for IPv6.
