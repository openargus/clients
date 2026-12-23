# B008 · sFlow source identity and observation time

macOS arm64, clients checkout `ddcc6a20`, sensor checkout `239d2db`, existing binaries. SHA-256 prefixes: sensor `13d4782d5038c907`, ra `bd42de3ddebe73b0`, racluster `ae959c30f0550f2e`, radsrs `cb8c631663627e57`. Inputs came from the sensor's exporter registry and replay timing packet builders. Replayed each capture unpaced, at 0.5× and at 4×.

## C01 · Unsigned sub-agent IDs

The registry capture sends the same inner five-tuple from two sub-agents at the same exporter address. The exporter limit is two. The first sub-agent sends twice and the second once. The third sub-agent's over-quota sample did not appear in the inner flow results.

| Exporter | Transport interface slot, decoded as network-order uint32 | Source packets after grouping with srcid |
| --- | --- | --- |
| 192.0.2.10 | 1 and 2147483649 | 2 and 1 |
| 2001:db8::1 | 1936092208 and 4294967295 | 2 and 1 |

Verified both numeric IDs and counts from the original Transport DSRs after `ra -w` and after `racluster -m srcid saddr daddr proto sport dport`. Both rewrites retained the two distinct keys. Without srcid, the IPv4 flows merged into one three-packet aggregate as expected.

**Pre-fix display.** With `ra -X -n -c , -s srcid,inf`, ID 1 rendered as an empty `inf`, `0x80000001` produced a non-text byte, and `0x73666c30` rendered as `sfl0`. The intended display keeps `sfl0`: the field is four bytes wide and needs no terminating NUL. All four printable ASCII characters are displayed even when the sensor sets `ARGUS_SFLOW_SUBAGENT` (Transport subtype bit `0x04`). Other tagged words display as network-order unsigned integers. The same rule applies to the `srcid` suffix. Untagged interface names can be NUL-padded.

## C02 · Capture time and aggregation

Direct ra reads with epoch timestamps agreed with the capture at every speed, including these controls:

- Ordinary UDP crossed a second boundary: first 1000.999500, last 1001.499500, two packets.
- For both exporter families, the repeated tuple on the first sub-agent covered 1.000000–1.003000. The second sub-agent's only sample was at 1.001000.
- In a separate two-datagram capture, the second datagram contained two different inner tuples. Its repeated tuple ended at 1.001000 and its new tuple started and ended at 1.001000. Both observations therefore matched the enclosing packet timestamp. The first datagram was at 1.000000.

**Pre-fix aggregation.** The two IPv4 sub-agent inputs span [1.000000, 1.003000] (two packets) and [1.001000, 1.001000] (one packet). Dropping srcid from the key should retain [1.000000, 1.003000] in either input order. In the order above racluster reported last time 1.001000; reversing only the input flow records gave 1.003000. Both orders reported three packets. Source-aware aggregation retained the correct individual times.

## B008 fix verification

On 2026-12-23, reproduced both defects on an isolated macOS build of clients `16a9ea63`. Verified clients `baf15c15` on the original B008 files and fresh replays of the same four pcaps, unpaced, at 0.5× and at 4×. The replay sensor was the existing macOS binary in checkout `47b2755b` (SHA-256 `3aa1fc7d37de7b4f78856d4d685e4d6e5a503810e0ad1eae62b5655b1b257d4e`). Both client platforms read the same files with an empty `HOME`.

| Client platform | Build and commands tested |
| --- | --- |
| macOS 27.2.1 arm64, Apple clang 21, Python 3.15.3 | `./configure --with-readline=/opt/homebrew --with-pythonlib` |
| Debian 12 aarch64 container, GCC 12.2, Python 3.11.2 | `PYTHON=/usr/bin/python3 ./configure --with-pythonlib=yes` |

Built `common`, `clients`, `examples/radsrs`, `examples/ralabel` and `pythonlib`. Used `make -C clients install DESTDIR="$stage"` for the installed `ra` and `racluster` checks; examples and Python used the build tree. The independent [arc-argus01](phase3-linux-sflow-cache-hash.md) run passed the display and timing checks but found intermittent file-relay loss.

Codex independently repeated the original inputs, all four pcaps and the focused regression with fresh macOS build-tree readers (`baf15c15`, `./configure --with-readline=/opt/homebrew`). Its installed sensor `/usr/local/sbin/argus` had the checksum above. Both readers passed; the later `rabehave` build in that source archive stopped on the separately pending terminal-input header.

| Check | Expected and observed on both platforms |
| --- | --- |
| `ra -X -n -c , -s srcid,inf` on inner flows | IPv4 suffix and `inf`: `1`, `2147483649`. IPv6: `sfl0`, `4294967295`. The four raw IDs were unchanged. |
| Drop `srcid`; exchange the two original IPv4 flow records | Exactly one row in **both** orders: `1.000000,1.003000,3` (`stime,ltime,spkts`). |
| Include `srcid` in the five-tuple aggregation key | Two groups per exporter, with the original 2/1 packet counts and source intervals. |
| `multi` and ordinary `udp` controls | Direct rows retained the observation times above at all three replay speeds. |

In the [sensor fixture](https://github.com/openargus/argus/blob/47b2755b0a781f6adb9abdf6402e9e762d19b0c5/security-review/regression-tests/test_sflow_exporter_registry.sh#L150-L159), the second IPv4 sample explicitly uses sub-agent `0x80000001`. Its Transport payload starts `c0 00 02 0a` (exporter address), then `80 00 00 01` (sub-agent), then the sequence number. The IPv6 fixture supplies the bytes `73 66 6c 30`, which display as `sfl0` and group by the same four wire bytes.

For the unpaced exporter files, compared direct reads, `ra -w`, `ralabel -X -f /dev/null`, `radium -X -P 0` file-to-file and source-aware `racluster -w`. Both inspectors (`bin/radsrs -X` and `PYTHONPATH=pythonlib python3 examples/radsrs/radsrs.py`) produced matching JSON sequences; their native record bytes matched the file read at each step. The tagged interface words matched the sensor expectations above. The [focused client regression](../../../security-review/regression-tests/test_sflow_subagents.sh) also checks printable ASCII boundaries, the NUL-padded `en0` name, zero, and a full-length IPv6 `srcid` with a ten-digit suffix. Run it with `sh security-review/regression-tests/test_sflow_subagents.sh`.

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
