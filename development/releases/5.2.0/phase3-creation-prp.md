# B006 · Creation time and PRP

The macOS arm64 baseline used adjacent sensor checkout `d1f50c1` and clients checkout `916bf9e8` with existing local binaries. SHA-256 prefixes were `13d4782d5038` (argus), `9ee0c7139803` (ra), `a328e3600961` (racluster) and `fc2c7aa1c866` (radsrs). The two sensor fixture generators supplied the captures and expected values. The tests below used fresh sensor output.

## C03 · Creation time

Replayed the MAC fixture's five-packet reset.pcap on one UDP tuple with a one-second reporting interval. Read each stream directly and after default-key aggregation, selecting UDP with the local filter.

| Sensor setting | Direct read across four reports | Aggregated read |
| --- | --- | --- |
| Creation time enabled | Start times 1.0, 2.1, 4.0, 5.5. Creation time stayed 1.0. Total durations were 0.9, 1.1, 3.0, 4.5 seconds. Each flow contained Context DSR 0x52. | Five packets, creation time 1.0, last time 5.5, total duration 4.5. One Context DSR. |
| Disabled | Context DSR absent throughout. ra displayed each report's start time for ctime and interval duration for tdur. | Context still absent. ra displayed 1.0 and 4.5 using the aggregate interval. |

**Pre-fix result.** On main.pcap's first PRP UDP flow, ra printed ctime and stime as 1.100000 before and after aggregation. The original Context DSR bytes were `52 01 00 03 00 00 00 01 05 f5 e1 00`. Both inspectors emitted identical JSON, but canonical.context.ctime.tv_usec was 100000000 while canonical.time.src.start.tv_usec was 100000 for the same instant. The second flow similarly starts at 1.230000. The local-filter check here is selection of UDP reports. The expressions `ctime > 1` and `tdur > 1` both exited 1 in ra and are not qualified as supported predicates.

### C03 fractional-second verification

The [sensor format](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/docs/data-model.md#43-context-dsr-argus_context_dsr-flow-creation-time) gives Context the precision of the record's Time DSR. The shared client decoder now converts both to whole microseconds, in either DSR order. Older client rewrites with a microsecond Time DSR and a Context fraction of at least 1,000,000 are still read as having a nanosecond Context fraction. Smaller fractions on such old rewrites cannot be distinguished from valid microseconds and are read in the declared precision.

Reproduced the discrepancy on a clean `916bf9e8746a2b4cd0b6a1b4a9ec6c7cd8881f07` build. On 2026-12-22, tested that revision plus `common/argus_client.c` blob `16d332a2d1e55baa6524ac14e15d9a17b8a4ffbb`. Both platforms used build-tree commands and matching Python extensions, an empty `HOME`, and the same files replayed by the macOS sensor binary identified above.

| Client build | Configure command |
| --- | --- |
| macOS 27.2.1 arm64, Apple clang 21.0.0, Python 3.12.10 | `PYTHON=/Library/Frameworks/Python.framework/Versions/3.12/bin/python3 ./configure --with-readline=/opt/homebrew --with-libmaxminddb --with-pythonlib` |
| Debian 12 aarch64 container, GCC 12.2.0, Python 3.11.2 | `PYTHON=/usr/bin/python3 ./configure --with-pythonlib=yes` |

| Input | C and Python inspector results |
| --- | --- |
| Sensor `mac.argus` | Canonical creation and start both read `1 s + 100000 µs` on the first flow and `1 s + 230000 µs` on the second. The original records retained the wire fractions 100000000 and 230000000 ns. |
| `racluster` file rewrite of `mac.argus` | Same canonical instants; the rewritten Context fractions were 100000 and 230000, matching the rewritten microsecond Time DSR. A pre-fix cluster file with the old mixed units also read at the correct instants. |
| `reset.pcap`, creation enabled / disabled | The four direct windows and five-packet aggregate matched the table above. Both inspectors omitted Context on all four disabled windows and the disabled aggregate; `ra` kept its start-time fallback. |
| `radium` file → file, `mac.argus` | Both native flow frames were byte-identical to the sensor input. The inspected creation times again matched `ra`. |

On both platforms, the commands produced identical JSON sequences for each file, and every raw record matched its input slice. The [focused Reader regression](../../../pythonlib/test/test_reader.py) also compares the raw DSRs and checks a wire fraction of 123456 in both precisions: 123 µs if nanoseconds, 123456 µs if microseconds. Both inspectors failed this regression before the fix on its first sensor-style case. All 15 Reader tests passed on both candidates.

Use the sensor and `racluster` commands under [Reproduction](#reproduction) for the inputs. Additional candidate checks from the build tree (`$PYTHON` is the interpreter used to build the extension):

```sh
make -s -C pythonlib test
bin/radium -X -P 0 -F /dev/null -r "$d/mac.argus" -w "$d/mac.relay"
for f in "$d/mac.argus" "$d/mac.cluster" "$d/mac.relay" "$d/yes.argus" "$d/yes.cluster" "$d/no.argus" "$d/no.cluster"; do
    bin/ra -X -u -n -p 6 -L -1 -c , -r "$f" -s ctime,stime,ltime,tdur,spkts,dpkts -- udp
    bin/radsrs -X -r "$f" > "$d/c.seq"
    PYTHONPATH=pythonlib "$PYTHON" examples/radsrs/radsrs.py -r "$f" > "$d/py.seq"
    cmp "$d/c.seq" "$d/py.seq"
done
```

## C04 · PRP MAC accounting

On main.pcap, ra selected one of two flows for each of `prp`, `lan_a` and `lan_b`, and zero for `proto prp`. The ordinary flow had a five-word base MAC. The PRP flow had a 17-word MAC extension. The sensor's generated expectations and the direct and aggregate reads agreed:

| Direction | Physical packets / bytes | LAN A / B | Pairs | Signed skew sum (µs) |
| --- | --- | --- | --- | --- |
| Source | 16 / 819 | 7 / 6 | 2 | 11000 |
| Destination | 8 / 388 | 4 / 3 | 2 | -5000 |

The aggregate writer emitted the 23-word promoted extension. On the four report windows from reset.pcap, each LAN filter selected two windows. Merging the four windows gave five physical packets, two observations on each LAN, one pair and +200000 µs. The client MAC-v2 regression also passed its reversal and 64-bit aggregation checks.

## C05 · PRP supervision

Both `prp` and `proto prp` selected all ten supervision flows from input.pcap. Only one matched `lan_a`, and none matched `lan_b`. Compared canonical role addresses and flags by reporter with the generator's expected.json. Absent claims remained null. Unavailable sequence or node-mode fields rendered null where their reserved wire storage was zero. The ten 11-word subtype-0x46 Network DSRs were identical as a multiset after aggregation.

A full claim for reporter 02:00:00:00:01:01 retained four distinct addresses ending in aa (Node A), bb (Node B), cc (RedBox) and dd (VDAN). In reset.pcap, two windows from reporter 02:00:00:00:01:0b claimed Node A ending first in aa, then ab. Aggregation retained aa, advanced the sequence from 28673 to 28674 and changed flags from 0x0473 to 0x1473, recording the conflict. The dedicated client supervision regression also passed.

## Reproduction

From the clients checkout, generate the inputs with the Python packet generators embedded in the two pinned sensor regressions. This invocation retains the captures without editing the sensor tests.

```sh
d=$(mktemp -d)
export d
python3 - <<'PY'
import os, re, subprocess
from pathlib import Path
root = Path(os.environ['d'])
for case in ('mac_v2', 'supervision'):
    out = root / case
    out.mkdir()
    script = Path('../argus/security-review/regression-tests/test_prp_' + case + '.sh')
    body = re.search(r"if python3 - [^\n]+<<'PY'\n(.*?)\nPY\n", script.read_text(), re.S)[1]
    args = [out] if case == 'mac_v2' else [out / n for n in ('input.pcap', 'reset.pcap', 'expected.json')]
    subprocess.run(['python3', '-', *args], input=body, text=True, check=True)
PY
sensor=../argus/bin/argus
for setting in yes no; do
    echo "ARGUS_GENERATE_CREATION_TIME=$setting" > "$d/$setting.conf"
    "$sensor" -X -F "$d/$setting.conf" -S 1 -P 0 -r "$d/mac_v2/reset.pcap" -w "$d/$setting.argus"
done
for spec in 'mac_v2/main mac 60' 'mac_v2/reset windows 1' 'supervision/input sup 60' 'supervision/reset supwin 1'; do
    echo "$spec" | while read -r input name interval; do
        "$sensor" -X -m -S "$interval" -P 0 -r "$d/$input.pcap" -w "$d/$name.argus"
    done
done
for name in yes no mac windows sup supwin; do
    bin/racluster -X -r "$d/$name.argus" -w "$d/$name.cluster"
    for ext in argus cluster; do
        bin/radsrs -X -r "$d/$name.$ext" > "$d/$name.$ext.seq"
    done
done
bin/ra -X -u -n -r "$d/yes.argus" -c , -s ctime,stime,ltime,tdur,spkts -- udp
bin/ra -X -n -r "$d/mac.argus" -c , -s spkts,dpkts,sbytes,dbytes -- lan_a
bin/ra -X -n -r "$d/sup.argus" -c , -s spkts -- proto prp
PYTHONPATH=pythonlib python3 examples/radsrs/radsrs.py -r "$d/mac.argus" > "$d/python.seq"
cmp "$d/mac.argus.seq" "$d/python.seq"
```

Use the interpreter that built the extension for the last comparison. Repeat the ra reads on the corresponding .cluster output and with the filters listed above. Sensor fixture expectations and canonical JSON use separate sources of values.
