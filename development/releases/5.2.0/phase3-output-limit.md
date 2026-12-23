# C20 output file limit

**Passed on macOS arm64 and [Ubuntu x86_64 at the published commit](#committed-revision-on-linux).**

## Baseline and fixture

On macOS 27.2.1 arm64, a clean build of clients `c2c4de4c` used
`./configure --with-readline=/opt/homebrew --with-libmaxminddb --with-pythonlib`
and Python 3.12. Sensor `47b2755` (GCC -O2) replayed the B009 batch pcap.
The [batch fixture](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/test_replay_batches.sh)
specifies the packet generator and simultaneous output command. Set
`RLIMIT_FSIZE` to 8193 in the sensor child and save its stdout pipe as
`healthy` and its file output as `limited`. The sensor exited 1.

The limited file matched the first 8,193 bytes of the healthy pipe. Walking
record lengths placed the last complete record boundary at byte offset 8,192.
The trailing byte was 0x15, the start of the next flow header. Create the EOF
control with `head -c 8192 limited > prefix`. Run each reader on all three
files using the clean build and its matching extension:

```sh
for input in limited prefix healthy; do
    "$build/bin/ra" -X -n -L-1 -c , -s sport,spkts,sbytes -r "$input" -- udp
    "$build/bin/racount" -X -r "$input" -- udp
    "$build/bin/radsrs" -X -r "$input"
    PYTHONPATH="$build/pythonlib" python3.12 "$build/examples/radsrs/radsrs.py" -r "$input"
done
```

| Input | File bytes | Complete UDP flows | Packets | Flow bytes | STOP records |
| --- | ---: | ---: | ---: | ---: | ---: |
| limited | 8,193 | 84 | 84 | 3,528 | 0 |
| prefix | 8,192 | 84 | 84 | 3,528 | 0 |
| healthy | 788,320 | 8,209 | 8,209 | 344,778 | 1 (terminal) |

All twelve invocations exited zero with empty stderr. Each UDP row had the
expected consecutive source port starting at 12000, one packet and 42 bytes.
C and Python inspector output matched on every input. Concatenating decoded
raw records reproduced the complete prefix for limited and the entire input
for both controls.

## Reader trace

For `-r FILE`, `ra`, `racount` and C `radsrs` enter through `common/argus_main.c`.
`ArgusReadConnection` consumes the initial management record; `ArgusReadFileStream`
then calls `ArgusReadStreamSocket` until it reports end of input. Python `radsrs.py`
uses `Reader.add_file()` and `Reader.run()`; `ArgusPythonReaderRunFile` in
`pythonlib/argusPython_reader.c` calls those same C input functions.

Only a complete record reaches `ArgusHandleRecord`. `ra` prints selected fields,
`racount` accumulates the UDP totals, and C `radsrs` and the Python callback emit
JSON sequences. After the initial MAR and 84 flows, the record loop has consumed
8,192 bytes. For `limited`, it retains the next header's first byte to await another
read. Previously the final zero-byte `fread` ended the loop silently with that byte
still buffered. The shared file reader now reports the buffered byte count on stderr
at terminal EOF. A short read alone is not truncation. At a record boundary the
buffer is empty, so there is no diagnostic. All four commands retain exit status 0.

## Fix verification

Rebuilt a clean export of clients `c2c4de4c` with the reader change on macOS 27.2.1
arm64 using the configure options above and CPython 3.12.10. Used build-tree `ra`,
`racount`, C `radsrs` and the matching Python extension. Replayed the B009 pcap
(SHA-256 prefix `c1d1ac2f661a`) with the clean GCC `-O2` sensor `47b2755` (binary
`46f2c15261d0`), `ARGUS_GENERATE_HASH_METRICS=yes`, an empty `HOME`, and
`argus -X -F hash.conf -P 0 -r batch.pcap -w - -H 8192 -w limited`. The sensor
child had `RLIMIT_FSIZE=8193`; its stdout was captured through a pipe. It exited 1,
and `limited` matched the first 8,193 bytes of that **same** pipe.

All four patched readers matched every row of the table above. Each emitted one
`limited: truncated final record at EOF (1 trailing byte)` diagnostic for the
limited file and none for `prefix` or `healthy`. The UDP ports were consecutive
from 12000 through 12083 or 20208, respectively. The healthy pipe ended with
exactly one STOP. C and Python inspector output matched on all three files; each
decoded `record.raw_base64` matched the corresponding complete input record.

The [focused regression](../../../pythonlib/test/test_reader.py) uses the
[8,193-byte sensor file](../../../security-review/regression-tests/fixtures/c20-limited.argus)
without requiring a sensor build. It checks all four readers on the limited file,
its quiet prefix, and EOF partway through a record body. From the built clients root:

```sh
PYTHONPATH=pythonlib python3.12 pythonlib/test/test_reader.py ReaderTest.test_truncated_final_record
```

An independent macOS rebuild of the reader patch at base `c2c4de4c` passed
the focused regression and all twelve reader/input checks using the saved
outputs from the original failing sensor replay. Both inspectors reconstructed
the complete prefix or healthy file byte for byte. In this sandbox, 15 of 16
Reader tests passed. The loopback streaming test could not bind to 127.0.0.1.

## Committed revision on Linux

**C20 passed on `arc-argus01`, 2026-12-23.** `git ls-remote --heads origin argus-clients-5.2.0.rc` returned `56c01a89bf4f00ae8ccc0f5d5cfbf0e72aa2cae0`. Tested a clean `git archive` of that six-file commit, including its binary fixture; no overlays or installed clients. Ubuntu 24.04.5 LTS x86_64, kernel `7.0.0-34-generic`, GCC 13.3.0. Configured with `PYTHON="$py" ./configure --with-pythonlib` and the CPython 3.12.3 venv first on `PATH`; built `common`, `clients`, `examples/radsrs` and `pythonlib` with `make -j8`. Used the build-tree commands and matching extension. Reused the unchanged [B011 GCC `-O2` sensor build](phase3-icmpv6-direction.md#independent-linux-qualification--2026-12-23) at `7ee3d982bbff44f10501b993234f4e28da476c54`.

Ran the simultaneous replay command under Fix verification on the host, with the same `batch.pcap` (`c1d1ac2f661a`), hash configuration, empty `HOME` and file-size limit in the sensor child only. The sensor exited 1 with `File too large`; its 8,193-byte file matched the first 8,193 bytes of that run's stdout pipe. An independent wire walk placed the last complete boundary at 8,192 and identified `0x15` as the sole trailing byte.

| Fresh Linux input | All four readers (`ra`, `racount`, C and Python `radsrs`) |
| --- | --- |
| Limited file, 8,193 bytes | Each exited 0 with exactly one `limited: truncated final record at EOF (1 trailing byte)` line on stderr. Retained 84 UDP flows, 84 packets / 3,528 bytes; no STOP. |
| Complete prefix, 8,192 bytes | Each exited 0 with empty stderr and stdout byte-identical to its limited-file result. |
| Healthy pipe, 788,320 bytes | Each exited 0 with empty stderr. All 8,209 UDP flows, 8,209 packets / 344,778 bytes and exactly one terminal STOP. |

Checked each `ra` row for consecutive source ports starting at 12000, one packet and 42 bytes; checked `racount` totals separately. Both inspectors' JSON sequences agreed on each input and each inspector's `record.raw_base64` matched **every complete input record**, including management records, without counting the fragment. As a pre-fix control, Linux `ra` from `1638ee56` read the same fresh limited file and printed 84 rows with empty stderr.

From the clean clients root, `PYTHONPATH="$PWD/pythonlib" "$py" pythonlib/test/test_reader.py -v` passed **16/16**, including the committed partial-header/partial-body regression and the host loopback streaming test; no skips. Local evidence: `/tmp/argus-c20.YdBEo6` contains `build.log`, `replay.py`, `verify.py`, `reader.log`, `verify.log` and the fresh inputs, outputs and diagnostics under `data/`.
