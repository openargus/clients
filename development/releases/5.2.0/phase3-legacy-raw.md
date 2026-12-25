# B005 · Why the inspectors withhold raw bytes from the B001 archive

**Diagnosis: the client misreads compact jitter statistics.** All 3,412 length-only failures are complete, unmodified native v5 flow records. The outer wire length is correct. `relayValidatedLen` is zero because the canonical decoder stops at the jitter DSR; zero is a validation sentinel, not a second measurement of the input size.

## Record evidence

These are consecutive records in the pinned archive. Sequence numbers and file offsets are zero-based; the end offset is exclusive. An independent walk of the wire DSR headers reached the stated end in both cases, exactly where the next record header starts.

| Sequence | File bytes | Type | Header | Declared length | `relayValidatedLen` | C and Python at `56f9af2c` |
| ---: | --- | --- | --- | --- | ---: | --- |
| 66 | `[47980, 48736)` | FAR, v5 | `15 10 00 bd` | 189 words = 756 bytes | 0 | `unavailable`, null raw bytes, empty wire DSR list |
| 67 (control) | `[48736, 49020)` | FAR, v5 | `15 20 00 47` | 71 words = 284 bytes | 284 | `exact_native_v3_v5`; all 284 bytes match; 11 wire DSRs |

1. The [native stream reader](../../../common/argus_client.c#L516-L520) waits for the full frame indicated by the big-endian header. [`ArgusHandleRecord`](../../../common/argus_util.c#L3865-L3878) copies those bytes to `input->ArgusOriginal` **before** host-order conversion. In a diagnostic callback at the serializer entry point, concatenating those saved slices in delivery order reproduced the entire 5,126,700-byte archive byte for byte.
2. Record 66's jitter DSR starts at record-relative byte 312: `46 00 0f 15`. Its 84 bytes are a four-byte header and four consecutive 20-byte XDR blocks (count, minimum, mean, standard deviation, maximum). The next DSR, IP attributes `48 00 03 03`, starts at byte 396. The [no-histogram decoder at `56f9af2c`](https://github.com/openargus/clients/blob/56f9af2ce710a4d152c3632b5623f0dd58bc419f/common/argus_client.c#L3326-L3388) instead checks and advances by `sizeof(struct ArgusStatsObject)`: **28 bytes** on this build, including the [distribution union](../../../include/argus_out.h#L855-L865). With that stride, the third block would end at byte 400. The destination-active check stops the walk; the canonical view contains only the prefix preceding jitter. Record 67 has no jitter DSR and is walked to its end.
3. [`ArgusGenerateRecordStruct`](https://github.com/openargus/clients/blob/56f9af2ce710a4d152c3632b5623f0dd58bc419f/common/argus_client.c#L3813-L3836) sets the initially zero `relayValidatedLen` to the full frame length only when the walk reaches the end. Both outer headers still say 756 bytes on record 66 (saved wire and host order). [`ArgusRadsrsGetRawRecord`](../../../common/argus_radsrs.c#L1680-L1707) withholds the saved bytes because the validation condition failed. Neither a missing input suffix nor canonical reserialization caused the mismatch.

## Scope and disposition

Both stock inspectors delivered 10,970 records and identical JSON sequences. All 7,485 available raw records matched their corresponding file slices; 3,485 were unavailable. A diagnostic build logged the first DSR where the walk stopped, the header and validation lengths, the scratch-record identity, and the modified flag. In all **3,412 mismatch-only** cases the stop was subtype-zero jitter. Grouped by the number of statistics blocks present: **1: 119; 2: 895; 3: 451; 4: 1,947**. Every jitter DSR was exactly `4 + 20 × blocks` bytes, and every outer frame and wire DSR walk ended on the correct boundary.

The same jitter stop occurred in seven records also over 1,024 bytes and four also marked modified. The remaining unavailable records were size-only (30) and modified-only (32). Separately, B005's second locality ARP flow is 128 bytes on both measures and is withheld because it is modified. It is not an archive length failure.

**Recommend a client decoder fix.** Recognize the compact no-histogram layout from its declared DSR size and qualified blocks, while retaining the padded layout emitted by the [v5 client writer](../../../common/argus_output.c#L3069-L3126). Keep the bounds and relay validation checks. For the 3,412 unmodified frames the inspectors should report `exact_native_v3_v5`, return the saved input bytes, and display the wire DSRs in order. A record generated from canonical fields cannot substitute for those bytes.

**Smallest distinguishing regression:** the archive's opening MAR plus record 66. In both inspectors, compare the decoded `raw_base64` directly with the 756-byte file slice, require all 15 wire DSRs and the following canonical IP attributes, and check the four canonical jitter counts against the XDR words: **2, 162, 2,042, 124** (source active/idle, then destination active/idle). This catches a wrong stride even if a change makes raw bytes available. The existing [padded-jitter test](../../../security-review/regression-tests/test_jitter_scale_merge.sh) covers the other representation.

## Reproduction

From the clients checkout on `argus-clients-5.2.0.rc`, Darwin 27.2.0 arm64, Python 3.12.10, XDR enabled. This used a clean build of `56f9af2ce710a4d152c3632b5623f0dd58bc419f` and its own extension. B001 sensor reference: `d1f50c1d46c424a1e6fac97270925e7a9bf421c6`; the input here is the archived client fixture, not a new sensor replay.

```sh
set -eu
d=$(mktemp -d); mkdir "$d/src"
git show 62f56ac870ae01c978218bfaa590ebc2b162a4ec:pythonlib/test/argus.2024.01.09.out > "$d/legacy.argus"
git archive 56f9af2ce710a4d152c3632b5623f0dd58bc419f | tar -x -C "$d/src"
cd "$d"
echo 'f3282451d129c5e137a3a1db2b2e6a8107c72a8a78d30a3fcee594c11b95e8ad  legacy.argus' | shasum -a 256 -c -
py=/Library/Frameworks/Python.framework/Versions/3.12/bin/python3
(cd src && PYTHON="$py" ./configure --with-readline=/opt/homebrew --with-libmaxminddb --with-pythonlib && make -j6)
src/bin/radsrs -X -r legacy.argus > c.seq
PYTHONPATH=src/pythonlib "$py" src/examples/radsrs/radsrs.py -r legacy.argus > py.seq
cmp c.seq py.seq
jq --seq -r '.fidelity' c.seq | sort | uniq -c

# Original MAR, mismatch, and adjacent passing control; no reserialization.
"$py" -c 'from pathlib import Path; b=Path("legacy.argus").read_bytes(); Path("pair.argus").write_bytes(b[:128] + b[47980:49020])'
src/bin/radsrs -X -r pair.argus | jq --seq -r '[.sequence,.record.length_bytes,.fidelity] | @tsv'
```

## Compact-jitter fix verification

Tested `56f9af2c` plus the shared decoder change (`git hash-object common/argus_client.c`: `e9583e805a643980580b42bc19dcb120e3b28c9f`). Both builds used XDR, their own C binary and Python extension, and the B001 archive verified against the checksum above.

| Clean build | Full archive, C and Python | Focused regressions |
| --- | --- | --- |
| Darwin 27.2.0 arm64, Python 3.12.10, configure options above | Identical JSON sequences; 10,897 exact, 73 unavailable | All 10 Reader tests and the padded-jitter merge regression passed |
| Debian 12 aarch64 container, Python 3.11.2, `PYTHON=/usr/bin/python3 ./configure --with-pythonlib=yes` | Identical JSON sequences; 10,897 exact, 73 unavailable | Same tests passed |

Every exact record matched its original file slice on both platforms. On macOS, all 3,412 previous length-only failures also matched the independent XDR counts and floating-point statistics in each qualified group. A callback trace found **zero remaining length mismatches**: 37 records exceed the 1,024-byte raw limit and 36 are marked modified. A four-group padded version of record 66 gave the same canonical fields as the compact record; each retained its own original bytes (788 and 756 respectively).

To repeat with the fixed source, build as above, run `make -C pythonlib test` and `sh security-review/regression-tests/test_jitter_scale_merge.sh`, then repeat the archive comparison. In the three-record `pair.argus` reproduction, both the 756-byte flow and the adjacent 284-byte control now report `exact_native_v3_v5`.

## Shared raw accessor size check

After removing the 1,024-byte cutoff from ArgusRadsrsGetRawRecord, the macOS arm64 build with the compact-jitter fix returned exact input bytes for 10,934 of 10,970 B001 records. This includes all 37 previously withheld for size. C and Python produced identical JSON sequences. The remaining 36 modified records reported unavailable. A 32 KiB native v5 flow with a source user-data DSR round-tripped byte for byte through both inspectors, the Python batch raw accessor and radium file output. Ten of eleven Reader tests passed locally, including the new large archive record regression. The sandbox denied the loopback test's socket bind.
