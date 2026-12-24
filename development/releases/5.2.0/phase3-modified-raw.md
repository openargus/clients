# B005 · The 36 modified records

## Original-input acceptance

**Passed on macOS and Linux (2026-12-22): 10,970 exact, 0 unavailable.** C `radsrs`, `radsrs.py`, individual `record.raw` and `RecordBatch.raw(i)` returned the original B001 frames in file order. The two commands produced byte-identical JSON sequences. The [archive regression](../../../pythonlib/test/test_reader.py) checks every frame against its file slice and reconstructs all **5,126,700 bytes**, SHA-256 `f3282451d129c5e137a3a1db2b2e6a8107c72a8a78d30a3fcee594c11b95e8ad`. The macOS run also compared the bundled input directly to `62f56ac870ae01c978218bfaa590ebc2b162a4ec:pythonlib/test/argus.2024.01.09.out`.

`exact_native_v3_v5` describes the **raw bytes**, even when the canonical view has changed. Inspection uses `ArgusRadsrsGetInputRecord` during the callback; it checks ownership of both the scratch record and saved input buffer, the header length and bounds, and equality with the fully validated length. Modified input is eligible only for native v3/v5. Python still copies bytes into the owned record or batch. `radium` uses the original modified-record exclusion in `ArgusRadsrsGetRawRecord` as well as its own forwarding checks.

| Input | Both inspectors and Reader | `radium` file → file, correction off | `radium` file → file, correction on |
| --- | --- | --- | --- |
| Archive ARP 54, offset 41,476 | Exact 484 bytes; 12 wire DSRs, including the 176-byte Network DSR at 228. Canonical Network is 128 bytes. `.1 → .108` retains 1,744 packets / 73,248 bytes each way. | 436 bytes; shortened Network DSR | Same 436 bytes |
| Locality reply 6, offset 636 (outside archive) | Exact 128 bytes with the wire reverse bit set. Canonical `192.0.2.10 → 198.51.100.4` has 0/1 packets, 0/42 bytes, locality 0/2 with both scores present. | Original 128 bytes, identical | 124 bytes; reverse bit clear, destination-only meter, locality 0/2 |

Both focused Reader cases returned `None` on the pre-change build. Both passed after the change. A fresh macOS replay with sensor `d1f50c1d46c424a1e6fac97270925e7a9bf421c6` also reproduced the 128-byte reply and its normalized values.

**Tested revision:** `argus-clients-5.2.0.rc` at `56f9af2ce710a4d152c3632b5623f0dd58bc419f` plus the working-tree changes. Git blobs: `common/argus_client.c` `e9583e805a643980580b42bc19dcb120e3b28c9f` (compact jitter); `common/argus_radsrs.c` `b52c1749b43ebc357713e25cc8dfa7ce9c69c9ed` (includes cap removal); `include/argus_radsrs.h` `35bea8a76f22b3a10e08f98aeff885ffce9eba2a`; `pythonlib/argusPython_reader.c` `e40639ac686d4cfecad3fc9c9c1354f191474b1e`. Each build used its own binaries and extension, an empty `HOME` for qualification, and `-X` for the C inspector and relay.

| Build | Configure command | Result |
| --- | --- | --- |
| macOS 27.2.1 arm64, Apple clang 21.0.0, Python 3.12.10 | `PYTHON=/Library/Frameworks/Python.framework/Versions/3.12/bin/python3 ./configure --with-readline=/opt/homebrew --with-libmaxminddb --with-pythonlib` | All 14 Reader tests, C unit checks, C inspector file/loopback and both relay modes passed |
| Debian 12 aarch64 container, GCC 12.2.0, Python 3.11.2 | `PYTHON=/usr/bin/python3 ./configure --with-pythonlib=yes` | Same checks passed |

To repeat from the tested source, configure as above, then run:

```sh
make -j6
export HOME=$(mktemp -d)
make -s -C pythonlib test
sh security-review/regression-tests/test_radium_modified_input.sh
sh examples/radsrs/test_radsrs.sh
# Standalone C test compile: CPATH=/usr/include/tirpc on the Debian build.
CPATH=/opt/homebrew/include LIBRARY_PATH=/opt/homebrew/lib sh security-review/regression-tests/test_c_unit_hardening.sh
```

## Diagnosis before the inspector change

**All 36 flags mark a real change.** All 36 are native v5 ARP flows with an oversized Network DSR. None underwent direction correction, lost a defined ARP field, or lost its original input bytes at the inspector callback. There is a confirmed discrepancy with the inspector's documented lossless wire view. The decoder and the inspector have different dispositions below.

| Input / first flag-setting operation | Count | Representative (zero-based sequence, file offset, wire length) | Disposition of the transformation |
| --- | ---: | --- | --- |
| B001 archive: bound the Network DSR to the canonical slot and reduce its length | **36** | **54**, **41,476**, **484 B**; v5 FAR, IPv4 ARP, Flow subtype `0x06`, Network subtype `0x10` | **Expected behavior.** Real truncation; the known ARP payload survives. No false flag or incorrect directional field found. |
| B001 locality fixture: normalize a reverse-marked ARP reply to request-key order | **1, separate** | **6**, **636**, **128 B**; v5 FAR, IPv4 ARP, Flow subtype `0x46` | **Expected behavior.** A different setter. The one packet and both qualified locality scores end up on the correct endpoints. |

**Archive total: 36.** With each of `RA_RECORD_CORRECTION=no` and `yes`, C produced the same complete JSON sequence: 10,970 records, 10,934 `exact_native_v3_v5` and 36 `unavailable`. Python's default Reader/CLI matched. Every available raw record matched its input slice; every withheld record had `raw_base64: null`, `dsrs: []` and Python `record.raw is None`. The probe observed the correction switch as `0` and `1` respectively. For both settings and both inputs, the validated length equaled the original length on every callback; concatenating `input->ArgusOriginal` reproduced the file byte for byte.

Affected archive sequences: `54, 62, 63, 117, 166, 179, 180, 239, 244, 252, 256, 287, 465, 479, 647, 746, 747, 1292, 1350, 1778, 2002, 2003, 2185, 2333, 2490, 2956, 3489, 3493, 3764, 4034, 5104, 5109, 5112, 5113, 10491, 10492`.

## What changed

**Archive.** In [`ArgusGenerateRecordStruct`](../../../common/argus_client.c#L2899-L2908), ARP takes the default Network DSR branch. At entry to the length adjustment the bounded copy has the wire header `30 10 00 2c`. The branch writes `0x20` (32 words, `sizeof(canon->net) == 128`) into the canonical header and sets `ARGUS_RECORD_MODIFIED` at line 2906. For every withheld ordinal, the trace was **flag 0 / 44 words → flag 1 / 32 words → callback 1 / 32 words**. The walker still advances by the original DSR length. The original record header and `relayValidatedLen` both say 484 bytes for record 54.

At byte 228 of record 54 the 176-byte DSR contains responder MAC `b0:be:83:80:db:82`; this survives the copy. The [defined ARP body](../../../include/argus_out.h#L395-L398) is six address bytes and two padding bytes. In **all 36**, the discarded 48 bytes equal the record's separate 20-byte MAC DSR followed by 28 zero bytes. They are not all padding, nor is the embedded copy a top-level DSR. On 54, the next real DSR starts at 404 and the real MAC DSR at 440. Before and after the operation the flow is `192.168.1.1 → 192.168.1.108`, each way 1,744 packets / 73,248 bytes / 24,416 app bytes. Across all 36, the final addresses and directional counters agree with the wire Flow and Meter fields; none has a Locality DSR. The inspectors print `decoded_union: false` for this Network subtype; that is not evidence of a missing responder in memory.

**Locality comparison.** The second ARP flow's Network DSR is only 12 bytes (`30 10 00 03`); it never takes the shortening branch. The [ARP caller](../../../common/argus_client.c#L4324-L4342) saves the Flow DSR, calls `ArgusReverseRecord`, restores the Flow DSR and clears `ARGUS_REVERSE`. The first flag write is [in `ArgusReverseRecordWithFlag`](../../../common/argus_util.c#L5739-L5749), after the [address](../../../common/argus_util.c#L5390-L5406), [meter](../../../common/argus_util.c#L5513-L5531) and [locality](../../../common/argus_util.c#L5713-L5733) swaps. The wire key stores the requester **H** = `192.0.2.10` first and the responder **R** = `198.51.100.4` second. With the reverse bit, wire meters and locality are in reported **R → H** order, as the [sensor specifies](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/argus/ArgusLocality.c#L195-L214). The capture contains one 42-byte Ethernet frame for this reply, from R to H.

| Stage | Flow subtype; SPA, TPA | Source/dest packets; bytes | Source/dest locality | Modified |
| --- | --- | --- | --- | ---: |
| Wire / canonical before reversal | `46`; H, R | 1/0; 42/0 | 2/0 | 0 on entry |
| Inside reversal, at the flag write | `06`; R, H | 0/1; 0/42 | 0/2 | 0 → 1 |
| After flow restore / at callback | `46` then `06`; H, R | 0/1; 0/42 | 0/2 | 1 |

Both locality bits are present throughout (`qual=3`): H has a **qualified zero**, R has score 2 and sent the packet. Restoring the flow key is not a no-op on the record. Original and validated lengths are both 128. Turning correction on changes none of these inspector readings.

## Inspector contract and relay decision

* **Inspector: confirmed documentation/behavior mismatch.** The [`radsrs` guide](../../../examples/radsrs/README#fidelity) describes `record.raw_base64` and `dsrs` as the original wire view alongside the canonical view. The [Python guide](../../../pythonlib/README.md#inspect-individual-records-with-run) describes an owned `record.raw` when available, otherwise `None`; `exact_native_v3_v5` identifies original native bytes. In fact the [shared accessor and fidelity function](../../../common/argus_radsrs.c#L1652-L1706) reject the modified scratch record and label the resulting **absence** `unavailable`. Passing the saved frame directly to the fidelity function with the flag still set yields `derived_current_format` instead. [Reader](../../../pythonlib/argusPython_reader.c#L473-L498) uses both. These are deliberate shared-accessor semantics, also [unit tested](../../../security-review/regression-tests/test_c_unit_hardening.sh#L315-L341). No bytes went missing from the saved input; the 48-byte suffix is absent from the *canonical* Network DSR.
* **Relay: expected fallback under its current gate.** [`radium`](../../../clients/radium.c#L701-L715) also checks the modified bit independently. Only eligible native v5 FARs, without correction, time adjustment or stripping, and with no analytics or just the supported labeler, can use the accessor for original-wire forwarding. It can merge supported metadata edits; otherwise [the output path serializes the canonical record](../../../common/argus_output.c#L143-L169). In **file-to-file** runs, archive 54 became **436 bytes** with either correction setting: just the two length changes and the missing 48 bytes. All 36 correction-off relay flows retained the canonical Network prefix and their separate Flow, Meter and MAC DSRs. In contrast, the [native relay exception](../../../common/argus_client.c#L4324-L4336) left locality 6 eligible with correction off: **128 bytes identical**. With correction on the relay generated **124 bytes**, reverse bit clear, destination-only meter `10 01 0a 02` (1 packet / 42 bytes) and locality `0/2`. Reading it back preserved the endpoint associations. The [release note](../../../RELEASE_NOTES.md#5-wire-preserving-radium-relay--client-malleable-metadata-semantics) should not be taken as evidence that this oversized legacy DSR passed through unchanged.

**Recommendation.** To honor the inspector's documented wire view, copy validated native input during the callback, before the scratch buffer is reused. Label the provenance of *those bytes* independently of canonical modification; retain record identity, bounds, full-frame validation and source checks. Keep the modified flag and the relay's forwarding decision. If withholding is preferred, document that a complete saved native frame can still produce `unavailable`. Whether oversized legacy tails should ever be forwarded unchanged is a separate relay policy decision; there is no evidence these 48 bytes are an additional defined ARP field.

**Smallest regression for the documented inspector behavior:** the opening 128-byte MAR plus archive slice `[41476, 41960)`. For the second JSON object, both inspectors should return `exact_native_v3_v5`, the exact 484 input bytes (also `Reader.raw`), and all 12 wire DSRs including the 44-word Network DSR at byte 228. The canonical Network header should still say 32 words and the record should still be modified. This distinguishes original capture from reserialization; a 436-byte relay image cannot pass it. For relay isolation, retain the locality comparison above as a two-setting control.

## Pre-change reproduction on macOS

Branch `argus-clients-5.2.0.rc`, HEAD `56f9af2ce710a4d152c3632b5623f0dd58bc419f`. On entry: modified `common/argus_client.c`, `common/argus_radsrs.c`, `pythonlib/test/test_reader.py`, `development/releases/5.2.0/compatibility.md`; untracked `development/releases/5.2.0/phase3-legacy-raw.md`. Built from HEAD plus the first three files in a fresh directory, not from installed commands. macOS 27.2.1 / Darwin 27.2.0 arm64, Apple clang 21.0.0, Python 3.12.10, XDR enabled. Decoder and accessor blob IDs were `e9583e805a643980580b42bc19dcb120e3b28c9f` and `b7424488d5e70a7809a1238a3851b84146858103`. Both targeted regressions passed before the count comparison. Built `bin/radsrs` SHA-256: `5e8e9eaf2bfe6e53084f62baf948647593b039712a145a38e8a0b01c1ff2e3c6`; its build's `_argusPython` extension: `e99cfddcd6b45ccfcbd46eeb864f58bf5b1693d35b5edc941c8716675da69b1d`.

<details>
<summary>Build, compare input bytes, trace the first writes and repeat the file relay</summary>

```sh
set -eu
root=$PWD; d=$(mktemp -d); mkdir "$d/src" "$d/home"
git archive 56f9af2c | tar -x -C "$d/src"
cp common/argus_client.c "$d/src/common/"
# Recreate the baseline accessor with only the 1 KiB cutoff removed.
git show 56f9af2c:common/argus_radsrs.c | sed '/(length > 1024) ||/d' > "$d/src/common/argus_radsrs.c"
cp pythonlib/test/test_reader.py "$d/src/pythonlib/test/"
git show 62f56ac870ae01c978218bfaa590ebc2b162a4ec:pythonlib/test/argus.2024.01.09.out > "$d/legacy.argus"
cp /private/tmp/argus-client-baseline.McFZrf/locality.argus "$d/"  # retained B001 sensor output
cd "$d"
echo 'f3282451d129c5e137a3a1db2b2e6a8107c72a8a78d30a3fcee594c11b95e8ad  legacy.argus' | shasum -a 256 -c -
echo '83a7b338c1b8ddc075d6b910f9c82a35d920b852c60baaacd8adf1c7e38a6b0d  locality.argus' | shasum -a 256 -c -
py=/Library/Frameworks/Python.framework/Versions/3.12/bin/python3
(cd src && PYTHON="$py" ./configure --with-readline=/opt/homebrew --with-libmaxminddb --with-pythonlib && make -j6)
export HOME="$d/home" PYTHONPATH="$d/src/pythonlib"
for k in radsrs_compact large_archive_record; do
  (cd src && "$py" -m unittest discover -s pythonlib/test -p test_reader.py -k "$k")
done
"$py" -c 'from pathlib import Path; b=Path("legacy.argus").read_bytes(); Path("large.argus").write_bytes(b[:128] + b[18224:21916])'
src/bin/radsrs -X -r large.argus | jq --seq -r .record.raw_base64 | while read -r raw; do printf %s "$raw" | base64 -D; done > large.saved
cmp large.argus large.saved
printf 'RA_RECORD_CORRECTION=no\n' > no.rc; printf 'RA_RECORD_CORRECTION=yes\n' > yes.rc
sh "$root/development/releases/5.2.0/phase3-modified-probe.sh"
for input in legacy locality; do
  "$py" src/examples/radsrs/radsrs.py -r "$input.argus" > "py-$input.seq"
  for mode in no yes; do
    src/bin/radsrs -X -F "$mode.rc" -r "$input.argus" > "c-$input-$mode.seq"
    cmp "py-$input.seq" "c-$input-$mode.seq"
    probe/radsrs -X -F "$mode.rc" -r "$input.argus" > "$input-$mode.saved" 2> "$input-$mode.trace"
    cmp "$input.argus" "$input-$mode.saved"
  done
done
grep ' callback ' legacy-no.trace  # all 36 ordinals and starting offsets
jq --seq -r .fidelity c-legacy-no.seq | sort | uniq -c
```

To regenerate the locality flow elsewhere, run `python3 security-review/regression-tests/fixtures/locality.py "$empty_dir"` from [sensor `d1f50c1d`](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/fixtures/locality.py). Use its `locality.argus` instead of the retained copy and compare the **flow** checksum (MAR timestamps may differ): `dd if=locality.argus bs=1 skip=636 count=128 2>/dev/null | shasum -a 256` gave `9d7455b7f7bb518f96f51d6bc678782283bcf74887654dfd83a85fdfb5a50e73`. For the byte comparison and representative relay runs, continue in `"$d"`:

```sh
"$py" - <<'PY'
import base64, json
from pathlib import Path
from argusPython import Reader
for name, start, length in [('legacy', 41476, 484), ('locality', 636, 128)]:
    path = Path(name + '.argus')
    with path.open('rb') as wire, Reader() as reader:
        def check(record):
            header = wire.read(4)
            size = 4 * int.from_bytes(header[2:4], 'big')
            assert size >= 4
            frame = header + wire.read(size - 4)
            assert len(frame) == size
            doc = json.loads(record.json_seq[1:])
            assert doc['fidelity'] == record.fidelity
            raw = doc['record']['raw_base64']
            if record.fidelity == 'exact_native_v3_v5':
                assert record.raw == frame == base64.b64decode(raw, validate=True)
            else:
                assert record.fidelity == 'unavailable' and record.raw is None
                assert raw is None and doc['dsrs'] == []
        reader.add_file(str(path))
        reader.run(check)
        assert wire.read(1) == b''
    data = path.read_bytes()
    Path(name + '-one.argus').write_bytes(data[:128] + data[start:start+length])
PY
for input in legacy locality; do
  for mode in no yes; do
    src/bin/radium -X -F "$mode.rc" -r "$input-one.argus" -w "$input-$mode.relay"
    src/bin/radsrs -X -r "$input-$mode.relay" | jq --seq 'select(.record.type == "flow") | .record.length_bytes'
  done
done
```

</details>
