# Security-review regression tests (clients repo)

This directory holds small, targeted regression tests for specific fixes made during the
2026-09 clients-repo security review follow-on (see `../findings-log.md`,
`../SECURITY-REVIEW-REPORT.md` Section 11, and `../STATUS.md`). It follows the same pattern as
the sensor repo's own `security-review/regression-tests/` directory (`lib.sh` copied verbatim),
kept separate from `../fuzz/`, which fuzzes/replays a corpus against the single
`ArgusHandleRecord()` choke point and does not exercise these code paths (client-connection
command dispatch, decompression subprocess invocation, MAR-record EOF handling).

## What is (and isn't) covered here

- **F-CL-49** (unauthenticated remote file-read via the `FILE:` client command): covered by a
  **static source-code check** (`test_file_command_disabled.sh`), not a dynamic network-level
  test, unlike the other two. The fix disables the command outright (dispatch-table entry set
  to `NULL`, handler body commented out) rather than adding validation to a still-live code
  path, so the strongest test of a live radium/argus-B session is a manual one (see that
  script's header comment for the interactive verification actually performed during this
  fix's review, and why a full end-to-end network harness isn't reproduced here). If the
  dispatch-table entry or handler body is ever restored, this test fails immediately.
- **F-CL-50** (popen shell injection via a double-quoted filename during decompression) and
  **F-CL-51** (infinite loop on EOF/short-read in the MAR-record reader): both deterministic,
  functional bugs with real end-to-end pass/fail regression tests (`test_decompression_filename_injection.sh`,
  `test_mar_reader_eof_handling.sh`) that reproduce the original bug's exact conditions against
  the real, built `bin/ra` and check for the fixed behavior.

**F-CL-52** (Makefile install: missing `set -e`) is not covered by a test in this directory,
consistent with the sensor repo's own precedent for its equivalent finding (F-49): it was
verified via `make`-level fault injection, not a program input, and doesn't fit this directory's
per-fix-test pattern.

- **Jitter DSR scaling**: `test_jitter_scale_merge.sh` verifies that millisecond and second
  Jitter DSRs normalize to microseconds before client aggregation, and that merged source and
  destination statistics retain their direction qualifiers.
- **PRP MAC-v2 decoding**: Pre-pairing records (11 or 15 words) retain their LAN totals;
  `radsrs` reports `matched_pairs` and `skew_sum_us` as null when not measured.
  `test_radsrs_prp_mac_v2.sh` covers both older layouts and runs `radsrs` against a
  sensor-produced compact MAC-v2 fixture and verifies the decoded directional flags and LAN
  packet totals, matched pairs, and signed skew sums. It also checks client promotion to its 64-bit canonical form, raw `ra`
  pass-through, generated-record aggregation/serialization, and `rmon` reversal of both PRP
  directions and their qualifier bits.
- **PRP supervision decoding**: `test_radsrs_prp_supervision.sh` builds fixed-size Network
  DSR fixtures and verifies byte-order conversion, JSON role visibility, exact-length
  canonicalization, raw pass-through, role-preserving `racluster` conflict behavior, and
  `rmon` non-reversal of reporter/claimed identities.
- **Netspatial locality & group (`sgrp`/`dgrp`) labeling**: `test_locality_and_groups.sh`
  verifies `ralocality.conf` parsing, `RaLocalityLabel` `sloc`/`dloc` and `loc = min(sloc, dloc)`
  scoring without `ASN` or `label` side effects, fill-if-empty vs. `RALABEL_LOCALITY_OVERWRITE=yes`
  behavior, ARP `arp_tpa` destination locality lookup, `:`-delimited `sgrp=`/`dgrp=` label
  extraction, and `-M group=...` regex filtering. It also runs `test_locality.py` to check
  numeric and symbolic `ra` output for sensor and historical site interpretations and how
  `rasort` orders `sloc`, `dloc` and the combined `loc` across unsigned endpoint scores
  0–255 and absent endpoints in both directions. It checks the wire qualifiers and
  default score of 2 when `ralabel` and `radium` create or complete a locality DSR.
- **C unit hardening suite**: `test_c_unit_hardening.sh` compiles and runs ASan/UBSan C unit
  harnesses against `lib/argus_*.a` covering DSR wire/canonicalization bounds (`ENCAPS`, `ARP`,
  `RARP`, `LABEL`, `LOCAL`, `DATA`, `JITTER`), `radsrs` raw-record validation and country-code
  formatting, `argus_json` parsing/vector/merge ownership, `ArgusFilterCompile` syntax-error
  sentinel handling, and `ArgusReadConnection` `ArgusNoPopen` decompression blocking.
- **CLI signal, grep, and Radium relay hardening**: `test_cli_hardening.sh` verifies that
  `bin/ratimerange` exits cleanly on `SIGTERM` when reading an idle live stream with zero flow
  records, `bin/ragrep -f` handles backslash-continued and `>16 KiB` expression lines without
  buffer overruns, and `bin/radium` with `RADIUM_CLASSIFIER_FILE` merges `LOCAL`/`LABEL`
  metadata DSRs while preserving immutable sensor flow and metric fields.

## Running locally

```sh
./configure
make -j4
sh security-review/regression-tests/run_all.sh
```

`run_all.sh` runs every `test_*.sh` script in this directory against the already-built `bin/ra`
and reports a final pass/fail summary. Each script can also be run standalone; see the comment
header in each file for what it checks and why.

## Fixtures

`fixtures/valid_v5_record.argus` is a small (316-byte), synthetic Argus v5 data file generated
locally by running the sensor's own `bin/argus -r <tiny public pcap> -w <out>` against one of
the sensor repo's own public, BSD-licensed pcap fixtures (`lsp-ping-timestamp.pcap`, from
tcpdump's public test corpus) -- it contains no real, captured, or otherwise sensitive network
data, only a single synthetic UDP flow record. Test scripts derive gzip/bzip2-compressed and
truncated copies of it at runtime (into a scratch temp directory, never committed) as needed;
only this one base file is committed here.

`fixtures/prp_mac_v2.argus` is likewise synthetic: it is emitted by
`~/Saber/argus/argus/bin/argus` from deterministic PRP-1 Ethernet frames.  It contains no
captured traffic and contains the sensor's compact 17-word MAC-v2 DSR. It is retained so the
radsrs MAC-v2 decoder is covered in CI without requiring a sibling sensor checkout.
