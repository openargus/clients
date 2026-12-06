# Argus Clients Release Notes

For the complete commit history, see `git log` or <https://github.com/openargus/clients/commits>.

---

## Argus Clients 5.2.0 (2026-12-04)

**Argus Clients 5.2.0** is a feature, security-hardening, and reliability release of the OpenArgus flow-analysis suite, released alongside **Argus 5.2.0**. It preserves full **Argus v3/v5** wire compatibility (`ARGUS_VERSION_5`, MAR `5.2`) while adding IEC 62439-3 Parallel Redundancy Protocol (PRP) decoding, filtering, and aggregation, flow creation-time (`ctime`) and total-duration (`tdur`) analytics, a lossless wire-and-canonical JSON inspector (`radsrs` in C and `pythonlib`), wire-preserving `radium` relay serialization, cleaned-up netspatial locality and group (`sgrp`/`dgrp`) labeling, and comprehensive parser/server security hardening backed by an automated regression and fuzzing test suite.

### Highlights & New Features

#### 1. Parallel Redundancy Protocol (PRP) Support (IEC 62439-3)
- **PRP MAC-v2 Decoding & 64-Bit Canonical Aggregation (`ARGUS_MAC_DSR_V2`)**:
  - Decodes compact 17-word sensor `ARGUS_MAC_DSR_V2` (`type=0x42`, `subtype=0x02`) records—as well as historical pre-pairing 11-word and 15-word layouts—and promotes per-direction 32-bit LAN A / LAN B packet totals and matched-pair counts into a 23-word 64-bit client canonical form (`struct ArgusMacV2Struct`).
  - Aggregates directional flags, 64-bit LAN A / LAN B packet totals, matched-pair counts, and signed microsecond inter-LAN arrival skew sums across `racluster` merges, and swaps both PRP directions and `ARGUS_MAC_SRC_PRP` / `ARGUS_MAC_DST_PRP` qualifier bits under `rmon` reversal.
  - Repairs malformed-only `ARGUS_MAC_DSR_V2` extensions lacking any valid LAN A/B frames back to the 5-word `ARGUS_MAC_DSR_BASE` layout when rewriting records.
- **PRP Supervision Frame Decoding & Role-Preserving Merging (`ARGUS_NETWORK_SUBTYPE_PRP`)**:
  - Decodes fixed 11-word `ARGUS_NETWORK_SUBTYPE_PRP` (`type=0x30`, `subtype=0x46`) supervision DSRs, including supervision version (`p0` / `p1`), sequence, path, duplicate-discard / duplicate-accept mode, reporter source MAC, separated unauthenticated role claims (`claimed_node_a`, `claimed_node_b`, `redbox`, `vdan`), and `TRUNCATED` / `MALFORMED` / `CLAIM_CONFLICT` flags.
  - Preserves unauthenticated role identities across `racluster` aggregation (setting `CLAIM_CONFLICT` on conflicting observations rather than overwriting claims) and leaves reporter/claimed MACs unswapped under `rmon`.
- **PRP Filter Primitives (`ra.1`)**:
  - Added BPF-style record filter keywords **`prp`** (supervision or counted LAN A/B trailer), **`proto prp`** (supervision frames, including malformed/truncated), and **`lan_a`** / **`lan_b`** (observed PRP LAN presence in either direction).

#### 2. Flow Creation Time (`ctime`) & Total Duration (`tdur`) Analytics (`ARGUS_CONTEXT_DSR`)
- Added client decoding, byte-order conversion, serialization, and `racluster` preservation for `ARGUS_CONTEXT_DSR` (`type=0x52`, `struct ArgusContextStruct`).
- Added **`ctime`** (flow creation timestamp) and **`tdur`** (total elapsed duration from `ctime` to last-seen timestamp) fields for printing (including formatted timestamps and JSON/D3 output), sorting (`rasort`), histogramming (`rahisto`), and metric analytics across periodic status intervals.

#### 3. Wire-Fidelity JSON Inspector (`radsrs`) & `pythonlib` `Reader` Overhaul
- **`radsrs` Diagnostic Client (`examples/radsrs/`)**:
  - Added `bin/radsrs` and `examples/radsrs/radsrs.py` to emit lossless RFC 7464 JSON Text Sequences (`application/json-seq`) combining Base64 raw wire records (`record`), wire-order DSR arrays (`dsrs`), and decoded `ArgusRecordStruct` views (`canonical`), with explicit native vs. derived fidelity tags.
- **`argusPython.Reader` (`pythonlib/`)**:
  - Added an in-process C/SWIG `Reader` API supporting per-record callbacks (`record.raw`, `record.json_seq`), bounded columnar NumPy batches (`run_batches()`), file and `argus-tcp://` streaming inputs, and automatic local filter fallback when remote filter negotiation is rejected.

#### 4. Flow Directionality & State Formatting Enhancements
- Added **`ndir`** (`ArgusFetchNdir()`) numeric directionality support for filtering, sorting, and metric expressions, alongside Gerth role direction indicators and signed `%d` decimal formatting for the **`dir`** field and configurable format specifiers for the **`state`** field.

#### 5. Wire-Preserving `radium` Relay & Client-Malleable Metadata Semantics
- **`radium` Native V5 Relay Preservation**:
  - Enabled `ArgusRelayNativeV5` in `radium` so sensor-generated DSRs are relayed byte-for-byte from the original wire record while re-serializing only the 5 client-malleable enrichment DSRs (`COCODE`, `LABEL`, `ASN`, `GEO`, `LOCAL`) when modified.
- **Netspatial Locality, Group (`sgrp`/`dgrp`), & Fill-if-Empty Labeling**:
  - Defined composite flow locality as `loc = min(sloc, dloc)` via `ArgusResolveLocality()` across printing, sorting, and metric fetchers, treating wire locality scores as unsigned `0–255` values.
  - Simplified `ralocality.conf` syntax to `IP_Address  Locality_Score  Group` so locality labeling populates `local` (`sloc`/`dloc`) and hierarchical `sgrp`/`dgrp` classifications without colliding with `ASN` DSRs or appending redundant `sloc=`/`dloc=` strings to `LABEL` DSRs.
  - Enforced **fill-if-empty** semantics by default across `ralabel` locality (`RALABEL_LOCALITY_OVERWRITE=no`) and MaxMind GeoIP / GeoIP2 `GEO` and `ASN` labelers so upstream sensor or relay annotations are preserved unless explicit overwrite is configured.
  - Fixed `sgrp`/`dgrp` group regex matching (`-M group=...`), ARP target protocol address (`arp_tpa`) locality lookup, `:`-delimited `sgrp=`/`dgrp=` label extraction, and memory cleanup when printing group fields.

### Security & Parser Hardening

- **Disabled Unauthenticated Remote `FILE:` Command (`F-CL-49`)**: Disabled the `FILE:` control-channel command in the client/relay output server (`common/argus_output.c`) so remote connections to `radium` (or `argus`) cannot request arbitrary server-side file reads.
- **Eliminated `popen()` Shell Injection in Transparent Decompression (`F-CL-50`)**: Replaced unescaped shell-command construction when reading `.gz`, `.bz2`, and `.Z` `.argus` archives in `ArgusReadConnection()` so crafted filenames cannot inject shell commands.
- **Fixed MAR-Reader Short-Read / EOF Infinite Loop (`F-CL-51`)**: Fixed `ArgusReadConnection()` handling of truncated initial Management Audit Records (MARs) and premature EOF so clients exit cleanly instead of spinning indefinitely.
- **Record & DSR Bounds Hardening**: Fixed DSR alignment and record-corruption bugs during parsing and output serialization, immediate-DSR and `ENCAPS` DSR length/offset missteps, and corpus-fuzzing findings across `ArgusHandleRecord()`.

### Reliability & Bug Fixes

- **`radium` output rotation ([#46](https://github.com/openargus/clients/issues/46))**: `radium` now writes the initial Management Audit Record (MAR) to each new Argus output file after rotation, so `ra` can read the flows that follow. Verified on Debian across two consecutive rotations with synthetic flows and no `radium` restart.
- **TCP Retransmission Printing**: Fixed `retrans`, `sretrans`, and `dretrans` formatters to read TCP performance DSR retransmission counters rather than inspecting only UDT DSRs.
- **Scale-Aware Jitter DSR Merging**: Normalized millisecond- and second-scaled Jitter DSRs to microseconds prior to `racluster` aggregation, preserved directional qualifier bits, and widened intermediate sample-count arithmetic to avoid overflow.
- **`racount` OOM / JSON Merge Leak & WLAN Protocol Tallying**: Fixed a JSON metadata-merging memory leak in `json_merge_value()` that caused out-of-memory faults in `racount` (and `racluster`) on large JSON-annotated streams, isolated `ARGUS_TYPE_WLAN` flow aggregation from `ARGUS_TYPE_ETHER` fallthrough in `racount`, and widened the EtherType tally loop across the full `0x10000` protocol table.
- **`ratimerange` Empty-Input Handling & `rabehave` Baseline Docs**: `ratimerange` exits successfully without printing a range when no records match or the input contains only the initial MAR. Documented `-M baseline=<flowFile>` in `rabehave.1`.

### Build, Packaging, CI & Documentation

- **Build & Packaging**:
  - Fixed the top-level and nested examples `install` loops so sub-make failures abort immediately (`F-CL-52`), and resolved `offsetof()` portability via `<stddef.h>`.
  - Updated `VERSION`, `configure.ac` / `configure`, `include/argus_def.h` / `include/argus_main.h` (`MINOR_VERSION_2`), `Makefile.in` (`DISTFILES` and `docdir` `share/doc/argus-clients-5.2`), `lib/argus-clients.spec.in`, `bin/argusclientbug`, and all 41 man pages under `man/man1/`, `man/man5/`, and `man/man8/` for `5.2.0`.
  - Replaced the legacy `ChangeLog` stub with `RELEASE_NOTES.md` (with full commit history tracked via `git log`), and added a top-level `README.md`.
- **Automated Regression & Fuzz Testing**:
  - Added deterministic security and protocol regression scripts (`security-review/regression-tests/run_all.sh`) and an ASan/UBSan `ArgusHandleRecord()` fuzz harness and corpus (`security-review/fuzz/`), wired into GitHub Actions CI alongside `pythonlib` tests and CodeQL v4.

### Upgrade & Compatibility Notes

1. **Wire Format & Interoperability**: Top-level framing remains `ARGUS_VERSION_5` (`0x05`) with generated MAR version `5.2`. `argus-clients` `5.2.0` reads legacy Argus v2/v3 and existing `5.0.x` archives and live streams transparently while decoding the new `5.2` `ARGUS_MAC_DSR_V2`, `ARGUS_NETWORK_SUBTYPE_PRP`, and `ARGUS_CONTEXT_DSR` extensions emitted by `argus` `5.2.0`.
2. **`ralocality.conf` Format & Overwrite Defaults**: Netspatial locality configurations now follow `IP_Address  Locality_Score (0-255)  Group (optional)` without an inline `ASN` column (use `RALABEL_ASN` / MaxMind ASN databases for Autonomous System labeling), and default to fill-if-empty (`RALABEL_LOCALITY_OVERWRITE=no`). Set `RALABEL_LOCALITY_OVERWRITE=yes` in `ralocality.conf` if downstream `ralabel` stages should overwrite pre-existing `local` DSR scores.
3. **Remote `FILE:` Command Disabled**: Downstream workflows that relied on the undocumented `FILE:` server command over a `radium` socket must switch to standard `-r` local archive reads or live streaming feeds.
