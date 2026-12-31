# Argus Clients 5.2.0 release alignment

| Phase | Completion criterion | Status |
| --- | --- | --- |
| 1. Establish compatibility baseline | Pin both checkouts, index the full sensor handoff and compare three archive/reader pairings. | B001 reader comparisons and B002 inspector baseline recorded |
| 2. Resolve observed discrepancies | Reproduce locality reversal, IPv6 Metric counter widths and ICMPv6 identifier display on clean builds. Attach independent verification to each disposition. | Closed on macOS and Linux (B003). Linux matrix, echo and counter checks passed. Stock Linux locality passed with interface discovery enabled (2026-12-22). |
| 3. Qualify capabilities | Complete the register below across the applicable read, filter, aggregate, label, rewrite and relay paths. Verify C and Python inspectors. | Closed for this candidate: C01–C21 dispositioned below, including the C07 maintainer acceptance and C16 macOS regression. |
| 4. Qualify distribution | Test the installed source archive on macOS and Linux, including sustained processing, compatibility and migration documentation. Record final sensor and client checksums, exceptions and reviewer decision. | The pinned archive from `9d7a7a62` passed build, staged installation and sustained replay on [macOS arm64](phase4-distribution.md#pinned-release-candidate) and [Linux x86_64](phase4-distribution.md#linux-x86_64-archive-replay). macOS also passed the migration display check. **Closed 2026-12-23.** The maintainer [accepted the pinned tarball as the 5.2.0 release candidate](phase4-distribution.md#reviewer-decision) with the C07 post-release field check retained. |

## Python client qualification

Track each Python program delivered with the release by its user-facing command, library APIs, supported inputs and distribution path. The first entry is [radsrs.py](../../../examples/radsrs/radsrs.py). It uses `argusPython.Reader` for file, stdin and native TCP input, applies a local filter and writes each record's `json_seq` to stdout.

| Phase | Evidence required for radsrs.py |
| --- | --- |
| 1 · Baseline | Run the Python and C inspectors on the same older archive and current sensor fixture. Record the interpreter, extension build, commands and record counts. Check decoded fields against fixture expectations and native raw bytes against the input. |
| 2 · Discrepancies | For relevant findings, compare sensor bytes, Python Reader output and both commands' output to identify where the discrepancy first appears. Retain a reproducer for each confirmed difference. |
| 3 · Capabilities | Exercise the [Reader tests](../../../pythonlib/test/test_reader.py) and the actual Python CLI with files, piped stdin, native TCP and local filters. Check record selection, RFC 7464 framing, DSR order, canonical values, error reporting and exit status. Compare shared behavior with C using equivalent inputs and options. |
| 4 · Distribution | On macOS and Linux, unpack the release archive, build and install pythonlib with the documented interpreter, then run the distributed script outside the source checkout. Verify the documented invocation and capture the interpreter and module path alongside the result. |

B001 exercised the older archive with ra. B002 covers both inspectors. The [macOS](phase4-distribution.md#pinned-release-candidate) and [Linux](phase4-distribution.md#linux-x86_64-archive-replay) checks verified both inspectors with installed modules on locality, legacy and sustained file inputs from the pinned release handoff.

## B001 · December 22, 2026

Darwin 27.2.0 arm64. Sensor checkout d1f50c1d46c424a1e6fac97270925e7a9bf421c6 and clients checkout f5bfd3af6f2b0f761a7c21542198daeb73ac1e88. Existing executables were used. Clean-build provenance and final sensor artifact testing remain open.

| Executable | SHA-256 |
| --- | --- |
| bin/argus | 13d4782d5038c907c5767925e050116e9d7abaf5640d254bbadba87f9384b5c4 |
| ra 5.2.0.rc | 59ecbb5529bb4d59660703495c05dd3fdb66e7c3da54e3f18c452763b48a442b |
| ra 5.0.2 | a4f61ac5d1da5afb27d1a352606efce465144c1a1ce2bea836394771ab8db5b0 |

| Pairing | Expected | Observed |
| --- | --- | --- |
| RC reader on archive shipped at clients tag v5.0.4 | Match the released reader on addresses and directional packet counts | Both emitted 10,733 data lines with identical CSV |
| Released 5.0.2 reader on sensor RC | IPv6 matrix has distinct pairs with counts 2/1 and 1/0 | Both rows matched the fixture |
| RC reader on same sensor RC stream | Same addresses and counts | Identical CSV to 5.0.2. The generator also passed its wire and fill-only locality assertions with correction disabled. |

From the sensor root with adjacent clients checkout, set OLD_RA to the 5.0.2 reader. The legacy input SHA-256 is f3282451d129c5e137a3a1db2b2e6a8107c72a8a78d30a3fcee594c11b95e8ad. Selection covers IP records and the four printed fields.

```sh
set -eu
d=$(mktemp -d)
git -C ../clients show 62f56ac870ae01c978218bfaa590ebc2b162a4ec:pythonlib/test/argus.2024.01.09.out > "$d/legacy.argus"
RA_BIN="$PWD/../clients/bin/ra" RALABEL_BIN="$PWD/../clients/bin/ralabel" python3 security-review/regression-tests/fixtures/locality.py "$d"
for input in legacy.argus matrix6-Bidirectional.argus; do
    for version in old rc; do
        reader=../clients/bin/ra
        if [ "$version" = old ]; then reader=$OLD_RA; fi
        "$reader" -X -F /dev/null -n -r "$d/$input" -c , -s saddr,daddr,spkts,dpkts -- ip or ipv6 > "$d/$input.$version.csv"
    done
    cmp "$d/$input.old.csv" "$d/$input.rc.csv"
    shasum -a 256 "$d/$input.rc.csv"
done
```

Expected CSV SHA-256 including header and row order is ef336f1612a14c5147944ca36db752cda0367d189c4100d540792207dbd8b12c for the archive and ce24b7607fd19d9d3cc351720bb6964af9a1b6c5b66224ee6b44b160ec66d804 for the matrix.

## B002 · Clean macOS arm64 client build and Phase 2 triage

Built a fresh archive of clients `f5bfd3af` with `./configure --with-readline=/opt/homebrew --with-libmaxminddb --with-pythonlib` and `make -j6`. Sensor and legacy inputs are from B001. Python 3.12.10 loaded the in-tree extension (SHA-256 `1c2879056a6d6d27e2a6ee96a8f799d7811b3fb612e77c9dd18b86f9c3955561`).

For each B001 input, compared `bin/radsrs -X -r "$input"` with `PYTHONPATH=pythonlib python3 examples/radsrs/radsrs.py -r "$input"`. The JSON sequences matched byte for byte.

| Input | Independent check and outcome |
| --- | --- |
| Legacy archive | 10,970 records. All 7,485 available raw records matched the corresponding input bytes. Both inspectors reported unavailable fidelity for the other 3,485. The reason remains open. |
| IPv6 matrix | All four raw records reconstructed the complete input. Packet counts were 2/1 and 1/0. Both inspectors rendered the first canonical source as `b80d:120:0:100::9900:0` where the fixture expects `2001:db8:1::99`. Canonical address formatting is open. |

Used the sensor handoff's four-packet echo and alternating 5,000-packet UDP recipes. Read the inputs with `ra -F /dev/null -n -r "$input" -c , -s saddr,daddr,icmpid,spkts,dpkts,sbytes,dbytes`. Repeated after `racluster -X -r "$input" -w "$output"`.

| Phase 2 target | Clean-build observation |
| --- | --- |
| IPv6 metrics | Direct and aggregated reads agreed with the expected short echo counters (1 packet, 62 bytes) and wide UDP counters (2,500 packets each way, 235,000/315,000 bytes). IPv4 control passed with 185,000/265,000 bytes. |
| Echo identifiers | Direct reads gave 4660 and 22136. The aggregated file kept two flows and their counts but read back as 13330 and 30806. Identifier preservation remains open. |
| Endpoint locality | Repeated the sensor handoff's default ralabel rewrite. The IPv4 assigned-to-neighbor row read 1,0 in place of 0,1. The IPv6 neighbor-to-assigned row read 0,1 in place of 1,0. Endpoint preservation remains open. |

## B003 · Independent verification of f95d8420

Built a clean archive of clients `f95d8420` on macOS arm64 with the B002 configure options and Python 3.12. Reused the B001/B002 sensor inputs and commands.

| Check | Observed result |
| --- | --- |
| ICMPv6 echo aggregation | Direct and aggregated reads both returned IDs 4660 and 22136 with 2/1 and 1/0 packets and 124/62 and 62/0 bytes respectively. The committed echo regression passed. |
| IPv6 inspector addresses | C and Python emitted identical JSON sequences. Both canonical address pairs matched the sensor fixture, and the four raw records reconstructed the input exactly. The committed Python matrix regression passed. |
| Metric controls | IPv4 and IPv6 wide counters matched B002 before and after aggregation. |
| Site-configured ralabel rewrite | With the user resource file active, all four UDP rows differ from the B001 locality fixture. For 192.0.2.10 to 192.0.2.77 the input and correction-disabled rewrite both read 0,1, but the default rewrite read 1,0. For 2001:db8:1::99 to 2001:db8:1::10 the corresponding values were 1,0 and 0,1. The committed locality regressions passed. |

A follow-up with the same input and labeler policy verified that both `ralabel -X` and `ralabel -X -F /dev/null` preserve the original endpoint scores on all four UDP rows. Plain `ralabel` and `ralabel -F /dev/null` both produced the site-configured result. The active ~/.rarc specifies RA_LOCAL=/tmp/ralocality.conf, RA_LOCAL_CORRECT=yes and RA_LOCAL_DIRECTION=force:src. Use -X for the isolated release check.

To reproduce the site-configured comparison, follow the [sensor handoff rewrite commands](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/development/releases/5.2.0/client-handoff.md#endpoint-locality-client-release-action) with the clean client binaries. Compare the original input, the rewrite using the fixture's rarc, and the rewrite using /dev/null, reading all three with the fixture's rarc.

The shipped `support/Config/ralocality.conf` already sets `RALABEL_LOCALITY_OVERWRITE=no`. With `ralabel -X` and the B001 sensor locality input, the source address, destination address and both numeric scores matched the input on all four UDP rows, including qualified zeroes. As a control, changing only the overwrite option to yes in a temporary policy changed all three IPv4 rows to 5,5 and the IPv6 row to 1,1.

## B004 · Phase 3 locality

On the B003 macOS build, ran each of `radium` and `racluster` with `-X -F "$d/rarc" -r "$d/locality.argus" -w "$out"` using the B001 fixture directory. Read each output with `ra -X -F "$d/rarc" -n -r "$out" -c , -s saddr,daddr,sloc,dloc -- udp`. The radium file round trip preserved all four UDP rows and scores. The racluster output contained three rows, each retaining the original address-to-score association.

**Live TCP relay passed (Linux, 2026-12-22).** On `arc-argus01`, stock `radium` served the same locality fixture to `ra -S` and `radsrs.py -S` concurrently. The `ra` CSV matched all four direct UDP rows byte for byte; Python delivered all seven fixture flows in order with unchanged endpoints and locality. See the [commands and wire comparison](phase3-linux-relay.md). This closes the B004 live relay case, not all of C16 or Phase 3.

Replayed the same locality.pcap twice with sensor IDs 1 and 2, locality enabled, and interface assignments 192.0.2.10/24 and 192.0.2.77/24 respectively. For the UDP exchange from .10 to .77, racluster with `-m srcid saddr daddr proto sport dport` preserved two rows with scores 0,1 and 1,0 and one packet each way per sensor. Omitting srcid from the key produced one row with scores 0,0 and two packets each way. The result takes the lower observed score independently for each endpoint in this case.

Linux handoff: `bullawc1@arc-argus01:Saber.main/argus` contains sibling `argus` and `clients` directories. The operator reports that clean Linux builds passed C and Python matrix inspection (including raw reconstruction), ICMPv6 echo ID preservation through aggregation, and the short and wide counter controls. The initial locality check used a build with interface discovery disabled because the sandbox denied `getifaddrs()`. In the [2026-12-22 stock Linux locality rerun](phase2-linux.md#stock-linux-locality-rerun--2026-12-22), `getifaddrs()` succeeded outside the sandbox. With default direction correction and `RALABEL_LOCALITY_OVERWRITE=no`, stock `ralabel -X` preserved the stored scores by address across all 14 endpoint occurrences, including literal zeros and both blank non-IP fields.

## B005 · macOS Python stdin, local filters and raw fidelity

Used the B003 clean client build (f95d8420, Python 3.12.10) and the B001 locality.argus input. Ran the Python CLI with its in-tree extension using `-r locality.argus` and with the same input piped to `-r -`. For each filter, the complete RFC 7464 output matched byte for byte between file and pipe.

| Local filter | Records on each path | Exit |
| --- | --- | --- |
| None | 2 management and 7 flow records | 0 |
| udp | 4 flows | 0 |
| arp | 2 flows | 0 |
| tcp | 0 | 0 |
| this_filter_is_invalid | 0, invalid Argus filter expression on stderr | 1 |

A diagnostic build of C radsrs logged the original wire length, relayValidatedLen, input record identity and ARGUS_RECORD_MODIFIED at ArgusRadsrsGetRawRecord. Only the second ARP flow had the modified flag in the locality fixture. At offset 636 its original and validated lengths were both 128 bytes. The serializer withholds raw bytes for a modified record.

On the B001 legacy archive, the same checks accounted for all 3,485 unavailable records. The mutually exclusive counts were 3,412 with only a length mismatch, 30 with only wire length over 1,024 bytes, 7 with both length conditions, 32 marked modified only and 4 marked modified with a length mismatch. The cause of the archive length mismatches and the intended original-byte API contract for modified records remain open.

Follow-up at `56f9af2c`: the [archive raw-fidelity diagnosis](phase3-legacy-raw.md) traces every length-only mismatch to compact jitter decoding and verifies the original bytes at the callback. With the [decoder fix](phase3-legacy-raw.md#compact-jitter-fix-verification), C and Python recover all 3,412 records on macOS and Linux. The modified-record contract is a separate open question.

With both local fixes (jitter and the shared 1 KiB cap removal), the [modified-record trace](phase3-modified-raw.md) accounts for the remaining 36: all shorten a legacy ARP Network DSR, while the separate locality ARP reply normalizes direction. Both transformations retain the defined fields and the saved input bytes. The report distinguishes the inspector's documented wire view from radium's forwarding decision.

[Original-input acceptance](phase3-modified-raw.md#original-input-acceptance): on macOS and Linux, both inspector commands and the individual and batch Python APIs reconstructed all 10,970 B001 records byte for byte. Fidelity describes the raw bytes independently of canonical modification. Radium file forwarding matched the pre-change results with correction off and on for both ARP fixtures.

## B007 · NetFlow v9 imported port

On macOS arm64, reran the NetFlow v9 template/data case from the sensor's `security-review/regression-tests/test_replay_batches.sh`, retaining its sensor stdout as input.argus. The fixture replays one UDP export datagram with `argus -X -F empty.conf -P 0 -r cisco:input.pcap -w - -H 16 -M 0 -e 99`. Its independent checks passed for both imported Flow DSRs and management accounting through STOP. Used existing binaries with SHA-256 prefixes argus `13d4782d5038c907`, ra `bd42de3ddebe73b0`, racluster `ae959c30f0550f2e`, radsrs `cb8c631663627e57`; clients checkout ddcc6a20.

Ran `ra -X -r input.argus -w ra.argus` and `racluster -X -r input.argus -w racluster.argus`. On all three streams read `ra -X -n -r FILE -c , -s saddr,daddr,icmpid,spkts,sbytes -- ipv6` and inspected the original Flow DSR bytes via `radsrs -X -r FILE`, selecting record type 0x35 to exclude the enclosing UDP flow.

| Imported record from fe80::5678 | Export field 11 | Flow DSR bytes 40–43 in all three streams | ra icmpid | Packets / bytes |
| --- | --- | --- | --- | --- |
| Router solicitation to ff02::2 | 0x8500 | 85 00 00 85 | 133 | 1 / 62 |
| Echo request to fe80::1234 | 0x8000 | 80 00 00 80 | 128 | 1 / 62 |

On this little-endian host the last two bytes match the sensor fixture's native-order encoding of field 11. The icmpid column interprets that shared slot as an identifier; on these imports its provenance is the exporter's destination-port field. The ra rewrite retained both complete 11-word Flow DSRs byte for byte. Aggregation emitted 12-word Flow DSRs with prefix masks and preserved bytes 4–43, including endpoints, type, code and the port slot.

## B012 · Expanded hostname as monitor ID

On macOS arm64, used the [B010 clean builds](phase3-transport-ipv6.md) of sensor `47b2755` and clients `708aa4e2`. The changes through checkout `98ed87e3` touch only release documentation. Replayed babel.pcap by basename with a config containing the literal line `` ARGUS_MONITOR_ID=`hostname` `` and sensor arguments `-X -F id.conf -P 0 -H 16 -r babel.pcap -w FILE`. Used the system hostname for the first run. For boundary cases, a temporary hostname executable first on the sensor process's PATH printed the supplied name and newline.

| Hostname output | Expected and observed monitor ID |
| --- | --- |
| D44V329F2J-ML (system) | D44V |
| xy.local | xy |
| abc | abc |
| wxyz.local | wxyz |
| longhostname.local | long |

Checked each initial 128-byte MAR at file bytes 108–123: the indicated ASCII bytes followed by zeroes throughout the 16-byte union. Every Transport DSR had the corresponding four-byte ID, zero-padded for short names. Used `ra -X -n -L-1 -c , -s srcid,inf -r FILE -- ipv6` on the original, an ra rewrite, and default-key racluster output. All retained the expected ID and capture interface bcap (14 original flows, 14 rewritten, six aggregates in each run). Both radsrs commands produced identical JSON sequences for all 15 files, and the original records reconstructed each corresponding input. The xy.local case distinguishes suffix removal before truncation from simply taking four characters.

## B013 · macOS terminal input

On 2026-12-23 the [Intel regression run](https://github.com/openargus/clients/actions/runs/51469127759/job/159053529637)
at `22de0e90` passed 17 of 18 scripts. The terminal hangup test timed out
waiting for the colon prompt. Homebrew installed GNU Readline outside the
default search path. Configure found the SDK compatibility header and
reported both `rl_event_hook` and `rl_done` absent.

Reproduced with the macOS 27.3 arm64 SDK headers and libedit using a separate
prefix for `./configure --with-readline="$prefix"`. For each clean export,
ran `make -j4` and `sh security-review/regression-tests/test_curses_hangup.sh`
with the retained `valid_v5_record.argus` fixture. The same test passed with
GNU Readline 8.3.6 and with `--without-readline`.

After updating detection, plain `./configure` selected Homebrew GNU Readline
and the SDK-only control selected built-in curses input. Both builds passed
the existing hangup and interactive quit checks for ratop and rabehave.
The macOS regression job also checks that GNU Readline and its event hook
are enabled so it continues to cover interactive prompts.

## Client qualification register

For each case record the reader command, input, configuration, binary revision, expected and observed values, and finding or verification reference. Keep earlier observations when rerunning. Locality qualification includes per-endpoint presence, score ordering, legacy policy migration and default correction through ralabel and radium.

| ID | Sensor change | Input or generator | Client acceptance | Client evidence |
| --- | --- | --- | --- | --- |
| C01 | sFlow transport source ID | [Exporter registry](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/test_sflow_exporter_registry.sh) interleaves the same tuple from sub-agents `1` and `0x80000001` at one IPv4 address. | Display all four printable characters of the fixed-width interface name without requiring a terminating NUL. Use unsigned decimal for a tagged word that is not printable text. Keep agent/sub-agent groups distinct. | [B008 verification](phase3-sflow-time.md#b008-fix-verification): `inf`, `srcid` suffix, source-aware grouping and wire IDs passed on macOS and Debian. [arc-argus01](phase3-linux-sflow-cache-hash.md): identity, grouping and rewrites passed. [Linux file relay closed](phase3-linux-sflow-cache-hash.md#committed-fix-rerun) at `44245836`: 300/300 original one-flow outputs and 32/32 two-flow outputs per family preserved every flow byte in order. [macOS relay rerun](phase3-transport-ipv6.md#c01-relay-verification-on-macos) passed. |
| C02 | Observation time | [Replay timing](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/test_replay_timing.sh) and the paced sFlow registry case | Compare timestamps with capture times across playback speeds. Samples in one sFlow datagram share its observation time. | [B008 verification](phase3-sflow-time.md#b008-fix-verification): direct timing and three-packet aggregation without `srcid` passed in both input orders on macOS and Debian. [arc-argus01](phase3-linux-sflow-cache-hash.md): passed all three replay speeds and both input orders. |
| C03 | Creation time | Replay packets on one active tuple spanning multiple `-S 1` reports. Repeat with `ARGUS_GENERATE_CREATION_TIME=no`. | Context DSR `0x52` retains the original creation time as Time DSR windows advance. Handle an absent Context DSR. | [B006](phase3-creation-prp.md#c03-fractional-second-verification): C and Python inspectors reported creation and start in microseconds and preserved the native bytes. Window, fallback, aggregate and file relay checks passed. |
| C04 | PRP MAC DSR v2 | [MAC accounting](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/test_prp_mac_v2.sh) includes ordinary and PRP traffic. | Decode both the five-word base and 17-word extension. Preserve directional LAN counts, pairs and signed skew independently of physical packet totals. | [B006](phase3-creation-prp.md): passed on macOS, including ordinary control, LAN filters, signed skew and cross-window aggregation. |
| C05 | PRP supervision | [Supervision records](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/test_prp_supervision.sh) | Decode Network DSR subtype `0x46`. Keep Node A, Node B, RedBox and VDAN claims separate and retain conflict flags. | [B006](phase3-creation-prp.md): passed on macOS, including role addresses, supervision filters and a cross-window claim conflict. |
| C06 | Flow-cache reporting | [One-flow limit](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/test_flow_cache_limit.sh); replay through the final STOP MAR. | Status and STOP MARs remain 128 bytes. Readers must not require a preceding `ARGUS_DATASUP` flow-cache supplement. | [B009](phase3-cache-hash.md): passed on macOS; all three one-slot streams read through 128-byte STOP without a cache supplement. [arc-argus01](phase3-linux-sflow-cache-hash.md): both inspectors passed all three one-slot controls through STOP. |
| C07 | Interface discovery | On macOS or Linux, use `-i ind:all` and observe loopback and an unnumbered interface; [inventory and notification fixture](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/tests/interface-status.c). | Expect flows from eligible loopback and unnumbered devices when traffic is observed. Keep independent sources distinct by their four-byte transport interface IDs. | **Closed for 5.2.0 by maintainer acceptance.** A 60-second read of the running sensor via localhost (capture SHA-256 prefix `0676fdaf6b81`) yielded 342 flow records. Wire Transport IDs were `6c6f3000` (lo0, 98), `656e3000` (en0, 102) and `75756e37` (uun7, 142). C and Python inspectors matched and reconstructed the file. The before/after inventories show addresses on lo0, en0 and utun7. The maintainer accepted this coverage for release based on longstanding operational use of Argus on dedicated bastion sensors. Post-release field check: observe a flow from mirrored traffic on an unnumbered interface and match its Transport ID to that interface. The macOS run did not exercise that deployment. |
| C08 | v5 Transport length (`b9eaa13`) | Replay `babel.pcap` with GCC `-O2`, `-e 99` and `-e 99/ctl0` as in [V032](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/development/releases/5.2.0/verification.md#v032). | With a 32-bit monitor ID, interface and sequence, read four words. The next Flow DSR begins at file offset 148. The [batch test](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/test_replay_batches.sh) also covers a seven-word IPv6 monitor ID record. Older short lengths can misalign subsequent fields. | [B010](phase3-transport-ipv6.md): passed on macOS and [Ubuntu x86_64](phase3-transport-ipv6.md#independent-linux-qualification). GCC -O2 babel replay passed for both 32-bit monitors and the IPv6 monitor. |
| C09 | Linux cooked IPv6 (`5ad409e`) | Use the [V033 cooked echo capture](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/development/releases/5.2.0/verification.md#v033) and inspect the two flow records through STOP. | For ID `0x1234` expect 2/1 packets and 96/48 bytes. For `0x5678` expect 1/0 and 48/0. The 16-byte cooked header counts only toward capture totals: 4 packets, 256 bytes. | [B010](phase3-transport-ipv6.md): passed on macOS and [Ubuntu x86_64](phase3-transport-ipv6.md#independent-linux-qualification). Cooked ICMPv6 IDs, directional counters and capture totals through STOP passed. |
| C10 | Raw IPv6 capture (`08de383`) | [Batch replay](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/test_replay_batches.sh) uses link type 229 and three UDP packets from a single exchange. | For `2001:db8:1::99` port 12000 to `2001:db8:1::10` port 9000, expect 2 packets / 100 bytes forward, 1 packet / 54 bytes reverse and locality `1,0`. See [V011](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/development/releases/5.2.0/verification.md#v011). | [B010](phase3-transport-ipv6.md): passed on macOS and [Ubuntu x86_64](phase3-transport-ipv6.md#independent-linux-qualification). Raw UDP direction, counters, endpoint locality and final capture totals passed. |
| C11 | Classic ICMPv6 endpoints (`29db759`, [007](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/development/releases/5.2.0/findings.md#argus-520-007)) | [V019](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/development/releases/5.2.0/verification.md#v019) and [batch replay](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/test_replay_batches.sh) send two router solicitations to `ff02::2`. | In the 11-word v5 Flow DSR expect protocol 58, type 133, code 0. Group `fe80::1234` and `fe80::5678` separately, each with 1 packet / 62 bytes. Locality is `0,2` and `1,2` respectively when enabled. Earlier merged `::,::` records cannot recover the senders. | [B011](phase3-icmpv6-direction.md): passed on macOS and [Ubuntu x86_64](phase3-icmpv6-direction.md#independent-linux-qualification--2026-12-23). Direct, rewritten and aggregated solicitations retained both senders with locality enabled and disabled. |
| C12 | ICMPv6 echo direction (`29db759`) | Same replay, two requests from `fe80::5678` to `fe80::1234` and one reply. Repeat with the reply first. | Bidirectional type 128: expect 2/1 packets, 124/62 bytes and locality `1,0` with the request first. With `ARGUS_REVERSE`, display the reply sender first, 1/2 packets, 62/124 bytes and `0,1`. In unidirectional mode keep types 128 and 129 separate. | [B011](phase3-icmpv6-direction.md): passed on macOS and [Ubuntu x86_64](phase3-icmpv6-direction.md#independent-linux-qualification--2026-12-23). Request-first and reply-first orientation, counters and scores verified; unidirectional types remained separate on read, rewrite and nocorrect aggregation. |
| C13 | Captured ICMPv6 echo identifier | [V028](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/development/releases/5.2.0/verification.md#v028) interleaves two IDs on the same endpoint pair. | Read type, code and the network-order ID from the last word: `80 00 12 34` and `80 00 56 78` give `icmpid` 4660 and 22136. Keep these flows separate and group sequence changes for the same ID. Older zero IDs cannot distinguish missing IDs from a real zero. On [NetFlow v9 imports](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/development/releases/5.2.0/verification.md#v030), the same bytes may contain a destination port. | [B003 Linux](phase2-linux.md) and client echo regression: captured IDs, per-ID counters, sequence grouping, zero boundary and synthetic NetFlow port preservation pass. [B007](#b007--netflow-v9-imported-port): actual V030 sensor import passed direct read, ra rewrite and racluster. C13 closed. |
| C14 | IPv6 address matrix (`4919370`) | [Locality fixture](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/fixtures/locality.py), `matrix6-Bidirectional.argus`. | Decode the nine-word matrix Flow DSR. `2001:db8:1::99` to `2001:db8:1::10` has counts `2,1`, scores `1,0`; the remote pair stays separate. Older `::,::` records lack recoverable addresses. | B001–B003 and B006 fixture read: both nine-word matrix records, distinct address pairs, counts 2/1 and 1/0, and scores 1/0 and 0/2 verified. No current-candidate assertion outstanding. |
| C15 | Expanded monitor ID (`a7acf86`) | [Sensor configuration](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/test_sensor_configuration.sh) expands the hostname. | Expect the first four bytes of the name after removing a trailing `.local`, zero-padded for shorter names. The initial MAR keeps its 16-byte ID union. | [B012](#b012--expanded-hostname-as-monitor-id): passed on macOS; suffix removal, truncation, zero padding and the initial MAR union survived client read, rewrite and aggregation. |
| C16 | Sensor endpoint locality (`aacbb89`) | [Locality fixture](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/fixtures/locality.py): `192.0.2.10/24` to `192.0.2.77` emits `6a 00 03 03 00 00 00 01 00 00 00 00`. | See [client release action](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/development/releases/5.2.0/client-handoff.md#endpoint-locality-client-release-action). Check `0` as a qualified score, `2,2` as a present DSR and disabled as absent. | B001–B004 and B006: qualified zero, fill/overwrite, relay and cross-sensor aggregation verified. B006: four sensor UDP rows each had qualifier 3 and 2/2 with no assignments; disabling locality removed the DSR on all four. [Mixed-stream rerun and full-range regression](phase3-mixed-locality.md#fix-verification) passed on macOS: unsigned endpoint ordering in both directions, absent distinct from zero, `loc` remains the pairwise minimum. [Sensor/site display and labeling](phase3-mixed-locality.md#display-and-classifier-verification): a present DSR shows both scores; `ralabel` and `radium` wrote qualified defaults of 2 on missing sides while preserving fill-only and explicit overwrite. |
| C17 | Compact IPv4 ARP flow length (`aacbb89`) | Same fixture: six-byte MAC, seven-word flow DSR including two pad bytes. | Read the complete hardware address and subsequent DSRs. Check request and reply orientation. | B006 file inspection plus [reply checks](phase3-modified-raw.md#original-input-acceptance): compact request has six MAC bytes 02:00:00:00:00:01 plus two pad bytes in seven words; following locality reads 0/1. Fixture reply uses 13 words and retains responder MAC ending 02, its packet/42 bytes and score 2 after normalization. No outstanding assertion for this sensor fixture. |
| C18 | Flow hash and final accounting | [Batch replay](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/test_replay_batches.sh) with default and explicit table sizes | Compare exported hashes for the same key and table size. Include the final STOP MAR once when totaling interval counts. | [B009](phase3-cache-hash.md): passed on macOS; all 8,209 hashes and indices matched the wire at both table sizes; status and STOP deltas reconciled with capture totals. [arc-argus01](phase3-linux-sflow-cache-hash.md): passed both sizes and output paths; status plus one STOP reconciled. |
| C19 | Explicit flow-key base (`412415a`) | [Batch replay](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/test_replay_batches.sh), UDP ports 12000 and 12001 with reverse traffic | Use `CLASSIC_5_TUPLE` plus `VLAN`, `LAYER_2` or either MPLS modifier. Expect two flows with one packet each way. `VLAN+LAYER_3_MATRIX` groups both ports on one VLAN and splits different VLANs. Modifier-only configurations stop before capture. | [B013](phase3-flow-key.md): passed on macOS and [Ubuntu x86_64 at committed `c39e5cf7`](phase3-flow-key.md#committed-revision-on-linux), including modifier-only rejection, reads, rewrites and classic aggregation. With the [matrix fix](phase3-flow-key.md#fix-verification), `racluster -m saddr daddr svlan` wrote both VLANs 7 and 8, each with 1/1 packets and 46/46 bytes. |
| C20 | Output file limit | [Batch replay](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/test_replay_batches.sh), 8,193-byte file limit and a healthy pipe | A limited file can end in a partial record. Report truncation and never count the fragment. The healthy stream contains 8,209 complete flows and one STOP. | Passed on [macOS](phase3-output-limit.md#fix-verification) and [Ubuntu x86_64 at `56c01a89`](phase3-output-limit.md#committed-revision-on-linux). All four readers reported the trailing byte once and retained 84 flows; the 8,192-byte prefix was quiet. The simultaneous healthy output retained 8,209 flows and one terminal STOP. Linux Reader suite: 16/16. |
| C21 | Maximum ordinary idle timeout | [Queue fixture](https://github.com/openargus/argus/blob/d1f50c1d46c424a1e6fac97270925e7a9bf421c6/security-review/regression-tests/fixtures/flow_cache_limit.c) | The 65,534-second queue retains a flow after 65,533 seconds. Allow reports to share identity through that interval. No v5 layout change. | Passed on [macOS](phase3-idle-timeout.md) and [Ubuntu x86_64](phase3-idle-timeout.md#independent-linux-qualification). Reports 65,533 seconds apart retained the original creation time and aggregated to two packets and 84 bytes. The distinct-port control stayed separate. |
| C22 | December 31 Strix fragment summaries and flow-key IDs | [Sensor handoff](https://github.com/openargus/argus/blob/3aef493/development/releases/5.2.0/client-handoff.md#december-31-strix-sensor-changes), [client regression](../../../security-review/regression-tests/test_fragment_summary.sh) | Decode the five-word Network DSR in network order. Read the flagged Flow DSR's ID as one value through read, rewrite, aggregation and relay. | [Fragment verification](#december-31-fragment-verification), clients `f6e558f0` on `strix_12_31`. |

### December 31 fragment verification

Sensor `54b0709`, `fragments-isis.argus` (936 bytes, SHA-256 `fdc87b862bcfc7d586c72b5c5e2da0fbc82fa6e8f367b3b6479563d712f867ea`). On Darwin 27.2.0 arm64 a clean build of clients `d9202344` (`--with-pythonlib`) displayed count `33554432`, IPv4 ID `873594880`, and IPv6 ID `1076895760`; the IPv6 port fields read `4128,12352`.

Candidate `f6e558f0`, in-tree commands built with `PYTHON=python3.12 ./configure --with-pythonlib --with-readline=/opt/homebrew` and `make -j6`. Both `bin/radsrs -X -r FILE` and `PYTHONPATH=pythonlib python3.12 examples/radsrs/radsrs.py -r FILE` reported the values below. Decoding every `record.raw_base64` in order reconstructed the entire sensor input (8 records). The fragment Flow and Network DSRs were also checked against the sensor bytes independently of the shared JSON serializer. Only the five-word Network DSR has this compact wire layout; the inspector leaves other lengths undecoded.

| Tracker | `flow.fields.ip_id` and `net.fields.frag_id` | Count | Total/current/max lengths | Network qualifier | `ra` sport/dport |
| --- | --- | --- | --- | --- | --- |
| IPv4 `192.0.2.1` → `198.51.100.2` | `0x1234` | 2 | 48/32/16 | `0x20` | both empty |
| IPv6 `2001:db8::1` → `2001:db8::2` | `0x10203040` | 2 | 48/32/16 | `0x20` | both empty |

With `-X -r FILE -w OUT`, `ra`, `ralabel -f label.conf` (`RALABEL_IANA_ADDRESS=yes`), `racluster -m saddr daddr proto sport dport` (no `srcid`), and `radium -P 0` (file relay) retained both Flow and Network DSRs byte for byte. `ra -M rmon` preserved the IDs and summaries in both directions. On a separate [live TCP relay](phase3-linux-relay.md#method) using the same input and a loopback-only `radium`, both inspectors received both complete tracker records byte for byte. `fragonly` selected both; port filters excluded the trackers and selected an ordinary UDP control with ports `4128,12352`.

`sh security-review/regression-tests/test_fragment_summary.sh` covers the handoff wire layout, including zero padding, repeated reports, and distinct IDs on the same endpoints. macOS passed all 19 client regression scripts and 16 Python Reader tests (3.12.10). The [B001](#b001--december-22-2026) legacy archive comparison retained the same 10,733 rows and CSV checksum. Debian 12 arm64 (`--with-pythonlib`, `/usr/bin/python3`) passed the focused regression and 16 Reader tests; its two inspectors agreed on the sensor stream. Emulated big-endian Debian 13 s390x (default `./configure`, C clients) also passed the focused regression and displayed blank ports for both original trackers.

**Installed commands:** generated `argus-clients-5.2.0.rc.tar.gz` with `make dist` from `f6e558f0` (SHA-256 `f971b53419e53949e0c42918c9b7d2b905e63ccf0a9652d242c8f9bcff0e2bba`). Unpacked this same archive on macOS and Debian arm64, configured with the options above and a staged prefix, then ran `make` and `make install DESTDIR="$stage"`. From outside each build tree the staged `radsrs` and the distributed `radsrs.py` with the staged Python module agreed on the sensor fields and reconstructed all 936 bytes. This archive tests the branch fix; the December 23 pinned release decision is unchanged.
