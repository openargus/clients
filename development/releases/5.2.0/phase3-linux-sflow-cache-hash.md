# B008/B009 · independent Linux qualification, 2026-12-23

**C01, C02, C06 and C18 passed on arc-argus01.** The original C01 file-to-file relay lost records intermittently. The [committed-fix rerun](#committed-fix-rerun) closes that Linux relay item; the original failure and reproducer are retained below.

## Provenance and build

`arc-argus01`, Ubuntu 24.04.5 LTS, kernel `7.0.0-34-generic`, x86_64, GCC 13.3.0. Ran `git status --short --branch`, `git rev-parse HEAD` and `git ls-remote --heads origin <branch>` in both sibling repositories. Both worktrees were clean; both local heads matched origin. No fetch or fast-forward was needed.

| Repository | Branch | Tested HEAD |
| --- | --- | --- |
| clients | `argus-clients-5.2.0.rc` | `c6d1ec5a6195c7d8c6418ae5caa207a4605366eb` |
| argus | `argus-5.2.0.rc` | `7ee3d982bbff44f10501b993234f4e28da476c54` |

`git merge-base --is-ancestor` succeeded for `826ffbe5` and `baf15c15` (both B008 fixes); `git ls-tree HEAD development/releases/5.2.0/phase3-cache-hash.md` returned blob `f379b254`. Build commands from the clients checkout (Bash):

```sh
root=$(mktemp -d); mkdir "$root"/{sensor,clients,home,data}
git archive c6d1ec5a | tar -x -C "$root/clients"
git -C ../argus archive 7ee3d982 | tar -x -C "$root/sensor"
py=/home/bullawc1/Saber.main/venv/bin/python  # CPython 3.12.3
export PATH="${py%/*}:$PATH"
(cd "$root/sensor" && ./configure && make -j8)
(cd "$root/clients" && PYTHON="$py" ./configure --with-pythonlib &&
 for target in common clients examples/radsrs pythonlib examples/ralabel; do make -C "$target" -j8 || exit 1; done)
cd "$root"; export HOME="$root/home" PYTHONPATH="$root/clients/pythonlib"
bin=$root/clients/bin; d=$root/data
```

SHA-256 prefixes: sensor `5b870150fee4`, ra `9bd135f31f77`, racluster `d0eb8e96e0a3`, racount `5c7f09cf1680`, C radsrs `fe6f72ec9535`, Python extension `8c455e337dec`. The sandbox denied the stock sensor's interface-status socket on the first offline replay. Set aside its partial output; all qualifying replays ran on the host without changing configure options. The build trees, commands, captures, `verify.py`, `verify.log` and failing outputs remain in `/tmp/argus-b008-b009.sapt2z`.

## C01 and C02 · identity and capture time

Used the [B008 packet-builder and replay commands](phase3-sflow-time.md#reproduction) with `root = Path('sensor/security-review/regression-tests')` in the packet builder, `sensor/bin/argus` for the sensor and `clients/bin/ra` for the reader. Ran all four captures at each speed (omit `-T`, `-T 0.5`, `-T 4`); exporter limit 2, hash table size 2. Expected and observed at all three speeds:

| Input | `srcid` and `inf` on inner flows, or UDP port | Start–last; source packets |
| --- | --- | --- |
| IPv4 registry | `192.0.2.10/1,1`; `192.0.2.10/2147483649,2147483649` | `1.000000–1.003000; 2` and `1.001000–1.001000; 1` |
| IPv6 registry | `2001:db8::1/sfl0,sfl0`; `2001:db8::1/4294967295,4294967295` | Same two intervals and counts |
| Two-datagram `multi` | Repeated port 1001 and new port 1002 | `1.000000–1.001000; 2` and `1.001000–1.001000; 1` |
| Ordinary `udp` | Port 10001 | `1000.999500–1001.499500; 2` |

Independently read the little-endian pcap packet headers: the four registry datagrams are 1 ms apart starting at 1.000000 (third is over quota); `multi` has only two packet timestamps, 1.000000 and 1.001000. Both samples in its second datagram used 1.001000. Ordinary UDP crossed the second boundary at the times in the table.

```sh
sh "$root/clients/security-review/regression-tests/test_sflow_subagents.sh"
for family in 1 2; do
    base="$d/subagents_$family"
    "$bin/ra" -X -r "$base.unpaced.argus" -w "$base.inner" -- src net 10.0.0.0/8
    "$bin/racluster" -X -m srcid saddr daddr proto sport dport -r "$base.inner" -w "$base.groups"
    "$bin/ralabel" -X -f /dev/null -r "$base.inner" -w "$base.label"
    "$bin/radium" -X -P 0 -r "$base.inner" -w "$base.relay"
done
```

The focused regression passed both checks. On the original sensor fixtures, `ra -w`, source-aware `racluster` and `ralabel` each retained both groups with counts 2/1. Compared C and Python inspector sequences and their native record bytes with input frames. Read the four tagged bytes from Transport DSR 1 at offset 8 (IPv4) or 20 (IPv6): `00000001`, `80000001`, `73666c30`, `ffffffff`, unchanged on rewrite. Printable `sfl0` occupied all four bytes, with no terminator. The IPv6 relay preserved both groups; the IPv4 relay did not (below).

**C02 PASS:** split `subagents_1.inner` at wire record boundaries; kept the 128-byte MAR first, followed by the 104- and 96-byte flow records in each order. For each file ran `"$bin/racluster" -X -m saddr daddr proto sport dport -r "$order" -w "$order.merged"`, then `"$bin/ra" -X -u -p6 -n -L-1 -c , -s stime,ltime,spkts -r "$order.merged" -- udp`. Both gave exactly one row: `1.000000,1.003000,3`.

## C01 file relay · original discrepancy

The two-flow IPv4 relay exited 0 but wrote only its 128-byte initial MAR. Reduced to one flow by keeping the input MAR and last 96-byte FAR. With this same 224-byte input and fresh output names, all 20 `radium` processes exited 0. The direct read and 14 relays returned `192.0.2.10/2147483649,2147483649,1`; six relays (1, 10, 11, 13, 18, 19) wrote only the header and returned no UDP row. This is missing output, not a misrendered interface. No live TCP connection was involved. Exact one-flow reproducer (use a fresh directory each time):

```sh
mkdir repro; cd repro
echo 'hRAAIAAAAADlcVDLAAAAAAAAAAAAAAABaywZZwAFX1wAAAABAAAAAAUCAAAAPAA8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP////8VYAAYARcRBMAAAgqAAAABAAAAAQIBAQUKAAABCgABAREAA+kH0QAAAwEZAwAAAAEAD0JAEAEGAgABACowAAABSAABAkAAAAAgAAADAAAAAgAAAABSAQADAAAAAQAPQkA=' | base64 -d >one.argus
sha256sum one.argus  # 15cf89a0fc72031ff68143a27b713ebd7e243ee059b0d4c9a0cf1a47cdbbfffa
for n in $(seq 1 20); do
    "$bin/radium" -X -P 0 -r one.argus -w "out.$n"
    "$bin/ra" -X -L-1 -n -c , -s srcid,inf,spkts -r "out.$n" -- udp
done
```

### File relay verification

Reproduced on `arc-argus01` with a clean archive of clients `581206ee`, `./configure` (default threads, no Python extension), `make -j8 -C common` and `make -j8 -C clients`. Used the build-tree `bin/ra` and `bin/radium` and an empty `HOME`. The 224-byte reproducer above matched the retained `relay-check/one.argus` byte for byte. In a fresh 20-run series all relays exited zero; seven wrote only the 128-byte initial MAR. On the original two-flow `subagents_1.inner` and `subagents_2.inner` files, three of ten IPv4 runs and four of ten IPv6 runs also wrote only the MAR.

`ArgusInitOutput()` writes the relay's initial MAR directly. `RaProcessRecord()` copies the input flow to `ArgusOutputList` for the output worker. At EOF `RaParseComplete()` calls `ArgusCloseOutput()`, which sets `ARGUS_SHUTDOWN`. That value (`0x60`) satisfied the worker's `status & ARGUS_STOP` loop-exit test (`ARGUS_STOP` is `0x30`). If close won the race, the worker exited before `ArgusLoadList()` moved the queued flow to the writer. Joining the already-exiting worker did not drain the queue. The fix wakes the worker and makes it drain and write queued records after observing shutdown, before closing its clients.

Built a second clean archive of `581206ee` with the `common/argus_output.c` fix and the same options (SHA-256 prefixes: `radium` `b0b9062a327b`, `ra` `8cf590065fa3`). Ran the reproducer above with fresh output names. Compared the complete list of non-MAR frames in each file with the input, in addition to reading `srcid,inf,spkts` with `ra`.

| File-to-file check | Unpatched | Patched |
| --- | --- | --- |
| 224-byte input, default CPU affinity | 13/20 retained the flow | 200/200: exactly `192.0.2.10/2147483649,2147483649,1`; the 96-byte FAR matched the input |
| Same command pinned to one CPU (`taskset -c 0`) | 2/20 retained the flow | 100/100: same row and bytes |
| Original two-flow sensor fixtures | 7/10 IPv4 and 6/10 IPv6 retained both flows | 32/32 **per family** retained both IDs, packet counts 2/1 and input flow bytes in order |

Repeated the unpaced registry replay from the retained pcaps using the original `7ee3d982` sensor and `argus.conf`, then the patched `ra -w` inner-flow filter and file relay. Both families matched the original sensor FARs. The [focused regression](../../../security-review/regression-tests/test_radium_file_eof.sh) failed on the unpatched binary (run 8: no row, 128 bytes); `sh security-review/regression-tests/test_radium_file_eof.sh` passed all 32 fresh files on the patched default build and with `./configure --without-threads` (focused `ra` and `radium` targets). The staged Linux commands from `make -C clients install DESTDIR="$stage"` also passed the one-flow check outside the build tree.

### Committed fix rerun

**PASS — Linux C01 file relay closed, 2026-12-23.** On `arc-argus01` (Ubuntu 24.04.5 LTS, x86_64), tested a clean `git archive` of clients `44245836da1c45262faa24706a4017b385e0c596`, not the locally patched parent. Both source checkouts were clean at the start. Ran `./configure && make -j8 -C common && make -j8 -C clients` with default threads. Used only the exported tree's `bin/radium` and `bin/ra` (SHA-256 prefixes `b0b9062a327b` and `8cf590065fa3`), empty `HOME`, and `/usr/bin/python3` 3.12.3 for the comparison. No Python extension or live TCP connection was used.

| Original input (SHA-256 prefix) | Expected rows (`srcid,inf,spkts`), in order | Observed |
| --- | --- | --- |
| 224-byte `one.argus` (`15cf89a0fc72`) | `192.0.2.10/2147483649,2147483649,1` | 200/200 with default affinity; 100/100 with `taskset -c 0` |
| `subagents_1.inner` (`d03be9b635f4`) | `192.0.2.10/1,1,2`; `192.0.2.10/2147483649,2147483649,1` | 32/32 retained both IPv4 sub-agents |
| `subagents_2.inner` (`d036bec5b7d0`) | `2001:db8::1/sfl0,sfl0,2`; `2001:db8::1/4294967295,4294967295,1` | 32/32 retained both IPv6 sub-agents |

For each run, checked that the output path did not exist, ran `"$bin/radium" -X -P 0 -r "$input" -w "$output"`, then read **all** flow rows with `"$bin/ra" -X -L-1 -n -c , -s srcid,inf,spkts -r "$output"`. Every relay exited zero. Independently walked the length-prefixed records: the complete ordered list of non-MAR frames in every output matched its input byte for byte. No missing, duplicate or extra flows.

Replayed both original unpaced `subagents_{1,2}.pcap` files with the retained sensor `7ee3d982` (`-X -F argus.conf -S 60 -P 0 -r sflow:PCAP -w FILE`). Filtered with the newly built `ra -X -r FILE -w INNER -- src net 10.0.0.0/8` and relayed each once: both fresh inner files and relays matched the original two FARs per family. `sh security-review/regression-tests/test_radium_file_eof.sh` separately passed 32/32 fresh outputs. Build log, comparison script, outputs and `verification.log` are retained in `/tmp/c01-final.dGtQRz` on this host. No macOS result is claimed.

## C06 and C18 · cache, hash and accounting

From `"$root"` used the [B009 packet-builder, configs and sensor commands](phase3-cache-hash.md#reproduction) with the exported `sensor/bin/argus`. For the pipe variant used `-w - | cat > "data/$mode.pipe"` with `pipefail`; regular files used `-w "data/$mode.file"`. Compared both inspectors on each complete stream, not just filtered FARs:

```sh
"$bin/radsrs" -X -r "$file" >c.seq
"$py" "$root/clients/examples/radsrs/radsrs.py" -r "$file" >py.seq
cmp c.seq py.seq
"$bin/ra" -X -L-1 -n -c , -s spkts,sbytes -r "$file" -- udp
"$bin/ra" -X -M hzero -L-1 -n -c , -s sport,hash,ind,spkts,sbytes -r "$batch" -- udp
"$bin/racount" -X -r "$batch" -- udp
```

**C06 PASS.** Each stream had one FAR and four 128-byte MARs (initial, two statuses, exactly one terminal STOP), no supplement. C and Python JSON sequences matched byte for byte; `record.raw_base64` decoded to each consecutive input frame through EOF. Expected and observed:

| One-slot input | Admitted flow packets / bytes | Status plus STOP packets / bytes / flows created |
| --- | --- | --- |
| Competing UDP ports | 2 / 84 | 3 / 126 / 1 |
| IPv4 fragment control | 2 / 84 | 2 / 84 / 1 |
| IPv6 fragment control | 2 / 132 | 2 / 132 / 1 |

**C18 PASS.** All four batch outputs (16,777,216 and 8,192 buckets × pipe and regular file) had exactly one FAR for every UDP source port 12000–20208. Used source port from wire Flow DSR 2, then read the big-endian uint32 pair at offset 4 of wire DSR 7 for each key. Every pair matched `ra` and both inspectors' canonical hash and index; pipe and file mappings were identical at each size. Every index equaled `hash % (buckets - 1)`. Port 12000: hash 687586948, index 16498348 (default) or 1644 (explicit). Each FAR had 1 packet / 42 bytes. `racount` gave 8,209 records / 8,209 packets / 344,778 bytes. Each batch STOP gave 8,209 packets / 344,778 bytes / 8,209 flows created, as expected.

For the nine-packet paced replay (`-M 1 -T 4 -H 8192`), both inspectors matched wire counters at offsets 48, 56 and 76. Excluding the initial MAR, status intervals were **6 / 252 / 5** and **3 / 126 / 4**; the single terminal STOP was **0 / 0 / 0**. No following record and no drops. Sum: **9 packets / 378 bytes / 9 flows created**, as expected. The interval split is an observation, not a pass criterion.
