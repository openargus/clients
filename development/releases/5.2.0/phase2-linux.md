# B003 · Phase 2 Linux verification · 2026-12-22

Independent rerun of the [B002 discrepancies](compatibility.md#b002--clean-macos-arm64-client-build-and-phase-2-triage). Ubuntu 24.04.5 LTS, x86_64, kernel `7.0.0-34-generic`, GCC 13.3.0, Python 3.12.3, NumPy 2.5.2. Both sibling checkouts were clean. All executables and the Python extension were built from Git archives, not taken from either working tree.

## Initial sandbox run

| Check | Observed result |
| --- | --- |
| Canonical IPv6 matrix addresses | C and Python `radsrs` produced byte-identical JSON sequences on a new sensor replay. The two flows were `2001:db8:1::99 → 2001:db8:1::10` and `2001:db8:1::10 → 2001:db8:2::99`. Concatenating all four decoded raw records reproduced all 492 input bytes. The committed-fixture matrix unit test also passed. |
| ICMPv6 echo after aggregation | Direct and rewritten files each contained exactly two flows from `fe80::5678` to `fe80::1234`. ID `4660`: 2/1 packets, 124/62 bytes; ID `22136`: 1/0 packets, 62/0 bytes. Flow DSR bytes at offset 40 were `80001234` and `80005678` in both files. The client echo regression also passed. |
| Endpoint locality after default `ralabel` correction | Offline build passed here; the [unrestricted stock rerun](#stock-linux-locality-rerun--2026-12-22) also passed. With fill-only policy, IPv4 `192.0.2.10 → 192.0.2.77` retained `0,1` (including ARP); IPv6 `2001:db8:1::99 → 2001:db8:1::10` retained `1,0`. The remote IPv4 address `198.51.100.4` scored `2` on either side; non-IP scores stayed blank. The fixture's correction-disabled round trip also passed. |
| Counter-width control (not a fourth fix) | The second echo's 16-bit Metric DSR was `100106020001003e` (1 packet, 62 bytes). On 5,000 alternating UDP frames, the IPv6 32-bit Metric DSR was `10010305000009c4000395f8000009c40004ce78`: 2,500/2,500 packets, 235,000/315,000 bytes. IPv4 control: 2,500/2,500 packets, 185,000/265,000 bytes. Direct and aggregated reads and Metric bytes agreed for all three inputs. |

**Initial locality limitation.** Stock `ralabel` exited 1 before producing the rewrite; the separate `test_locality.py` also stopped in a configured-locality read. A direct libc `getifaddrs()` probe returned `-1, EPERM` in this sandbox. A second clean build of the same clients revision, configured without `ifaddrs.h`, ran the handoff with the original label policy and default correction. Only `ralabel` came from this build; `ra` read back the stored scores with correction disabled and no read-time locality rules. This initial run verified endpoint preservation, not host-interface discovery.

## Reproduction

Run from the parent of the `argus` and `clients` checkouts. The first clients configure with system Python stopped for missing Python build dependencies; the successful build used the adjacent project venv. No installation or source edits were needed.

```sh
set -eu
sensor=d1f50c1d46c424a1e6fac97270925e7a9bf421c6
clients=f95d84200293e3b9a1ae65508c7140337aad4fae
d=$(mktemp -d); mkdir "$d"/{argus,clients,clients-offline,home,default-locality,default-control}
export PATH="$(realpath ../venv/bin):$PATH"
git -C argus archive "$sensor" | tar -x -C "$d/argus"
for tree in clients clients-offline; do git -C clients archive "$clients" | tar -x -C "$d/$tree"; done
cd "$d"
(cd argus && ./configure && make -j8)
(cd clients && PYTHON=$(command -v python3) ./configure --with-pythonlib && make -j8)
(cd clients-offline && ac_cv_header_ifaddrs_h=no ./configure && make -j8)
export HOME="$d/home" PYTHONPATH="$d/clients/pythonlib" PATH="$d/clients/bin:$PATH"
(cd clients && python3 pythonlib/test/test_reader.py ReaderTest.test_radsrs_ipv6_matrix_addresses_and_raw_records && sh security-review/regression-tests/test_racluster_icmpv6_echo.sh)
```

Use absolute offline replay paths containing `default` so the Linux sensor does not need an interface-status socket (the initial ordinary-path echo replay exited 1 with `ArgusGetInterfaceStatus: socket Operation not permitted`). From the build directory:

```sh
export RA_BIN="$d/clients/bin/ra" RALABEL_BIN="$d/clients-offline/bin/ralabel"
python3 argus/security-review/regression-tests/fixtures/locality.py "$d/default-locality"
cd "$d/default-locality"
"$RALABEL_BIN" -F /dev/null -f ralabel.conf -r locality.argus -w default.argus
ra -F rarc -n -r default.argus -c , -s saddr,daddr,sloc,dloc
radsrs -X -r matrix6-Bidirectional.argus > c.seq
python3 ../clients/examples/radsrs/radsrs.py -r matrix6-Bidirectional.argus > py.seq
cmp c.seq py.seq
python3 - <<'PY'
import base64, json, pathlib
records = [json.loads(doc) for doc in pathlib.Path('c.seq').read_bytes().split(b'\x1e') if doc.strip()]
assert b''.join(base64.b64decode(r['record']['raw_base64']) for r in records) == pathlib.Path('matrix6-Bidirectional.argus').read_bytes()
print([(f['ip_src'], f['ip_dst']) for r in records if r['record']['type'] == 'flow' for f in [r['canonical']['flow']['fields']]])
PY
```

For the short and wide controls, reuse the sensor's packet builder and the four-packet Python generator under “ICMPv6 echo ID display” in the pinned sensor handoff:

```sh
cd "$d/default-control"
unset RA_BIN RALABEL_BIN
python3 - "$PWD" <<'PY'
import runpy, struct
packet = runpy.run_path('../argus/security-review/regression-tests/fixtures/locality.py')['packet']
for family, src, dst in [(6, '2001:db8::1', '2001:db8::2'), (4, '192.0.2.1', '192.0.2.2')]:
    frames = [packet(src, dst, 32001, 32002, bytes(32)), packet(dst, src, 32002, 32001, bytes(64))]
    with open(f'counts{family}.pcap', 'xb') as out:
        out.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index in range(5000):
            frame = frames[index % 2]
            out.write(struct.pack('<4I', 1000, 100 * index, len(frame), len(frame)) + frame)
PY
sed -n '/^python3 - <<.PY.$/,/^PY$/{ /^python3 /d; /^PY$/d; p; }' ../argus/development/releases/5.2.0/client-handoff.md | python3
printf 'ARGUS_GENERATE_LOCALITY=yes\nARGUS_INTERFACE_ADDRESS=echo.pcap,fe80::1234/64\n' > echo.conf
for name in echo counts6 counts4; do
    set --; if [ "$name" = echo ]; then set -- -F echo.conf; fi
    ../argus/bin/argus -X "$@" -H 16 -e 99 -P 0 -S 60 -M 0 -r "$PWD/$name.pcap" -w "$name.argus"
    racluster -X -r "$name.argus" -w "$name.cluster"
    for ext in argus cluster; do
        ra -X -nn -r "$name.$ext" -c , -s saddr,daddr,icmpid,spkts,dpkts,sbytes,dbytes
        radsrs -X -r "$name.$ext" | python3 -c 'import base64,json,sys; print([(w[40:44] if d["type_raw"]==2 else w).hex() for rec in sys.stdin.buffer.read().split(b"\x1e") if rec.strip() for d in json.loads(rec).get("dsrs",[]) if d["type_raw"] in (2,16) for w in [base64.b64decode(d["raw_base64"]) ]])'
    done
done
```

## Stock Linux locality rerun · 2026-12-22

**Pass.** Outside the sandbox, `getifaddrs()` returned `0` (`errno=0`) and stock `ralabel` completed with default correction. This closes the offline-build qualification for locality. Only the locality check was rerun. The retained `ralabel.conf` selected `ralocality.conf`, which explicitly set `RALABEL_LOCALITY_OVERWRITE=no` (IPv4 policy scores `90` and `60`). Only the `ra` reads used `rarc` (`RA_RECORD_CORRECTION=no`), with no read-time locality policy.

| Endpoint address | Stored before | Stored after | Occurrences per read |
| --- | --- | --- | ---: |
| `192.0.2.10` | `0` | `0` | 5 |
| `192.0.2.77` | `1` | `1` | 3 |
| `198.51.100.4` | `2` | `2` | 2 |
| `2001:db8:1::10` | `0` | `0` | 1 |
| `2001:db8:1::99` | `1` | `1` | 1 |
| `02:00:00:00:00:01`, `02:00:00:00:00:02` | blank | blank | 1 each |

Commands (the rewrite used a fresh directory, leaving the fixture untouched):

```sh
set -eu
d=/tmp/phase2-linux.vaA8QW
bin=$d/clients/bin
cd "$d/default-locality"
python3 - <<'PY'
import ctypes as c
libc = c.CDLL(None, use_errno=True)
head = c.c_void_p()
rc = libc.getifaddrs(c.byref(head))
print(f'getifaddrs: rc={rc}, errno={c.get_errno()}')
if rc != 0:
    raise SystemExit(1)
libc.freeifaddrs(head)
PY
out=$(mktemp -d)
cat ralabel.conf ralocality.conf rarc
"$bin/ra" -X -F rarc -n -r locality.argus -c , -s saddr,daddr,sloc,dloc > "$out/before.csv"
"$bin/ralabel" -X -f ralabel.conf -r locality.argus -w "$out/rewrite.argus"
"$bin/ra" -X -F rarc -n -r "$out/rewrite.argus" -c , -s saddr,daddr,sloc,dloc > "$out/after.csv"
for stage in before after; do
    tail -n +2 "$out/$stage.csv" | awk -F, '{print $1 "," $3; print $2 "," $4}' | LC_ALL=C sort > "$out/$stage.by-address"
done
diff -u "$out/before.by-address" "$out/after.by-address"
uniq -c "$out/after.by-address"
```

The address/score diff was empty across all 14 endpoint occurrences. Literal `0` scores stayed `0`; the two empty non-IP score fields stayed empty.
