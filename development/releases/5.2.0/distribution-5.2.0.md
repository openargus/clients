# Argus Clients 5.2.0 distribution verification

The [5.2.0 source archive](../../../dist/ab9b066b/argus-clients-5.2.0.tar.gz)
passed staged installation and replay on macOS arm64 and Ubuntu arm64
on 2026-12-23. Both hosts checked the [same checksum](../../../dist/ab9b066b/argus-clients-5.2.0.tar.gz.sha256).
The earlier [RC acceptance](phase4-distribution.md#reviewer-decision)
covers a separate archive. The C07 field observation remains a post-release
follow-up.

[PR #49](https://github.com/openargus/clients/pull/49) merged as `d9202344`.
Its tree matched `17e6b796`, which passed [all five CI jobs](https://github.com/openargus/clients/actions/runs/51480861022)
and [CodeQL](https://github.com/openargus/clients/actions/runs/51480860982).
The hosted Intel build used Python 3.14. The regression job found GNU
Readline, passed both terminal hangup checks and reported 18/18 scripts.
The required check name stayed `Build (macos-latest)` while all three
macOS jobs ran on `macos-26-intel` following arm64 capacity cancellations.

## Source and inputs

| Item | Revision or SHA-256 |
| --- | --- |
| Clients source | `ab9b066b1cbf3acdeb86a5b3773656bdce536c18` |
| `argus-clients-5.2.0.tar.gz` | `ae8135f3ad8725ba266fb36ae33159a224d21ccc5cad475a42699313013d63fd` |
| Sensor checkout | `47b2755b0a781f6adb9abdf6402e9e762d19b0c5` |
| Existing macOS sensor executable | `2d630a1921505de120a911b90da2216bd00d87065f39c950caf55107b0c62890` |
| Fresh `locality.argus` | `18f3431ff51ec29fae8ac7966ca5cbb978be375255487921fcdc4fc674b95de1` |
| Shipped `pythonlib/test/argus.2024.01.09.out` | `f3282451d129c5e137a3a1db2b2e6a8107c72a8a78d30a3fcee594c11b95e8ad` |

The archive was made from an export of `17e6b796` plus the release versions
of VERSION, README.md, RELEASE_NOTES.md and ARCHITECTURE.md. The pre-build
snapshot matched all 681 files exported from the clients source revision above.
The four links to qualification reports use the `17e6b796` revision
because the distribution omits the development directory.

On macOS, configured the source export with Homebrew Python 3.15.2,
`./configure --with-libmaxminddb --with-pythonlib`
and ran `make dist`. Recorded the digest of the resulting file and checked it
before extracting it on each host. A new `make dist` can produce different
archive metadata.

## Staged builds

Both systems used a fresh temporary directory `$d`, `HOME=$d/home`,
`PYTHONNOUSERSITE=1` and one interpreter per host for building and running
the Python client. Start in `dist/ab9b066b` in the clients checkout.
If the archive and checksum are elsewhere, set `clients` to the absolute
checkout path first. The commands assume the build dependencies are on
the compiler and interpreter search paths.

```sh
set -eu
clients=${clients:-$(cd ../.. && pwd)}
d=$(mktemp -d)
mkdir "$d/home" "$d/run"
export HOME="$d/home" PYTHONNOUSERSITE=1
archive=argus-clients-5.2.0.tar.gz
case "$(uname -s)" in
    Darwin) shasum -a 256 -c "$archive.sha256" ;;
    Linux) sha256sum -c "$archive.sha256" ;;
esac
tar -xzf "$archive" -C "$d"
src="$d/argus-clients-5.2.0"
cd "$src"
case "$(uname -s)" in
    Darwin)
        # macOS 27.3 arm64, Python 3.15.2, NumPy 2.5.5
        export PYTHON=/opt/homebrew/bin/python3
        ./configure --prefix="$d/prefix" --with-libmaxminddb --with-pythonlib
        make -j8 ;;
    Linux)
        # Ubuntu 24.04.5 arm64, GCC 13.3, Python 3.12.3, NumPy 1.26.4
        export PYTHON=/usr/bin/python3
        ./configure --prefix="$d/prefix" --with-mysql=/usr --with-libmaxminddb --with-pythonlib
        make -j4 ;;
esac
make install DESTDIR="$d/stage"
test ! -e "$d/prefix" && test ! -L "$d/prefix"
bin="$d/stage$d/prefix/bin"
plat="$d/stage$("$PYTHON" -c 'import sysconfig; print(sysconfig.get_path("platlib"))')"
export PYTHONPATH="$plat${PYTHONPATH:+:$PYTHONPATH}"
```

Ubuntu used SWIG 4.2, NumPy, libmaxminddb and supporting libraries from
Ubuntu packages extracted into a temporary directory. The build used
the extracted include and library paths. MySQL was enabled only on Linux.
Both unstaged prefixes remained absent. The 156 macOS files and 171 Linux
files included `ra`, `ralabel`, `radsrs`, `sbin/radium` and both Python modules.
Linux also installed `rasql`. Both installed readers printed version 5.2.0.
On macOS, `ratop` linked Homebrew GNU Readline 8.3.6. The Python modules
loaded from the stage under `opt/homebrew/lib/python3.15/site-packages`
and `usr/local/lib/python3.12/dist-packages` respectively.

## Replay and labeling

Generated the shared fixture from the sibling sensor checkout on macOS
during the initial packaging check. Kept the same file for both platforms
after the Readline fix. Repeated the generator in an empty directory with
the updated macOS clients. The sensor assertions and client round trip passed.
To reproduce, run the generator on macOS and copy its `locality.argus` to
the Linux test directory under `$d/fixture`. A regenerated stream can differ
in its management records.

```sh
mkdir "$d/fixture"
RA_BIN="$bin/ra" RALABEL_BIN="$bin/ralabel" "$PYTHON" "$clients/../argus/security-review/regression-tests/fixtures/locality.py" "$d/fixture"
```

From outside the source tree, used the [existing verifier](../../../dist/9d7a7a62/verify-replay.py)
from the clients checkout `$clients`. Both platforms matched the expected
B001 CSV SHA-256 `ef336f1612a14c5147944ca36db752cda0367d189c4100d540792207dbd8b12c`.

```sh
cd "$d/run"
legacy="$src/pythonlib/test/argus.2024.01.09.out"
input="$d/fixture/locality.argus"
"$bin/ra" -X -F /dev/null -n -r "$legacy" -c , -s saddr,daddr,spkts,dpkts -- ip or ipv6 > legacy.csv
"$PYTHON" "$clients/dist/9d7a7a62/verify-replay.py" "$bin/radsrs" "$src/examples/radsrs/radsrs.py" "$plat" "$legacy" "$input"
```

Each inspector reconstructed the entire input byte for byte. The JSON
sequences had equal digests, zero exit status and empty stderr on each host.

| Input | Expected | macOS C and Python each | Linux C and Python each |
| --- | ---: | ---: | ---: |
| Fresh sensor locality | 9 | 9 | 9 |
| Legacy archive | 10,970 | 10,970 | 10,970 |
| Ten concatenated archives | 109,700 | 109,700 | 109,700 |

The explicit classifier used `RALABEL_LOCALITY=yes` and
`RALABEL_LOCALITY_FILE` pointing at the policy below. The file relay used
`RADIUM_CLASSIFIER_FILE` pointing at the same classifier. The two writers
ran with default direction correction and no forced direction.

```sh
cat > policy.conf <<'POLICY'
RALABEL_LOCALITY_OVERWRITE=no
RALABEL_LOCAL_INTERFACE_IS_ME=no
192.0.2.0/24 90 Campus 1.15
198.51.100.0/24 60 - 65535.65535
2001:db8::/32 50 Remote 4200000000
POLICY
printf 'RALABEL_LOCALITY=yes\nRALABEL_LOCALITY_FILE="%s/policy.conf"\n' "$PWD" > ralabel.conf
printf 'RADIUM_CLASSIFIER_FILE="%s/ralabel.conf"\n' "$PWD" > radium.conf
"$bin/ralabel" -X -F /dev/null -f ralabel.conf -r "$input" -w labeled.argus -- udp
"$bin/../sbin/radium" -X -F /dev/null -f radium.conf -r "$input" -w relayed.argus -- udp
for f in "$input" labeled.argus relayed.argus; do
    "$bin/ra" -X -F /dev/null -n -r "$f" -c , -s 'saddr,daddr,sloc,dloc,sloc::%s,dloc::%s,sas:14,das:14' -- udp
    "$bin/radsrs" -X -r "$f" -- udp > c.jsonseq
    "$PYTHON" "$src/examples/radsrs/radsrs.py" -r "$f" --filter udp > python.jsonseq
    cmp c.jsonseq python.jsonseq
done
```

All four UDP rows kept their expected endpoint scores in the two file
rewrites on both platforms. The Local DSR qualifier was 3 throughout.
192.0.2.10 and 192.0.2.77 scored 0 and 1 in both rows, 198.51.100.4
scored 2, and 2001:db8:1::99 and 2001:db8:1::10 scored 1 and 0.
The first pair displayed as `me,lan`. Independently decoded ASN DSR bytes
gave 65551, 4294967295 and 4200000000 for the respective prefixes.

With the matching checkout fixtures available under `security-review`,
`sh examples/radsrs/test_radsrs.sh` passed including loopback, and
`"$PYTHON" pythonlib/test/test_reader.py` passed 16/16 on each system.
The [terminal hangup test](../../../security-review/regression-tests/test_curses_hangup.sh)
passed for both staged ratop and rabehave with GNU Readline enabled.
The [locality and group suite](../../../security-review/regression-tests/test_locality_and_groups.sh)
also passed on both using symlinks to the staged commands in a common
test bin directory and the archive's support files.
