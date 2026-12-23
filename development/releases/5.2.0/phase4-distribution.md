# Phase 4 distribution checks

## Initial macOS distribution check

At clients HEAD 13320556 plus the uncommitted C16 changes, copied the tracked
and nonignored untracked source into a temporary directory. Configured with
Homebrew readline, libmaxminddb and pythonlib, then ran make dist. Tested the
resulting argus-clients-5.2.0.rc.tar.gz, SHA-256
`e1eba8a98e804ec396869ce02df3ecd85c3673af57e17a02ab28cfe23da500a2`.
This is a working-tree candidate. Use a pinned final archive for signoff.

On macOS arm64, unpacked the tarball and ran:

```sh
./configure --prefix="$d/install" --with-readline=/opt/homebrew --with-libmaxminddb --with-pythonlib
make -j8
make install DESTDIR="$d/stage"
```

The build passed. The staged install exited 2 in examples/radns. Its install
recipe attempted mkdir and chmod on the unstaged prefix/bin and failed. The
radump and ramysql templates contain the same unstaged directory check. The
acceptance check is a successful full install to a fresh stage with no writes
to the configured prefix outside the stage.

For independent reader coverage, ran the examples/radsrs and pythonlib install
targets separately with the same DESTDIR. From outside both source trees, used
the staged C binary and the distributed examples/radsrs/radsrs.py with Python
3.12, PYTHONNOUSERSITE=1 and PYTHONPATH pointing only to the staged platlib.
Both argusPython.py and the compiled extension loaded from the stage. On the B001
legacy archive (10,970 records) and sensor locality file (9 records), JSON
outputs matched and each inspector reconstructed its entire input byte for byte.

The checkout locality regression suite also passed against the binaries and
support files built from the tarball. Logs and artifacts for this run are under
`/tmp/argus-p4.LTaBe1`. Full staged installation and final macOS/Linux archive
qualification remain open.

## Install fix verification

The `radns`, `radump` and `ramysql` install recipes now create the same
`$(DESTDIR)$(BINDIR)` directory they copy their programs into. The replacement
`make dist` archive from clients `13320556` with the working-tree changes has
SHA-256 `ef5f18b8db45fd966785fa57ffe876e85625b98e7d4efea2690942ee3b1ea7ab`.

On macOS 27.2.1 arm64 with Python 3.12.10, the normal and staged checks used
separate extractions of that archive. With `$d` a writable temporary directory,
the commands from each freshly unpacked source root were:

```sh
# Normal install: keep the interpreter modules inside the temporary prefix too.
prefix="$d/normal-prefix"
PYTHON=python3.12 ./configure --prefix="$prefix" --with-readline=/opt/homebrew --with-libmaxminddb --with-pythonlib
make -j8
make install perlextlib="$prefix/lib/perl5" PYTHON_SITE_PACKAGES="$prefix/lib/python3.12/site-packages"

# Staged install: use the default module paths and a different, absent prefix.
prefix="$d/stage-prefix"
PYTHON=python3.12 ./configure --prefix="$prefix" --with-readline=/opt/homebrew --with-libmaxminddb --with-pythonlib
make -j8
test ! -e "$prefix" && test ! -e "$d/stage"
make install DESTDIR="$d/stage"
test ! -e "$prefix" && test ! -L "$prefix"
```

Both full installs exited **0** and installed 156 files. The file lists matched
after accounting for the Perl and Python module locations. The staged run left
`$d/stage-prefix` absent; `radns`, `radnsdb` and `radump` were executable under
`$d/stage$prefix/bin`. From each install, `ra` read the four UDP locality pairs
`0/1`, `2/0`, `0/1`, `1/0` from the [B001 sensor fixture](../../../security-review/regression-tests/fixtures/locality.argus).
The installed `radsrs` and the archive's `radsrs.py` using the installed Python
modules each reconstructed all nine records byte for byte.

As in the original macOS check, MySQL was not autodetected. A third extraction
configured with `--with-mysql=/opt/homebrew/opt/mysql` exercised
`make -C examples/ramysql install` directly, first staged and then unstaged:
both installed the same 13 executable files, and the staged run left its prefix absent.

The same archive also passed a full staged install on Debian 12.15 aarch64 with
`PYTHON=/usr/bin/python3 ./configure --prefix=/work/fresh-prefix --with-libmaxminddb --with-pythonlib --with-mysql=/usr`,
`make -j4` and `make install DESTDIR=/work/stage`. The install exited **0**,
installed 171 files including `bin/rasql` and left `/work/fresh-prefix` absent.
This closes the staged-install failure for this working-tree archive.

Logs: `/private/var/folders/l8/tjtwg9qn4zd3358jg3b3vn4r0000gn/T/opencode/phase4-install.MrOaxq`.

## Pinned release candidate

Created the source distribution from `git archive` of client commit
`9d7a7a62c1394bf5e5981a6999ed8f8a6810abb2`. Configured the clean export
with pythonlib, Homebrew readline and libmaxminddb and ran `make dist`.
Use this archive unchanged for Linux qualification:

| File | SHA-256 |
| --- | --- |
| argus-clients-5.2.0.rc.tar.gz | `5face2ad1b4935e94a88b5ff213c2feac00175320ddf2d083c6debfd8ff4d476` |

On macOS 27.2.1 arm64 with Python 3.12.10, unpacked into a fresh directory,
configured with the same options and a temporary prefix, ran `make -j8`
and `make install DESTDIR="$d/stage"`. Both succeeded; the unstaged prefix
remained absent. The installed ra reproduced the B001 legacy CSV checksum
`ef336f1612a14c5147944ca36db752cda0367d189c4100d540792207dbd8b12c`.
A fresh replay from the sensor checkout at `47b2755b0a781f6adb9abdf6402e9e762d19b0c5`
(bin/argus SHA-256 `3aa1fc7d37de7b4f78856d4d685e4d6e5a503810e0ad1eae62b5655b1b257d4e`)
passed the sensor locality fixture. Installed ra showed UDP scores
0/1, 2/0, 0/1 and 1/0. Sensor and site display for the first pair gave
me/lan and 0/wan. Verified the migration guide in the archive and
RA_LOCALITY_DISPLAY in the installed rarc and manual.

From outside the build tree, the staged C inspector and the distributed Python
script using the staged Python 3.12 modules each reconstructed all 9 fresh
sensor records and all 10,970 shipped legacy records. For sustained processing,
each ran once on ten concatenated legacy archives (109,700 records per process).
The verifier checked each original record against the input, compared JSON
sequence digests between inspectors and required zero exits and empty stderr.
All three comparisons passed. macOS build and replay logs are in
`/tmp/argus-final.BCm27T`.

### Linux handoff

Transfer the tarball, its .sha256 file and verify-replay.py from the macOS
artifact directory `dist/9d7a7a62/` together. From that directory on Linux,
with the release clients checkout in `$clients`, run the following in a shell
with normal build dependencies. Use the installed extension's interpreter.
The retained locality fixture in the checkout has SHA-256
`83a7b338c1b8ddc075d6b910f9c82a35d920b852c60baaacd8adf1c7e38a6b0d`.

```sh
set -eu
artifacts=$PWD
sha256sum -c argus-clients-5.2.0.rc.tar.gz.sha256
d=$(mktemp -d)
tar -xzf argus-clients-5.2.0.rc.tar.gz -C "$d"
src="$d/argus-clients-5.2.0.rc"
cd "$src"
PYTHON=/usr/bin/python3 ./configure --prefix="$d/prefix" --with-libmaxminddb --with-pythonlib
make -j4
make install DESTDIR="$d/stage"
test ! -e "$d/prefix"
module=$(find "$d/stage" -type f -name '_argusPython*.so' -print -quit)
test -n "$module"
platlib=$(dirname "$module")
mkdir "$d/outside"
cd "$d/outside"
PYTHONNOUSERSITE=1 PYTHONPATH="$platlib" /usr/bin/python3 "$artifacts/verify-replay.py" \
  "$d/stage$d/prefix/bin/radsrs" "$src/examples/radsrs/radsrs.py" "$platlib" \
  "$src/pythonlib/test/argus.2024.01.09.out" "$clients/security-review/regression-tests/fixtures/locality.argus"
```

Record platform, options, installed module paths and counts against this digest.

## Linux x86_64 archive replay

2026-12-23, Ubuntu 24.04.5 LTS x86_64, kernel `7.0.0-34-generic`, GCC 13.3.0,
Python 3.12.3 (venv, NumPy 2.5.2). `git pull --ff-only origin argus-clients-5.2.0.rc`
reported the checkout already current at `9d7a7a62c1394bf5e5981a6999ed8f8a6810abb2`.
The build input was the supplied `argus-clients-5.2.0.rc.tar.gz`, **not** the checkout.
After updating to `4f923ce4`, `cmp` confirmed that the tarball, checksum file and
verifier from the home directory were byte-identical to the pinned artifacts in
`dist/9d7a7a62/`. The tarball SHA-256 matched the supplied `.sha256` file:
`5face2ad1b4935e94a88b5ff213c2feac00175320ddf2d083c6debfd8ff4d476`.

From the clients checkout, using a new temporary directory:

```sh
set -eu
artifacts=$HOME
locality=$PWD/security-review/regression-tests/fixtures/locality.argus
archive=argus-clients-5.2.0.rc.tar.gz
(cd "$artifacts" && sha256sum -c "$archive.sha256")
d=$(mktemp -d /tmp/argus-p4-linux.XXXXXX)
mkdir "$d/src" "$d/run" "$d/home"
tar xzf "$artifacts/$archive" -C "$d/src"
src=$d/src/argus-clients-5.2.0.rc
prefix=$d/prefix
export HOME=$d/home PYTHON=/home/bullawc1/Saber.main/venv/bin/python PYTHONNOUSERSITE=1
cd "$src"
./configure --prefix="$prefix" --with-libmaxminddb --with-pythonlib --with-mysql=/usr
make -j8
test ! -e "$prefix" && test ! -e "$d/stage"
make install DESTDIR="$d/stage"
test ! -e "$prefix" && test ! -L "$prefix"
cd "$d/run"
bin=$d/stage$prefix/bin
export PYTHONPATH=$d/stage$("$PYTHON" -c 'import sysconfig; print(sysconfig.get_path("platlib"))')
unset PYTHONOPTIMIZE
"$bin/ra" -X -F /dev/null -n -r "$locality" -c , -s saddr,daddr,sloc,dloc -- udp
"$PYTHON" "$artifacts/verify-replay.py" "$bin/radsrs" "$src/examples/radsrs/radsrs.py" \
    "$PYTHONPATH" "$src/pythonlib/test/argus.2024.01.09.out" "$locality"
```

Configure, build and full staged install exited 0. The stage contained 171 files,
including `rasql`, and the unstaged prefix remained absent. The Python CLI was the
script distributed in the tarball; both `argusPython.py` and
`_argusPython.cpython-312-x86_64-linux-gnu.so` loaded from
`$d/stage/home/bullawc1/Saber.main/venv/lib/python3.12/site-packages`.
Run directory and logs: `$d` = `/tmp/argus-p4-linux.qMd7W3`.

The retained B001 locality fixture (sensor `d1f50c1d`, SHA-256
`83a7b338c1b8ddc075d6b910f9c82a35d920b852c60baaacd8adf1c7e38a6b0d`)
decoded as expected in staged `ra` and inspector JSON: `192.0.2.10 → 192.0.2.77`
had `0/1` twice, `198.51.100.4 → 192.0.2.10` had `2/0`, and
`2001:db8:1::99 → 2001:db8:1::10` had `1/0`. All four UDP records had
locality qualifier 3 in JSON: the zeroes were present scores.

The supplied `verify-replay.py` (SHA-256 `c700b19e30c395e31df0b15d7cd2d4dd238c0c1c859385c79da90ea740bb6771`)
exited 0. For each file, each inspector exited 0 with empty stderr, reconstructed
the input from `record.raw_base64` byte for byte through EOF, and produced the
same RFC 7464 output digest as the other inspector.

| File input | Expected records | C observed | Python observed |
| --- | ---: | ---: | ---: |
| Retained B001 locality fixture | 9 | 9 | 9 |
| Shipped `pythonlib/test/argus.2024.01.09.out` | 10,970 | 10,970 | 10,970 |
| Ten concatenated copies of that archive, read as one file | 109,700 | 109,700 | 109,700 |

The extracted legacy input matched the B001 SHA-256
`f3282451d129c5e137a3a1db2b2e6a8107c72a8a78d30a3fcee594c11b95e8ad`.
This completes the Linux handoff for the same pinned archive tested on macOS.

## Reviewer decision

On 2026-12-23 the maintainer accepted `argus-clients-5.2.0.rc.tar.gz` as the
Argus Clients 5.2.0 release candidate and closed Phase 4. The accepted archive
was built from clients commit `9d7a7a62c1394bf5e5981a6999ed8f8a6810abb2`
and has SHA-256 `5face2ad1b4935e94a88b5ff213c2feac00175320ddf2d083c6debfd8ff4d476`.
Commit `34acac8a` records the completed macOS arm64 and Linux x86_64 qualification.

The agreed C07 post-release field check remains to observe mirrored traffic on
an unnumbered bastion interface and match its flow's Transport ID to that interface.
