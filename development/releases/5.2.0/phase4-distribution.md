# Phase 4 macOS distribution check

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
