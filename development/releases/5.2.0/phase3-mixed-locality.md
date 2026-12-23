# C16 mixed endpoint locality

**Endpoint ordering and symbolic display passed on macOS arm64.** `rasort -m sloc` and `-m dloc`
now sort qualified scores from 0 through 255 by default and from 255 through 0
with `-v`. The qualified build used site names by default. For the current display policy, see the [locality guide](../../../docs/locality.md#choose-how-to-display-a-score).

## Baseline and reproducer

macOS arm64 at register revision 13320556. Used B001's sensor locality.argus
and the isolated C20 client binaries (base c2c4de4c plus the shared EOF fix).
The checkout ralabel generated a controlled site-policy stream from the same
four UDP records. This models archived site scores with known provenance.

Use RALABEL_LOCALITY=yes and RALABEL_LOCALITY_FILE pointing to a file with
these three lines:

```text
RALABEL_LOCALITY_OVERWRITE=yes
192.0.2.0/24 200
198.51.100.0/24 60
```

Run with fresh output paths and no rarc or forced direction:

```sh
ralabel -X -f label.conf -r locality.argus -w site -- udp
ra -X -r locality.argus site -w mixed -- udp
ra -X -n -L-1 -c , -s 'saddr,daddr,sloc::%s,dloc::%s' -r mixed -- udp
for key in loc sloc dloc; do
    rasort -X -n -L-1 -c , -m "$key" -s sloc,dloc,loc -r mixed -- udp
done
```

The sensor and site versions of 192.0.2.10 to 192.0.2.77 retained numeric
0/1 and 200/200 respectively. Symbolic output rendered these as blank/wan
and blank/blank. Sensor score 2 displayed as man. A missing endpoint and a
qualified sensor zero therefore cannot be distinguished in symbolic display.

Default loc sorting produced 0,0,0,0,1,60,200,200, consistent with the
displayed pairwise minima. Source sorting produced 200,200,0,0,1,1,2,60.
Destination sorting likewise put all three 200s before zero. The endpoint
comparators read signed fields directly: 200 compared as −56. Reversing the
sort direction alone would still put 200 on the wrong side of the 127/128 boundary.

## Fix verification

On macOS 27.2.1 arm64, built a clean export of clients `13320556` with
`./configure --with-readline=/opt/homebrew --with-libmaxminddb --with-pythonlib`
(Python 3.12.10). Reproduced the baseline, applied the comparator fix and rebuilt
`common`, `clients` and `examples/ralabel`. Used the build-tree binaries (`rasort`
SHA-256 prefix `8194f6acbd1b`) and the [retained B001 input](../../../security-review/regression-tests/fixtures/locality.argus)
from sensor `d1f50c1d` (file SHA-256 prefix `83a7b338c1b8`).

Reran the commands above with an empty `HOME`, fresh output paths and the same
locality file, once with the default sort and once with `-v`. All eight UDP rows
kept their original address/score pairs in all six sorts. With overwrite enabled,
`192.0.2.10 → 192.0.2.77` was `0/1` in the sensor input and `200/200` in the site
copy. As a control, changing only `RALABEL_LOCALITY_OVERWRITE` to `no` preserved
all four sensor rows in the rewrite.

| Key | Default | `-v` |
| --- | --- | --- |
| `sloc` | 0, 0, 1, 1, 2, 60, 200, 200 | 200, 200, 60, 2, 1, 1, 0, 0 |
| `dloc` | 0, 0, 1, 1, 1, 200, 200, 200 | 200, 200, 200, 1, 1, 1, 0, 0 |
| `loc` | 0, 0, 0, 0, 1, 60, 200, 200 | 200, 200, 60, 1, 0, 0, 0, 0 |

Both `loc` orders matched the baseline CSV byte for byte. All three keys now use
the numeric display's resolver: a qualified byte wins, then a configured labeler
may supply a missing score. With a present DSR, a side with neither gets `2`.
Without a DSR or match, a blank sorts before zero by default and after zero with
`-v`. `loc` remains the minimum when both endpoints resolve and is blank otherwise.

The [focused regression](../../../security-review/regression-tests/test_locality.py)
checks both endpoints at **every** score from 0 to 255 in both directions, including
127/128, one-sided qualifiers and a missing DSR. On the baseline, `sloc` began
with 128 instead of the blank values followed by zero. The patched build passed
`python3 security-review/regression-tests/test_locality.py` and the enclosing
`sh security-review/regression-tests/test_locality_and_groups.sh` suite.

## Symbolic display and migration

Set `RA_LOCALITY_DISPLAY=sensor` or `RA_LOCALITY_DISPLAY=site` in a reader resource
file (`ra -X -F sensor.rarc` or `ra -X -F site.rarc`), or pass the setting with
`-o`. It applies to `sloc::%s` and `dloc::%s`. Unformatted `sloc,dloc` stay numeric.
In the build tested below, omitting the setting selected `site`.

| Selection | Symbol for a qualified score |
| --- | --- |
| `sensor` (lower is more local) | 0 `me`, 1 `lan`, 2 `can`, 3 `man`, 4–255 `wan`. The 5.2 sensor itself emits 2 for **no address or subnet match**; the display label `can` does not establish campus membership. |
| `site` (historical names) | 1 `wan`, 2 `man`, 3 `can`, 4–5 `lan`. Scores without a name (0 or 6–255) print numerically. |

The same qualified v5 bytes can originate from either policy. For a known archive,
select its profile by provenance; use `-v` if its site ranked higher scores as more
local. For mixed inputs, render the known sensor and site subsets separately with
their respective profiles. If their provenance has been lost, report the numbers
and leave the interpretation unspecified. Do not infer a profile from the values or
invert archive scores. Any cross-policy comparison needs an explicit mapping from
the site's documented categories, while retaining the original scores and qualifiers.

### Display and classifier verification

Rebuilt from `13320556` with the two-endpoint default and the macOS configuration
above (`ra` `9bbe79ad6dd6`, `rasort` `37a76428559a`, `ralabel` `055aa91e3050`,
`radium` `7ab2ee8525d3`; build-tree SHA-256 prefixes). The focused regression
checked both profiles at scores 0–255. Source-only `200/–` displayed as `200/2`,
destination-only `–/127` as `2/127`, and a present DSR with neither bit set as
`2/2`. With no DSR and no read-time policy both fields were blank. With locality
labeling enabled but no rules, both `ralabel` and a file-output `radium` wrote
two qualified scores on IPv4 and IPv6, including `2/2` for previously unscored
flows and `0/2` for a stored source zero. With classification disabled, a plain
`ra` rewrite and a `radium` file relay preserved the original locality DSR bytes
and qualifiers, including a zero-qualifier DSR distinct from an absent one.
The locality suite passed.

On the B001 input, repeated `ralabel -X -F PROFILE -f label.conf -r locality.argus
-w OUT -- udp` and `radium -X -F PROFILE -f radium.conf -r locality.argus -w OUT
-- udp` with fresh files. `radium.conf` set `RADIUM_CLASSIFIER_FILE` to that same
`label.conf`; both used the IPv4 rules above and no forced direction. Checked both
display profiles with overwrite `no` and `yes`. With `no`, all four UDP records kept
their qualified sensor scores, including zero. With `yes`, both labelers' file
outputs carried `200/200, 60/200, 200/200, 1/1` in input order. The wire qualifiers
and scores matched for `sensor` and `site` in every case.

Read the same eight-row mixed file with each profile, printing numeric and symbolic
columns together. For `192.0.2.10 → 192.0.2.77` the results were:

| Input scores | `sensor` | `site` |
| --- | --- | --- |
| `0/1` | `me/lan` | `0/wan` |
| `200/200` | `wan/wan` | `200/200` |

Numeric endpoint scores and the three sort orders above matched in both directions
under either profile. See the [locality guide](../../../docs/locality.md#choose-how-to-display-a-score)
for the reader and labeler settings.
