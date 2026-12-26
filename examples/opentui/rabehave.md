# Comparing flows with rabehave-tui

`rabehave-tui` keeps the working baseline visible from the first observation
through the end of the run. Start in the checkout root. In a tree configured
with `--with-pythonlib`, use the [OpenTUI build prerequisites](README.md)
and run the following.

```sh
make rabehave-tui
./bin/rabehave-tui -X \
  -M baseline=pythonlib/test/baseline.2024.01.25.out \
  -m sid saddr daddr proto dport \
  --metrics support/Config/services.stats.sig \
  -r pythonlib/test/argus.2024.01.09.out
```

The executable includes the UI runtime, worker, native Python extension and
configured SQL reader. It needs a compatible Python with NumPy and the linked
libraries. Bun is only needed to build it. The optional target leaves
`bin/rabehave` and `bin/ratop` in place.

## Reading the screen

Live input opens **All**. It shows each key once, using its observation
when present and its frozen reference otherwise. The default sort is
`:P state pkts`, which groups Normal, New, Anomalous and Missing in that
order and puts the largest packet counts first within each group.
Stored input opens **Baseline**, which lists only the working baseline
keys. Use `:all` to include new keys. Sidebar counts cover the full model.

| State | Color | Condition |
| --- | --- | --- |
| Missing | Yellow | The active observation cache has no entry for this baseline key. |
| New | Cyan | The observed key is absent from the baseline. |
| Anomalous | Red | A baseline key was seen and at least one selected check failed. |
| Normal | Green | A baseline key was seen and no selected check failed. |

Without a profile or exact comparisons, every observed baseline key is normal.
With a profile, **profiled** counts the observed keys whose latest observation
had at least one usable service measurement. A service without a rule has
only the membership and any explicit `--compare` checks. Anomalies describe
the latest observation for a key. A later match can clear them.

Use **Tab** or **Shift-Tab** to move between views, or type `:anomalous`,
`:missing`, `:normal`, `:new`, `:all` or `:baseline`. Use **/** to edit an Argus
display filter, **s** to sort by packets or bytes, arrows or **PgUp/PgDn** to
scroll, and **Enter** to inspect the top row. The detail view shows the
measurements that failed, their values and the applicable service. **Esc**
returns to the table and **q** exits. BasePkts and BaseBytes are fixed.
Packets and Bytes accumulate on the observation side only.

### Sorting by state and score

Use `:s state score reason saddr daddr base_pkts pkts` to inspect the
comparison. Enter `:P state score pkts` to rank by score inside each
state, or `:P score` for highest score first across the tab. The native
keyword `compare` acts as an alias for `state` here. Use `:v` to reverse
the entire order. Filtering and ranking precede pagination and export.

The numeric score follows the membership and service checks in
[`ArgusCompareBaseline`](../rabehave/raclient.c). A match starts at 0
and a new key starts at 1. Each applicable service metric contributes
0x10 for an absolute deviation above 10 through 30, or 0x20 above 30.
The bits combine across measurements. A new key keeps its **New** state
even when it has service deviations. Exact `--compare` failures affect
the state and reason only, so an anomalous key can have score 0.
An unseen reference has no score. It displays a dash and sorts last
in descending score order.

### Inspecting missing flows

Open **Missing** with `:missing` to see which baseline keys have no match
in the active observation cache. The same keys appear in yellow on the
**Baseline** tab. To see how this works, open a baseline alone, then
compare it with observations. Each matched key leaves **Missing** while
its reference stays in **Baseline**.

This view raises no event or alert. A key can appear here at startup or
after an observation expires. Whether the flow was expected during a
particular interval depends on its usual timing, the operating conditions
and what the sensors could see. The current tab shows cache membership.
The [detection design](../../development/rabehave/aci-ttp-bascs.md#missing-activity-on-demand)
describes a future report that accounts for those conditions.

## Using the ratop-tui controls

Both programs use the same command editor. Each tab keeps its own columns,
display filter, sort order, search and position. The six tabs share one
comparison model. To see the commands in the terminal, type `:h`.

| Command | Effect |
| --- | --- |
| `:s` or `:F` | Edit the current column list. **Esc** cancels. |
| `:s state reason saddr:18 daddr:18 proto base_pkts pkts base_bytes bytes` | Replace the active tab's columns. Widths are optional. |
| `:s +0stime +label:24 -bytes` | Insert start time first, append a label and remove the bytes column. |
| `:P bytes pkts`, `:v` | Rank rows by native sort fields and reverse their order. |
| `:f display udp`, `/` | Filter the current tab's native rows. An empty expression clears the filter. |
| `:search TEXT`, `?`, `n`, `N` | Search forward or backward in the full column values, or repeat a search. |
| `:m sid saddr daddr proto dport` | Reread all original baselines and change the working key for all tabs. |
| `:f model udp`, `:label team=ops` | Set an observation filter or label. Omit the value to clear it. |
| `:t 2024/01/09.10:00+1h`, `:t` | Replay stored observations for a time window or restore the full input. The startup equivalent is `-t RANGE`. |
| `:U 10`, `:U 0` | Play the current observation window at ten times event speed or finish immediately. Finish playback before changing models. |
| `:u 0.5`, `\` | Refresh every half second or pause and resume the display. Input continues during a pause. |
| `:T 60 65536` | Limit live observations to 60 idle seconds and 65,536 keys. Eviction or expiry can make a matched key missing again. |
| `:w FILE` | Write all rows matching the active tab and display filter, in sort order, to a new binary Argus capture. Existing files are preserved. |
| `:info` | Inspect the key, generation, filters, sources, comparison settings and time range. |

`RA_FIELD_SPECIFIER` in `~/.rarc` seeds the opening tab. Use `-X` first to
skip that file. In `:s`, `state` and `score` describe the comparison.
`flowstate` and `flowscore` show the underlying Argus fields.
`reason` names the differences. Prefix a measurement with `base_` for
its reference value, for example `base_dur`, `base_sttl` or `base_senc`.
Colors remain visible even if you remove the state column.

The two clients share [incoming flow processing](README.md#incoming-flow-policy).
For example, `:s -spkts -dpkts -sbytes -dbytes +label` shows stored labels
and, with `RA_CORRELATE_EVENTS=yes`, matching `argus-lsof` task labels on
the full default key. Press **Enter** to read a long label. Use `:info` to
check correlation, socket reports and the configured direction rules.

For a missing key, `label`, locality and group fields come from the frozen
reference. A seen key shows the observation's own values, even when its
label is empty. Baseline events never populate the observation socket cache.
The reference retains its stored orientation. If a direction rule reverses
an observation, a directed key can show the original as **missing** and
the reversed flow as **new**.

Native fields, display filters, ranking and exports use the observation
aggregate for a seen key and the reference aggregate for a missing key.
The observation counters `pkts` and `bytes` show a dash for a missing key.
Comparison annotations and colors are display-only. A binary export contains
one native record per selected key.

## Choosing the working key and sources

The default directed key is `sid saddr daddr proto sport dport`. Choose
among `sid`, `srcid`, `inf`, `smac`, `dmac`, `saddr`, `daddr`, `proto`, `sport` and `dport`.
`sid` identifies the sensor, `srcid` includes the interface and `inf`
selects the interface separately. Omitting the sensor can combine traffic
across sensors. The reader applies configured direction rules to observations
before keying. Address masks, matrix keys and reverse-key merging remain
outside this implementation.

For an example using `inf smac dmac saddr daddr proto dport` to compare
two independent `racluster` outputs, see the [archive baseline guide](../../development/rabehave/archive.md).

1. Read each `-M baseline=SOURCE` once per working key. Native Argus aggregation combines
   all baseline sources under the run's `-m` key. For example, omitting
   `sport` combines client connections that differ only by source port.
   A coarser stored baseline cannot recover fields already discarded.
2. Freeze the resulting keys, counters and measurements in memory. Release
   the baseline input handles. No observation can merge into, expire or add a
   baseline row.
3. Apply the same native key to each incoming flow. Keep observations and
   their counters separately. A terminating Argus filter applies to both
   inputs before keying. Display searches leave membership unchanged.

**Changing the key with `:m`** reopens every original file and runs a
fresh query for every original database URI. This picks up changes at
the source and restores original fields when switching to a finer key.
A failed reload leaves the previous baseline and observations in place.
Stored observations replay under the new key in the current time window.
Live observations start empty at the change boundary on the same connection.
Changing the observation filter or label uses this same observation boundary
and leaves the frozen baseline in place. Neither time selection nor playback
reloads the baseline.

Omit `-r` and `-S` to browse a baseline alone. Repeat `-r` for multiple
stored observation sources, or select one live Argus TCP source with `-S`.
Plain, gzip, bzip2 and xz captures and single-table SQL sources work on
either stored side. The SQL reader uses `rasql -X -M nocreate` to read
native binary records. These examples assume the named tables and sensor
exist and are readable.

```sh
./bin/rabehave-tui -M baseline=postgres:///daily/argus_2024_01_09 \
  -m sid saddr daddr proto dport -S localhost:561 -- ip

./bin/rabehave-tui -M baseline=mysql://observer@localhost/argus/flows \
  -r postgres://observer@localhost/daily/site.flows \
  -m sid saddr daddr --compare pkts,bytes
```

A quiet or disconnected live feed leaves the baseline available. The client
retries a lost connection. Idle expiry is off by default, so memory grows
with the number of distinct keys until you set observation limits with `:T`.

## Supplying rasrvmetrics measurements

The working key answers whether a flow is familiar. A separate service
profile describes the distribution of **individual input records**. Generate
it from representative records at the same granularity as the observations.
For example, this builds five measurements for TCP port 445.

```sh
./bin/rasrvmetrics -X -nn -q -M json \
  -r pythonlib/test/baseline.2024.01.25.out \
  -H bytes 10 -H pkts 10 -H dur 10 -H sttl 10 -H sjit 10 \
  -- tcp and dst port 445 > cifs.jsonl

./bin/rabehave-tui -M baseline=pythonlib/test/baseline.2024.01.25.out \
  -m sid saddr daddr proto dport -r pythonlib/test/argus.2024.01.09.out \
  --metrics cifs.jsonl --compare senc,denc
```

The `10` after a metric is the histogram bin count. Use one JSON line per
service and metric. Combine profiles for different services by concatenating
their lines. Named text signatures such as
[`services.stats.sig`](../../support/Config/services.stats.sig) also work.
That file contains example byte distributions. Generate local profiles
before drawing conclusions about traffic. Prefer `-q -M json` for new data.
The text formatter can truncate large values to ten characters and omit
the metric name for a single `-H`.

Use one distribution per protocol, port and metric. In the current
`rasrvmetrics`, adding `perflow` to `-q -M json` groups the statistics by
`-m` but omits the key from the output. Two client ports can then yield
indistinguishable service labels. The loader rejects duplicate rules.
For a comparison against a specific working key, use `--compare`.

* Service lookup uses the original TCP or UDP destination port, falling
  back to the source port, even if `-m` omits ports.
* Numeric profile fields are `pkts bytes spkts dpkts sbytes dbytes dur sdur
  ddur sttl dttl sjit djit`. A measurement triggers an anomaly when
  `abs(value - mean) / stddev > 10`, following the first native threshold.
  With zero standard deviation the divisor is one native unit. The detail
  view reports signed deviations and the profile sample count. Absent
  measurements are skipped. Repeating an identical flow cannot by itself
  increase its service deviation.
* `--compare senc,denc` checks the encapsulation fields directly against
  the working baseline. These are categorical values. The same option
  accepts the numeric fields for exact comparisons. Only `pkts` and `bytes`
  compare accumulated totals per key. The other fields compare the latest
  input value with the corresponding baseline value. Use exact totals for
  comparable observation periods, since a partial live run can differ
  from a complete baseline.

## How this relates to the native client

The [curses entry point](../rabehave/racurses.c) creates a parser and
starts `ArgusProcessData`. In [raclient.c](../rabehave/raclient.c),
`ArgusClientInit` loads the stored baselines. File input uses the annual
slot. MySQL can derive annual, monthly and daily tables. The
[PostgreSQL adapter](../ramysql/rasql_baseline.h) accepts explicit tables.
`ArgusScoreHandleRecord` feeds `RaProcessBaselineData`, which masks, hashes
and merges baseline records. The OpenTUI client combines repeated baselines
into one working set for the run.

For files, SQL and live streams, `RaProcessRecord` and `RaProcessThisRecord`
maintain the native observation cache. The call to `ArgusCompareBaseline`
is gated by `ARGUS_RECORD_NEW`. Its missing score describes an incoming
key absent from the reference, which corresponds to **New** here. The
native screen omits unseen reference keys and some paths can add misses
to the reference. Enumerating the frozen baseline makes **Missing**
visible without waiting for an input event.

The native service check uses [`RaCheckServiceStats`](../../common/argus_label.c)
and statistics from [rasrvmetrics](../raservices/rasrvmetrics.c). It sets
score bits at deviations above 10 and 30. In the negative branches a
subsequent assignment can overwrite the score. OpenTUI retains the same
bits for both tails and shows the signed deviation in the detail view.
It checks the latest observation for each key at report time.

## Comparing a baseline with itself

Run the same file through both paths with matching direction and measurement
policies. An independent service profile can flag the baseline itself, so
leave it out when testing identity.

```sh
./bin/rabehave-tui -X \
  -M baseline=pythonlib/test/baseline.2024.01.25.out \
  -r pythonlib/test/baseline.2024.01.25.out --compare pkts,bytes
```

The 8,220 inputs on each side yielded 8,103 normal keys with the default
model. Changing the key to `sid saddr daddr proto dport` yielded 1,057 and
`sid saddr daddr` yielded 881. Every score was 0. New, Anomalous and
Missing were empty in all three runs. Each side totaled 5,110,993 packets
and 5,180,008,842 bytes. The checkout's `ra -X` and
`racluster -X -M nocorrect` confirmed the counts and totals.

Without `-X`, a site direction policy can reverse the observation alone.
One local test used `RA_PORT_DIRECTION=services,wellknown`, `RA_LOCAL`
set to `/usr/local/argus/ralocality.conf` and `RA_LOCAL_DIRECTION=suggest:src`
in that order. Eight default keys appeared as New and eight as Missing.
Each pair had reversed addresses and ports with equal packet and byte totals.
The port policy alone reversed five. The locality and direction settings
alone reversed none. The test left the site configuration unchanged.

For a separate analysis of which fields distinguish new flows and which
profile failures are already present in the reference, see the
[identity experiment](../../development/rabehave/identity.md).

## Local verification

Tested on macOS arm64 in the `opentui` working tree based on `55171ab1`,
using the checkout binaries, Bun 1.5.0 and `/opt/homebrew/bin/python3` for
both the extension and worker. Configure options were
`--with-readline=/opt/homebrew/opt/readline --with-mysql=/opt/homebrew/opt/mysql
--with-postgresql --with-pythonlib PYTHON=/opt/homebrew/bin/python3`.
See [development and testing](README.md#development-and-testing) for the suites.

The opening command uses archived fixtures to exercise the states. The
observation date precedes the baseline date. This is a functional test.
The 8,220 baseline flows and 10,968 observed flows gave these results.
All three runs used `sid` without `srcid` and no input filter.

| Working key | Checks | Baseline keys | Missing | New | Anomalous | Normal |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `sid saddr daddr proto sport dport` | Membership | 8,103 | 6,577 | 9,442 | 0 | 1,526 |
| `sid saddr daddr proto dport` | Example byte profile | 1,057 | 702 | 786 | 40 | 315 |
| `sid saddr daddr` | Membership | 881 | 555 | 660 | 0 | 326 |

* Of the 355 matched keys in the second row, 218 had a usable profile.
  Including new keys, the profile covered 845 of 1,141 observed keys.
* Private socket-only PostgreSQL and MySQL tests used a SELECT-only role
  to read 10,968 records as the baseline and the same archive as input.
  With `-m sid saddr daddr --compare pkts,bytes`, all 986 keys matched.
  After each test view was restricted to one record, a display refresh
  still showed 986 keys. Changing to `:m sid saddr daddr proto sport dport`
  queried the view again and produced a single baseline key.
* File tests changed one of two source captures and confirmed that a finer
  key recovered the updated source port. Failed baseline reads and failed
  observation replays both preserved the old pair of caches.
* The loopback TCP test changed the key on an open connection, expired a
  matching observation with `:T 1 50` and saw the baseline key become missing.
  After `:T 0 50`, another two observations triggered the exact packet check.
  The baseline stayed at one packet through disconnect.
* In a standalone terminal test, `:s state sport spkts dpkts base_bytes bytes`
  changed the columns before the source was updated and the key expanded.
  After `:missing` and `:w missing.argus`, `./bin/ra -X -nn -r missing.argus
  -s sport dport -c ,` printed the expected single row `58387,22`.
* With the first three flows A, B and C of the January 9 archive, the
  original `bin/rabehave -X -nn -M baseline=base.argus -r obs.argus -s sport
  dport proto pkts score` showed scores 0 and 1 for A and B against A and C.
  C was absent from the display. Feeding A and B over loopback gave the
  same result. Using `-r baseline:base.argus` alone yielded 0 and 0.
  In a separate check with `RA_SERVICE_STATS_SIGNATURES` configured, the
  original fixed-width client aborted in `ArgusCompareBaseline`. The
  delimited run with `-c ,` completed. This native issue remains open.
