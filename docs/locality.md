# Endpoint locality in Argus Clients 5.2

Locality answers “how close is this address, and to whom?” Before 5.2, locality was a client annotation: `ralabel`, or `radium` running a classifier, could add an `ARGUS_LOCAL_DSR` to a flow using a site's `ralocality.conf`. In 5.2 the Argus sensor can also supply locality, measured from the capture input. A client reading that record can preserve the sensor's scores, fill a missing score, or apply its own policy.

## What the sensor reports

With `ARGUS_GENERATE_LOCALITY=yes`, the sensor uses three scores. For a capture input assigned `192.0.2.10/24`:

| Score | Meaning at the capture input | Example endpoint |
| --- | --- | --- |
| 0 | Me: an address assigned to the input | `192.0.2.10` |
| 1 | LAN: another address on an assigned subnet | `192.0.2.77` |
| 2 | Beyond the LAN, or no assignment matched for this address family | `198.51.100.4` |

This is the default *scale*; sensor locality generation is disabled by default. It applies to IPv4 and IPv6 flows and address matrices, and to the sender and target IPv4 addresses in ARP. Two sensors can legitimately score the same endpoint differently. See `docs/locality.md` in the [Argus sensor repository](https://github.com/openargus/argus) for capture and replay configuration.

## How `ralabel` and `radium` apply site policy

There are two separate decisions for each endpoint:

1. **Does the record need a score?** With `RALABEL_LOCALITY=yes`, the classifier writes both endpoint scores on eligible flows. A missing side gets the site's score, or `2` if there is no match. With no locality file, a previously unscored flow gets `2/2`. `RALABEL_LOCALITY_OVERWRITE=no` (the default) keeps every qualified score, including `0`. With `yes`, a site match can replace a stored score; a missing rule does not erase it.
2. **What score does this client assign?** With `RALABEL_LOCAL_INTERFACE_IS_ME=yes`, an exact match to any IPv4 or IPv6 address assigned to the **client host** scores `0`, regardless of a configured host or CIDR score. With `no`, this override is disabled. For IPv4 site rules, the most specific matching prefix with a score wins, even when its number is lower. An explicitly configured `0` is valid.

For example, the sensor above scores `192.0.2.77` as `1`. If that address belongs to the host running `ralabel`, `IS_ME=yes` computes `0` from the client's perspective. Fill-only labeling keeps the sensor's `1`; explicit overwrite writes `0`. When a rewrite changes a score, compare it **by endpoint address** and check the classifier's active configuration, including any system configuration. A change in site policy and a change in flow direction are distinct.

## The shipped `ralocality.conf`

The [shipped policy](../support/Config/ralocality.conf) uses lower scores for closer endpoints. The suggested 5.2 client scale lets a site distinguish campus, metropolitan, and wide-area networks. The sensor itself reports all three as `2` when an address is outside its assigned subnets.

| Region | Previous client example | Suggested 5.2 client score | 5.2 sensor |
| --- | ---: | ---: | ---: |
| Me (assigned address) | 5 | 0 | 0 |
| LAN (local area) | 4 | 1 | 1 |
| CAN (campus area) | 3 | 2 | 2 |
| MAN (metropolitan area) | 2 | 3 | 2 |
| WAN (wide area) | 1 | 4–255 | 2 |

### Address rule format

Write one rule per line. Separate the columns with spaces or tabs.

```text
CIDR   score   [Group]   [ASN]
```

The first column accepts a host address, CIDR prefix, or supported address range. The score is a required integer from 0 to 255. The optional third column holds a group name or a comma-separated string such as `Company,Campus` with no spaces. The fourth column assigns the endpoint's autonomous system number. Use `-` in the group column to supply just an ASN. A numeric third column remains a group name.

An ASN can be a 32-bit unsigned decimal number or two decimal 16-bit components separated by a dot. For example, `1.15` denotes ASN 65551. Zero denotes an unspecified ASN. The classifier writes matching source and destination values to the ASN DSR, displayed by `ra -s sas,das`. Fill-only policy keeps each existing nonzero ASN; explicit overwrite replaces each endpoint for which a rule supplies an ASN. When migrating an older rule such as `10.144.0.0/16 2 65551 Organization`, move the group before the ASN: `10.144.0.0/16 2 Organization 65551`.

For example, a site that treats its company network as metropolitan and its organization subnet as campus can configure these IPv4 rules:

```text
10.0.0.0/8       3   Company
10.144.0.0/16    2   Organization   1.15
192.0.2.0/24     4   -              64512
198.51.100.0/24  4
```

For `10.144.15.3`, the `/16` supplies score `2` and ASN `65551`, while the group field shows `Company,Organization`. The `192.0.2.0/24` rule supplies a score and ASN with no group. The `198.51.100.0/24` rule supplies only a score. For `10.145.1.2`, the score is `3` and the group is `Company`. Groups describe membership independently of the score; `sgrp` and `dgrp` show the source and destination groups.

The shipped file assigns `5` to the broader `Company` range and to its `Internet` ranges. On the suggested scale, `5` is one valid WAN score. Use `3` for a MAN range as in the example above. Sites with an established policy can retain their own assignments across the full 0–255 range. The v5 record carries the score and its presence bit, but no scale identifier.

## Choose how to display a score

`sloc` and `dloc` print numeric scores. Request `sloc::%s` and `dloc::%s` to print source and destination names. The 5.2 default is the `sensor` display profile:

| Endpoint score | Default name |
| --- | --- |
| 0 | `me` |
| 1 | `lan` |
| 2 | `can` |
| 3 | `man` |
| 4–255 | `wan` |

```sh
ra -X -n -r input.argus -c , -s 'saddr,daddr,sloc,dloc,sloc::%s,dloc::%s'
```

For archives produced with the historical site scale, set `RA_LOCALITY_DISPLAY=site` in the reader's `rarc` or pass `-o RA_LOCALITY_DISPLAY=site`. This profile prints `wan` for 1, `man` for 2, `can` for 3, and `lan` for 4 and 5. Other scores print numerically.

A present locality DSR always gives two display values. For an older one-sided DSR, the reader keeps the qualified side and uses a matching locality rule or `2` for the missing side. With no DSR and no read-time match, the field stays blank. In `sensor` mode, `can` is the name for 2; it does not establish campus membership. In `site` mode, a score without a historical name prints as its number. The display setting does not change binary output, sorting, direction or classifier rules. `rasort -m sloc` and `-m dloc` order the numbers from low to high (`-v` reverses this), even when several numbers print as `wan`.

Select the mode by the policy that produced the scores. For a custom site scale, keep the numeric columns and use the site's own legend. For mixed archives, render subsets of known origin separately, or use numeric output if provenance is unknown. A fill-only labeler can even leave a sensor score on one side and assign a site score to the other.

## Configure a rewrite and read it back

Point `ralabel.conf` at the policy file. For a `radium` classifier, set `RADIUM_CLASSIFIER_FILE` in `radium.conf` to the path to this same `ralabel.conf`.

```ini
# ralabel.conf
RALABEL_LOCALITY=yes
RALABEL_LOCALITY_FILE="/usr/local/argus/ralocality.conf"
```

To resolve the same groups when printing, set `RA_LOCAL="/usr/local/argus/ralocality.conf"` in `rarc`. Then run:

```sh
ralabel -X -f ./ralabel.conf -r input.argus -w labeled.argus
ra -X -F ./rarc -n -r labeled.argus -c '|' -s saddr daddr sloc dloc loc sgrp dgrp sas das
```

`sloc` and `dloc` describe the displayed source and destination. `ra` prefers a qualified score in the record and can resolve a missing IP score at read time. `loc` is the smaller of the two scores when both resolve; otherwise it is blank. To see what the input actually contained, use `radsrs -r input.argus` and inspect the wire DSR of type `0x6a`. Its qualifier bits `0x01` and `0x02` mark source and destination presence independently. A qualified `0` means a score of zero; an unset bit means no stored score for that endpoint.
