# Argus clients

This repository builds the Argus record readers, aggregators, labelers, relay and Python bindings. The 5.2.0 release aligns those clients with the records emitted by the sibling Argus sensor checkout. Use the [compatibility register](development/releases/5.2.0/compatibility.md) for current results, open cases and fixture commands. In adjacent checkouts, the sensor handoff is at `../argus/development/releases/5.2.0/client-handoff.md`.

## Release qualification

1. Establish a baseline using older archives and current sensor output with released and candidate readers.
2. Reproduce discrepancies on a clean build. After a fix, rerun the original sensor case and the focused client regression.
3. Qualify the applicable read, filter, aggregate, label, rewrite and relay paths for each handoff case. Include Python clients such as `examples/radsrs/radsrs.py`.
4. Verify the distributed source archive and installed commands on macOS and Linux.

Record the client and sensor revisions, platform, build options, input, commands, expected values and observed results in the register or a linked report. For cross-machine handoffs, distinguish the installed binaries from the current checkout and record any build option changed for the test. Confirm that linked reports exist on the release branch when consolidating changes.

## Reproducing client behavior

- For an isolated locality check, run `ralabel -X` with an explicit labeler configuration. Record the locality file, overwrite setting and direction policy. A user's `~/.rarc` can affect a run even when the command includes `-F /dev/null`. Compare scores by endpoint address and distinguish a qualified zero from an absent score. Exercise site policy separately when it is part of the case.
- For aggregation across sensors, record the aggregation key, including whether it contains `srcid`. For relay tests, identify whether the record passed through a file or a live TCP connection.
- For C and Python inspector checks, use the same fixture for both commands. Compare decoded values with known sensor expectations and compare available native raw records with the input bytes. Both inspectors use the shared serializer, so agreement alone can miss a decoding error.
- Build the Python extension with the interpreter that will run the client. See the [Python build and test instructions](pythonlib/README) and the [radsrs usage guide](examples/radsrs/README).
