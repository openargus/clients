"""Run with python3 after building bin/ra and bin/rasort."""

import csv
import os
from pathlib import Path
import struct
import subprocess
import tempfile


TEST_DIR = Path(__file__).resolve().parent
ROOT = TEST_DIR.parents[1]
FIXTURE = TEST_DIR / "fixtures/valid_v5_record.argus"


def with_locality(flow, src, dst, qualifier=3):
    # V5 locality DSR: type, subtype, qualifier, length, status, scores, orgs.
    dsr = struct.pack("!BBBBHBBHH", 0x6A, 0, qualifier, 3, 0, src, dst, 0, 0)
    words = (len(flow) + len(dsr)) // 4
    return flow[:2] + struct.pack("!H", words) + flow[4:] + dsr


def check(actual, expected):
    if actual != expected:
        raise SystemExit(f"expected {expected!r}, got {actual!r}")


def main():
    data = FIXTURE.read_bytes()
    offset = struct.unpack_from("!H", data, 2)[0] * 4
    mar, flow = data[:offset], data[offset:]

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        capture = directory / "flow.argus"
        rc = directory / "rarc"
        locality = directory / "locality.conf"
        rc.write_text(f'RA_LOCAL="{locality}"\n')
        env = dict(os.environ, HOME=tmp)

        def read(tool, config, *options, fields=("sloc", "dloc", "loc")):
            output = subprocess.check_output(
                [ROOT / "bin" / tool, "-F", config, "-n", "-r", capture,
                 "-c", ",", "-s", *fields, *options],
                text=True, env=env,
            )
            return [[value.strip() for value in row]
                    for row in list(csv.reader(output.splitlines()))[1:]]

        capture.write_bytes(mar + b"".join([
            with_locality(flow, 4, 1),
            with_locality(flow, 2, 3),
            with_locality(flow, 3, 3),
            with_locality(flow, 0, 4),
            with_locality(flow, 200, 255),
            with_locality(flow, 4, 0, qualifier=1),
            flow,
        ]))
        expected = [["4", "1", "1"], ["2", "3", "2"], ["3", "3", "3"],
                    ["0", "4", "0"], ["200", "255", "200"], ["4", "", ""],
                    ["", "", ""]]
        check(read("ra", os.devnull), expected)
        sorted_rows = read("rasort", os.devnull, "-m", "loc", "--", "ip")
        check([row for row in sorted_rows if row[2]],
              [expected[i] for i in (3, 0, 1, 2, 4)])

        # The fixture flow runs from 30.0.0.2 to 1.1.1.1. The final record
        # has only a stored source score; its destination uses the labeler.
        capture.write_bytes(mar + flow + with_locality(flow, 2, 0, qualifier=1))
        locality.write_text("30.0.0.2/32 4\n1.1.1.1/32 3\n")
        check(read("ra", rc), [["4", "3", "3"], ["2", "3", "2"]])
        check(read("ra", rc, fields=("loc",)), [["3"], ["2"]])

        locality.write_text("30.0.0.2/32 4\n")
        check(read("ra", rc), [["4", "", ""], ["2", "", ""]])

    print("locality regression passed")


if __name__ == "__main__":
    main()
