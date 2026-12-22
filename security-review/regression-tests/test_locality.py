"""Run with python3 after building bin/ra, bin/ralabel and bin/rasort."""

import csv
import ipaddress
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


def udp_flow(src, dst):
    addresses = ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed
    family = 1 if len(addresses) == 8 else 2
    if family == 1:
        ports = struct.pack("!BBHHBB", 17, 0, 50000, 50001, 32, 32)
    else:
        ports = struct.pack("!IHH", 17 << 24, 50000, 50001)
    flow = bytes((2, 1, family, 1 + (len(addresses) + len(ports)) // 4)) + addresses + ports
    time = struct.pack("!4BII", 3, 9, 0x18, 3, 1000, 0)
    meter = bytes.fromhex("10 01 06 02 00 01 00 3c")
    body = flow + time + meter
    return struct.pack("!BBH", 0x15, 0x10, 1 + len(body) // 4) + body


def check(actual, expected):
    if actual != expected:
        raise SystemExit(f"expected {expected!r}, got {actual!r}")


def wire_scores(stream):
    """Read the qualifier and unsigned endpoint scores without any client policy."""
    rows = []
    while stream:
        kind, _, words = struct.unpack_from("!BBH", stream)
        assert 0 < 4 * words <= len(stream)
        body, stream = stream[4:4 * words], stream[4 * words:]
        if kind != 0x15:
            continue
        scores = ["", ""]
        while body:
            kind, subtype, qual, length = body[:4]
            if kind == 0x6A:
                scores = [str(body[6 + side]) if qual & (1 << side) else "" for side in (0, 1)]
            if kind & 0x80:
                length = 1
            elif subtype & 0x80:
                length += qual << 8
            assert 0 < 4 * length <= len(body)
            body = body[4 * length:]
        rows.append(scores)
    return rows


def main():
    data = FIXTURE.read_bytes()
    offset = struct.unpack_from("!H", data, 2)[0] * 4
    mar, flow = data[:offset], data[offset:]

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        capture = directory / "flow.argus"
        rc = directory / "rarc"
        locality = directory / "locality.conf"
        rc.write_text(f'RA_LOCAL="{locality}"\nRA_RECORD_CORRECTION=no\n')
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

        no_correction = directory / "no_correction.conf"
        no_correction.write_text("RA_RECORD_CORRECTION=no\n")

        def rewrite(config):
            label_conf = directory / "ralabel.conf"
            label_conf.write_text(f'RALABEL_LOCALITY=yes\nRALABEL_LOCALITY_FILE="{config}"\n')
            output = subprocess.check_output([ROOT / "bin/ralabel", "-F", no_correction, "-f", label_conf,
                                              "-r", capture, "-w", "-"], env=env)
            return wire_scores(output)

        # An exact interface address wins over the site's host rule on either
        # side. A configured zero is also valid; an unassigned side stays blank.
        host, remote = "127.0.0.1", "192.0.2.7"
        capture.write_bytes(mar + udp_flow(host, remote) + udp_flow(remote, host)
                            + udp_flow("198.51.100.1", host)
                            + with_locality(udp_flow(host, remote), 200, 0, qualifier=1)
                            + with_locality(udp_flow(host, remote), 0, 0, qualifier=1))
        rules = (f"{host} 9 loopback\n192.0.2.6/31 2 site\n{remote} 0 site\n192.0.2.0/24 5 site\n"
                 "198.51.100.1 // no score specified\n")
        for is_me, overwrite, host_score, stored in [("yes", "no", "0", "200"),
                                                     ("yes", "yes", "0", "0"),
                                                     ("no", "no", "9", "200")]:
            locality.write_text(f"RALABEL_LOCAL_INTERFACE_IS_ME={is_me}\n"
                                f"RALABEL_LOCALITY_OVERWRITE={overwrite}\n" + rules)
            expected = [[host_score, "0"], ["0", host_score], ["", host_score], [stored, "0"], ["0", "0"]]
            check(rewrite(locality), expected)
            if overwrite == "no":
                check(read("ra", rc, fields=("sloc", "dloc")), expected)

        # Exercise the shipped (broad-to-specific) ranges as well as the
        # specific-to-broad configuration above. Keep the sample host-independent
        # by disabling IS_ME for this check; it is exercised separately above.
        sample = (ROOT / "support/Config/ralocality.conf").read_text()
        locality.write_text(sample.replace("RALABEL_LOCAL_INTERFACE_IS_ME=yes",
                                           "RALABEL_LOCAL_INTERFACE_IS_ME=no"))
        capture.write_bytes(mar + udp_flow("192.168.0.67", "10.144.15.3")
                            + udp_flow("10.145.1.2", "224.0.0.7") + udp_flow("224.0.1.7", "1.1.1.1"))
        check(rewrite(locality), [["1", "2"], ["5", "1"], ["2", "5"]])

        # The client's IPv6 loopback is also an assigned address. Supply a
        # stored score for its peer so this check is independent of its scope.
        locality.write_text("RALABEL_LOCAL_INTERFACE_IS_ME=yes\n")
        capture.write_bytes(mar + with_locality(udp_flow("::1", "2001:db8::1"), 0, 19, qualifier=2)
                            + with_locality(udp_flow("2001:db8::1", "::1"), 19, 0, qualifier=1))
        check(rewrite(locality), [["0", "19"], ["19", "0"]])

    print("locality regression passed")


if __name__ == "__main__":
    main()
