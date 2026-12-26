"""Exercise native re-keying, independent observation state and all four views."""

from pathlib import Path
import subprocess
import tempfile
import unittest

if __package__:
    from .behave import DEFAULT_KEY, Comparison, load_profile
    from .behavior_metrics import Rule
else:
    from behave import DEFAULT_KEY, Comparison, load_profile
    from behavior_metrics import Rule

TEST = Path(__file__).resolve().parents[2] / "pythonlib/test"


class ComparisonTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        # First two flows have identical endpoints, protocol and service, but
        # different source ports. A third flow uses a different service.
        with (TEST / "argus.2024.01.09.out").open("rb") as sample:
            def record():
                header = sample.read(4)
                return header + sample.read(4 * int.from_bytes(header[2:], "big") - 4)
            self.mar, self.a, self.b, self.c, self.d = (record() for _ in range(5))

    def capture(self, name, *records):
        path = self.directory / name
        path.write_bytes(self.mar + b"".join(records))
        return str(path)

    def test_working_key_reaggregates_once_then_freezes(self):
        source = self.capture("base", self.a, self.b)
        expected = 20208520 + 10777630
        with Comparison([source], "sid saddr daddr proto dport", compare=("pkts", "bytes")) as reader:
            reader.start([self.capture("obs", self.a, self.b)])
            Path(source).unlink()
            page = reader.snapshot()
            self.assertEqual((page["inputs"], page["baseline"]), (2, 1))
            self.assertEqual(page["counts"]["normal"], 1)
            original = reader.baseline
            token = next(iter(original))
            self.assertEqual(int(original[token][0]), expected)
            reader.replace_model(0, reader.key, filter="src port 58707")
            self.assertEqual(reader.snapshot()["counts"]["anomalous"], 1)
            self.assertIs(reader.baseline, original)
            with self.assertRaises(TypeError):
                original[token] = ()
            with self.assertRaises(FileNotFoundError):
                reader.replace_model(0, DEFAULT_KEY)
            self.assertEqual(reader.snapshot()["counts"]["anomalous"], 1)

    def test_reread_all_original_baselines_and_rollback_on_error(self):
        first = self.capture("base1", self.a)
        second = self.capture("base2", self.b)
        with Comparison([first, second], "sid saddr daddr") as reader:
            reader.start([self.capture("obs", self.a, self.b)])
            self.assertEqual(reader.snapshot()["baseline"], 1)
            self.capture("base2", self.c)
            reader.replay()
            self.assertEqual(reader.snapshot()["baseline"], 1)
            reader.replace_model(0, DEFAULT_KEY)
            self.assertEqual(reader.snapshot()["counts"], dict(normal=1, anomalous=0, new=1, missing=1))
            self.assertEqual(reader.snapshot(view="missing", fields=["sport"])["rows"], [("58387",)])
            Path(second).write_bytes(b"bad")
            with self.assertRaises((OSError, ValueError)):
                reader.replace_model(0, "saddr")
            self.assertEqual(reader.key, DEFAULT_KEY)
            self.assertEqual(reader.snapshot()["counts"]["missing"], 1)
            self.capture("base2", self.b)
            reader.replace_model(0, "sid saddr daddr")
            reader.replace_model(0, DEFAULT_KEY)
            self.assertEqual(reader.snapshot()["counts"]["normal"], 2)

    def test_different_port_requires_the_same_mask_on_both_sides(self):
        original = self.capture("baseline", self.a)
        incoming = self.capture("observed", self.b)
        for mask, result in ((DEFAULT_KEY, (1, 1, 0)), ("sid saddr daddr proto dport", (0, 0, 1))):
            with Comparison([original], mask) as reader:
                reader.start([incoming])
                counts = reader.snapshot()["counts"]
                self.assertEqual(tuple(counts[s] for s in ("missing", "new", "normal")), result)

    def test_replay_failure_preserves_both_halves_of_comparison(self):
        base = self.capture("base", self.a, self.b)
        obs = self.capture("obs", self.a)
        with Comparison([base], "sid saddr daddr", compare=("pkts",)) as reader:
            reader.start([obs])
            original = reader.snapshot()
            self.capture("base", self.c)
            self.capture("obs", self.a, self.b)
            with self.assertRaisesRegex(ValueError, "changed since the first read"):
                reader.replace_model(0, DEFAULT_KEY)
            self.assertEqual(reader.snapshot(), original)
            self.assertEqual(reader.key, "sid saddr daddr")

    def test_states_filters_and_repeated_new_key(self):
        with Comparison([self.capture("base", self.a, self.b, self.c)], compare=("pkts",)) as reader:
            reader.start([self.capture("obs", self.a, self.b, self.b, self.d, self.d)])
            page = reader.snapshot()
            self.assertEqual(page["counts"], {"normal": 1, "anomalous": 1, "missing": 1, "new": 1})
            self.assertEqual(page["matched"], 3)
            self.assertEqual(reader.snapshot(view="missing", fields=["sport"])["rows"], [("58387",)])
            self.assertEqual(reader.snapshot(view="new", fields=["base_pkts"])["rows"], [("—",)])
            self.assertEqual(reader.snapshot(search="58707")["rows"][0][0], "normal")
            self.assertEqual(reader.snapshot(view="anomalous", fields=["pkts"])["rows"], [(str(2 * 10777630),)])
            self.assertEqual(reader.snapshot()["counts"], page["counts"])
            self.assertEqual(reader.snapshot(filter="dst port 445")["matched"], 2)
            self.assertEqual(reader.snapshot(fields=["state"], search="anomalous")["rows"][0], ("anomalous",))
            export = str(self.directory / "result.argus")
            self.assertEqual(reader.export(export, view="anomalous"), 1)
            with self.assertRaises(FileExistsError):
                reader.export(export, view="missing")
        with Comparison([export]) as reader:
            reader.start()
            self.assertEqual(reader.snapshot(fields=["base_pkts"])["rows"], [(str(2 * 10777630),)])

    def test_ethernet_service_keys_on_racluster_outputs(self):
        key = "inf smac dmac saddr daddr proto dport"
        def build(name, *flows):
            capture = self.capture(name, *flows)
            output = capture + ".argus"
            subprocess.run([TEST.parents[1] / "bin/racluster", "-X", "-nn", "-M", "correct",
                            "-m", *key.split(), "-r", capture, "-w", output, "--", "tcp", "or", "udp"],
                           check=True)
            return output

        # The two records differ in client port. Change one MAC at a time
        # while leaving the IP and transport headers identical.
        base = build("base", self.a, self.b)
        with Comparison([base], key, compare=("pkts", "bytes")) as reader:
            reader.start([base])
            page = reader.snapshot(view="all", fields="state inf smac dmac proto dport pkts")
            self.assertEqual(page["matched"], 1)
            state, inf, smac, dmac, proto, port, pkts = page["rows"][0]
            self.assertEqual((state, inf, proto, port, pkts), ("normal", "en0", "tcp", "445", "30986150"))
        for name, mac in (("source", smac), ("destination", dmac)):
            original = bytes.fromhex(mac.replace(":", ""))
            self.assertEqual(self.a.count(original), 1)
            altered = bytes([original[0] ^ 2]) + original[1:]
            other = build(name, self.a.replace(original, altered))
            with Comparison([base], key) as reader:
                reader.start([other])
                self.assertEqual(reader.snapshot(view="all")["counts"],
                                 {"new": 1, "missing": 1, "normal": 0, "anomalous": 0})
                reader.replace_model(0, "inf proto dport")
                self.assertEqual(reader.snapshot(view="all", fields="state")["rows"], [("normal",)])

    def test_baseline_as_observations_matches_every_aggregate(self):
        base = str(TEST / "baseline.2024.01.25.out")
        for key, count in ((DEFAULT_KEY, 8103), ("sid saddr daddr proto dport", 1057),
                           ("sid saddr daddr", 881)):
            with self.subTest(key=key), Comparison([base], key, compare=("pkts", "bytes")) as reader:
                self.assertEqual(reader.start([base]), 8220)
                rows = []
                for offset in range(0, count, 512):
                    page = reader.snapshot(view="all", offset=offset, limit=512,
                                           fields="state score base_pkts pkts base_bytes bytes")
                    rows.extend(page["rows"])
                self.assertEqual((page["inputs"], page["baseline"], page["matched"]), (8220, count, count))
                self.assertEqual(page["counts"], {"normal": count, "new": 0, "anomalous": 0, "missing": 0})
                self.assertEqual(len(rows), count)
                for state, score, bp, pkts, bb, size in rows:
                    self.assertEqual((state, score, pkts, size), ("normal", "0", bp, bb))
                self.assertEqual(sum(int(row[3]) for row in rows), 5110993)
                self.assertEqual(sum(int(row[5]) for row in rows), 5180008842)
                self.assertEqual(reader.snapshot(view="missing")["matched"], 0)

    def test_all_sorts_before_paging_search_and_export(self):
        profile = {("tcp", "445"): (Rule("pkts", 10, 20208520, 500000),)}
        with Comparison([self.capture("base", self.a, self.b, self.c)], profile=profile) as reader:
            reader.start([self.capture("obs", self.a, self.b, self.d)])
            def page(**options):
                return reader.snapshot(view="all", fields="state score sport", **options)["rows"]
            expected = [("normal", "0", "58707"), ("new", "1", "57311"),
                        ("anomalous", "16", "57429"), ("missing", "—", "58387")]
            self.assertEqual(page(), expected)
            self.assertEqual(page(sort="compare", reverse=True), expected[::-1])
            self.assertEqual(page(sort="score"), [expected[i] for i in (2, 1, 0, 3)])
            self.assertEqual(page(sort="state", limit=2, offset=1), expected[1:3])
            self.assertEqual(page(filter="dst port 445"), expected[::2])
            self.assertEqual(page(search="anomalous")[0], expected[2])
            self.assertEqual(page(sort="pkts state"), [expected[i] for i in (0, 2, 3, 1)])
            export = str(self.directory / "ordered.argus")
            self.assertEqual(reader.export(export, view="all"), 4)
            raw = subprocess.check_output([TEST.parents[1] / "bin/ra", "-X", "-nn", "-L", "-1",
                                           "-r", export, "-s", "sport", "score"], text=True)
            self.assertEqual([line.split() for line in raw.splitlines()], [[x[2], "0"] for x in expected])
            reader.replace_model(0, "sid saddr daddr proto dport")
            self.assertEqual([row[0] for row in page()], ["new", "anomalous", "missing"])

    def test_service_bits_and_membership_are_independent(self):
        rule = Rule("pkts", 50, 100, 1)
        for sign in (1, -1):
            self.assertIsNone(rule.check(str(100 + sign * 10)))
            self.assertEqual(rule.check(str(100 + sign * 30))[0], 0x10)
            self.assertEqual(rule.check(str(100 + sign * 31))[0], 0x20)
        profile = {("tcp", "445"): (Rule("sttl", 50, 90, 2), Rule("dttl", 50, 30, 0))}
        with Comparison([self.capture("base", self.a)], profile=profile) as reader:
            reader.start([self.capture("obs", self.a, self.b)])
            self.assertEqual(reader.snapshot(view="all", fields="state score")["rows"],
                             [("new", "49"), ("anomalous", "48")])

    def test_bundled_pair_and_empty_observations(self):
        base = str(TEST / "baseline.2024.01.25.out")
        with Comparison([base], "sid saddr daddr") as reader:
            reader.start([self.capture("empty")])
            page = reader.snapshot()
            self.assertEqual((page["inputs"], page["baseline"]), (8220, 881))
            self.assertEqual(page["counts"]["missing"], 881)
        with Comparison([base], "sid saddr daddr") as reader:
            reader.start([str(TEST / "argus.2024.01.09.out")])
            self.assertEqual(reader.snapshot()["counts"], {"normal": 326, "anomalous": 0, "missing": 555, "new": 660})

    def test_service_profile_uses_original_ports_and_per_record_metrics(self):
        capture = self.capture("input", self.a, self.b)
        # The working key deliberately omits both ports.
        file = self.directory / "profile.jsonl"
        file.write_bytes(subprocess.check_output([
            TEST.parents[1] / "bin/rasrvmetrics", "-X", "-nn", "-q", "-M", "json",
            "-r", capture, "-H", "bytes", "10", "-H", "pkts", "10", "-H", "dur", "10",
            "-H", "sttl", "10", "-H", "sjit", "10", "--", "tcp", "and", "dst", "port", "445",
        ]))
        profile = load_profile(file)
        self.assertGreater(profile["tcp", "445"][0].mean, 18000000000)
        with Comparison([capture], "sid saddr daddr", profile=profile) as reader:
            reader.start([capture] * 5)
            page = reader.snapshot(fields=["bytes"])
            self.assertEqual(page["counts"]["normal"], 1)
            self.assertEqual(page["profiled"], 1)
            self.assertIn("bytes, pkts, dur, sttl, sjit", page["details"][0][0])
            self.assertGreater(int(page["rows"][0][0]), 100000000000)

    def test_profile_coverage_and_state_follow_latest_flow(self):
        capture = self.capture("one", self.a)
        file = self.directory / "profile.sig"
        file.write_text("Service: cifs tcp port 445 metrics = sttl n = 50 mean = 90 stddev = 2\n")
        with Comparison([capture], "proto", profile=load_profile(file)) as reader:
            reader.start([capture, capture, self.capture("other", self.c)])
            self.assertEqual(reader.snapshot()["profiled"], 0)
            self.assertEqual(reader.snapshot()["counts"]["normal"], 1)
            self.assertIn("No applicable service", reader.snapshot()["details"][0][0])
            reader.replace_model(0, "proto", filter="dst port 445")
            self.assertEqual(reader.snapshot()["profiled"], 1)
            self.assertEqual(reader.snapshot()["counts"]["anomalous"], 1)

    def test_profile_rejects_ambiguous_service_rules(self):
        file = self.directory / "duplicate.sig"
        file.write_text("Service: cifs tcp port 445 metrics = pkts n = 50 mean = 40 stddev = 2\n"
                        "Service: cifs tcp port 445 metrics = pkts n = 10 mean = 80 stddev = 6\n")
        with self.assertRaisesRegex(ValueError, "line 2.*duplicate pkts"):
            load_profile(file)

    def test_signature_and_lower_tail(self):
        capture = self.capture("one", self.a)
        profile = load_profile(TEST.parents[1] / "support/Config/services.stats.sig")
        self.assertEqual(profile["tcp", "445"][0].samples, 4292)
        with Comparison([capture], profile=profile) as reader:
            reader.start([capture])
            self.assertEqual(reader.snapshot()["counts"]["anomalous"], 1)
            self.assertIn("bytes 24191491187", reader.snapshot()["details"][0][0])
        file = self.directory / "profile.sig"
        file.write_text("Service: cifs tcp port 445 metrics = sttl n = 50 mean = 90 stddev = 2 max = 100 min = 70\n")
        with Comparison([capture], profile=load_profile(file)) as reader:
            reader.start([capture])
            self.assertEqual(reader.snapshot(fields=["reason"])["rows"], [("sttl -13.0σ",)])

    def test_encapsulation_is_categorical_and_uses_the_same_key(self):
        source = self.capture("one", self.a)
        with Comparison([source], "proto", compare=("senc",)) as reader:
            reader.start([source])
            reader.snapshot()
            original = next(iter(reader.baseline.values()))
            row = list(original)
            row[-2] = "different"
            self.assertEqual(reader.classify(original, row, 1, 1).differences[0][0], "senc")
            self.assertNotEqual(original[-2], "different")


if __name__ == "__main__":
    unittest.main()
