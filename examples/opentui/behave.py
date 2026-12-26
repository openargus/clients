"""Baseline views on the same native models and control protocol as ratop-tui."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import sys
import time
from types import MappingProxyType

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pythonlib"))
from argusPython import Reader
if __package__:
    from .behavior_metrics import CATEGORIES, NUMERIC, load_profile
    from .sources import add_stored_source
    from .worker import read_startup_config, send, serve_live, serve_stored, start_observations
else:
    from behavior_metrics import CATEGORIES, NUMERIC, load_profile
    from sources import add_stored_source
    from worker import read_startup_config, send, serve_live, serve_stored, start_observations


DEFAULT_KEY = "sid saddr daddr proto sport dport"
COLORS = {"missing": "YELLOW", "new": "CYAN", "anomalous": "RED", "normal": "GREEN"}
STATE_ORDER = {"normal": 0, "new": 1, "anomalous": 2, "missing": 3}
KEY_FIELDS = ("smac", "dmac", "saddr", "sport", "daddr", "dport", "proto", "sid", "inf", "srcid")
MEASUREMENTS = NUMERIC + CATEGORIES
BASE_FIELDS = {"base_" + name: i for i, name in enumerate(MEASUREMENTS)}
EXTRA = ("state", "score", "reason", *BASE_FIELDS)
FLOW_FIELDS = {"flowstate": "state", "flowscore": "score"}


def validate_key(key):
    mask = key.replace(",", " ").split()
    if not mask or len(set(mask)) != len(mask) or set(mask).difference(KEY_FIELDS):
        raise ValueError("specify distinct -m fields from " + " ".join(KEY_FIELDS))
    return " ".join(mask)


@dataclass(frozen=True)
class Finding:
    state: str
    differences: tuple = ()
    service: str = ""
    score: int = 0


MISSING = Finding("missing")


class Comparison(Reader):
    """One reference and one native observation model, viewed separately or together."""

    snapshot_fields = ("state", "reason", *Reader.snapshot_fields, "base_pkts", "base_bytes")
    print_fields = tuple(dict.fromkeys((*Reader.print_fields, *FLOW_FIELDS, *EXTRA)))
    sort_fields = (*Reader.sort_fields, "state")

    def __init__(self, sources, key=DEFAULT_KEY, expression="", compare=(), profile=None):
        super().__init__(filter=expression)
        self.sources = tuple(sources)
        self.key = validate_key(key)
        self.expression = expression
        self.compare = tuple(compare)
        if set(self.compare).difference(MEASUREMENTS):
            raise ValueError("compare fields must be selected from " + " ".join(MEASUREMENTS))
        self.profile = profile
        self.baseline = None
        self.source_info = []
        self.previous = {}
        self.findings = {}
        self.views = {}

    def start(self, paths=(), server=None, time_range="", correlate_events=False, flow_options=()):
        self.base_info = [add_stored_source(self, path) for path in self.sources]
        service = ("proto", "sport", "dport") if self.profile else ()
        self.load_baseline(self.key, MEASUREMENTS + service)
        records, self.source_info = start_observations(
            self, (self.key,), paths, server, time_range, correlate_events, flow_options,
            idle_seconds=0, capacity=2147483647)
        return records

    def replace_model(self, index, key, **settings):
        key = validate_key(key)
        if self.key == key:
            return super().replace_model(index, key, **settings)
        # Never derive a finer key from a masked record. Materialize every URI
        # again and publish the pair only after both native models succeeded.
        with Reader(filter=self.expression) as fresh:
            info = [add_stored_source(fresh, path) for path in self.sources]
            super().replace_model(index, key, baseline=fresh, **settings)
        self.key, self.base_info, self.baseline = key, info, None
        self.previous.clear()
        self.findings.clear()

    def reference_rows(self):
        self.select_keys(reference=True)
        rows = {}
        while True:
            page = super().snapshot(fields=MEASUREMENTS, offset=len(rows), limit=1024)
            before = len(rows)
            rows.update(zip(page["keys"], page["rows"]))
            if len(rows) - before != len(page["rows"]):
                raise ValueError("native baseline key collision")
            if len(rows) == page["matched"]:
                return MappingProxyType(rows)

    def classify(self, expected, values, pkts, size):
        # Native ARGUS_BASELINE_MISSING describes a new observation. An
        # unseen reference has no observation to score.
        score = 1 if expected is None else 0
        differences = []
        service = ""
        if self.profile:
            proto, sport, dport = values[-3:]
            for port in (dport, sport):
                rules = self.profile.get((proto, port))
                if not rules:
                    continue
                checked = []
                for rule in rules:
                    value = values[MEASUREMENTS.index(rule.metric)]
                    if value:
                        checked.append(rule.metric)
                        finding = rule.check(value)
                        if finding:
                            bit, difference = finding
                            score |= bit
                            differences.append(difference)
                if checked:
                    service = f"Checked {proto} port {port} · " + ", ".join(checked)
                break
        if expected is None:
            return Finding("new", tuple(differences), service, score)
        for field in self.compare:
            i = MEASUREMENTS.index(field)
            reference, value = expected[i], values[i]
            if value and field in ("pkts", "bytes"):
                value = str(pkts if field == "pkts" else size)
            if value and reference and value != reference:
                differences.append((field, f"{field}   baseline {reference}   observed {value}"))
        return Finding("anomalous" if differences else "normal", tuple(differences), service, score)

    def select_view(self, view):
        if self.baseline is None:
            self.baseline = self.reference_rows()
            self.views = {}
        self.inputs, latest = self.latest()
        if not self.views or latest != self.previous:
            # Reuse findings for untouched keys. Expired live observations
            # disappear from latest, leaving their reference rows missing.
            groups = {name: set() for name in COLORS}
            groups["missing"] = self.baseline.keys() - latest.keys()
            # -1 sorts below every numeric score. Missing rows display a dash.
            ranks = dict.fromkeys(groups["missing"], (STATE_ORDER["missing"], -1))
            findings = {}
            for token, item in latest.items():
                finding = (self.findings[token] if self.previous.get(token) is item
                           else self.classify(self.baseline.get(token), *item))
                findings[token] = finding
                ranks[token] = (STATE_ORDER[finding.state], finding.score)
                groups[finding.state].add(token)
            self.previous, self.findings, self.ranks = latest, findings, ranks
            self.views = {name: frozenset(keys) for name, keys in groups.items()}
            self.counts = {name: len(keys) for name, keys in self.views.items()}
            self.views["baseline"] = frozenset(self.baseline)
            self.views["all"] = None  # native union, preferring an observation for a seen key
            self.profiled = sum(bool(f.service) for f in findings.values())
        self.select_keys(self.views[view], ranks=self.ranks)

    def export(self, path, index=0, filter="", sort=None, reverse=False, *, view="baseline"):
        self.select_view(view)
        if sort is None:
            sort = "state pkts" if view == "all" else "pkts"
        return super().export(path, index, filter, sort, reverse)

    def page(self, fields, **options):
        native = tuple(dict.fromkeys(FLOW_FIELDS.get(f, f) for f in fields if f not in EXTRA))
        page = super().snapshot(fields=native or ("pkts",), **options)
        rows, colors, details = [], [], []
        for token, cells in zip(page.pop("keys"), page["rows"]):
            expected = self.baseline.get(token)
            finding = self.findings.get(token, MISSING)
            row = dict(zip(native, cells))
            row["flowstate"] = row.get("state", "")
            row["flowscore"] = row.get("score", "")
            row["state"] = finding.state
            row["score"] = "—" if finding is MISSING else str(finding.score)
            row["reason"] = ", ".join(name for name, _ in finding.differences)
            for field in fields:
                if field in BASE_FIELDS:
                    row[field] = expected[BASE_FIELDS[field]] if expected else "—"
            lines = [line for _, line in finding.differences]
            if finding.state == "missing":
                row["pkts"] = row["bytes"] = "—"
                lines.append("No observation for this key")
            elif self.profile:
                lines.append(finding.service or "No applicable service measurements")
            rows.append(tuple(row[name] for name in fields))
            colors.append("all:" + COLORS[finding.state])
            details.append(lines)
        page.update(rows=rows, colors=colors, details=details, counts=self.counts,
                    inputs=self.inputs, baseline=len(self.baseline), profiled=self.profiled)
        return page

    def snapshot(self, index=0, *, view="baseline", fields=None, search=None, backwards=False, **options):
        self.select_view(view)
        if view == "all":
            options.setdefault("sort", "state pkts")
        if isinstance(fields, str):
            fields = fields.split()
        fields = fields or self.snapshot_fields
        options["identify"] = True
        page = self.page(fields, **options)
        if search:
            # Include comparison columns in the same literal search as native
            # fields. Read bounded pages and wrap once from the anchored row.
            total, start = page["matched"], page["offset"]
            options.pop("anchor", None)
            block = None
            for step in range(1, total + 1):
                pos = (start + (-step if backwards else step)) % total
                if block is None or pos // 256 != block["offset"] // 256:
                    block = self.page(fields, **{**options, "offset": pos // 256 * 256, "limit": 256})
                if any(search in cell for cell in block["rows"][pos % 256]):
                    page = self.page(fields, **{**options, "offset": pos})
                    page["found"] = True
                    break
            else:
                page["found"] = False
        return page


def serve(args):
    profile = load_profile(args.metrics) if args.metrics else None
    compare = args.compare.split(",") if args.compare else ()
    settings = read_startup_config(None if args.ignore_rarc else Path.home() / ".rarc")
    with Comparison(args.baseline, args.key, args.input_filter, compare, profile) as reader:
        records = reader.start(args.paths, args.server, args.time_range, settings["correlate_events"],
                               settings["flow_options"])
        config = dict(key=reader.key, filter="", label="", generation=1, from_record=0, changed_at=time.time())
        if args.server:
            config.update(idle_seconds=0, capacity=2147483647)
        models = {"comparison": config}
        send(dict(type="ready", records=records, fields=reader.print_fields, sort_fields=reader.sort_fields,
                  correction=reader.correction,
                  model_config=models, time_window=reader.time_window, source_info=reader.source_info,
                  baseline_info=reader.base_info, **settings))
        if args.server:
            serve_live(reader, models)
        else:
            serve_stored(reader, models, records)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("-X", dest="ignore_rarc", action="store_true")
    cli.add_argument("--baseline", action="append", required=True)
    cli.add_argument("--key", default=DEFAULT_KEY)
    cli.add_argument("--compare", default="")
    cli.add_argument("--metrics")
    cli.add_argument("--input-filter", default="")
    cli.add_argument("-S", dest="server")
    cli.add_argument("-t", dest="time_range", default="")
    cli.add_argument("paths", nargs="*")
    args = cli.parse_args()
    if args.server and (args.paths or args.time_range):
        cli.error("choose stored inputs or one live server")
    try:
        serve(args)
    except (ValueError, OSError, RuntimeError) as exc:
        sys.exit(f"rabehave-tui: {exc}")
