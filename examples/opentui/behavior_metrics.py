"""Service statistics produced by rasrvmetrics, indexed by protocol and port."""

from dataclasses import dataclass
import json
import math
import re
from types import MappingProxyType

NUMERIC = ("pkts", "bytes", "spkts", "dpkts", "sbytes", "dbytes",
           "dur", "sdur", "ddur", "sttl", "dttl", "sjit", "djit")
CATEGORIES = ("senc", "denc")


@dataclass(frozen=True)
class Rule:
    metric: str
    samples: int
    mean: float
    stddev: float

    def check(self, value):
        # rabehave uses one native unit when a service has zero variance.
        deviation = (float(value) - self.mean) / (self.stddev or 1.0)
        if abs(deviation) > 10:
            # ArgusCompareBaseline sets one bit per metric. Other metrics
            # on the same record can set the other bit independently.
            bit = 0x20 if abs(deviation) > 30 else 0x10
            label = f"{self.metric} {deviation:+.1f}σ" if self.stddev else f"{self.metric} Δ{deviation:+g}"
            detail = (f"{self.metric} {value}   mean {self.mean:g}   stddev {self.stddev:g}"
                      f"   n {self.samples}   {label}")
            return bit, (label, detail)
        return None


def parse_rule(line):
    if line.startswith("{"):
        data = json.loads(line)
        service = data["service"]
    else:
        # Text signatures include a service name before the protocol.
        service = line
        data = dict(re.findall(r"\b(metrics|n|mean|stddev)\s*=\s*(\S+)", line))
        data["metric"] = data["metrics"]
    match = re.search(r"\b(tcp|udp)\s+(?:and\s+)?(?:dst\s+)?port\s+(\d+)\b", service, re.I)
    if not match or int(match[2]) > 65535:
        raise ValueError("expected a TCP or UDP service with a numeric port")
    rule = Rule(data["metric"], int(data["n"]), float(data["mean"]), float(data["stddev"]))
    if rule.metric not in NUMERIC:
        raise ValueError(f"unsupported numeric metric {rule.metric}")
    if (rule.samples <= 0 or rule.stddev < 0 or
            not math.isfinite(rule.mean) or not math.isfinite(rule.stddev)):
        raise ValueError("invalid service statistics")
    return (match[1].lower(), match[2]), rule


def load_profile(path):
    rules = {}
    with open(path, encoding="utf-8") as source:
        for number, text in enumerate(source, 1):
            line = text.strip()
            if not line or line.startswith(("#", "!", "median =", "instance =")):
                continue
            try:
                service, rule = parse_rule(line)
                group = rules.setdefault(service, {})
                if rule.metric in group:
                    raise ValueError(f"duplicate {rule.metric} for {service[0]} port {service[1]}")
                group[rule.metric] = rule
            except (TypeError, KeyError, ValueError) as exc:
                raise ValueError(f"{path} line {number} needs rasrvmetrics service statistics ({exc})") from exc
    if not rules:
        raise ValueError(f"{path} has no service statistics")
    return MappingProxyType({service: tuple(group.values()) for service, group in rules.items()})
