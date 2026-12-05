"""Parse mihomo / Clash sidecar logs into counts.

Clash Verge Rev writes logrus lines under ``logs/sidecar``::

    time="2026-01-15T10:01:00.123456789+08:00" level=warning msg="[TCP] dial ..."

mihomo's dial warning looks like::

    [TCP] dial <proxy> (match <Rule>/<payload>) <src> --> <dst> error: ...

A line can carry more than one label (a UDP resolve failure is both UDP and
DNS). Counts are aggregated while streaming so a large sidecar log is not
kept in memory.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from clash_selfcheck.redact import redact_rule, scrub

LABELS = (
    "proxy_dial_timeout",
    "deadline_exceeded",
    "direct_failure",
    "dns_resolve",
    "udp",
    "ipv6_bind6",
    "health_check",
    "proxy_dial_other",
    "other_error",
)

MAIN_LABELS = LABELS[:7]

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_LOGRUS = re.compile(
    r'time="(?P<time>[^"]+)"\s+level=(?P<level>[A-Za-z]+)\s+msg="(?P<msg>.*)"\s*$'
)
_LOOSE = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<level>info|warning|error|debug|fatal|panic)\s+(?P<msg>.*)$",
    re.IGNORECASE,
)
_DIAL = re.compile(
    r"^(?:\[(?P<net>TCP|UDP)\]\s+)?dial\s+(?P<proxy>.+?)\s+"
    r"\(match\s+(?P<rule>[^)]*)\)\s+(?P<src>\S+)\s+-->\s+(?P<dst>\S+)\s+"
    r"error:\s+(?P<err>.*)$",
    re.IGNORECASE,
)
_HEALTH = re.compile(
    r"(?:\[(?:Group|Proxy)\]\s*)?(?P<group>.+?)\s+failed multiple times,\s*activate health check",
    re.IGNORECASE,
)
_DNS_MARKERS = (
    "couldn't find ip",
    "could not find ip",
    "can't resolve ip",
    "can not resolve ip",
    "cannot resolve ip",
    "can't resolve",
    "dns resolve failed",
    "all dns requests failed",
    "no such host",
    "server misbehaving",
)
_EVENT_HINTS = (
    "dial ",
    "health check",
    "bind6",
    "couldn't find ip",
    "could not find ip",
    "can't resolve",
    "deadline exceeded",
    "i/o timeout",
    "invalid argument was supplied",
)
_TIMEOUT_LABELS = {"proxy_dial_timeout", "deadline_exceeded"}
_MAX_EXAMPLES = 2
_MAX_FILL_MINUTES = 24 * 60


@dataclass
class DialInfo:
    net: str | None
    proxy: str
    rule: str
    src: str
    dst: str
    err: str


@dataclass
class ParsedEvent:
    timestamp: datetime | None
    level: str
    labels: set[str]
    group: str | None
    rule: str | None
    example: str


@dataclass
class MinuteBucket:
    minute: datetime | None
    lines: int = 0
    labels: dict[str, int] = field(default_factory=dict)

    @property
    def key(self) -> str | None:
        if self.minute is None:
            return None
        return self.minute.isoformat(timespec="minutes")


@dataclass
class GroupStat:
    lines: int = 0
    labels: dict[str, int] = field(default_factory=dict)


@dataclass
class LogSummary:
    files: list[str]
    total_lines: int
    error_lines: int
    multi_label_lines: int
    timeout_lines: int
    first_ts: datetime | None
    last_ts: datetime | None
    label_counts: dict[str, int]
    by_group: dict[str, GroupStat]
    by_rule: dict[str, int]
    timeline: list[MinuteBucket]
    examples: dict[str, list[str]]

    @property
    def timed_counts(self) -> list[int]:
        return [bucket.lines for bucket in self.timeline if bucket.minute is not None]

    @property
    def peak(self) -> int:
        counts = self.timed_counts
        return max(counts) if counts else 0

    @property
    def trough(self) -> int:
        counts = self.timed_counts
        return min(counts) if counts else 0

    @property
    def wave(self) -> bool:
        return detect_wave(self.timed_counts)


def detect_wave(counts: list[int]) -> bool:
    """Repeated peaks with a trough, the shape of a timeout storm.

    A single spike is not a wave. The series needs two minutes near the peak
    and at least one minute at or below a quarter of the peak.
    """
    if len(counts) < 4:
        return False
    peak = max(counts)
    trough = min(counts)
    if peak < 8 or peak < trough * 4:
        return False
    highs = sum(count >= peak * 0.6 for count in counts)
    lows = sum(count <= peak * 0.25 for count in counts)
    return highs >= 2 and lows >= 1


def parse_files(paths: list[Path]) -> LogSummary:
    builder = _Builder([str(path) for path in paths])
    for path in paths:
        with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
            for line in handle:
                builder.feed(line)
    return builder.finish()


def parse_lines(lines: list[str], *, filename: str = "<memory>") -> LogSummary:
    builder = _Builder([filename])
    for line in lines:
        builder.feed(line)
    return builder.finish()


def parse_line(line: str) -> ParsedEvent | None:
    """Classify one physical line. Info chatter returns None."""
    raw = _ANSI.sub("", line).strip("\r\n")
    if not raw.strip():
        return None
    timestamp, level, message = _unwrap(raw.strip())
    if message is None:
        return None
    dial = _parse_dial(message)
    labels = classify(message, dial)
    if not labels:
        if level in {"warning", "error", "fatal", "panic"}:
            labels = {"other_error"}
        else:
            return None
    group = _group_of(message, dial)
    rule = redact_rule(dial.rule) if dial else None
    return ParsedEvent(
        timestamp=timestamp,
        level=level,
        labels=labels,
        group=group,
        rule=rule or None,
        example=build_example(labels, dial, message, group),
    )


def classify(message: str, dial: DialInfo | None) -> set[str]:
    labels: set[str] = set()
    lowered = message.lower()
    is_direct = bool(dial and dial.proxy.strip().upper() == "DIRECT")
    if _is_bind6(lowered):
        labels.add("ipv6_bind6")
    if _HEALTH.search(message):
        labels.add("health_check")
    if any(marker in lowered for marker in _DNS_MARKERS):
        labels.add("dns_resolve")

    timed_out = "i/o timeout" in lowered or "i/o timed out" in lowered or "io timeout" in lowered
    deadline = "deadline exceeded" in lowered
    if is_direct:
        labels.add("direct_failure")
    else:
        if deadline:
            labels.add("deadline_exceeded")
        if timed_out:
            labels.add("proxy_dial_timeout")
        elif (
            dial
            and "dns_resolve" not in labels
            and "deadline_exceeded" not in labels
            and "error" in lowered
        ):
            labels.add("proxy_dial_other")

    is_udp = bool(dial and (dial.net or "").upper() == "UDP") or "[UDP]" in message.upper()
    if is_udp and (labels or "error" in lowered or "fail" in lowered):
        labels.add("udp")
    return labels


def build_example(
    labels: set[str],
    dial: DialInfo | None,
    message: str,
    group: str | None,
) -> str:
    """A short sample that never copies addresses out of the original line."""
    if dial is not None:
        net = (dial.net or "TCP").upper()
        rule = redact_rule(dial.rule) or "Match/"
        return (
            f"[{net}] dial {dial.proxy} (match {rule}) <src> --> <host> "
            f"error: {_short_error(dial.err)}"
        )
    if "ipv6_bind6" in labels:
        return "bind6: An invalid argument was supplied"
    if "health_check" in labels:
        return f"{group or '<group>'} failed multiple times, activate health check"
    if "dns_resolve" in labels:
        return "can't resolve ip: couldn't find ip"
    cleaned = scrub(message).strip()
    if len(cleaned) > 160:
        cleaned = cleaned[:157] + "..."
    return cleaned or "unclassified warning"


def parse_timestamp(value: str) -> datetime | None:
    text = value.strip()
    if not text:
        return None
    # Go's RFC3339Nano has 9 fractional digits; datetime accepts up to 6.
    text = re.sub(r"\.(\d{6})\d+", r".\1", text)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    text = text.replace(" ", "T", 1) if " " in text and "T" not in text else text
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(value.strip(), fmt)
        except ValueError:
            continue
    return None


class _Builder:
    def __init__(self, files: list[str]) -> None:
        self.files = files
        self.total_lines = 0
        self.error_lines = 0
        self.multi_label_lines = 0
        self.timeout_lines = 0
        self.first_ts: datetime | None = None
        self.last_ts: datetime | None = None
        self.label_counts: Counter[str] = Counter()
        self.by_group: dict[str, GroupStat] = defaultdict(GroupStat)
        self.by_rule: Counter[str] = Counter()
        self._minutes: dict[datetime, MinuteBucket] = {}
        self._untimed = MinuteBucket(minute=None)
        self.examples: dict[str, list[str]] = {label: [] for label in LABELS}

    def feed(self, line: str) -> None:
        self.total_lines += 1
        event = parse_line(line)
        if event is None:
            return
        self.error_lines += 1
        if len(event.labels) > 1:
            self.multi_label_lines += 1
        if event.labels & _TIMEOUT_LABELS:
            self.timeout_lines += 1
        for label in event.labels:
            self.label_counts[label] += 1
            bucket = self.examples[label]
            if len(bucket) < _MAX_EXAMPLES:
                bucket.append(event.example)
        group_key = event.group or ""
        stat = self.by_group[group_key]
        stat.lines += 1
        for label in event.labels:
            stat.labels[label] = stat.labels.get(label, 0) + 1
        if event.rule:
            self.by_rule[event.rule] += 1
        if event.timestamp is None:
            self._add(self._untimed, event.labels)
            return
        if self.first_ts is None or event.timestamp < self.first_ts:
            self.first_ts = event.timestamp
        if self.last_ts is None or event.timestamp > self.last_ts:
            self.last_ts = event.timestamp
        minute = event.timestamp.replace(second=0, microsecond=0)
        bucket = self._minutes.get(minute)
        if bucket is None:
            bucket = MinuteBucket(minute=minute)
            self._minutes[minute] = bucket
        self._add(bucket, event.labels)

    def finish(self) -> LogSummary:
        return LogSummary(
            files=list(self.files),
            total_lines=self.total_lines,
            error_lines=self.error_lines,
            multi_label_lines=self.multi_label_lines,
            timeout_lines=self.timeout_lines,
            first_ts=self.first_ts,
            last_ts=self.last_ts,
            label_counts={label: self.label_counts.get(label, 0) for label in LABELS},
            by_group=dict(self.by_group),
            by_rule=dict(self.by_rule),
            timeline=_fill_timeline(self._minutes, self._untimed),
            examples=self.examples,
        )

    @staticmethod
    def _add(bucket: MinuteBucket, labels: set[str]) -> None:
        bucket.lines += 1
        for label in labels:
            bucket.labels[label] = bucket.labels.get(label, 0) + 1


def scrub_summary(summary: LogSummary, secrets: set[str]) -> LogSummary:
    summary.examples = {
        label: [scrub(example, secrets) for example in examples]
        for label, examples in summary.examples.items()
    }
    groups: dict[str, GroupStat] = {}
    for key, stat in summary.by_group.items():
        new_key = _scrub_key(key, secrets)
        current = groups.get(new_key)
        if current is None:
            groups[new_key] = stat
            continue
        current.lines += stat.lines
        for label, count in stat.labels.items():
            current.labels[label] = current.labels.get(label, 0) + count
    rules: dict[str, int] = {}
    for key, count in summary.by_rule.items():
        new_key = _scrub_key(key, secrets)
        rules[new_key] = rules.get(new_key, 0) + count
    summary.by_group = groups
    summary.by_rule = rules
    return summary


def _scrub_key(key: str, secrets: set[str]) -> str:
    if not key:
        return key
    return scrub(key, secrets)


def _fill_timeline(
    minutes: dict[datetime, MinuteBucket],
    untimed: MinuteBucket,
) -> list[MinuteBucket]:
    ordered = sorted(minutes)
    filled: list[MinuteBucket] = []
    if ordered:
        span = (ordered[-1] - ordered[0]).total_seconds() / 60
        if span <= _MAX_FILL_MINUTES:
            cursor = ordered[0]
            while cursor <= ordered[-1]:
                filled.append(minutes.get(cursor, MinuteBucket(minute=cursor)))
                cursor += timedelta(minutes=1)
        else:
            filled = [minutes[key] for key in ordered]
    if untimed.lines:
        filled.append(untimed)
    return filled


def _unwrap(line: str) -> tuple[datetime | None, str, str | None]:
    if line.startswith("{"):
        parsed = _unwrap_json(line)
        if parsed is not None:
            return parsed
    match = _LOGRUS.search(line)
    if match:
        return (
            parse_timestamp(match.group("time")),
            match.group("level").lower(),
            match.group("msg"),
        )
    loose = _LOOSE.search(line)
    if loose:
        return (
            parse_timestamp(loose.group("time")),
            loose.group("level").lower(),
            loose.group("msg"),
        )
    lowered = line.lower()
    if any(hint in lowered for hint in _EVENT_HINTS):
        return None, "warning", line
    return None, "info", None


def _unwrap_json(line: str) -> tuple[datetime | None, str, str] | None:
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    message = data.get("msg", data.get("message"))
    if not isinstance(message, str):
        return None
    level = str(data.get("level") or "info").lower()
    raw_time = data.get("time", data.get("timestamp"))
    timestamp = parse_timestamp(str(raw_time)) if raw_time else None
    return timestamp, level, message


def _parse_dial(message: str) -> DialInfo | None:
    match = _DIAL.search(message.strip())
    if not match:
        return None
    return DialInfo(
        net=match.group("net"),
        proxy=match.group("proxy").strip(),
        rule=match.group("rule").strip(),
        src=match.group("src"),
        dst=match.group("dst"),
        err=match.group("err").strip(),
    )


def _group_of(message: str, dial: DialInfo | None) -> str | None:
    if dial and dial.proxy:
        return dial.proxy.strip()
    match = _HEALTH.search(message)
    if not match:
        return None
    group = re.sub(r"^\[(?:Group|Proxy)\]\s*", "", match.group("group").strip(), flags=re.IGNORECASE)
    return group or None


def _is_bind6(lowered: str) -> bool:
    if "bind6" in lowered:
        return True
    return "invalid argument was supplied" in lowered and "bind" in lowered


def _short_error(err: str) -> str:
    lowered = err.lower()
    if "i/o timeout" in lowered or "io timeout" in lowered:
        return "dial tcp <ip>: i/o timeout"
    if "deadline exceeded" in lowered:
        return "context deadline exceeded"
    if "couldn't find ip" in lowered or "can't resolve" in lowered:
        return "can't resolve ip: couldn't find ip"
    if "connection refused" in lowered:
        return "dial tcp <ip>: connection refused"
    if "connection reset" in lowered:
        return "dial tcp <ip>: connection reset"
    if "bind6" in lowered:
        return "bind6: An invalid argument was supplied"
    return "connect error"
