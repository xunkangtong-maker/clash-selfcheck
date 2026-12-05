"""Plain-text report. The final string is scrubbed before it is returned."""

from __future__ import annotations

import json
import unicodedata
from datetime import datetime
from pathlib import Path

from clash_selfcheck import __version__
from clash_selfcheck.analyze import Analysis
from clash_selfcheck.configcheck import Finding
from clash_selfcheck.grok import GrokResult
from clash_selfcheck.i18n import (
    confidence_name,
    format_evidence,
    format_finding,
    format_suggestion,
    label_name,
    t,
    verdict_title,
)
from clash_selfcheck.logparse import MAIN_LABELS
from clash_selfcheck.probe import DEFAULT_TARGETS
from clash_selfcheck.redact import scrub

_TOP_GROUPS = 8
_TOP_RULES = 8
_TOP_MINUTES = 36
_BAR_WIDTH = 24


def render(analysis: Analysis, lang: str) -> str:
    lines: list[str] = []
    add = lines.append
    add(t(lang, "banner", version=__version__))
    add(t(lang, "banner_sub"))
    add("")
    add(_section(t(lang, "section_input")))
    _render_input(add, analysis, lang)
    if analysis.logs is not None:
        _render_logs(add, analysis, lang)
    elif analysis.config is None:
        add(t(lang, "no_log"))
    if analysis.config is not None:
        add("")
        add(_section(t(lang, "section_config")))
        if analysis.config.findings:
            for finding in analysis.config.findings:
                add(f"  [{_severity(lang, finding)}] {format_finding(lang, finding.code, finding.detail)}")
        else:
            add("  " + t(lang, "config_clean"))
    if analysis.probes is not None:
        add("")
        add(_section(t(lang, "section_probe")))
        _render_probes(add, analysis, lang)
    add("")
    add(_section(t(lang, "section_verdict")))
    _render_verdict(add, analysis, lang)
    if isinstance(analysis.grok, GrokResult):
        add("")
        add(_section(t(lang, "section_grok")))
        _render_grok(add, analysis.grok, lang)
    add("")
    add(t(lang, "footer"))
    text = "\n".join(lines).rstrip() + "\n"
    return scrub(text, analysis.secrets, home=Path.home())


def dump_json(analysis: Analysis, lang: str) -> str:
    verdict = analysis.verdict
    payload: dict = {
        "version": __version__,
        "logs": _logs_dict(analysis) if analysis.logs is not None else None,
        "config": analysis.config.to_dict() if analysis.config is not None else None,
        "probes": analysis.probes.to_dict() if analysis.probes is not None else None,
        "verdict": verdict.to_dict(
            {
                "title": verdict_title(lang, verdict.kind, config_only=verdict.config_only),
                "evidence_text": [
                    format_evidence(lang, item.code, item.params) for item in verdict.evidence
                ],
                "suggestion_text": [format_suggestion(lang, code) for code in verdict.suggestions],
            }
        ),
        "grok": analysis.grok.to_dict() if isinstance(analysis.grok, GrokResult) else None,
    }
    payload = _scrub_obj(payload, analysis.secrets)
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def _render_input(add, analysis: Analysis, lang: str) -> None:
    if analysis.logs is None:
        add("  " + t(lang, "no_log"))
    else:
        for path in analysis.logs.files:
            add("  " + t(lang, "log_line", path=_display_path(path)))
        span = ""
        formatted = _format_span(analysis.logs.first_ts, analysis.logs.last_ts)
        if formatted:
            span = t(lang, "span", span=formatted)
        add(
            "  "
            + t(
                lang,
                "log_stats",
                total=analysis.logs.total_lines,
                errors=analysis.logs.error_lines,
                span=span,
            )
        )
    if analysis.logs_truncated:
        add("  " + t(lang, "logs_truncated"))
    if analysis.config is None:
        add("  " + t(lang, "no_config"))
    else:
        add("  " + t(lang, "config_line", path=_display_path(analysis.config.path or "")))
        add(
            "  "
            + t(
                lang,
                "config_stats",
                proxies=analysis.config.proxy_count,
                servers=analysis.config.unique_servers,
                groups=analysis.config.group_count,
            )
        )
        if analysis.config.listen_port and analysis.config.listen_field:
            add(
                "  "
                + t(
                    lang,
                    "listen_hint",
                    field=analysis.config.listen_field,
                    port=analysis.config.listen_port,
                )
            )
    if analysis.other_config_names:
        shown = ", ".join(analysis.other_config_names[:5])
        add("  " + t(lang, "extra_configs", names=shown))


def _render_logs(add, analysis: Analysis, lang: str) -> None:
    logs = analysis.logs
    assert logs is not None
    add("")
    add(_section(t(lang, "section_errors")))
    labels = [code for code in MAIN_LABELS]
    for code in ("proxy_dial_other", "other_error"):
        if logs.label_counts.get(code, 0):
            labels.append(code)
    name_width = max(display_width(label_name(lang, code)) for code in labels)
    count_width = max(display_width(str(logs.label_counts.get(code, 0))) for code in labels)
    count_width = max(count_width, display_width(t(lang, "col_count")))
    for code in labels:
        name = pad(label_name(lang, code), name_width)
        count = pad(str(logs.label_counts.get(code, 0)), count_width, align="right")
        add(f"  {name}  {count}")
    if logs.error_lines == 0:
        add("  " + t(lang, "no_errors"))
    elif logs.multi_label_lines:
        add(
            "  "
            + t(
                lang,
                "footnote_multi",
                lines=logs.error_lines,
                multi=logs.multi_label_lines,
            )
        )
    else:
        add("  " + t(lang, "footnote_single", lines=logs.error_lines))

    add("")
    add(_section(t(lang, "section_timeline")))
    _render_timeline(add, logs, lang)

    add("")
    add(_section(t(lang, "section_groups")))
    _render_groups(add, logs, lang)

    add("")
    add(_section(t(lang, "section_rules")))
    _render_rules(add, logs, lang)

    samples = [
        (code, logs.examples.get(code) or [])
        for code in labels
        if logs.examples.get(code)
    ]
    if samples:
        add("")
        add(_section(t(lang, "section_examples")))
        for code, examples in samples:
            add(f"  {label_name(lang, code)}")
            add(f"    {examples[0]}")


def _render_timeline(add, logs, lang: str) -> None:
    timed = [bucket for bucket in logs.timeline if bucket.minute is not None]
    if not timed:
        if logs.error_lines:
            add("  " + t(lang, "timeline_empty"))
        return
    shown = timed
    truncated = False
    if len(timed) > _TOP_MINUTES:
        shown = sorted(timed, key=lambda bucket: bucket.lines, reverse=True)[:_TOP_MINUTES]
        shown = sorted(shown, key=lambda bucket: bucket.minute or datetime.min)
        truncated = True
    peak = max(bucket.lines for bucket in shown) or 1
    for bucket in shown:
        label = bucket.minute.strftime("%Y-%m-%d %H:%M") if bucket.minute else t(lang, "unknown_time")
        bar = _bar(bucket.lines, peak)
        add(f"  {label}  {bucket.lines:4d}  {bar}")
    untimed = next((bucket for bucket in logs.timeline if bucket.minute is None), None)
    if untimed and untimed.lines:
        add(f"  {t(lang, 'unknown_time')}  {untimed.lines:4d}")
    if logs.peak or logs.trough:
        add("  " + t(lang, "timeline_range", peak=logs.peak, trough=logs.trough))
    if truncated:
        add("  " + t(lang, "timeline_truncated", count=_TOP_MINUTES))


def _render_groups(add, logs, lang: str) -> None:
    if not logs.by_group:
        add("  " + t(lang, "no_groups"))
        return
    ranked = sorted(logs.by_group.items(), key=lambda item: (-item[1].lines, item[0]))[:_TOP_GROUPS]
    headers = [
        t(lang, "col_group"),
        t(lang, "col_errors"),
        t(lang, "col_timeout"),
        t(lang, "col_health"),
        t(lang, "col_dns"),
        t(lang, "col_direct"),
    ]
    rows = []
    for name, stat in ranked:
        shown = name or t(lang, "group_unknown")
        rows.append(
            [
                shown,
                str(stat.lines),
                str(stat.labels.get("proxy_dial_timeout", 0) + stat.labels.get("deadline_exceeded", 0)),
                str(stat.labels.get("health_check", 0)),
                str(stat.labels.get("dns_resolve", 0)),
                str(stat.labels.get("direct_failure", 0)),
            ]
        )
    add(_table(headers, rows, right={1, 2, 3, 4, 5}))


def _render_rules(add, logs, lang: str) -> None:
    if not logs.by_rule:
        add("  " + t(lang, "no_rules"))
        return
    ranked = sorted(logs.by_rule.items(), key=lambda item: (-item[1], item[0]))[:_TOP_RULES]
    for rule, count in ranked:
        add(f"  {count:4d}  {rule}")


def _render_probes(add, analysis: Analysis, lang: str) -> None:
    probes = analysis.probes
    assert probes is not None
    add(
        "  "
        + t(
            lang,
            "probe_meta",
            proxy=probes.proxy,
            rounds=probes.rounds,
            timeout=_trim_number(probes.timeout),
        )
    )
    for via, via_key in (("direct", "probe_direct"), ("proxy", "probe_proxy")):
        for scope, scope_key in (("domestic", "probe_domestic"), ("foreign", "probe_foreign")):
            rows = [sample for sample in probes.samples if sample.via == via and sample.scope == scope]
            ok = sum(1 for sample in rows if sample.ok)
            total = len(rows)
            percent = int(round(100 * ok / total)) if total else 0
            rate = t(lang, "probe_rate", ok=ok, total=total, percent=percent)
            latency = probes.median_latency_ms(via, scope)
            latency_text = f"{latency} ms" if latency is not None else "-"
            add(
                "  "
                + pad(t(lang, via_key), 12)
                + "  "
                + pad(t(lang, scope_key), 8)
                + "  "
                + pad(rate, 16)
                + "  "
                + latency_text
            )
    add("  " + t(lang, "probe_targets"))
    for scope, urls in DEFAULT_TARGETS:
        key = "probe_domestic" if scope == "domestic" else "probe_foreign"
        add(f"    {t(lang, key)}  " + "  ".join(urls))


def _render_verdict(add, analysis: Analysis, lang: str) -> None:
    verdict = analysis.verdict
    add("  " + verdict_title(lang, verdict.kind, config_only=verdict.config_only))
    add("  " + t(lang, "verdict_confidence", confidence=confidence_name(lang, verdict.confidence)))
    add(
        "  "
        + t(
            lang,
            "verdict_score",
            provider=verdict.provider_score,
            local=verdict.local_score,
        )
    )
    add("  " + t(lang, "evidence_title"))
    for item in verdict.evidence:
        add("  - " + format_evidence(lang, item.code, item.params))
    if verdict.suggestions:
        add("  " + t(lang, "suggestion_title"))
        for index, code in enumerate(verdict.suggestions, start=1):
            text = format_suggestion(lang, code)
            parts = text.split("\n")
            add(f"  {index}. {parts[0]}")
            for extra in parts[1:]:
                add(f"     {extra}")


def _render_grok(add, result: GrokResult, lang: str) -> None:
    add("  " + t(lang, "grok_header", model=result.model or "-"))
    key = f"grok_{result.status}"
    if result.status == "ok" and result.text:
        add("")
        for line in result.text.splitlines() or [""]:
            add("  " + line)
        return
    if result.status in {"unauthorized", "http_error"}:
        add("  " + t(lang, key, status=result.http_status or "?"))
        return
    try:
        add("  " + t(lang, key))
    except KeyError:
        add("  " + result.status)


def _logs_dict(analysis: Analysis) -> dict:
    logs = analysis.logs
    assert logs is not None
    return {
        "files": [_display_path(path) for path in logs.files],
        "total_lines": logs.total_lines,
        "error_lines": logs.error_lines,
        "multi_label_lines": logs.multi_label_lines,
        "timeout_lines": logs.timeout_lines,
        "first_ts": logs.first_ts.isoformat() if logs.first_ts else None,
        "last_ts": logs.last_ts.isoformat() if logs.last_ts else None,
        "wave": logs.wave,
        "peak": logs.peak,
        "trough": logs.trough,
        "label_counts": logs.label_counts,
        "by_group": {
            (name or ""): {"lines": stat.lines, "labels": stat.labels}
            for name, stat in logs.by_group.items()
        },
        "by_rule": logs.by_rule,
        "timeline": [
            {"minute": bucket.key, "lines": bucket.lines, "labels": bucket.labels}
            for bucket in logs.timeline
        ],
        "examples": logs.examples,
    }


def _severity(lang: str, finding: Finding) -> str:
    return t(lang, f"severity_{finding.severity}")


def _section(title: str) -> str:
    return f"== {title} =="


def _format_span(first: datetime | None, last: datetime | None) -> str:
    if first is None or last is None:
        return ""
    start = first.strftime("%Y-%m-%d %H:%M")
    end = last.strftime("%H:%M") if first.date() == last.date() else last.strftime("%Y-%m-%d %H:%M")
    tz = first.strftime("%z")
    if tz:
        tz = tz[:3] + ":" + tz[3:]
    return f"{start} – {end} {tz}".strip()


def _display_path(path: str) -> str:
    if not path:
        return path
    candidate = Path(path)
    try:
        relative = candidate.resolve().relative_to(Path.cwd().resolve())
    except (OSError, ValueError):
        return path
    return str(relative)


def _bar(count: int, peak: int) -> str:
    if count <= 0 or peak <= 0:
        return ""
    filled = int(round(_BAR_WIDTH * count / peak))
    if filled <= 0:
        filled = 1
    return "█" * filled


def _table(headers: list[str], rows: list[list[str]], *, right: set[int]) -> str:
    widths = [display_width(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], display_width(cell))
    lines = ["  " + _join(headers, widths, right)]
    for row in rows:
        lines.append("  " + _join(row, widths, right))
    return "\n".join(lines)


def _join(cells: list[str], widths: list[int], right: set[int]) -> str:
    padded = []
    for index, cell in enumerate(cells):
        align = "right" if index in right else "left"
        padded.append(pad(cell, widths[index], align=align))
    return "  ".join(padded)


def display_width(text: str) -> int:
    width = 0
    for char in text:
        width += 2 if unicodedata.east_asian_width(char) in {"W", "F"} else 1
    return width


def pad(text: str, width: int, *, align: str = "left") -> str:
    gap = max(0, width - display_width(text))
    if align == "right":
        return " " * gap + text
    return text + " " * gap


def _trim_number(value: float) -> str:
    if float(value).is_integer():
        return str(int(value))
    return str(value)


def _scrub_obj(value, secrets: set[str]):
    if isinstance(value, str):
        return scrub(value, secrets, home=Path.home())
    if isinstance(value, list):
        return [_scrub_obj(item, secrets) for item in value]
    if isinstance(value, dict):
        return {str(key): _scrub_obj(item, secrets) for key, item in value.items()}
    return value
