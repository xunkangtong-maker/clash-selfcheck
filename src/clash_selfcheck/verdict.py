"""Rule-of-thumb verdict: provider, local config, mixed, or not enough evidence.

Points are deliberately crude. A side needs about 40 points before the
headline names it. Both sides at that level is "mixed": a timeout wave plus
several risky settings, which is the case this tool was written for.

Provider points come from proxy dial timeouts, deadline errors, health-check
activations, a per-minute wave, and (when ``--probe`` was used) foreign sites
failing through the proxy while domestic sites work directly.

Local points come from the config flags, DNS failures, bind6, DIRECT
failures, and probes that fail before the proxy.
"""

from __future__ import annotations

from dataclasses import dataclass

from clash_selfcheck.configcheck import ConfigAnalysis
from clash_selfcheck.logparse import LogSummary
from clash_selfcheck.probe import ProbeReport

FINDING_WEIGHT = {
    "ipv6": 12,
    "missing_proxy_server_nameserver": 16,
    "http_healthcheck": 10,
    "load_balance": 12,
    "single_server": 14,
    "tun_strict_route_off": 10,
}

SUGGESTION_ORDER = (
    "switch_node_or_provider",
    "single_server_spof",
    "add_proxy_server_nameserver",
    "set_ipv6_false",
    "avoid_load_balance",
    "use_https_healthcheck",
    "enable_strict_route",
    "check_dns",
    "fix_bind6",
    "direct_path_unstable",
    "run_probe",
)

_BOTH = 40
_LEAN = 25
_CONFIG_ONLY_LOCAL = 24
_WEAK = 20


@dataclass(frozen=True)
class Evidence:
    code: str
    params: dict


@dataclass
class Verdict:
    kind: str
    confidence: str
    provider_score: int
    local_score: int
    provider_parts: dict[str, int]
    local_parts: dict[str, int]
    evidence: list[Evidence]
    suggestions: list[str]
    config_only: bool
    had_logs: bool
    had_config: bool

    def to_dict(self, titles: dict | None = None) -> dict:
        payload = {
            "kind": self.kind,
            "confidence": self.confidence,
            "provider_score": self.provider_score,
            "local_score": self.local_score,
            "provider_parts": self.provider_parts,
            "local_parts": self.local_parts,
            "config_only": self.config_only,
            "evidence": [{"code": item.code, "params": item.params} for item in self.evidence],
            "suggestions": list(self.suggestions),
        }
        if titles:
            payload.update(titles)
        return payload


def decide(
    logs: LogSummary | None,
    config: ConfigAnalysis | None,
    probes: ProbeReport | None,
) -> Verdict:
    counts = logs.label_counts if logs else {}
    dial = logs.timeout_lines if logs else 0
    health = counts.get("health_check", 0)
    dns = counts.get("dns_resolve", 0)
    bind6 = counts.get("ipv6_bind6", 0)
    direct = counts.get("direct_failure", 0)
    other_dial = counts.get("proxy_dial_other", 0)
    error_lines = logs.error_lines if logs else 0
    wave = bool(logs and logs.wave)
    findings = config.findings if config else []

    provider_parts: dict[str, int] = {}
    local_parts: dict[str, int] = {}

    if dial >= 30:
        provider_parts["dial"] = 45
    elif dial >= 10:
        provider_parts["dial"] = 30
    elif dial >= 3:
        provider_parts["dial"] = 15
    if health >= 3:
        provider_parts["health"] = 15
    elif health >= 1:
        provider_parts["health"] = 10
    if wave and dial >= 8:
        provider_parts["wave"] = 15
    if other_dial >= 5:
        provider_parts["other_dial"] = 8 if dial >= 10 else 15

    finding_weight = sum(FINDING_WEIGHT.get(item.code, 8) for item in findings)
    if finding_weight:
        local_parts["config"] = finding_weight
    if dns >= 3:
        local_parts["dns"] = 15
    elif dns >= 1:
        local_parts["dns"] = 8
    if bind6 >= 1:
        local_parts["bind6"] = 12
    if direct >= 3:
        local_parts["direct"] = 12
    elif direct >= 1:
        local_parts["direct"] = 6

    probe_notes = _probe_points(probes)
    if probe_notes["provider"]:
        provider_parts["probe"] = probe_notes["provider"]
    if probe_notes["local"]:
        local_parts["probe"] = probe_notes["local"]

    provider = sum(provider_parts.values())
    local = sum(local_parts.values())
    log_provider = provider - provider_parts.get("probe", 0)
    log_local = local - local_parts.get("config", 0) - local_parts.get("probe", 0)
    config_only = bool(findings) and log_provider == 0 and log_local == 0 and not probe_notes["any"]
    kind = _kind(provider, local, config_only=config_only)
    confidence = _confidence(kind, provider, local)

    evidence = _evidence(
        logs=logs,
        findings=findings,
        dial=dial,
        health=health,
        dns=dns,
        bind6=bind6,
        direct=direct,
        other_dial=other_dial,
        error_lines=error_lines,
        wave=wave,
        config_only=config_only,
        probe_notes=probe_notes,
    )
    evidence = evidence_with_config_presence(
        evidence,
        had_config=config is not None,
        finding_count=len(findings),
    )
    if not any(item.code not in {"no_log", "no_config", "no_signal"} for item in evidence):
        if not any(item.code == "no_signal" for item in evidence):
            evidence.append(Evidence("no_signal", {}))
    suggestions = _suggestions(
        kind=kind,
        findings=findings,
        dns=dns,
        bind6=bind6,
        direct=direct,
        dial=dial,
        probes=probes,
    )
    return Verdict(
        kind=kind,
        confidence=confidence,
        provider_score=provider,
        local_score=local,
        provider_parts=provider_parts,
        local_parts=local_parts,
        evidence=evidence,
        suggestions=suggestions,
        config_only=config_only,
        had_logs=logs is not None,
        had_config=config is not None,
    )


def _kind(provider: int, local: int, *, config_only: bool) -> str:
    if provider >= _BOTH and local >= _BOTH:
        return "mixed"
    if provider >= _BOTH and local >= _LEAN:
        return "mixed"
    if local >= _BOTH and provider >= _LEAN:
        return "mixed"
    if provider >= _BOTH and provider > local:
        return "provider"
    if local >= _BOTH and local > provider:
        return "local"
    if config_only:
        return "local" if local >= _CONFIG_ONLY_LOCAL else "inconclusive"
    if provider >= _WEAK and provider > local:
        return "provider"
    if local >= _WEAK and local > provider:
        return "local"
    return "inconclusive"


def _confidence(kind: str, provider: int, local: int) -> str:
    if kind == "inconclusive":
        return "low"
    if kind == "mixed":
        if provider >= 50 and local >= 50:
            return "high"
        if provider >= 30 and local >= 30:
            return "medium"
        return "low"
    dominant = max(provider, local)
    other = min(provider, local)
    if dominant >= 50 and dominant >= other + 15:
        return "high"
    if dominant >= 30:
        return "medium"
    return "low"


def _probe_points(probes: ProbeReport | None) -> dict:
    notes = {"provider": 0, "local": 0, "any": False, "now_ok": False, "direct": None, "proxy": None}
    if probes is None:
        return notes
    domestic_direct = probes.success_rate("direct", "domestic")
    foreign_proxy = probes.success_rate("proxy", "foreign")
    foreign_direct = probes.success_rate("direct", "foreign")
    notes["direct"] = domestic_direct
    notes["proxy"] = foreign_proxy
    notes["any"] = True
    if domestic_direct is not None and domestic_direct <= 0.5:
        notes["local"] = 30
        return notes
    if (
        foreign_proxy is not None
        and foreign_proxy <= 0.5
        and domestic_direct is not None
        and domestic_direct >= 0.7
    ):
        extra = 30
        if foreign_direct is not None and foreign_direct >= 0.7:
            extra += 10
        notes["provider"] = min(40, extra)
        return notes
    if (
        domestic_direct is not None
        and domestic_direct >= 0.8
        and foreign_proxy is not None
        and foreign_proxy >= 0.8
    ):
        notes["now_ok"] = True
    return notes


def _evidence(
    *,
    logs: LogSummary | None,
    findings,
    dial: int,
    health: int,
    dns: int,
    bind6: int,
    direct: int,
    other_dial: int,
    error_lines: int,
    wave: bool,
    config_only: bool,
    probe_notes: dict,
) -> list[Evidence]:
    items: list[Evidence] = []
    if logs is None:
        items.append(Evidence("no_log", {}))
    elif dial > 0:
        percent = int(round(100 * dial / error_lines)) if error_lines else 0
        items.append(
            Evidence(
                "proxy_timeouts",
                {
                    "dial": dial,
                    "timeout": logs.label_counts.get("proxy_dial_timeout", 0),
                    "deadline": logs.label_counts.get("deadline_exceeded", 0),
                    "percent": percent,
                },
            )
        )
    if other_dial:
        items.append(Evidence("proxy_other", {"count": other_dial}))
    if wave and logs is not None:
        items.append(Evidence("waves", {"peak": logs.peak, "trough": logs.trough}))
    if health and logs is not None:
        items.append(
            Evidence("health_checks", {"count": health, "groups": _health_groups(logs)})
        )
    if findings:
        items.append(
            Evidence(
                "config_flags",
                {"count": len(findings), "codes": [item.code for item in findings]},
            )
        )
    if dns:
        items.append(Evidence("dns_errors", {"count": dns}))
    if bind6:
        items.append(Evidence("bind6", {"count": bind6}))
    if direct:
        items.append(Evidence("direct_failures", {"count": direct}))
    if probe_notes["local"]:
        items.append(Evidence("probe_direct_bad", {"direct": _pct(probe_notes["direct"])}))
    elif probe_notes["provider"]:
        items.append(
            Evidence(
                "probe_proxy_bad",
                {"direct": _pct(probe_notes["direct"]), "proxy": _pct(probe_notes["proxy"])},
            )
        )
    elif probe_notes["now_ok"] and dial >= 10:
        items.append(Evidence("probe_now_ok", {}))
    if config_only:
        items.append(Evidence("config_only", {}))
    return items


def evidence_with_config_presence(
    items: list[Evidence],
    *,
    had_config: bool,
    finding_count: int,
) -> list[Evidence]:
    """Say whether the config was read. Kept separate so tests can see it."""
    if had_config and finding_count == 0:
        return items + [Evidence("config_clean", {})]
    if not had_config:
        return items + [Evidence("no_config", {})]
    return items


def _health_groups(logs: LogSummary) -> list[str]:
    ranked = sorted(
        (
            (name, stat.labels.get("health_check", 0))
            for name, stat in logs.by_group.items()
            if stat.labels.get("health_check", 0)
        ),
        key=lambda item: (-item[1], item[0]),
    )
    return [name or "?" for name, _count in ranked[:3]]


def _suggestions(
    *,
    kind: str,
    findings,
    dns: int,
    bind6: int,
    direct: int,
    dial: int,
    probes: ProbeReport | None,
) -> list[str]:
    codes: list[str] = []
    found = {item.code for item in findings}
    if kind in {"provider", "mixed"} or dial >= 10:
        codes.append("switch_node_or_provider")
    if "single_server" in found:
        codes.append("single_server_spof")
    if "missing_proxy_server_nameserver" in found or dns:
        codes.append("add_proxy_server_nameserver")
    if "ipv6" in found or bind6:
        codes.append("set_ipv6_false")
    if "load_balance" in found:
        codes.append("avoid_load_balance")
    if "http_healthcheck" in found:
        codes.append("use_https_healthcheck")
    if "tun_strict_route_off" in found:
        codes.append("enable_strict_route")
    if dns and "add_proxy_server_nameserver" not in codes:
        codes.append("check_dns")
    if bind6 and "set_ipv6_false" not in codes:
        codes.append("fix_bind6")
    if direct:
        codes.append("direct_path_unstable")
    if probes is None and kind in {"inconclusive", "mixed"}:
        codes.append("run_probe")
    ordered = [code for code in SUGGESTION_ORDER if code in codes]
    return ordered


def _pct(rate: float | None) -> int:
    if rate is None:
        return 0
    return int(round(rate * 100))
