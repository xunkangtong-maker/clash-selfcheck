"""Run the local checks. Probes and Grok stay optional and outside this path."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from clash_selfcheck.configcheck import ConfigAnalysis, analyze_config_file
from clash_selfcheck.logparse import LogSummary, parse_files, scrub_summary
from clash_selfcheck.probe import ProbeReport, run_probes
from clash_selfcheck.verdict import Verdict, decide


@dataclass
class ProbeOptions:
    proxy: str
    rounds: int
    timeout: float


@dataclass
class Analysis:
    logs: LogSummary | None
    config: ConfigAnalysis | None
    probes: ProbeReport | None
    verdict: Verdict
    logs_truncated: bool = False
    other_config_names: list[str] = field(default_factory=list)
    grok: object | None = None

    @property
    def secrets(self) -> set[str]:
        if self.config is None:
            return set()
        return set(self.config.secrets)


def analyze(
    log_paths: list[Path],
    config_path: Path | None,
    *,
    probe: ProbeOptions | None = None,
    logs_truncated: bool = False,
    other_config_names: list[str] | None = None,
) -> Analysis:
    logs = parse_files(log_paths) if log_paths else None
    config = analyze_config_file(config_path) if config_path else None
    if logs is not None and config is not None:
        scrub_summary(logs, config.secrets)
    probes = None
    if probe is not None:
        probes = run_probes(probe.proxy, rounds=probe.rounds, timeout=probe.timeout)
    verdict = decide(logs, config, probes)
    return Analysis(
        logs=logs,
        config=config,
        probes=probes,
        verdict=verdict,
        logs_truncated=logs_truncated,
        other_config_names=list(other_config_names or []),
    )
