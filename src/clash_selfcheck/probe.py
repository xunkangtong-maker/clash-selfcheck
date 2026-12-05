"""Optional direct-vs-proxy connectivity probes.

Nothing here runs unless the CLI is given ``--probe``. Failures are recorded
as a short class (timeout, dns, tls, connect), never as the exception text.
"""

from __future__ import annotations

import socket
import statistics
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

DEFAULT_PROXY = "127.0.0.1:7897"
DEFAULT_ROUNDS = 3
DEFAULT_TIMEOUT = 5.0

DEFAULT_TARGETS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "domestic",
        (
            "https://www.baidu.com",
            "https://www.qq.com",
            "https://www.taobao.com",
        ),
    ),
    (
        "foreign",
        (
            "https://www.gstatic.com/generate_204",
            "https://www.google.com/generate_204",
            "https://cp.cloudflare.com/generate_204",
        ),
    ),
)


@dataclass(frozen=True)
class ProbeSample:
    scope: str
    via: str
    url: str
    ok: bool
    status: int | None
    latency_ms: int | None
    error: str | None


@dataclass
class ProbeReport:
    proxy: str
    rounds: int
    timeout: float
    samples: list[ProbeSample]

    def success_rate(self, via: str, scope: str) -> float | None:
        rows = [sample for sample in self.samples if sample.via == via and sample.scope == scope]
        if not rows:
            return None
        return sum(1 for sample in rows if sample.ok) / len(rows)

    def median_latency_ms(self, via: str, scope: str) -> int | None:
        values = [
            sample.latency_ms
            for sample in self.samples
            if sample.via == via
            and sample.scope == scope
            and sample.ok
            and sample.latency_ms is not None
        ]
        if not values:
            return None
        return int(statistics.median(values))

    def to_dict(self) -> dict:
        return {
            "proxy": self.proxy,
            "rounds": self.rounds,
            "timeout": self.timeout,
            "rates": {
                f"{via}_{scope}": self.success_rate(via, scope)
                for scope in ("domestic", "foreign")
                for via in ("direct", "proxy")
            },
            "median_ms": {
                f"{via}_{scope}": self.median_latency_ms(via, scope)
                for scope in ("domestic", "foreign")
                for via in ("direct", "proxy")
            },
        }


def run_probes(
    proxy: str,
    *,
    rounds: int = DEFAULT_ROUNDS,
    timeout: float = DEFAULT_TIMEOUT,
    targets: tuple[tuple[str, tuple[str, ...]], ...] = DEFAULT_TARGETS,
    fetch=None,
    workers: int = 8,
) -> ProbeReport:
    fetch = fetch or default_fetch
    jobs: list[tuple[int, str, str, str, str | None]] = []
    index = 0
    for _round in range(rounds):
        for scope, urls in targets:
            for url in urls:
                jobs.append((index, scope, "direct", url, None))
                index += 1
                jobs.append((index, scope, "proxy", url, proxy))
                index += 1

    def run_one(job: tuple[int, str, str, str, str | None]) -> tuple[int, ProbeSample]:
        order, scope, via, url, via_proxy = job
        started = time.perf_counter()
        try:
            status, latency = fetch(url, timeout, via_proxy)
        except Exception as exc:  # noqa: BLE001 - the probe must not leak exc text
            return order, ProbeSample(
                scope=scope,
                via=via,
                url=url,
                ok=False,
                status=None,
                latency_ms=None,
                error=classify_probe_error(exc),
            )
        if latency is None:
            latency = int((time.perf_counter() - started) * 1000)
        ok = status is not None and status < 500
        return order, ProbeSample(
            scope=scope,
            via=via,
            url=url,
            ok=ok,
            status=status,
            latency_ms=latency,
            error=None if ok else "http",
        )

    if workers <= 1 or len(jobs) <= 1:
        results = [run_one(job) for job in jobs]
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(run_one, jobs))
    samples = [sample for _order, sample in sorted(results, key=lambda item: item[0])]
    return ProbeReport(proxy=proxy, rounds=rounds, timeout=timeout, samples=samples)


def default_fetch(url: str, timeout: float, proxy: str | None) -> tuple[int, int]:
    """Return HTTP status and latency. Direct calls ignore the environment proxy."""
    if proxy:
        handler = urllib.request.ProxyHandler({"http": f"http://{proxy}", "https": f"http://{proxy}"})
    else:
        handler = urllib.request.ProxyHandler({})
    opener = urllib.request.build_opener(handler)
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "clash-selfcheck/0.1.0"},
        method="GET",
    )
    started = time.perf_counter()
    try:
        with opener.open(request, timeout=timeout) as response:
            response.read(1024)
            status = getattr(response, "status", None) or response.getcode()
    except urllib.error.HTTPError as exc:
        status = exc.code
    latency = int((time.perf_counter() - started) * 1000)
    return int(status), latency


def classify_probe_error(exc: BaseException) -> str:
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    text = str(exc).lower()
    if "timed out" in text or "timeout" in text:
        return "timeout"
    if isinstance(exc, socket.gaierror) or "getaddrinfo" in text or "name or service not known" in text:
        return "dns"
    if "certificate" in text or "ssl" in text or "tls" in text:
        return "tls"
    return "connect"
