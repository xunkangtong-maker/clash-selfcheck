"""Flag Clash/mihomo settings that make a bad line look even worse.

Findings carry counts and names only. Server hosts, passwords, UUIDs, and
subscription URLs stay in ``secrets`` and are never part of ``detail``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from clash_selfcheck.errors import UserError
from clash_selfcheck.redact import collect_secrets

_SKIP_PROXY_TYPES = {"direct", "reject", "dns", "reject-drop", "pass", "compatible"}


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    detail: dict


@dataclass
class ConfigAnalysis:
    path: str | None
    proxy_count: int
    unique_servers: int
    group_count: int
    listen_port: int | None
    listen_field: str | None
    findings: list[Finding]
    secrets: set[str] = field(default_factory=set)

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "proxy_count": self.proxy_count,
            "unique_servers": self.unique_servers,
            "group_count": self.group_count,
            "listen_port": self.listen_port,
            "listen_field": self.listen_field,
            "findings": [
                {"code": item.code, "severity": item.severity, "detail": item.detail}
                for item in self.findings
            ],
        }


def analyze_config_file(path: Path) -> ConfigAnalysis:
    if not path.is_file():
        raise UserError("not_a_file", path=str(path))
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        where = _yaml_where(exc)
        raise UserError("bad_yaml", where=where) from None
    if not isinstance(data, dict):
        raise UserError("not_mapping")
    analysis = analyze_mapping(data)
    analysis.path = str(path)
    return analysis


def analyze_mapping(data: dict) -> ConfigAnalysis:
    proxies = list(_iter_proxies(data))
    servers = [_normalize_server(str(item["server"])) for item in proxies if _server_of(item)]
    unique = sorted(set(servers))
    listen_field, listen_port = _listen_port(data)
    findings = [
        finding
        for check in (
            check_ipv6,
            check_proxy_nameserver,
            check_http_healthcheck,
            check_load_balance,
            check_single_server,
            check_strict_route,
        )
        if (finding := check(data)) is not None
    ]
    return ConfigAnalysis(
        path=None,
        proxy_count=len(proxies),
        unique_servers=len(unique),
        group_count=sum(1 for _ in _iter_groups(data)),
        listen_port=listen_port,
        listen_field=listen_field,
        findings=findings,
        secrets=collect_secrets(data),
    )


def check_ipv6(data: dict) -> Finding | None:
    places: list[str] = []
    if _as_bool(data.get("ipv6")) is True:
        places.append("top")
    dns = data.get("dns")
    if isinstance(dns, dict) and _as_bool(dns.get("ipv6")) is True:
        places.append("dns")
    if not places:
        return None
    tun_on = _tun_enabled(data)
    return Finding(
        code="ipv6",
        severity="high" if tun_on else "medium",
        detail={"places": places, "tun": tun_on},
    )


def check_proxy_nameserver(data: dict) -> Finding | None:
    if not list(_iter_proxies(data)):
        return None
    dns = data.get("dns")
    if not isinstance(dns, dict) or not _dns_is_active(dns):
        return None
    configured = dns.get("proxy-server-nameserver")
    if isinstance(configured, str) and configured.strip():
        return None
    if isinstance(configured, list) and any(str(item).strip() for item in configured):
        return None
    mode = str(dns.get("enhanced-mode") or "").strip().lower()
    return Finding(
        code="missing_proxy_server_nameserver",
        severity="high",
        detail={"fake_ip": mode == "fake-ip", "enhanced_mode": mode},
    )


def check_http_healthcheck(data: dict) -> Finding | None:
    places: list[dict[str, str]] = []
    for group in _iter_groups(data):
        if _has_http_url(group):
            places.append({"kind": "group", "name": str(group.get("name") or "?")})
    providers = data.get("proxy-providers")
    if isinstance(providers, dict):
        for name, spec in providers.items():
            if isinstance(spec, dict) and _has_http_url(spec):
                places.append({"kind": "provider", "name": str(name)})
    if not places:
        return None
    return Finding(
        code="http_healthcheck",
        severity="medium",
        detail={"count": len(places), "places": places},
    )


def check_load_balance(data: dict) -> Finding | None:
    names: list[dict[str, str]] = []
    for group in _iter_groups(data):
        if str(group.get("type") or "").lower() != "load-balance":
            continue
        names.append(
            {
                "name": str(group.get("name") or "?"),
                "strategy": str(group.get("strategy") or ""),
            }
        )
    if not names:
        return None
    return Finding(code="load_balance", severity="medium", detail={"groups": names})


def check_single_server(data: dict) -> Finding | None:
    proxies = [item for item in _iter_proxies(data) if _server_of(item)]
    if len(proxies) < 3:
        return None
    unique = {_normalize_server(_server_of(item)) for item in proxies}
    unique.discard("")
    if len(unique) != 1:
        return None
    return Finding(
        code="single_server",
        severity="high",
        detail={"proxy_count": len(proxies), "unique_servers": 1},
    )


def check_strict_route(data: dict) -> Finding | None:
    tun = data.get("tun")
    if not isinstance(tun, dict) or _as_bool(tun.get("enable")) is not True:
        return None
    if _as_bool(tun.get("strict-route")) is True:
        return None
    return Finding(code="tun_strict_route_off", severity="medium", detail={})


def _iter_proxies(data: dict):
    for item in _as_list(data.get("proxies")):
        if not isinstance(item, dict):
            continue
        if str(item.get("type") or "").lower() in _SKIP_PROXY_TYPES:
            continue
        yield item


def _iter_groups(data: dict):
    for item in _as_list(data.get("proxy-groups")):
        if isinstance(item, dict):
            yield item


def _server_of(proxy: dict) -> str:
    value = proxy.get("server")
    if isinstance(value, str):
        return value.strip()
    return ""


def _normalize_server(value: str) -> str:
    return value.strip().lower().rstrip(".")


def _has_http_url(node: dict) -> bool:
    if _is_http(node.get("url")):
        return True
    health = node.get("health-check")
    if isinstance(health, dict) and _is_http(health.get("url")):
        return True
    return False


def _is_http(value: object) -> bool:
    return isinstance(value, str) and value.strip().lower().startswith("http://")


def _dns_is_active(dns: dict) -> bool:
    if _as_bool(dns.get("enable")) is True:
        return True
    mode = str(dns.get("enhanced-mode") or "").lower()
    return mode in {"fake-ip", "redir-host"}


def _tun_enabled(data: dict) -> bool:
    tun = data.get("tun")
    return isinstance(tun, dict) and _as_bool(tun.get("enable")) is True


def _listen_port(data: dict) -> tuple[str | None, int | None]:
    for key in ("mixed-port", "port"):
        port = _as_port(data.get(key))
        if port is not None:
            return key, port
    return None, None


def _as_port(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and 1 <= value <= 65535:
        return value
    if isinstance(value, str) and value.strip().isdigit():
        port = int(value.strip())
        if 1 <= port <= 65535:
            return port
    return None


def _as_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "yes", "on", "1"}:
            return True
        if lowered in {"false", "no", "off", "0"}:
            return False
    return None


def _as_list(value: object) -> list:
    if isinstance(value, list):
        return value
    return []


def _yaml_where(exc: yaml.YAMLError) -> str:
    mark = getattr(exc, "problem_mark", None)
    if mark is None or getattr(mark, "line", None) is None:
        return "?"
    return str(mark.line + 1)
