"""Redact secrets before anything is printed or sent to Grok.

The report is built from counts and short placeholders. This module is the
backstop: passwords, UUIDs, server hosts, subscription URLs, tokens, and
non-loopback IPs are removed even if a caller interpolates a raw value.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from pathlib import Path

_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
# Candidates only. ipaddress confirms the match so timestamps like 10:01:00 stay.
_IPV6_CANDIDATE = re.compile(r"(?i)\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b")
_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_URL = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_SENSITIVE_QUERY = {
    "token",
    "key",
    "password",
    "passwd",
    "secret",
    "access_token",
    "auth",
}

# Replacing these whole values would punch holes in the report wording.
_STOPWORDS = {
    "timeout",
    "direct",
    "password",
    "server",
    "proxy",
    "https",
    "http",
    "match",
    "error",
    "warning",
    "context",
    "deadline",
    "auto",
    "select",
    "reject",
    "global",
    "true",
    "false",
}

_SECRET_KEYS = {
    "password",
    "passwd",
    "pwd",
    "uuid",
    "token",
    "secret",
    "private-key",
    "private_key",
    "auth",
    "auth-str",
    "auth_str",
    "server",
    "servername",
    "sni",
    "username",
}

_KEEP_RULE_TYPES = {
    "match",
    "final",
    "geoip",
    "geosite",
    "network",
    "inbound",
    "protocol",
    "rule-set",
    "dst-port",
    "src-port",
    "in-port",
    "in-type",
    "in-user",
    "in-name",
}
_DOMAIN_RULE_TYPES = {"domain", "domainsuffix", "domainkeyword", "domainregex"}


class RedactionError(Exception):
    """Raised when a known secret would still leave the machine."""


def redact_rule(rule: str) -> str:
    """Keep the rule type, drop payloads that are domains, IPs, or paths."""
    rule = rule.strip()
    if not rule or "/" not in rule:
        return rule
    typ, _, payload = rule.partition("/")
    typ_l = typ.lower()
    if typ_l in {"match", "final"}:
        return f"{typ}/"
    if typ_l in _KEEP_RULE_TYPES:
        return f"{typ}/{payload}"
    if typ_l in _DOMAIN_RULE_TYPES:
        return f"{typ}/<domain>"
    if typ_l.startswith("process"):
        return f"{typ}/<process>"
    if "ip" in typ_l or "cidr" in typ_l:
        return f"{typ}/<ip>"
    if payload and "." in payload:
        return f"{typ}/<domain>"
    return f"{typ}/{payload}"


def collect_secrets(node: object) -> set[str]:
    """Walk a config tree and return secret strings. Never log the result."""
    found: set[str] = set()

    def add(value: object) -> None:
        if not isinstance(value, str):
            return
        stripped = value.strip()
        if len(stripped) < 6 or stripped.isdigit() or stripped.lower() in _STOPWORDS:
            return
        if _is_loopback_host(stripped):
            return
        found.add(stripped)
        if stripped.lower().startswith(("http://", "https://")):
            found.update(_tokens_from_url(stripped))

    def add_url(value: object) -> None:
        if not isinstance(value, str):
            return
        stripped = value.strip()
        lower = stripped.lower()
        if not lower.startswith(("http://", "https://")):
            return
        if "?" in stripped or "@" in stripped or any(
            key in lower for key in ("token", "password", "secret", "access_token")
        ):
            add(stripped)

    def walk(obj: object) -> None:
        if isinstance(obj, dict):
            for key, value in obj.items():
                lowered = str(key).lower()
                if lowered in _SECRET_KEYS:
                    if isinstance(value, str):
                        add(value)
                    elif isinstance(value, list):
                        for item in value:
                            add(item)
                if lowered == "url":
                    add_url(value)
                walk(value)
        elif isinstance(obj, list):
            for item in obj:
                walk(item)

    walk(node)
    return found


def scrub(text: str, secrets: set[str] | None = None, *, home: Path | None = None) -> str:
    """Remove secrets, public-looking IPs, UUIDs, and the home directory."""
    cleaned = text
    for secret in sorted(secrets or (), key=len, reverse=True):
        if not secret or len(secret) < 6 or secret.lower() in _STOPWORDS:
            continue
        cleaned = cleaned.replace(secret, "<redacted>")
    cleaned = _URL.sub(_redact_url, cleaned)
    cleaned = _UUID.sub("<uuid>", cleaned)
    cleaned = _redact_ipv6(cleaned)
    cleaned = _redact_ipv4(cleaned)
    if home is not None:
        cleaned = _redact_home(cleaned, home)
    return cleaned


def ensure_redacted(text: str, secrets: set[str]) -> None:
    """Refuse to upload a summary that still contains a known secret."""
    for secret in secrets:
        if secret and len(secret) >= 8 and secret.lower() not in _STOPWORDS and secret in text:
            raise RedactionError("redaction incomplete")
    if _UUID.search(text):
        raise RedactionError("uuid remains")
    if re.search(r"https?://\S*(token|password|secret)=", text, re.IGNORECASE):
        raise RedactionError("url remains")


def _redact_url(match: re.Match[str]) -> str:
    url = match.group(0)
    lower = url.lower()
    if any(f"{key}=" in lower for key in _SENSITIVE_QUERY) or "@" in url:
        return "<subscription-url>"
    return url


def _redact_ipv4(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        raw = match.group(0)
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            return raw
        if addr.is_loopback:
            return raw
        return "<ip>"

    return _IPV4.sub(repl, text)


def _redact_ipv6(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        raw = match.group(0)
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            return raw
        if addr.version != 6 or addr.is_loopback:
            return raw
        return "<ip6>"

    return _IPV6_CANDIDATE.sub(repl, text)


def _redact_home(text: str, home: Path) -> str:
    raw = str(home)
    if len(raw) <= 3 or raw in {"/", "\\"}:
        return text
    text = text.replace(raw, "~")
    return text.replace(raw.replace("/", "\\"), "~")


def _tokens_from_url(url: str) -> set[str]:
    found: set[str] = set()
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return found
    if parsed.password and len(parsed.password) >= 6:
        found.add(parsed.password)
    if parsed.username and len(parsed.username) >= 6 and parsed.username.lower() not in _STOPWORDS:
        found.add(parsed.username)
    for key, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=False):
        if key.lower() in _SENSITIVE_QUERY and len(value) >= 6:
            found.add(value)
    return found


def _is_loopback_host(value: str) -> bool:
    host = value.strip()
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
