"""Shared fixtures for parser tests."""

from __future__ import annotations


def log_line(minute: int, second: int, level: str, message: str) -> str:
    timestamp = f"2026-01-15T10:{minute:02d}:{second:02d}.123456789+08:00"
    return f'time="{timestamp}" level={level} msg="{message}"'


def dial(
    proxy: str,
    rule: str,
    err: str,
    *,
    net: str = "TCP",
    dest: str = "www.example.com:443",
) -> str:
    return (
        f"[{net}] dial {proxy} (match {rule}) 192.168.1.20:51000 --> {dest} error: {err}"
    )


TIMEOUT = "dial tcp 203.0.113.10:12001: i/o timeout"


def clean_config() -> dict:
    return {
        "mixed-port": 7890,
        "ipv6": False,
        "mode": "rule",
        "dns": {
            "enable": True,
            "enhanced-mode": "fake-ip",
            "proxy-server-nameserver": ["https://doh.pub/dns-query"],
        },
        "tun": {"enable": True, "strict-route": True},
        "proxies": [
            {"name": "a", "type": "ss", "server": "a.example", "port": 1, "password": "alpha-password"},
            {"name": "b", "type": "ss", "server": "b.example", "port": 2, "password": "beta-password"},
        ],
        "proxy-groups": [
            {
                "name": "AUTO",
                "type": "url-test",
                "url": "https://www.gstatic.com/generate_204",
                "proxies": ["a", "b"],
            }
        ],
    }
