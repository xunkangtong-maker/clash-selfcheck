from pathlib import Path

import pytest

from clash_selfcheck.redact import RedactionError, collect_secrets, ensure_redacted, redact_rule, scrub


def test_ips_uuids_and_clock_times():
    text = "at 10:01:00 via 203.0.113.10 and 192.168.1.20 keep 127.0.0.1 ::1 2001:db8::1"
    cleaned = scrub(text, set())
    assert "10:01:00" in cleaned
    assert "203.0.113.10" not in cleaned
    assert "192.168.1.20" not in cleaned
    assert "127.0.0.1" in cleaned
    assert "::1" in cleaned
    assert "2001:db8::1" not in cleaned
    assert "<ip>" in cleaned
    assert "<ip6>" in cleaned


def test_uuid_and_token_url_and_literal_secret():
    raw = (
        "uuid aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee "
        "url https://sub.synthetic-airport.test/api?token=tok_live_EXAMPLETOKEN123 "
        "host edge-01.synthetic-airport.test"
    )
    cleaned = scrub(raw, {"edge-01.synthetic-airport.test", "tok_live_EXAMPLETOKEN123"})
    assert "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee" not in cleaned
    assert "tok_live_EXAMPLETOKEN123" not in cleaned
    assert "edge-01.synthetic-airport.test" not in cleaned
    assert "<subscription-url>" in cleaned
    ensure_redacted(cleaned, {"edge-01.synthetic-airport.test", "tok_live_EXAMPLETOKEN123"})


def test_ensure_redacted_refuses_leftover_secret():
    with pytest.raises(RedactionError):
        ensure_redacted("still has edge-01.synthetic-airport.test", {"edge-01.synthetic-airport.test"})


def test_home_directory_is_replaced(tmp_path: Path):
    text = str(tmp_path / "logs" / "sidecar.log")
    assert scrub(text, set(), home=tmp_path) == "~/logs/sidecar.log"


def test_rules_drop_domains_and_keep_geoip():
    assert redact_rule("Match/") == "Match/"
    assert redact_rule("DomainSuffix/www.example.com") == "DomainSuffix/<domain>"
    assert redact_rule("GeoIP/cn") == "GeoIP/cn"
    assert redact_rule("IP-CIDR/203.0.113.0/24") == "IP-CIDR/<ip>"
    assert redact_rule("Process-Path/C:/Users/someone/app.exe") == "Process-Path/<process>"


def test_collect_secrets_from_nested_config():
    secrets = collect_secrets(
        {
            "secret": "controller-secret-EXAMPLE",
            "proxies": [
                {
                    "server": "edge-01.synthetic-airport.test",
                    "password": "S3cr3t-Password-DoNotLeak",
                    "uuid": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                    "sni": "edge-01.synthetic-airport.test",
                }
            ],
            "proxy-providers": {
                "airport": {
                    "url": "https://sub.synthetic-airport.test/sub?token=tok_live_EXAMPLETOKEN123",
                    "health-check": {"url": "https://www.gstatic.com/generate_204"},
                }
            },
            "dns": {"nameserver": ["https://doh.pub/dns-query"]},
        }
    )
    assert "S3cr3t-Password-DoNotLeak" in secrets
    assert "controller-secret-EXAMPLE" in secrets
    assert "edge-01.synthetic-airport.test" in secrets
    assert "tok_live_EXAMPLETOKEN123" in secrets
    assert "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee" in secrets
    assert "https://doh.pub/dns-query" not in secrets
    assert "https://www.gstatic.com/generate_204" not in secrets
    assert "127.0.0.1" not in secrets
