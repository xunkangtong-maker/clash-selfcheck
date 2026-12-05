from clash_selfcheck.logparse import detect_wave, parse_line, parse_lines
from helpers import TIMEOUT, dial, log_line


def test_proxy_timeout_extracts_group_and_rule():
    event = parse_line(log_line(1, 1, "warning", dial("AUTO", "Match/", TIMEOUT)))
    assert event is not None
    assert event.labels == {"proxy_dial_timeout"}
    assert event.group == "AUTO"
    assert event.rule == "Match/"
    assert "203.0.113" not in event.example
    assert "192.168" not in event.example
    assert "<host>" in event.example
    assert "<ip>" in event.example
    assert event.timestamp.minute == 1


def test_deadline_and_timeout_on_one_line_count_once():
    message = dial("HK-Group", "DomainSuffix/www.example.com", "context deadline exceeded: dial tcp 203.0.113.10:443: i/o timeout")
    summary = parse_lines([log_line(2, 1, "warning", message)])
    assert summary.error_lines == 1
    assert summary.timeout_lines == 1
    assert summary.label_counts["deadline_exceeded"] == 1
    assert summary.label_counts["proxy_dial_timeout"] == 1
    assert summary.by_rule["DomainSuffix/<domain>"] == 1
    assert "www.example.com" not in summary.examples["proxy_dial_timeout"][0]


def test_direct_timeout_is_not_a_proxy_timeout():
    event = parse_line(
        log_line(3, 1, "warning", dial("DIRECT", "GeoIP/cn", TIMEOUT, dest="www.baidu.com:443"))
    )
    assert event.labels == {"direct_failure"}
    assert event.rule == "GeoIP/cn"
    assert "www.baidu.com" not in event.example


def test_udp_resolve_is_dns_and_udp():
    message = dial("AUTO", "Match/", "can't resolve ip: couldn't find ip", net="UDP", dest="8.8.8.8:53")
    event = parse_line(log_line(4, 1, "warning", message))
    assert event.labels == {"dns_resolve", "udp"}
    assert "proxy_dial_timeout" not in event.labels


def test_bind6_health_and_bare_dns():
    bind6 = parse_line(log_line(1, 2, "error", "[TUN] bind6: An invalid argument was supplied"))
    health = parse_line(log_line(1, 3, "warning", "HK Auto failed multiple times, activate health check"))
    dns = parse_line("can't resolve ip: couldn't find ip")
    assert bind6.labels == {"ipv6_bind6"}
    assert health.labels == {"health_check"}
    assert health.group == "HK Auto"
    assert dns.labels == {"dns_resolve"}


def test_info_is_ignored_and_unknown_warning_is_other():
    assert parse_line(log_line(1, 4, "info", "Start initial configuration in progress")) is None
    other = parse_line(log_line(1, 5, "warning", "[CacheFile] flush failed"))
    assert other.labels == {"other_error"}
    assert other.example == "[CacheFile] flush failed"


def test_connection_refused_is_other_proxy_dial():
    event = parse_line(log_line(1, 6, "warning", dial("AUTO", "Match/", "dial tcp 203.0.113.10:443: connection refused")))
    assert event.labels == {"proxy_dial_other"}


def test_json_and_loose_envelopes():
    import json

    message = dial("AUTO", "Match/", TIMEOUT)
    payload = json.dumps(
        {"time": "2026-01-15T10:08:00.123456789+08:00", "level": "warning", "msg": message}
    )
    event = parse_line(payload)
    assert "proxy_dial_timeout" in event.labels
    assert event.timestamp.hour == 10
    assert event.timestamp.minute == 8

    loose = parse_line("2026-01-15 10:09:04 warning " + message)
    assert loose is not None
    assert loose.timestamp.minute == 9
    assert "proxy_dial_timeout" in loose.labels


def test_nanosecond_timestamp_bucket_and_wave():
    lines = []
    for minute, count in ((1, 20), (2, 1), (3, 18), (4, 2)):
        for second in range(1, count + 1):
            lines.append(log_line(minute, second, "warning", dial("AUTO", "Match/", TIMEOUT)))
    summary = parse_lines(lines)
    assert [bucket.lines for bucket in summary.timeline] == [20, 1, 18, 2]
    assert summary.wave is True
    assert detect_wave([10, 10, 10, 10]) is False
    assert detect_wave([1, 1, 30, 1]) is False


def test_process_rule_is_redacted():
    event = parse_line(
        log_line(1, 7, "warning", dial("AUTO", "Process-Name/chrome.exe", "dial tcp 203.0.113.10:443: connection refused"))
    )
    assert event.rule == "Process-Name/<process>"
