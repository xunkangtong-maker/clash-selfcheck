from clash_selfcheck.configcheck import analyze_mapping
from clash_selfcheck.logparse import parse_lines
from clash_selfcheck.probe import ProbeReport, ProbeSample
from clash_selfcheck.verdict import decide
from helpers import TIMEOUT, clean_config, dial, log_line


def _provider_log():
    lines = []
    for minute, count in ((1, 20), (2, 1), (3, 18), (4, 2)):
        for second in range(1, count + 1):
            lines.append(log_line(minute, second, "warning", dial("AUTO", "Match/", TIMEOUT)))
    for minute in (1, 3, 4):
        lines.append(log_line(minute, 40, "warning", "AUTO failed multiple times, activate health check"))
    return parse_lines(lines)


def test_timeout_wave_without_risky_config_is_provider():
    verdict = decide(_provider_log(), analyze_mapping(clean_config()), None)
    assert verdict.kind == "provider"
    assert verdict.confidence == "high"
    codes = {item.code for item in verdict.evidence}
    assert "waves" in codes
    assert "config_clean" in codes
    assert "switch_node_or_provider" in verdict.suggestions
    assert "set_ipv6_false" not in verdict.suggestions


def test_dns_bind6_and_risky_dns_is_local():
    lines = [log_line(1, index, "warning", "can't resolve ip: couldn't find ip") for index in range(1, 6)]
    lines += [log_line(2, index, "error", "[TUN] bind6: An invalid argument was supplied") for index in range(1, 3)]
    data = clean_config()
    data["ipv6"] = True
    data["dns"] = {"enable": True, "enhanced-mode": "fake-ip", "ipv6": True}
    verdict = decide(parse_lines(lines), analyze_mapping(data), None)
    assert verdict.kind == "local"
    assert verdict.confidence == "high"
    assert "add_proxy_server_nameserver" in verdict.suggestions
    assert "set_ipv6_false" in verdict.suggestions


def test_ipv6_alone_is_not_enough_to_blame_the_config():
    data = clean_config()
    data["ipv6"] = True
    verdict = decide(parse_lines([log_line(1, 1, "info", "ready")]), analyze_mapping(data), None)
    assert verdict.kind == "inconclusive"
    assert verdict.confidence == "low"
    assert any(item.code == "ipv6" for item in analyze_mapping(data).findings)


def test_empty_input_is_inconclusive():
    verdict = decide(None, None, None)
    assert verdict.kind == "inconclusive"
    assert {item.code for item in verdict.evidence} >= {"no_log", "no_config", "no_signal"}


def test_probe_can_point_at_the_provider_or_the_local_path():
    def sample(scope, via, ok):
        return ProbeSample(scope, via, "https://example.test", ok, 204 if ok else None, 20 if ok else None, None if ok else "timeout")

    provider = ProbeReport(
        proxy="127.0.0.1:7897",
        rounds=1,
        timeout=5,
        samples=[sample("domestic", "direct", True)] * 3 + [sample("foreign", "proxy", False)] * 3,
    )
    verdict = decide(None, analyze_mapping(clean_config()), provider)
    assert verdict.kind == "provider"
    assert "probe_proxy_bad" in {item.code for item in verdict.evidence}

    local = ProbeReport(
        proxy="127.0.0.1:7897",
        rounds=1,
        timeout=5,
        samples=[sample("domestic", "direct", False)] * 3 + [sample("foreign", "proxy", False)] * 3,
    )
    verdict = decide(None, analyze_mapping(clean_config()), local)
    assert verdict.kind == "local"
    assert "probe_direct_bad" in {item.code for item in verdict.evidence}
