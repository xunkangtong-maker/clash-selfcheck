from pathlib import Path

import pytest

from clash_selfcheck.configcheck import analyze_config_file, analyze_mapping
from clash_selfcheck.errors import UserError
from helpers import clean_config

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "config-sample.yaml"


def test_example_config_flags_every_risky_setting():
    analysis = analyze_config_file(EXAMPLE)
    assert analysis.proxy_count == 8
    assert analysis.unique_servers == 1
    assert analysis.listen_port == 7897
    assert analysis.listen_field == "mixed-port"
    codes = {item.code: item for item in analysis.findings}
    assert set(codes) == {
        "ipv6",
        "missing_proxy_server_nameserver",
        "http_healthcheck",
        "load_balance",
        "single_server",
        "tun_strict_route_off",
    }
    assert codes["ipv6"].detail["tun"] is True
    assert codes["missing_proxy_server_nameserver"].detail["fake_ip"] is True
    assert codes["http_healthcheck"].detail["count"] == 2
    assert codes["single_server"].detail == {"proxy_count": 8, "unique_servers": 1}
    assert codes["load_balance"].detail["groups"][0]["name"] == "AUTO"
    blob = str(analysis.to_dict())
    for secret in (
        "S3cr3t-Password-DoNotLeak",
        "Trojan-Password-DoNotLeak",
        "edge-01.synthetic-airport.test",
        "tok_live_EXAMPLETOKEN123",
        "controller-secret-EXAMPLE",
        "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    ):
        assert secret not in blob
    assert "S3cr3t-Password-DoNotLeak" in analysis.secrets
    assert "tok_live_EXAMPLETOKEN123" in analysis.secrets


def test_clean_config_has_no_findings():
    analysis = analyze_mapping(clean_config())
    assert analysis.findings == []
    assert analysis.unique_servers == 2


def test_single_server_needs_three_nodes_on_one_host():
    data = clean_config()
    data["proxies"].append(
        {"name": "c", "type": "ss", "server": "a.example", "port": 3, "password": "gamma-password"}
    )
    assert analyze_mapping(data).findings == []
    for proxy in data["proxies"]:
        proxy["server"] = "only.example"
    codes = {item.code for item in analyze_mapping(data).findings}
    assert "single_server" in codes


def test_https_healthcheck_and_disabled_dns_are_quiet():
    data = clean_config()
    data["dns"] = {"enable": False}
    data["proxy-groups"][0]["url"] = "http://www.gstatic.com/generate_204"
    codes = {item.code for item in analyze_mapping(data).findings}
    assert "missing_proxy_server_nameserver" not in codes
    assert "http_healthcheck" in codes

    data["proxy-groups"][0]["url"] = "https://www.gstatic.com/generate_204"
    data["tun"] = {"enable": False, "strict-route": False}
    codes = {item.code for item in analyze_mapping(data).findings}
    assert codes == set()


def test_bad_yaml_does_not_echo_the_line(tmp_path: Path):
    path = tmp_path / "bad.yaml"
    path.write_text("proxies: [\n  - {password: S3cr3t-Password-DoNotLeak, server: [\n", encoding="utf-8")
    with pytest.raises(UserError) as caught:
        analyze_config_file(path)
    assert caught.value.code == "bad_yaml"
    assert "S3cr3t-Password-DoNotLeak" not in str(caught.value)
    assert "S3cr3t-Password-DoNotLeak" not in repr(caught.value.params)
