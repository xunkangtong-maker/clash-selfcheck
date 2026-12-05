import json
import subprocess
import sys
from pathlib import Path

from clash_selfcheck.analyze import analyze
from clash_selfcheck.cli import main
from clash_selfcheck.discover import Discovery

ROOT = Path(__file__).resolve().parents[1]
LOG = ROOT / "examples" / "sidecar-sample.log"
CONFIG = ROOT / "examples" / "config-sample.yaml"

SECRETS = (
    "S3cr3t-Password-DoNotLeak",
    "Trojan-Password-DoNotLeak",
    "edge-01.synthetic-airport.test",
    "tok_live_EXAMPLETOKEN123",
    "controller-secret-EXAMPLE",
    "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    "11111111-2222-4333-8444-555555555555",
    "sub.synthetic-airport.test",
    "203.0.113",
    "192.168.1.20",
    "www.example.com",
    "www.baidu.com",
)


def test_example_analysis_is_mixed():
    analysis = analyze([LOG], CONFIG)
    assert analysis.verdict.kind == "mixed"
    assert analysis.verdict.confidence == "high"
    assert analysis.logs is not None
    assert analysis.logs.wave
    assert analysis.logs.peak > analysis.logs.trough * 4
    counts = analysis.logs.label_counts
    assert counts["proxy_dial_timeout"] >= 40
    assert counts["deadline_exceeded"] >= 5
    assert counts["health_check"] >= 3
    assert counts["direct_failure"] >= 3
    assert counts["dns_resolve"] >= 1
    assert counts["udp"] >= 1
    assert counts["ipv6_bind6"] >= 1
    assert analysis.logs.by_group["AUTO"].lines > analysis.logs.by_group["HK-Group"].lines
    assert "Match/" in analysis.logs.by_rule
    assert {item.code for item in analysis.config.findings} == {
        "ipv6",
        "missing_proxy_server_nameserver",
        "http_healthcheck",
        "load_balance",
        "single_server",
        "tun_strict_route_off",
    }


def test_cli_report_redacts_secrets_in_both_languages(capsys):
    assert main(["--log", str(LOG), "--config", str(CONFIG)]) == 0
    chinese = capsys.readouterr().out
    assert "混合原因" in chinese
    assert "proxy-server-nameserver" in chinese
    assert "load-balance" in chinese
    assert "127.0.0.1:7897" in chinese
    _assert_redacted(chinese)

    assert main(["--log", str(LOG), "--config", str(CONFIG), "--lang", "en"]) == 0
    english = capsys.readouterr().out
    assert "Mixed:" in english
    assert "Likely a provider" not in english
    _assert_redacted(english)

    assert main(["--log", str(LOG), "--config", str(CONFIG), "--json"]) == 0
    raw = capsys.readouterr().out
    payload = json.loads(raw)
    assert payload["verdict"]["kind"] == "mixed"
    assert "secrets" not in payload["config"]
    _assert_redacted(raw)


def test_hostname_used_as_proxy_name_is_scrubbed(tmp_path, capsys):
    log = tmp_path / "leak.log"
    log.write_text(
        'time="2026-01-15T10:01:01.123456789+08:00" level=warning '
        'msg="[TCP] dial edge-01.synthetic-airport.test (match Match/) '
        '192.168.1.20:51000 --> www.example.com:443 error: dial tcp 203.0.113.10:443: i/o timeout"\n',
        encoding="utf-8",
    )
    assert main(["--log", str(log), "--config", str(CONFIG)]) == 0
    output = capsys.readouterr().out
    assert "edge-01.synthetic-airport.test" not in output
    assert "<redacted>" in output
    _assert_redacted(output)


def test_grok_flag_without_key_skips(monkeypatch, capsys):
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    assert main(["--log", str(LOG), "--config", str(CONFIG), "--grok"]) == 0
    output = capsys.readouterr().out
    assert "XAI_API_KEY" in output
    _assert_redacted(output)


def test_missing_input_and_bad_yaml(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(
        "clash_selfcheck.cli.discover",
        lambda: Discovery(logs=[], configs=[], logs_truncated=False),
    )
    assert main([]) == 2
    assert "examples/sidecar-sample.log" in capsys.readouterr().err

    assert main(["--log", str(tmp_path / "missing.log")]) == 2
    bad = tmp_path / "bad.yaml"
    bad.write_text("proxies: [\n  - {password: S3cr3t-Password-DoNotLeak, server: [\n", encoding="utf-8")
    assert main(["--config", str(bad)]) == 2
    captured = capsys.readouterr()
    assert "S3cr3t-Password-DoNotLeak" not in captured.out
    assert "S3cr3t-Password-DoNotLeak" not in captured.err


def test_help_and_version(capsys):
    assert main(["--help"]) == 0
    help_text = capsys.readouterr().out
    assert "--grok" in help_text
    assert "7897" in help_text
    assert main(["--version"]) == 0
    assert "0.1.0" in capsys.readouterr().out


def test_module_entrypoint():
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "clash_selfcheck",
            "--log",
            str(LOG),
            "--config",
            str(CONFIG),
            "--lang",
            "zh",
        ],
        cwd=ROOT,
        env={
            **{key: value for key, value in __import__("os").environ.items()},
            "PYTHONPATH": str(ROOT / "src"),
            "PYTHONIOENCODING": "utf-8",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0
    assert "混合原因" in completed.stdout
    _assert_redacted(completed.stdout)


def _assert_redacted(text: str) -> None:
    for secret in SECRETS:
        assert secret not in text
