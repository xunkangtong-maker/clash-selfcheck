import json
from pathlib import Path

from clash_selfcheck.discover import discover
from clash_selfcheck.grok import diagnose
from clash_selfcheck.probe import run_probes


def test_probe_splits_direct_and_proxy_and_hides_exception_text():
    calls = []

    def fetch(url, timeout, proxy):
        calls.append((url, proxy))
        if proxy:
            raise TimeoutError("timed out talking to secret-password-value")
        return 204, 15

    report = run_probes(
        "127.0.0.1:7897",
        rounds=1,
        timeout=1,
        targets=(("foreign", ("https://www.gstatic.com/generate_204",)),),
        fetch=fetch,
        workers=1,
    )
    assert calls == [
        ("https://www.gstatic.com/generate_204", None),
        ("https://www.gstatic.com/generate_204", "127.0.0.1:7897"),
    ]
    direct, proxied = report.samples
    assert direct.ok and direct.latency_ms == 15
    assert proxied.ok is False and proxied.error == "timeout"
    assert "secret-password-value" not in repr(report)


def test_http_5xx_is_a_failure():
    report = run_probes(
        "127.0.0.1:7897",
        rounds=1,
        timeout=1,
        targets=(("domestic", ("https://www.baidu.com",)),),
        fetch=lambda url, timeout, proxy: (503, 30),
        workers=1,
    )
    assert all(sample.ok is False and sample.error == "http" for sample in report.samples)


def test_grok_scrubs_summary_and_keeps_the_key_out_of_the_body():
    captured = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps({"choices": [{"message": {"content": "更像机场。"}}]}).encode()

    def fake_urlopen(request, timeout=0):
        captured["body"] = request.data.decode()
        captured["auth"] = request.get_header("Authorization")
        captured["timeout"] = timeout
        return Response()

    secret = "edge-01.synthetic-airport.test"
    key = "xai-test-key-should-not-leak"
    result = diagnose(
        f"host {secret} and key {key}",
        model="grok-4.7",
        api_key=key,
        secrets={secret},
        lang="zh",
        opener=fake_urlopen,
    )
    assert result.status == "ok"
    assert result.text == "更像机场。"
    assert secret not in captured["body"]
    assert key not in captured["body"]
    assert captured["auth"] == f"Bearer {key}"
    payload = json.loads(captured["body"])
    assert payload["model"] == "grok-4.7"
    assert payload["messages"][0]["role"] == "system"


def test_grok_skips_without_a_key_and_refuses_a_bad_model():
    skipped = diagnose("hello", model="grok-4.7", api_key=None, secrets=set(), lang="en")
    assert skipped.status == "skipped_no_key"
    refused = diagnose("hello", model="grok 4", api_key="xai-test-key", secrets=set(), lang="en")
    assert refused.status == "bad_model"


def test_discover_verge_and_mihomo_layouts(tmp_path: Path):
    appdata = tmp_path / "Roaming"
    verge = appdata / "io.github.clash-verge-rev.clash-verge-rev"
    sidecar = verge / "logs" / "sidecar"
    sidecar.mkdir(parents=True)
    for index in range(12):
        path = sidecar / f"{index:02d}.log"
        path.write_text("x\n", encoding="utf-8")
        os_utime(path, index)
    (verge / "verge.yaml").write_text("language: zh\n", encoding="utf-8")
    runtime = verge / "config.yaml"
    runtime.write_text("mixed-port: 7897\nproxies: []\n", encoding="utf-8")
    profile = verge / "profiles" / "newer.yaml"
    profile.parent.mkdir()
    profile.write_text("proxies:\n  - {name: a, type: ss, server: a.example}\n", encoding="utf-8")
    os_utime(profile, 100)
    os_utime(runtime, 1)

    mihomo = tmp_path / ".config" / "mihomo"
    mihomo.mkdir(parents=True)
    mihomo_config = mihomo / "config.yaml"
    mihomo_config.write_text("dns:\n  enable: true\n", encoding="utf-8")
    os_utime(mihomo_config, 0)

    found = discover(home=tmp_path, environ={"APPDATA": str(appdata)})
    assert len(found.logs) == 10
    assert found.logs_truncated is True
    assert found.logs[0].name == "11.log"
    assert found.configs[0] == runtime
    assert mihomo_config in found.configs
    assert all(path.name != "verge.yaml" for path in found.configs)


def os_utime(path: Path, stamp: int) -> None:
    import os

    os.utime(path, (stamp, stamp))
