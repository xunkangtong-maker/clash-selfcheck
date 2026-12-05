"""Command-line entry point."""

from __future__ import annotations

import argparse
import glob
import os
import sys
from pathlib import Path

from clash_selfcheck import __version__
from clash_selfcheck.analyze import ProbeOptions, analyze
from clash_selfcheck.discover import discover
from clash_selfcheck.errors import UserError
from clash_selfcheck.grok import DEFAULT_MODEL, DEFAULT_TIMEOUT, diagnose
from clash_selfcheck.i18n import t
from clash_selfcheck.probe import DEFAULT_PROXY, DEFAULT_ROUNDS, DEFAULT_TIMEOUT as PROBE_TIMEOUT
from clash_selfcheck.report import dump_json, render

_EPILOG = """
示例 / examples:
  clash-selfcheck --log examples/sidecar-sample.log --config examples/config-sample.yaml
  clash-selfcheck --probe --proxy 127.0.0.1:7897
  clash-selfcheck --log sidecar.log --config config.yaml --grok
  clash-selfcheck --lang en --json

不带路径时，会在 Clash Verge Rev / mihomo 的常见目录里找日志和配置。
Without paths, common Clash Verge Rev / mihomo directories are searched.
"""


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    try:
        args = _parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 0
    try:
        return _run(args)
    except UserError as exc:
        print(t(args.lang, f"error.{exc.code}", **exc.params), file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


def _run(args: argparse.Namespace) -> int:
    if args.rounds < 1:
        raise UserError("bad_rounds")
    if args.timeout <= 0 or args.grok_timeout <= 0:
        raise UserError("bad_timeout")
    log_paths, config_path, truncated, other_names = _resolve_inputs(args)
    if not log_paths and config_path is None and not args.probe:
        raise UserError("no_input")
    probe = None
    if args.probe:
        probe = ProbeOptions(proxy=_parse_proxy(args.proxy), rounds=args.rounds, timeout=args.timeout)
    analysis = analyze(
        log_paths,
        config_path,
        probe=probe,
        logs_truncated=truncated,
        other_config_names=other_names,
    )
    if args.grok:
        preview = render(analysis, args.lang)
        analysis.grok = diagnose(
            preview,
            model=args.model,
            api_key=os.environ.get("XAI_API_KEY") or None,
            secrets=analysis.secrets,
            lang=args.lang,
            timeout=args.grok_timeout,
        )
    if args.json:
        sys.stdout.write(dump_json(analysis, args.lang))
    else:
        sys.stdout.write(render(analysis, args.lang))
    return 0


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="clash-selfcheck",
        description="分析 Clash / Clash Verge Rev / mihomo 的日志和配置，判断断连更像机场节点还是本机配置。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=_EPILOG,
    )
    parser.add_argument("--log", action="append", default=[], metavar="PATH", help="日志文件、目录或 glob，可重复")
    parser.add_argument("--config", metavar="PATH", help="Clash/mihomo YAML 配置")
    parser.add_argument("--probe", action="store_true", help="探测直连与本地混合端口")
    parser.add_argument("--proxy", default=DEFAULT_PROXY, help=f"混合端口，默认 {DEFAULT_PROXY}")
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS, help=f"探测轮数，默认 {DEFAULT_ROUNDS}")
    parser.add_argument("--timeout", type=float, default=PROBE_TIMEOUT, help="单次探测超时（秒）")
    parser.add_argument("--grok", action="store_true", help="把脱敏报告发给 xAI Grok（需要 XAI_API_KEY）")
    parser.add_argument("--model", default=DEFAULT_MODEL, help=f"Grok 模型，默认 {DEFAULT_MODEL}")
    parser.add_argument("--grok-timeout", type=float, default=DEFAULT_TIMEOUT, help="Grok 请求超时（秒）")
    parser.add_argument("--lang", choices=("zh", "en"), default="zh", help="报告语言，默认 zh")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    parser.add_argument("--version", action="version", version=f"clash-selfcheck {__version__}")
    return parser.parse_args(argv)


def _resolve_inputs(args: argparse.Namespace):
    found = None
    truncated = False
    other_names: list[str] = []
    if args.log:
        log_paths = _expand_logs(args.log)
    else:
        found = discover()
        log_paths = list(found.logs)
        truncated = found.logs_truncated
    if args.config:
        config_path = _one_file(args.config)
    else:
        if found is None:
            found = discover()
        config_path = found.configs[0] if found.configs else None
        other_names = [path.name for path in found.configs[1:]]
    return log_paths, config_path, truncated, other_names


def _expand_logs(raw_paths: list[str]) -> list[Path]:
    found: list[Path] = []
    for raw in raw_paths:
        path = Path(raw)
        if path.is_dir():
            files = sorted(item for item in path.glob("*.log") if item.is_file())
            nested = sorted(item for item in path.glob("*/*.log") if item.is_file())
            files = _dedupe(files + nested)
            if not files:
                raise UserError("empty_dir", path=raw)
            found.extend(files)
            continue
        if path.is_file():
            found.append(path)
            continue
        matches = [Path(item) for item in glob.glob(raw, recursive=True) if Path(item).is_file()]
        if not matches:
            raise UserError("missing_path", path=raw)
        found.extend(matches)
    return _dedupe(found)


def _one_file(raw: str) -> Path:
    path = Path(raw)
    if not path.is_file():
        raise UserError("missing_path", path=raw)
    return path


def _parse_proxy(value: str) -> str:
    if "@" in value or "://" in value or any(char.isspace() for char in value):
        raise UserError("bad_proxy")
    host, separator, port = value.rpartition(":")
    if not separator or not host or not port.isdigit():
        raise UserError("bad_proxy")
    number = int(port)
    if not 1 <= number <= 65535:
        raise UserError("bad_proxy")
    return f"{host}:{number}"


def _dedupe(paths: list[Path]) -> list[Path]:
    result: list[Path] = []
    seen: set[Path] = set()
    for path in paths:
        key = path.resolve() if path.exists() else path
        if key in seen:
            continue
        seen.add(key)
        result.append(path)
    return result


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            continue
