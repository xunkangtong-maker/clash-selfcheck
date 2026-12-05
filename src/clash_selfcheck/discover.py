"""Find Clash Verge Rev, mihomo, and Clash config/log files on this machine.

Only well-known directories are checked. A custom profile path still has to
be passed with ``--log`` / ``--config``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import yaml

APP_IDS = (
    "io.github.clash-verge-rev.clash-verge-rev",
    "io.github.clash-verge-rev.clash-verge",
    "clash-verge-rev",
    "clash-verge",
    "mihomo",
    "clash",
)

_CLASH_KEYS = {
    "proxies",
    "proxy-groups",
    "proxy-providers",
    "dns",
    "tun",
    "mixed-port",
    "listeners",
    "rules",
}
_PREFERRED_CONFIG_NAMES = {"config.yaml", "config.yml"}
MAX_LOG_FILES = 10


@dataclass(frozen=True)
class Discovery:
    logs: list[Path]
    configs: list[Path]
    logs_truncated: bool = False


def discover(home: Path | None = None, environ: dict | None = None) -> Discovery:
    home = home or Path.home()
    env = os.environ if environ is None else environ
    log_files: list[Path] = []
    config_files: list[Path] = []
    seen_logs: set[Path] = set()
    seen_configs: set[Path] = set()
    for root in app_dirs(home, env):
        if not root.is_dir():
            continue
        for path in logs_in(root):
            resolved = path.resolve()
            if resolved in seen_logs:
                continue
            seen_logs.add(resolved)
            log_files.append(path)
        for path in config_candidates(root):
            resolved = path.resolve()
            if resolved in seen_configs or not looks_like_clash_file(path):
                continue
            seen_configs.add(resolved)
            config_files.append(path)
    log_files.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    truncated = len(log_files) > MAX_LOG_FILES
    config_files.sort(key=_config_sort_key)
    return Discovery(logs=log_files[:MAX_LOG_FILES], configs=config_files, logs_truncated=truncated)


def app_dirs(home: Path, environ: dict) -> list[Path]:
    bases: list[Path] = []
    appdata = environ.get("APPDATA")
    if appdata:
        bases.append(Path(appdata))
    elif os.name == "nt":
        bases.append(home / "AppData" / "Roaming")
    local = environ.get("LOCALAPPDATA")
    if local:
        bases.append(Path(local))
    xdg_data = environ.get("XDG_DATA_HOME")
    bases.append(Path(xdg_data) if xdg_data else home / ".local" / "share")
    xdg_config = environ.get("XDG_CONFIG_HOME")
    bases.append(Path(xdg_config) if xdg_config else home / ".config")
    bases.append(home / "Library" / "Application Support")
    dirs: list[Path] = []
    seen: set[Path] = set()
    for base in bases:
        for app_id in APP_IDS:
            path = base / app_id
            if path in seen:
                continue
            seen.add(path)
            dirs.append(path)
    return dirs


def logs_in(root: Path) -> list[Path]:
    found: list[Path] = []
    folders = (
        root / "logs" / "sidecar",
        root / "logs" / "service",
        root / "logs",
        root,
    )
    seen: set[Path] = set()
    for folder in folders:
        if not folder.is_dir():
            continue
        for path in folder.glob("*.log"):
            if not path.is_file() or path in seen:
                continue
            seen.add(path)
            found.append(path)
    return found


def config_candidates(root: Path) -> list[Path]:
    found: list[Path] = []
    for name in ("config.yaml", "config.yml", "clash.yaml", "mihomo.yaml"):
        path = root / name
        if path.is_file():
            found.append(path)
    profiles = root / "profiles"
    if profiles.is_dir():
        found.extend(path for path in sorted(profiles.glob("*.yaml")) if path.is_file())
        found.extend(path for path in sorted(profiles.glob("*.yml")) if path.is_file())
    return found


def looks_like_clash_file(path: Path) -> bool:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8-sig", errors="replace"))
    except Exception:
        return False
    return isinstance(data, dict) and bool(_CLASH_KEYS.intersection(data.keys()))


def _config_sort_key(path: Path) -> tuple:
    preferred = 0 if path.name.lower() in _PREFERRED_CONFIG_NAMES else 1
    try:
        mtime = -path.stat().st_mtime
    except OSError:
        mtime = 0
    return (preferred, mtime, path.name)
