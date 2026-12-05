"""Optional plain-language diagnosis via the xAI Grok API.

The local verdict does not need this. When it runs, the body is the already
redacted report, checked once more before the request is sent. The API key
stays in the Authorization header and is never written into the JSON body.
"""

from __future__ import annotations

import json
import re
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass

from clash_selfcheck.redact import RedactionError, ensure_redacted, scrub

DEFAULT_MODEL = "grok-4.7"
API_URL = "https://api.x.ai/v1/chat/completions"
DEFAULT_TIMEOUT = 120.0
_MAX_PROMPT = 12000
_MODEL_RE = re.compile(r"^[A-Za-z0-9._:-]+$")

_SYSTEM = {
    "zh": (
        "你是熟悉 Clash、Clash Verge Rev 和 mihomo（Clash Meta）的网络排障助手。"
        "用户给你的是一份已经脱敏的统计报告，不是原始日志。"
        "请用通俗中文说明断连更像机场/节点、本地配置，还是两者都有。"
        "只引用报告里的证据，并给出可以改的配置。"
        "不要索要密码、UUID、服务器地址、订阅链接或 token。已经隐藏的内容保持隐藏。"
        "不要用表格。400 字以内。"
    ),
    "en": (
        "You troubleshoot Clash, Clash Verge Rev, and mihomo (Clash Meta). "
        "The user sends a redacted statistical report, not raw logs. "
        "Explain in plain English whether intermittent connectivity is more likely "
        "the proxy provider, the local configuration, or both. "
        "Cite only evidence in the report and suggest concrete setting changes. "
        "Do not ask for passwords, UUIDs, server addresses, subscription URLs, or tokens. "
        "Leave redacted values redacted. No tables. Under 400 words."
    ),
}


@dataclass
class GrokResult:
    status: str
    model: str
    text: str | None = None
    http_status: int | None = None

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "model": self.model,
            "text": self.text,
            "http_status": self.http_status,
        }


def diagnose(
    summary: str,
    *,
    model: str,
    api_key: str | None,
    secrets: set[str],
    lang: str,
    timeout: float = DEFAULT_TIMEOUT,
    opener=None,
) -> GrokResult:
    if not _MODEL_RE.fullmatch(model or ""):
        return GrokResult(status="bad_model", model=model or "")
    if not api_key:
        return GrokResult(status="skipped_no_key", model=model)
    secret_set = set(secrets)
    secret_set.add(api_key)
    language = lang if lang in _SYSTEM else "zh"
    prefix = "请根据这份脱敏报告做判断。\n\n" if language == "zh" else "Diagnose this redacted report.\n\n"
    cleaned = scrub(prefix + summary, secret_set)
    if len(cleaned) > _MAX_PROMPT:
        cleaned = cleaned[:_MAX_PROMPT] + "\n..."
    try:
        ensure_redacted(cleaned, secret_set)
    except RedactionError:
        return GrokResult(status="refused_secrets", model=model)

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": _SYSTEM[language]},
            {"role": "user", "content": cleaned},
        ],
        "stream": False,
    }
    request = urllib.request.Request(
        API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "clash-selfcheck/0.1.0",
        },
        method="POST",
    )
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status = "unauthorized" if exc.code in {401, 403} else "http_error"
        return GrokResult(status=status, model=model, http_status=exc.code)
    except (urllib.error.URLError, TimeoutError, socket.timeout):
        return GrokResult(status="network_error", model=model)
    try:
        data = json.loads(body)
        text = _message_text(data)
    except (json.JSONDecodeError, KeyError, TypeError, IndexError):
        return GrokResult(status="bad_response", model=model)
    text = scrub(text, secret_set).strip()
    if not text:
        return GrokResult(status="empty", model=model)
    return GrokResult(status="ok", model=model, text=text)


def _message_text(data: dict) -> str:
    message = data["choices"][0]["message"]
    content = message.get("content")
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict):
                parts.append(str(part.get("text") or ""))
        content = "".join(parts)
    if not content:
        content = message.get("reasoning_content") or ""
    if not isinstance(content, str):
        raise TypeError("content is not text")
    return content
