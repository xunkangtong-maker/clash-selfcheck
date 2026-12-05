"""Chinese (default) and English strings for the report."""

from __future__ import annotations

STRINGS: dict[str, dict[str, str]] = {
    "zh": {
        "banner": "clash-selfcheck {version}",
        "banner_sub": "判断 Clash / mihomo 断连更像机场节点，还是本机配置。下面是启发式结果，不是证明。",
        "section_input": "输入",
        "section_errors": "错误分类",
        "section_timeline": "每分钟",
        "section_groups": "策略组",
        "section_rules": "规则",
        "section_examples": "样例（已脱敏）",
        "section_config": "配置风险",
        "section_probe": "连通性探测",
        "section_verdict": "结论",
        "section_grok": "Grok 解读",
        "log_line": "日志  {path}",
        "log_stats": "{total} 行，其中错误 {errors} 行{span}",
        "config_line": "配置  {path}",
        "config_stats": "节点 {proxies} 个，不同 server {servers} 个（地址已隐藏），策略组 {groups} 个",
        "no_log": "没有分析日志。",
        "no_config": "没有分析配置。",
        "listen_hint": "配置里的 {field} 是 {port}。探测可以加 --proxy 127.0.0.1:{port}",
        "logs_truncated": "自动发现的日志超过 10 个，只分析了最近修改的 10 个。",
        "extra_configs": "另外还有 {names} 没有分析。用 --config 指定要看的那一份。",
        "no_timestamps": "日志里没有可用的时间戳。",
        "span": "，时间 {span}",
        "footnote_multi": "错误行 {lines}。其中 {multi} 行同时命中了多个类别（例如 UDP 解析失败）。",
        "footnote_single": "错误行 {lines}。",
        "no_errors": "没有识别到连接错误。",
        "col_count": "次数",
        "timeline_range": "高峰 {peak} 条/分钟，低谷 {trough} 条/分钟。",
        "timeline_truncated": "时间跨度很长，图上只保留了错误最多的 {count} 分钟。",
        "timeline_empty": "这些错误没有时间戳，不能排成每分钟的图。",
        "unknown_time": "未知时间",
        "group_unknown": "未识别",
        "no_groups": "错误行里没有解析出策略组或节点名。",
        "no_rules": "错误行里没有解析出规则。",
        "col_group": "名称",
        "col_errors": "错误行",
        "col_timeout": "拨号超时",
        "col_health": "健康检查",
        "col_dns": "DNS",
        "col_direct": "DIRECT",
        "severity_high": "高",
        "severity_medium": "中",
        "config_clean": "没有命中这次检查的风险项。",
        "probe_meta": "代理 {proxy}    轮数 {rounds}    单次超时 {timeout}s",
        "probe_direct": "直连",
        "probe_proxy": "经代理",
        "probe_domestic": "国内",
        "probe_foreign": "境外",
        "probe_rate": "{ok}/{total}（{percent}%）",
        "probe_targets": "探测地址",
        "verdict_confidence": "置信度  {confidence}",
        "verdict_score": "评分  机场侧 {provider} / 本地侧 {local}（越高越像这一侧；两边都高就是混合）",
        "evidence_title": "依据",
        "suggestion_title": "建议",
        "config_only_suffix": "（只看了配置，日志里没有对应的报错）",
        "footer": (
            "以上用来缩小原因，不是证明。超时和有风险的配置经常一起出现。\n"
            "本工具不修改 Clash 配置。除了显式加上的 --probe 和 --grok，它不访问网络。\n"
            "报告里的密码、UUID、节点服务器、订阅链接和 token 会去掉。"
        ),
        "grok_header": "模型 {model}。送出的是上面这份脱敏报告，不是原始日志。",
        "grok_skipped_no_key": "已跳过：没有设置环境变量 XAI_API_KEY。前面的结论不依赖 Grok。",
        "grok_refused_secrets": "已拒绝发送：脱敏后仍检测到疑似密钥，没有请求接口。",
        "grok_unauthorized": "接口拒绝了 API key（HTTP {status}）。本地结论仍然有效。",
        "grok_http_error": "接口返回 HTTP {status}。本地结论仍然有效。",
        "grok_network_error": "连接 api.x.ai 失败。本地结论仍然有效。",
        "grok_bad_response": "接口返回了无法识别的内容。本地结论仍然有效。",
        "grok_empty": "接口没有返回正文。本地结论仍然有效。",
        "grok_bad_model": "模型名不合法，没有发送请求。",
        "error.no_input": (
            "没有找到日志或配置。\n"
            "可以指定路径，例如：\n"
            "  clash-selfcheck --log examples/sidecar-sample.log --config examples/config-sample.yaml\n"
            "Clash Verge Rev 的日志一般在：\n"
            "  %APPDATA%\\io.github.clash-verge-rev.clash-verge-rev\\logs\\sidecar\n"
            "也可以只做连通性探测：clash-selfcheck --probe"
        ),
        "error.missing_path": "找不到文件或目录：{path}",
        "error.empty_dir": "目录里没有 .log 文件：{path}",
        "error.not_a_file": "不是文件：{path}",
        "error.bad_yaml": "配置不是合法的 YAML（第 {where} 行）。为避免打印订阅内容，这里不附上原文。",
        "error.not_mapping": "配置的顶层不是键值映射，无法分析。",
        "error.bad_proxy": "代理地址要写成 host:port，例如 127.0.0.1:7897。不要把账号密码写进这个参数。",
        "error.bad_rounds": "轮数至少为 1。",
        "error.bad_timeout": "超时必须大于 0。",
        "error.bad_model": "模型名只能包含字母、数字、点、下划线、冒号和连字符。",
    },
    "en": {
        "banner": "clash-selfcheck {version}",
        "banner_sub": "Is flaky Clash/mihomo connectivity the provider, or the local config? Heuristic, not proof.",
        "section_input": "Input",
        "section_errors": "Error classes",
        "section_timeline": "Per minute",
        "section_groups": "Proxy groups",
        "section_rules": "Rules",
        "section_examples": "Samples (redacted)",
        "section_config": "Config risks",
        "section_probe": "Connectivity probes",
        "section_verdict": "Verdict",
        "section_grok": "Grok",
        "log_line": "log   {path}",
        "log_stats": "{total} lines, {errors} errors{span}",
        "config_line": "config  {path}",
        "config_stats": "{proxies} proxies, {servers} distinct server hosts (hidden), {groups} groups",
        "no_log": "No log was analyzed.",
        "no_config": "No config was analyzed.",
        "listen_hint": "{field} in the config is {port}. Probe with --proxy 127.0.0.1:{port}",
        "logs_truncated": "More than 10 logs were found; only the 10 most recently modified were analyzed.",
        "extra_configs": "Also found {names}, which were not analyzed. Pass --config to choose one.",
        "no_timestamps": "the log has no usable timestamps",
        "span": ", {span}",
        "footnote_multi": "{lines} error lines. {multi} of them match more than one class (for example a UDP resolve failure).",
        "footnote_single": "{lines} error lines.",
        "no_errors": "No connectivity errors were recognized.",
        "col_count": "count",
        "timeline_range": "peak {peak}/min, trough {trough}/min.",
        "timeline_truncated": "The log spans a long time; the chart keeps the {count} busiest minutes.",
        "timeline_empty": "These errors have no timestamps, so there is no per-minute chart.",
        "unknown_time": "unknown time",
        "group_unknown": "unknown",
        "no_groups": "No proxy group or node name could be read from the error lines.",
        "no_rules": "No rule could be read from the error lines.",
        "col_group": "name",
        "col_errors": "errors",
        "col_timeout": "timeouts",
        "col_health": "health",
        "col_dns": "DNS",
        "col_direct": "DIRECT",
        "severity_high": "high",
        "severity_medium": "med",
        "config_clean": "None of the checked risky settings were found.",
        "probe_meta": "proxy {proxy}    rounds {rounds}    timeout {timeout}s",
        "probe_direct": "direct",
        "probe_proxy": "via proxy",
        "probe_domestic": "domestic",
        "probe_foreign": "foreign",
        "probe_rate": "{ok}/{total} ({percent}%)",
        "probe_targets": "URLs",
        "verdict_confidence": "confidence  {confidence}",
        "verdict_score": "score  provider {provider} / local {local} (higher means that side; both high means mixed)",
        "evidence_title": "Evidence",
        "suggestion_title": "What to change",
        "config_only_suffix": " (config only; the log has no matching errors)",
        "footer": (
            "This narrows the cause. It does not prove it. Timeout storms and risky settings often show up together.\n"
            "The tool does not modify Clash. It makes no network calls unless you pass --probe or --grok.\n"
            "Passwords, UUIDs, node servers, subscription URLs, and tokens are removed from the report."
        ),
        "grok_header": "Model {model}. The request is the redacted report above, not the raw log.",
        "grok_skipped_no_key": "Skipped: XAI_API_KEY is not set. The verdict above does not need Grok.",
        "grok_refused_secrets": "Not sent: a likely secret was still present after redaction.",
        "grok_unauthorized": "The API rejected the key (HTTP {status}). The local verdict still stands.",
        "grok_http_error": "The API returned HTTP {status}. The local verdict still stands.",
        "grok_network_error": "Could not reach api.x.ai. The local verdict still stands.",
        "grok_bad_response": "The API returned an unreadable body. The local verdict still stands.",
        "grok_empty": "The API returned no text. The local verdict still stands.",
        "grok_bad_model": "The model id is not valid, so nothing was sent.",
        "error.no_input": (
            "No log or config was found.\n"
            "Pass paths, for example:\n"
            "  clash-selfcheck --log examples/sidecar-sample.log --config examples/config-sample.yaml\n"
            "Clash Verge Rev logs usually live in:\n"
            "  %APPDATA%\\io.github.clash-verge-rev.clash-verge-rev\\logs\\sidecar\n"
            "Or probe only: clash-selfcheck --probe"
        ),
        "error.missing_path": "No such file or directory: {path}",
        "error.empty_dir": "No .log files in directory: {path}",
        "error.not_a_file": "Not a file: {path}",
        "error.bad_yaml": "Config is not valid YAML (line {where}). The original text is omitted so a subscription is not printed.",
        "error.not_mapping": "The top level of the config is not a mapping.",
        "error.bad_proxy": "Write the proxy as host:port, for example 127.0.0.1:7897. Do not put credentials in this flag.",
        "error.bad_rounds": "Rounds must be at least 1.",
        "error.bad_timeout": "Timeout must be greater than 0.",
        "error.bad_model": "The model id may only contain letters, digits, dots, underscores, colons, and hyphens.",
    },
}

LABELS = {
    "zh": {
        "proxy_dial_timeout": "代理拨号超时 (i/o timeout)",
        "deadline_exceeded": "上下文超时 (deadline exceeded)",
        "direct_failure": "DIRECT 直连失败",
        "dns_resolve": "DNS / 解析失败",
        "udp": "UDP 相关",
        "ipv6_bind6": "IPv6 bind6",
        "health_check": "健康检查被触发",
        "proxy_dial_other": "其他代理拨号失败",
        "other_error": "其他警告",
    },
    "en": {
        "proxy_dial_timeout": "Proxy dial timeout (i/o timeout)",
        "deadline_exceeded": "Context deadline exceeded",
        "direct_failure": "DIRECT failure",
        "dns_resolve": "DNS / resolve failure",
        "udp": "UDP",
        "ipv6_bind6": "IPv6 bind6",
        "health_check": "Health check activated",
        "proxy_dial_other": "Other proxy dial failure",
        "other_error": "Other warning",
    },
}

FLAG_SHORT = {
    "zh": {
        "ipv6": "开启 IPv6",
        "missing_proxy_server_nameserver": "缺少 proxy-server-nameserver",
        "http_healthcheck": "HTTP 健康检查",
        "load_balance": "load-balance",
        "single_server": "节点共用一台 server",
        "tun_strict_route_off": "TUN 未开 strict-route",
    },
    "en": {
        "ipv6": "IPv6 on",
        "missing_proxy_server_nameserver": "missing proxy-server-nameserver",
        "http_healthcheck": "HTTP health checks",
        "load_balance": "load-balance",
        "single_server": "one shared server",
        "tun_strict_route_off": "TUN strict-route off",
    },
}

VERDICT = {
    "zh": {
        "provider": "更像是机场 / 节点质量问题",
        "local": "更像是本地配置问题",
        "mixed": "混合原因：主要是机场 / 节点质量，本地配置放大了故障",
        "inconclusive": "证据不足，还不能判断主要原因",
    },
    "en": {
        "provider": "Likely a provider / node quality issue",
        "local": "Likely a local configuration issue",
        "mixed": "Mixed: mostly provider / node quality, amplified by local configuration",
        "inconclusive": "Not enough evidence to tell",
    },
}

CONFIDENCE = {
    "zh": {"high": "高", "medium": "中", "low": "低"},
    "en": {"high": "high", "medium": "medium", "low": "low"},
}

EVIDENCE = {
    "zh": {
        "proxy_timeouts": "代理拨号失败 {dial} 行（i/o timeout {timeout}，deadline {deadline}），占错误行的 {percent}%。",
        "proxy_other": "另有 {count} 次其他代理拨号失败（例如 connection refused）。",
        "waves": "按分钟看呈波浪：高峰 {peak} 条，低谷 {trough} 条，中间有回落，不是均匀的零星失败。",
        "health_checks": "健康检查被触发 {count} 次（{groups}）。连续失败后，策略组会进入健康检查。",
        "config_flags": "配置里有 {count} 项会放大这类故障：{items}。",
        "config_clean": "配置里没有命中本次检查的风险项。",
        "dns_errors": "DNS / 解析失败 {count} 次。",
        "bind6": "IPv6 bind6 错误 {count} 次。在 Windows 上这通常是 “An invalid argument was supplied”。",
        "direct_failures": "DIRECT 直连失败 {count} 次，本机网络也不完全干净。",
        "probe_proxy_bad": "探测里直连国内大约 {direct}% 成功，经代理访问境外大约 {proxy}% 成功。",
        "probe_direct_bad": "探测里直连国内大约 {direct}% 成功，本机出网本身不稳。",
        "probe_now_ok": "这次探测直连和代理都基本成功。日志里的超时更像是间歇性的，复现时再跑一次 --probe。",
        "no_log": "没有分析日志。",
        "no_config": "没有分析配置，本地这一侧只统计了日志里的 DNS、bind6 和 DIRECT。",
        "config_only": "这条结论主要来自配置。日志里没有足够的拨号超时可以对照。",
        "no_signal": "日志和配置里都没有足够的信号。",
    },
    "en": {
        "proxy_timeouts": "{dial} proxy-dial failures (i/o timeout {timeout}, deadline {deadline}), {percent}% of error lines.",
        "proxy_other": "{count} other proxy dial failures (for example connection refused).",
        "waves": "Per-minute counts form waves: peak {peak}, trough {trough}, with a quiet gap rather than a flat trickle.",
        "health_checks": "Health checks were activated {count} times ({groups}) after repeated failures.",
        "config_flags": "{count} settings make this kind of failure worse: {items}.",
        "config_clean": "The config did not hit the risky settings this tool checks.",
        "dns_errors": "{count} DNS / resolve failures.",
        "bind6": "{count} IPv6 bind6 errors. On Windows this is often “An invalid argument was supplied”.",
        "direct_failures": "{count} DIRECT failures, so the local network is not entirely clean either.",
        "probe_proxy_bad": "Probes: direct domestic succeeded about {direct}%, foreign via the proxy about {proxy}%.",
        "probe_direct_bad": "Probes: direct domestic succeeded about {direct}%, so the machine's own path is unstable.",
        "probe_now_ok": "This probe run mostly succeeded. The timeouts in the log look intermittent; run --probe again while it is failing.",
        "no_log": "No log was analyzed.",
        "no_config": "No config was analyzed, so the local side only counts DNS, bind6, and DIRECT lines.",
        "config_only": "This conclusion comes from the config. The log does not have enough dial timeouts to compare.",
        "no_signal": "Neither the log nor the config has enough signal.",
    },
}

SUGGESTIONS = {
    "zh": {
        "switch_node_or_provider": (
            "大量 i/o timeout / deadline，并且健康检查被反复触发，更符合机场入口或国际链路拥塞。"
            "换节点、换线路，或错开高峰再试。同一分钟里多个节点一起超时，通常是共享入口，不是某一条规则写错。"
        ),
        "single_server_spof": (
            "这些节点的 server 是同一台机器，只是端口不同。入口一超时，整组一起失败。"
            "换有多入口的订阅；在换之前，不要用 load-balance 把流量摊到同一台机器的每个端口上，留一个 url-test 即可。"
        ),
        "add_proxy_server_nameserver": (
            "在 dns 下增加 proxy-server-nameserver，用国内 DoH 解析节点域名，不要让 fake-ip 或代理去解析代理自己："
            "\nproxy-server-nameserver:\n  - https://doh.pub/dns-query"
        ),
        "set_ipv6_false": (
            "把顶层 ipv6 和 dns.ipv6 都设为 false，然后重载。Windows + TUN 下 IPv6 经常触发 bind6: An invalid argument was supplied。"
            "\nipv6: false\ndns:\n  ipv6: false"
        ),
        "avoid_load_balance": (
            "节点不稳时不要用 load-balance。改成 url-test（选延迟最低的一个）或 fallback，避免把新连接分到已经超时的端口。"
        ),
        "use_https_healthcheck": (
            "把策略组和 proxy-provider 的健康检查 url 从 http:// 改成 https://www.gstatic.com/generate_204。"
            "明文检查结果不可靠，坏节点会继续留在轮询里。"
        ),
        "enable_strict_route": (
            "TUN 打开时把 tun.strict-route 设为 true。Clash Verge Rev 里这项叫「严格路由」，用来减少流量绕过隧道。"
        ),
        "check_dns": "日志里有 couldn't find ip 这类解析失败。检查本机 DNS、fake-ip 过滤列表，以及 proxy-server-nameserver。",
        "fix_bind6": "出现 bind6 无效参数。在 Windows 上优先关闭 IPv6；如果必须使用，升级 mihomo 并检查网卡的 IPv6 是否可用。",
        "direct_path_unstable": "DIRECT 也有超时，说明家里的网络或国内站点本身也不稳，不完全是机场的问题。加上 --probe 对比直连和代理。",
        "run_probe": "加上 --probe，对国内和境外地址各做几轮直连与本地混合端口（默认 127.0.0.1:7897）的对比。看成功率，不要只看一次打开网页。",
    },
    "en": {
        "switch_node_or_provider": (
            "Many i/o timeouts and deadlines, plus repeated health-check activations, fit a congested provider entry or international path. "
            "Switch nodes or lines, or retry off-peak. If several nodes time out in the same minute, they share an entry; a rule is not the cause."
        ),
        "single_server_spof": (
            "These nodes use one server host and differ only by port. When that entry times out, the whole group fails. "
            "Prefer a subscription with more than one entry. Until then, do not load-balance across every port of the same machine; keep a single url-test."
        ),
        "add_proxy_server_nameserver": (
            "Set dns.proxy-server-nameserver to a domestic DoH resolver so node hostnames are resolved locally, not via fake-ip or the proxy itself:"
            "\nproxy-server-nameserver:\n  - https://doh.pub/dns-query"
        ),
        "set_ipv6_false": (
            "Set both top-level ipv6 and dns.ipv6 to false, then reload. On Windows with TUN, IPv6 often produces bind6: An invalid argument was supplied."
            "\nipv6: false\ndns:\n  ipv6: false"
        ),
        "avoid_load_balance": (
            "Avoid load-balance while nodes are unstable. Use url-test (one lowest-latency node) or fallback so new connections are not sent to a port that is already timing out."
        ),
        "use_https_healthcheck": (
            "Change group and proxy-provider health-check URLs from http:// to https://www.gstatic.com/generate_204. "
            "Plain HTTP checks are easy to spoof, so dead nodes stay in rotation."
        ),
        "enable_strict_route": (
            "With TUN on, set tun.strict-route to true. Clash Verge Rev calls this strict route; it keeps traffic from bypassing the tunnel."
        ),
        "check_dns": "The log has resolve failures such as couldn't find ip. Check the system DNS, the fake-ip filter, and proxy-server-nameserver.",
        "fix_bind6": "bind6 reported an invalid argument. On Windows, turn IPv6 off first. If you need it, upgrade mihomo and check that the adapter's IPv6 is usable.",
        "direct_path_unstable": "DIRECT timed out too, so the home network or the domestic site is also unstable. Run --probe and compare direct against the proxy.",
        "run_probe": "Pass --probe. It tries a few domestic and foreign URLs, direct and through the local mixed port (default 127.0.0.1:7897), for a few rounds. Use the success rate, not one page load.",
    },
}


def t(lang: str, key: str, **kwargs: object) -> str:
    table = STRINGS.get(lang) or STRINGS["zh"]
    template = table[key]
    if not kwargs:
        return template
    return template.format(**kwargs)


def label_name(lang: str, code: str) -> str:
    return (LABELS.get(lang) or LABELS["zh"])[code]


def verdict_title(lang: str, kind: str, *, config_only: bool) -> str:
    title = (VERDICT.get(lang) or VERDICT["zh"])[kind]
    if config_only and kind == "local":
        title += t(lang, "config_only_suffix")
    return title


def confidence_name(lang: str, level: str) -> str:
    return (CONFIDENCE.get(lang) or CONFIDENCE["zh"])[level]


def format_evidence(lang: str, code: str, params: dict) -> str:
    table = EVIDENCE.get(lang) or EVIDENCE["zh"]
    data = dict(params)
    if code == "config_flags":
        short = FLAG_SHORT.get(lang) or FLAG_SHORT["zh"]
        data["items"] = "、".join(short.get(item, item) for item in params.get("codes", []))
        if lang == "en":
            data["items"] = ", ".join(short.get(item, item) for item in params.get("codes", []))
    if code == "health_checks":
        groups = params.get("groups") or []
        data["groups"] = "、".join(groups) if lang == "zh" else ", ".join(groups)
        if not groups:
            data["groups"] = t(lang, "group_unknown")
    return table[code].format(**data)


def format_finding(lang: str, code: str, detail: dict) -> str:
    if lang == "en":
        return _finding_en(code, detail)
    return _finding_zh(code, detail)


def format_suggestion(lang: str, code: str) -> str:
    return (SUGGESTIONS.get(lang) or SUGGESTIONS["zh"])[code]


def _finding_zh(code: str, detail: dict) -> str:
    if code == "ipv6":
        places = []
        if "top" in detail.get("places", []):
            places.append("顶层 ipv6")
        if "dns" in detail.get("places", []):
            places.append("dns.ipv6")
        where = "、".join(places) or "ipv6"
        tun = "，并且 TUN 也开着" if detail.get("tun") else ""
        return f"IPv6 已开启（{where}）{tun}。"
    if code == "missing_proxy_server_nameserver":
        extra = "，同时 enhanced-mode 是 fake-ip" if detail.get("fake_ip") else ""
        return f"没有配置 dns.proxy-server-nameserver{extra}。"
    if code == "http_healthcheck":
        return f"有 {detail.get('count', 0)} 处健康检查使用了 HTTP 而不是 HTTPS：{_places(detail, 'zh')}。"
    if code == "load_balance":
        return f"策略组 {_group_names(detail, 'zh')}是 load-balance。"
    if code == "single_server":
        return (
            f"{detail.get('proxy_count', 0)} 个节点的 server 是同一台主机（地址已隐藏），只是端口不同。"
        )
    if code == "tun_strict_route_off":
        return "TUN 已开启，但 tun.strict-route 不是 true。"
    return code


def _finding_en(code: str, detail: dict) -> str:
    if code == "ipv6":
        places = []
        if "top" in detail.get("places", []):
            places.append("top-level ipv6")
        if "dns" in detail.get("places", []):
            places.append("dns.ipv6")
        where = ", ".join(places) or "ipv6"
        tun = ", and TUN is on" if detail.get("tun") else ""
        return f"IPv6 is enabled ({where}){tun}."
    if code == "missing_proxy_server_nameserver":
        extra = ", and enhanced-mode is fake-ip" if detail.get("fake_ip") else ""
        return f"dns.proxy-server-nameserver is not set{extra}."
    if code == "http_healthcheck":
        return f"{detail.get('count', 0)} health checks use HTTP instead of HTTPS: {_places(detail, 'en')}."
    if code == "load_balance":
        return f"Group {_group_names(detail, 'en')} uses load-balance."
    if code == "single_server":
        return (
            f"{detail.get('proxy_count', 0)} nodes share one server host (hidden) and differ only by port."
        )
    if code == "tun_strict_route_off":
        return "TUN is enabled, but tun.strict-route is not true."
    return code


def _places(detail: dict, lang: str) -> str:
    parts = []
    for place in detail.get("places", []):
        kind = place.get("kind")
        name = place.get("name") or "?"
        if lang == "zh":
            prefix = "策略组" if kind == "group" else "订阅"
        else:
            prefix = "group" if kind == "group" else "provider"
        parts.append(f"{prefix} {name}")
    joiner = "、" if lang == "zh" else ", "
    return joiner.join(parts)


def _group_names(detail: dict, lang: str) -> str:
    parts = []
    for group in detail.get("groups", []):
        name = group.get("name") or "?"
        strategy = group.get("strategy") or ""
        if strategy:
            parts.append(f"{name}（{strategy}）" if lang == "zh" else f"{name} ({strategy})")
        else:
            parts.append(name)
    return "、".join(parts) if lang == "zh" else ", ".join(parts)
