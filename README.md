# clash-selfcheck

判断 Clash / Clash Verge Rev / mihomo（Clash Meta）断断续续连不上，更像是机场节点的问题，还是本机配置的问题。

只读。不改配置，不登录机场。没有 API key 也能用完整个本地结论。

## 它解决什么问题

规则模式下开着 TUN，日志里会一阵一阵地出现：

```text
[TCP] dial <group> (match Match/) <src> --> <host> error: ... dial tcp <ip>: i/o timeout
<group> failed multiple times, activate health check
can't resolve ip: couldn't find ip
bind6: An invalid argument was supplied
```

同一分钟里很多节点一起超时，多半是机场入口或国际链路堵了。如果所有节点又是同一台服务器的不同端口，再叠上 `ipv6: true`、没配 `proxy-server-nameserver`、HTTP 健康检查和 `load-balance`，本机配置会把一次入口故障放大成「所有网站都不稳定」。

这个工具把 sidecar 日志和正在使用的 YAML 放在一起看，给出三类结论之一：

- 更像是机场 / 节点质量问题
- 更像是本地配置问题
- 混合：主要是机场 / 节点，本地配置放大了故障

证据不够时会明确说「证据不足」，而不是硬猜。这是规则打分，不是证明，也不是机器学习。权重在 [`src/clash_selfcheck/verdict.py`](src/clash_selfcheck/verdict.py)。

## 快速开始

需要 Python 3.10+。运行时依赖只有 PyYAML。

```bash
python -m pip install -e ".[dev]"
clash-selfcheck --log examples/sidecar-sample.log --config examples/config-sample.yaml
```

不安装命令时：

```bash
python -m pip install PyYAML
PYTHONPATH=src python -m clash_selfcheck --log examples/sidecar-sample.log --config examples/config-sample.yaml
```

Windows PowerShell：

```powershell
$env:PYTHONPATH = "src"
python -m clash_selfcheck --log examples\sidecar-sample.log --config examples\config-sample.yaml
```

不传路径时，会在下面这些目录里找最近的日志和配置（多份配置时优先 `config.yaml`，其余只提示文件名）：

| 系统 | 目录 |
| --- | --- |
| Windows | `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\logs\sidecar` |
| macOS | `~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/` |
| Linux | `~/.local/share/io.github.clash-verge-rev.clash-verge-rev/`，以及 `~/.config/mihomo/`、`~/.config/clash/` |

请把**正在运行的那份**配置交给它（Clash Verge Rev 目录里的 `config.yaml` 或 `profiles\*.yaml`），而不是订阅网址。

## 常用参数

```text
--log PATH          日志文件、目录或 glob，可重复
--config PATH       Clash/mihomo YAML
--probe             对比直连和本地混合端口（默认关闭）
--proxy HOST:PORT   混合端口，默认 127.0.0.1:7897（经典 Clash 常用 7890）
--rounds N          探测轮数，默认 3
--timeout SECONDS   单次探测超时，默认 5
--grok              把脱敏报告发给 xAI Grok（需要环境变量 XAI_API_KEY）
--model NAME        Grok 模型，默认 grok-4.7
--lang zh|en        报告语言，默认中文
--json              机器可读输出
```

探测地址是固定的公开 URL：国内 `www.baidu.com`、`www.qq.com`、`www.taobao.com`；境外 `www.gstatic.com/generate_204`、`www.google.com/generate_204`、`cp.cloudflare.com/generate_204`。直连会忽略环境变量里的 `HTTP_PROXY`。成功指拿到了 HTTP 状态码且小于 500。

## 会标出的配置

| 项目 | 为什么有关 |
| --- | --- |
| `ipv6` / `dns.ipv6` 为 true | Windows + TUN 上常见 `bind6: An invalid argument was supplied` |
| 没有 `dns.proxy-server-nameserver` | fake-ip 或代理解析「代理服务器自己的域名」，会拿到假 IP 或绕回去 |
| 健康检查使用 `http://` | 结果可能被劫持，坏节点不会被摘掉 |
| `load-balance` | 节点不稳时，新连接仍会被分到已经超时的端口 |
| 全部节点同一个 `server` | 只是端口不同。入口一堵，整组一起失败 |
| TUN 开着但 `strict-route` 不是 true | 部分流量绕过隧道，表现会更飘 |

报告里只出现次数、规则类型和这些结论。密码、UUID、节点服务器、订阅链接和 token 不会打印。

## 示例输出

`examples/` 里是缩小后的合成日志和配置，不是真实抓包，也不是可用订阅。形状和真实故障一样：超时呈波浪，健康检查被触发，另有少量 DNS、bind6 和 DIRECT 失败；8 个节点共用一个主机名。

```text
clash-selfcheck 0.1.0
判断 Clash / mihomo 断连更像机场节点，还是本机配置。下面是启发式结果，不是证明。

== 输入 ==
  日志  examples/sidecar-sample.log
  69 行，其中错误 65 行，时间 2026-01-15 10:01 – 10:05 +08:00
  配置  examples/config-sample.yaml
  节点 8 个，不同 server 1 个（地址已隐藏），策略组 3 个
  配置里的 mixed-port 是 7897。探测可以加 --proxy 127.0.0.1:7897

== 错误分类 ==
  代理拨号超时 (i/o timeout)        46
  上下文超时 (deadline exceeded)     8
  DIRECT 直连失败                    3
  DNS / 解析失败                     2
  UDP 相关                           2
  IPv6 bind6                         2
  健康检查被触发                     3
  其他警告                           1
  错误行 65。其中 2 行同时命中了多个类别（例如 UDP 解析失败）。

== 每分钟 ==
  2026-01-15 10:01    22  ████████████████████████
  2026-01-15 10:02     3  ███
  2026-01-15 10:03    19  █████████████████████
  2026-01-15 10:04     2  ██
  2026-01-15 10:05    19  █████████████████████
  高峰 22 条/分钟，低谷 2 条/分钟。

== 策略组 ==
  名称      错误行  拨号超时  健康检查  DNS  DIRECT
  AUTO          36        33         3    0       0
  FALLBACK      11        10         0    1       0
  HK-Group      11        11         0    0       0
  未识别         4         0         0    1       0
  DIRECT         3         0         0    0       3

== 规则 ==
    44  Match/
    11  DomainSuffix/<domain>
     3  GeoIP/cn

== 样例（已脱敏） ==
  代理拨号超时 (i/o timeout)
    [TCP] dial AUTO (match Match/) <src> --> <host> error: dial tcp <ip>: i/o timeout
  上下文超时 (deadline exceeded)
    [TCP] dial AUTO (match Match/) <src> --> <host> error: context deadline exceeded
  DIRECT 直连失败
    [TCP] dial DIRECT (match GeoIP/cn) <src> --> <host> error: dial tcp <ip>: i/o timeout
  DNS / 解析失败
    [UDP] dial FALLBACK (match DomainSuffix/<domain>) <src> --> <host> error: can't resolve ip: couldn't find ip
  UDP 相关
    [UDP] dial FALLBACK (match DomainSuffix/<domain>) <src> --> <host> error: can't resolve ip: couldn't find ip
  IPv6 bind6
    bind6: An invalid argument was supplied
  健康检查被触发
    AUTO failed multiple times, activate health check
  其他警告
    [CacheFile] flush failed

== 配置风险 ==
  [高] IPv6 已开启（顶层 ipv6、dns.ipv6），并且 TUN 也开着。
  [高] 没有配置 dns.proxy-server-nameserver，同时 enhanced-mode 是 fake-ip。
  [中] 有 2 处健康检查使用了 HTTP 而不是 HTTPS：策略组 AUTO、订阅 airport。
  [中] 策略组 AUTO（round-robin）是 load-balance。
  [高] 8 个节点的 server 是同一台主机（地址已隐藏），只是端口不同。
  [中] TUN 已开启，但 tun.strict-route 不是 true。

== 结论 ==
  混合原因：主要是机场 / 节点质量，本地配置放大了故障
  置信度  高
  评分  机场侧 75 / 本地侧 106（越高越像这一侧；两边都高就是混合）
  依据
  - 代理拨号失败 54 行（i/o timeout 46，deadline 8），占错误行的 83%。
  - 按分钟看呈波浪：高峰 22 条，低谷 2 条，中间有回落，不是均匀的零星失败。
  - 健康检查被触发 3 次（AUTO）。连续失败后，策略组会进入健康检查。
  - 配置里有 6 项会放大这类故障：开启 IPv6、缺少 proxy-server-nameserver、HTTP 健康检查、load-balance、节点共用一台 server、TUN 未开 strict-route。
  - DNS / 解析失败 2 次。
  - IPv6 bind6 错误 2 次。在 Windows 上这通常是 “An invalid argument was supplied”。
  - DIRECT 直连失败 3 次，本机网络也不完全干净。
  建议
  1. 大量 i/o timeout / deadline，并且健康检查被反复触发，更符合机场入口或国际链路拥塞。换节点、换线路，或错开高峰再试。同一分钟里多个节点一起超时，通常是共享入口，不是某一条规则写错。
  2. 这些节点的 server 是同一台机器，只是端口不同。入口一超时，整组一起失败。换有多入口的订阅；在换之前，不要用 load-balance 把流量摊到同一台机器的每个端口上，留一个 url-test 即可。
  3. 在 dns 下增加 proxy-server-nameserver，用国内 DoH 解析节点域名，不要让 fake-ip 或代理去解析代理自己：
     proxy-server-nameserver:
       - https://doh.pub/dns-query
  4. 把顶层 ipv6 和 dns.ipv6 都设为 false，然后重载。Windows + TUN 下 IPv6 经常触发 bind6: An invalid argument was supplied。
     ipv6: false
     dns:
       ipv6: false
  5. 节点不稳时不要用 load-balance。改成 url-test（选延迟最低的一个）或 fallback，避免把新连接分到已经超时的端口。
  6. 把策略组和 proxy-provider 的健康检查 url 从 http:// 改成 https://www.gstatic.com/generate_204。明文检查结果不可靠，坏节点会继续留在轮询里。
  7. TUN 打开时把 tun.strict-route 设为 true。Clash Verge Rev 里这项叫「严格路由」，用来减少流量绕过隧道。
  8. DIRECT 也有超时，说明家里的网络或国内站点本身也不稳，不完全是机场的问题。加上 --probe 对比直连和代理。
  9. 加上 --probe，对国内和境外地址各做几轮直连与本地混合端口（默认 127.0.0.1:7897）的对比。看成功率，不要只看一次打开网页。

以上用来缩小原因，不是证明。超时和有风险的配置经常一起出现。
本工具不修改 Clash 配置。除了显式加上的 --probe 和 --grok，它不访问网络。
报告里的密码、UUID、节点服务器、订阅链接和 token 会去掉。
```

英文报告加 `--lang en`。标题会写成 `Mixed: mostly provider / node quality, amplified by local configuration`。

## 用 Grok 做白话解读

本地结论不依赖 Grok。加上 `--grok` 而且环境里有 `XAI_API_KEY` 时，才会把**上面这份已经脱敏的报告**发给 xAI 的 OpenAI 兼容接口：

```text
POST https://api.x.ai/v1/chat/completions
```

默认模型是 `grok-4.7`（2026 年 12 月 [Chat Completions 文档](https://docs.x.ai/developers/model-capabilities/legacy/chat-completions)里的旗舰模型）。可以用 `--model` 改。Key 只放在 `Authorization` 头里，不会写进命令行，也不会写进请求正文。

发送前会再扫一遍密码、UUID、服务器地址、订阅链接和 token。如果还扫不干净，就拒绝请求，并保留本地结论。模型返回的文字也会再过滤一次。

```bash
export XAI_API_KEY="your_api_key"   # Windows: set XAI_API_KEY=your_api_key
clash-selfcheck --log examples/sidecar-sample.log --config examples/config-sample.yaml --grok
```

没有 key 时会提示跳过，前面的结论原样保留。

## 隐私

- 报告默认不打印密码、UUID、节点 `server`、订阅 URL 和 token。目标网站和 IP 在样例里写成 `<host>` / `<ip>`。
- 规则只保留类型。`DomainSuffix/某个网站` 会变成 `DomainSuffix/<domain>`，`GeoIP/cn` 这种不涉及具体站点的会保留。
- 发给 Grok 的是脱敏后的统计报告，不是原始日志。扫不干净就不发。
- `--probe` 只从本机访问上面列出的公开地址，经直连和你自己的混合端口。不经过这个项目的服务器。
- YAML 解析失败时只报告行号，不附上原文，避免把订阅打到终端里。
- 示例文件里的密钥和域名是假的，用来测试脱敏。

## 开发

```bash
python -m pip install -e ".[dev]"
pytest
```

```text
src/clash_selfcheck/
  logparse.py       日志分类、按分钟和策略组计数
  configcheck.py    配置风险
  verdict.py        启发式结论
  probe.py          可选连通性探测
  grok.py           可选 Grok 解读
  redact.py         脱敏
  discover.py       常见日志/配置路径
  cli.py            命令行
examples/           合成日志和配置
tests/              pytest
```

## English

clash-selfcheck tells Clash, Clash Verge Rev, and mihomo users whether intermittent connectivity looks like the proxy provider, the local configuration, or both. It reads sidecar logs and the running YAML, then prints a rule-based report. Chinese is the default; pass `--lang en`.

```bash
python -m pip install -e ".[dev]"
clash-selfcheck --log examples/sidecar-sample.log --config examples/config-sample.yaml --lang en
```

The example files are synthetic. They reproduce a timeout wave, health-check activations, a few DNS / bind6 / DIRECT errors, and a config where every node shares one server host, IPv6 and TUN are on, `proxy-server-nameserver` is missing, health checks use HTTP, and a group is `load-balance`. The verdict is mixed, with high confidence.

Optional `--probe` compares direct access with the local mixed port (default `127.0.0.1:7897`). Optional `--grok` sends only the redacted report to `POST https://api.x.ai/v1/chat/completions` using `XAI_API_KEY` and the model `grok-4.7` (override with `--model`). The tool works fully without a key. Passwords, UUIDs, server hosts, subscription URLs, and tokens are removed before anything is printed or uploaded. See the Chinese sections above for the full report, the check list, and the privacy details.

## License

MIT. See [LICENSE](LICENSE).
