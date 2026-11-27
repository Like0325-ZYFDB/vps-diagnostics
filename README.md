# VPS 综合诊断

在 Linux VPS 上按需检查系统、性能、网络、出口 IP、银行公开入口和 Cloudflare。脚本需要 Python 3.8 或更新版本，可以用普通用户运行。

## 浏览器报告

下载[网页报告示例](vps_diagnostics_report_v2.0.0.html)后用浏览器打开。上方先看配置、网速和需要留意的结果。导航可跳转到硬件、公网 IP、网络质量、回程、网站与银行，各分区都有可展开的证据。

报告参考 [NodeQuality](https://github.com/LloydAsp/NodeQuality) 的分区和摘要复制流程，网页中的结论、测速图和逐跳数据来自本脚本的检测结果。

真实检测加 `--html` 可输出一份独立网页文件，选测、进度和逐项结果仍显示在终端。报告默认遮挡 IP 地址并省略反向 DNS 主机名。需要保留完整地址时再选择 `--html-full-ips`。打开网页所需的内容都包含在该文件内。

## 一键运行

在 VPS 的 SSH 终端粘贴这条命令，进入 v2.0.0 只读菜单。下载的脚本在内存中运行，结果逐项输出到终端。也可以先查看 [v2.0.0 源码](https://github.com/Like0325-ZYFDB/vps-diagnostics/blob/v2.0.0/vps_diagnostics.py)。

```sh
python3 -B -c 'from urllib.request import urlopen; exec(urlopen("https://raw.githubusercontent.com/Like0325-ZYFDB/vps-diagnostics/v2.0.0/vps_diagnostics.py", timeout=30).read())' --read-only --menu
```

按编号输入项目，逗号分隔，支持范围。只读模式会跳过 CPU、内存、磁盘、带宽压测和浏览器渲染。下载脚本需要访问 GitHub，选择网络项目后会向相应的测点发送请求。

可将一键命令结尾的 `--read-only --menu` 替换为以下参数。使用本地副本时，将同样的参数追加到 `python3 -B vps_diagnostics.py` 后即可。

| 用途 | 参数 |
| --- | --- |
| 仅看系统概况。下载完成后，检测阶段不联网 | `--offline --read-only --tests system --summary` |
| 检查 IP 信誉、DNS、银行公开入口和 Cloudflare | `--read-only --tests ip,dns,banks,cf-edge,cf-dns --summary` |
| 查看编号与项目名 | `--list-tests` |
| 查看分区表格的模拟报告 | `--demo` |
| 深度测试，手动选项目 | `--deep --menu` |
| 运行默认深度项目 | `--deep --no-menu` |
| 本机深度测试，检测阶段不联网 | `--offline --deep` |
| 查看深度模式模拟报告 | `--deep --demo` |
| 保存网页报告 | `--deep --menu --html > vps-report.html` |
| 只生成网页示例 | `--deep --demo --html > vps-report.html` |
| 核对指定城市的回程 | `--deep --tests routes --china-cities bj,sh,gz,cd` |
| 核对自有邮件服务器的端口 | `--read-only --tests mail --mail-host mail.example.net` |

## 深度模式

深度模式会按阶段显示进度。完整运行耗时取决于 CPU 核数、回程测点、实际网络速度和超时。默认的多核 CPU 加内存负载三轮合计约 5 分钟，磁盘和网络另外计时。单核、省略项目或触发资源保护时会更短。

| 范围 | 深度测试内容 |
| --- | --- |
| CPU 和内存 | 单线程与多线程 SHA-256、多线程 DEFLATE、内存复制。默认每项 25 秒，三轮记录中位、范围和有效轮数 |
| 磁盘 | 三轮匿名文件顺序读写、4 KiB 随机 IOPS 和同步写延迟。支持时增加 4 KiB、64 KiB、512 KiB、1 MiB 的直接随机 I/O；每项延迟保留样本数量 |
| 系统状态 | 15 秒空载基线、实测阶段 CPU 抢占、I/O 等待、PSI、cgroup 限额、OOM、时钟同步、磁盘 inode 和接口错误 |
| 网络 | 每个回程目标默认 30 次 ICMP，记录丢包、中位、P95 和相邻样本波动。DNS 默认五轮，Cloudflare HTTPS 吞吐默认五轮，另按 IPv4 / IPv6 采集公共 HTTPS 的连通率、DNS/TCP/TLS/响应头用时、证书到期日与失败阶段 |
| 出口和服务 | IP/ASN、信誉来源覆盖、银行匿名访问分级、公开网站、Cloudflare WARP、DNS、HTTP/2、HTTP/3，以及使用自有目标才能验证的入站、SMTP 和 Tunnel |

Cloudflare 五轮吞吐的有效载荷预算约 200 MiB，其他探测和协议开销另计。需要在多地对比时，可用 `--iperf-host` 和最多两个 `--iperf-peer 名称=主机` 指定有使用权限的 iperf3 测点，逐个运行双向 TCP 和限速 UDP。不配置测点时会在报告中标为跳过。深度模式的 iperf3 TCP 默认每方向 60 秒、目标速率 50 Mbps，每个测点的双向 TCP 有效载荷目标约 750 MB。

默认避免安装或下载跑分程序，CPU 和磁盘结果使用上表的测试方法与单位。自定义目标、文件系统和现有工具会影响覆盖范围，报告会列出跳过原因。

## 报告格式

终端默认显示正在测什么和完成了多少项。每项结束后立即显示白话结论、关键数值和限制。进度百分比按已结束项目计算，结束时只显示汇总。布局参考 [融合怪 Go 版用户指南](https://github.com/oneclickvirt/ecs/blob/master/README_NEW_USER.md) 和 [Shell 版实测报告](https://www.vpssubao.com/214.html)。

- 「可用」表示本项所测试的网页、连接或接口给出了预期响应。组合项目同时列出各子项。
- 「受限」表示观察到拒绝、验证页、限速或实测掉包等情况。
- 「未测到」表示没有取得足够证据。「未测」表示需要先配置测点、安装现有可选工具，或本轮没有执行该检查。
- IPv4 可用而 IPv6 缺少路由时，自动模式会单独报告 IPv6 条件。HTTP/2 已验证时，即使本机工具测不了 HTTP/3，HTTP/2 仍显示可用。

内置公网测点在系统 DNS 没给出可用公网地址时会尝试备用加密 DNS，该项结果会标注实际使用的解析方式。使用 `--system-dns-only` 可仅测系统 DNS。 [Cloudflare 公共 DNS](https://developers.cloudflare.com/1.1.1.1/ip-addresses/) · [Google DoH](https://developers.google.com/speed/public-dns/docs/doh/json)

| 报告分区 | 用它判断什么 |
| --- | --- |
| 系统与硬件 | 套餐能用到多少资源。区分来宾可见 CPU 与进程可用 CPU，列出缓存、指令扩展、Swap、文件系统、队列规则和 TCP 缓冲 |
| 基准与健康 | 是 CPU、磁盘延迟还是 I/O 争抢在拖慢服务。磁盘按块大小并列吞吐、IOPS、样本数和 P95 |
| 公网出口与 IP 信誉 | 出口在哪里、谁在宣告网段、哪些来源给出托管、代理或名单信号。按来源显示证据、缺失和冲突，显示 PTR 和 RPKI |
| UDP 出口 | 用两个 STUN 测点对照公网映射。地址/端口改写和目的地差异可见，入站过滤和回环转发需单独实测 |
| 回程与延迟 | 先看终点丢包和延迟，再看追踪末跳与已响应跳点。默认深度模式覆盖京沪广成 IPv4、有路由时的京沪广 IPv6。ASN 属于响应地址的归属证据，只能据此判断观测到的路径 |
| 吞吐与 HTTPS | 将带宽与应用连接拆开。HTTPS 显示 DNS、TCP、TLS 和响应头分段耗时，保留成功样本数 |
| 流媒体与 AI 端点 | IPv4/IPv6 分别请求 YouTube、Spotify 嵌入元数据和 OpenAI、Anthropic、Gemini 模型目录。有效元数据与 API 认证响应各有独立状态 |
| 银行、邮件、Cloudflare | 银行并排显示官网和登录入口 HTTP、风险及证据。邮件协议仅测试明确指定的服务器。Cloudflare 分开看边缘节点、WARP、DNS、HTTP/3 和 Tunnel |

三网固定测点来自 [融合怪 Shell 版地址清单](https://github.com/spiritLHLS/ecs/blob/main/ecs.sh#L2572-L2597)。路径归属通过 [Team Cymru](https://www.team-cymru.com/ip-asn-mapping) 查询，最多核对 48 个公开响应地址。平台端点观测不测试登录、账号、媒体播放或地区片库。STUN 样本采用 [RFC 8489](https://www.rfc-editor.org/rfc/rfc8489.html) 的绑定响应。

- `--summary` 保留实时进度和每项一行结论。
- `--details` 在实时结果之后追加技术报表与原始观测。
- `--json` 输出完整结构化报告，适合导出。

终端中会高亮状态。用 `NO_COLOR=1` 或把输出重定向到文件可获得纯文本。

## 检测范围

- 系统配置、资源压力及 CPU、内存、磁盘性能。
- IPv4 / IPv6 出口、IP 归属、信誉来源、DNS、三网回程、公开网站可达性和 HTTPS 吞吐。
- 银行公开入口的可达性和拦截信号。报告中的风险分级只反映本次匿名访问与出口证据。登录、交易和账户风控需要由银行确认。
- Cloudflare 边缘、WARP、DNS、HTTP/2、HTTP/3，以及明确指定的自有站点和本机 Tunnel 指标。
- 指定已获授权的目标后，可测入站、路径 MTU、SMTP 和 iperf3。客户端路径检测可在 Windows、macOS 或 Linux 上用 `--client-only` 运行。

脚本不安装软件、不修改系统配置，也不启动常驻服务。部分项目使用已有的可选工具，缺少依赖时会在报告中说明。主动压测会短时间占用 CPU、内存、磁盘或带宽，业务 VPS 建议先用只读模式。

终端输出示例见[实时进度模拟报告](vps_diagnostics_demo_v2.0.0.txt)。分享真实报告前请检查其中的测点名称和监听信息。
