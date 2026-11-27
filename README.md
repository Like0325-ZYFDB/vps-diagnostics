# VPS 综合诊断

在 Linux VPS 上按需检查系统、性能、网络、出口 IP、银行公开入口和 Cloudflare。脚本需要 Python 3.8 或更新版本，可以用普通用户运行。

## 一键运行

在 VPS 的 SSH 终端粘贴这条命令，进入 v1.7.0 只读菜单。下载的脚本在内存中运行，报告输出到终端。也可以先查看 [v1.7.0 源码](https://github.com/Like0325-ZYFDB/vps-diagnostics/blob/v1.7.0/vps_diagnostics.py)。

```sh
python3 -B -c 'from urllib.request import urlopen; exec(urlopen("https://raw.githubusercontent.com/Like0325-ZYFDB/vps-diagnostics/v1.7.0/vps_diagnostics.py", timeout=30).read())' --read-only --menu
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

默认按系统、性能、IP 信誉、银行、Cloudflare 和网络项目分区。同类结果对齐成表，未完成和跳过的项目集中列在末尾。银行一行并排显示官网 HTTP 状态、入口 HTTP 状态、匿名访问风险和观测结果。

- `--summary` 只看主要结果。
- `--details` 追加完整原始观测。
- `--json` 输出完整结构化报告，适合导出。

终端中会高亮状态。用 `NO_COLOR=1` 或把输出重定向到文件可获得纯文本。

## 检测范围

- 系统配置、资源压力及 CPU、内存、磁盘性能。
- IPv4 / IPv6 出口、IP 归属、信誉来源、DNS、三网回程、公开网站可达性和 HTTPS 吞吐。
- 银行公开入口的可达性和拦截信号。报告中的风险分级只反映本次匿名访问与出口证据。登录、交易和账户风控需要由银行确认。
- Cloudflare 边缘、WARP、DNS、HTTP/2、HTTP/3，以及明确指定的自有站点和本机 Tunnel 指标。
- 指定已获授权的目标后，可测入站、路径 MTU、SMTP 和 iperf3。客户端路径检测可在 Windows、macOS 或 Linux 上用 `--client-only` 运行。

脚本不安装软件、不修改系统配置，也不启动常驻服务。部分项目使用已有的可选工具，缺少依赖时会在报告中说明。主动压测会短时间占用 CPU、内存、磁盘或带宽，业务 VPS 建议先用只读模式。

完整输出示例见[深度模式模拟报告](vps_diagnostics_demo_v1.7.0.txt)。分享真实报告前请检查其中的公网 IP、主机名和监听信息。
