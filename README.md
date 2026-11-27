# VPS 综合诊断

在 Linux VPS 上按需检查系统、性能、网络、出口 IP、银行公开入口和 Cloudflare。脚本需要 Python 3.8 或更新版本，可以用普通用户运行。

## 一键运行

在 VPS 的 SSH 终端粘贴这条命令，进入 v1.6.0 的只读项目菜单。下载的脚本在内存中运行，报告输出到终端。也可以先查看 [v1.6.0 源码](https://github.com/Like0325-ZYFDB/vps-diagnostics/blob/v1.6.0/vps_diagnostics.py)。

```sh
python3 -B -c 'from urllib.request import urlopen; exec(urlopen("https://raw.githubusercontent.com/Like0325-ZYFDB/vps-diagnostics/v1.6.0/vps_diagnostics.py", timeout=30).read())' --read-only --menu
```

按编号输入项目，逗号分隔，支持范围。只读模式会跳过 CPU、内存、磁盘、带宽压测和浏览器渲染。下载脚本需要访问 GitHub，选择网络项目后会向相应的测点发送请求。

可将一键命令结尾的 `--read-only --menu` 替换为以下参数。使用本地副本时，将同样的参数追加到 `python3 -B vps_diagnostics.py` 后即可。

| 用途 | 参数 |
| --- | --- |
| 仅看系统概况。下载完成后，检测阶段不联网 | `--offline --read-only --tests system --summary` |
| 检查 IP 信誉、DNS、银行公开入口和 Cloudflare | `--read-only --tests ip,dns,banks,cf-edge,cf-dns --summary` |
| 查看编号与项目名 | `--list-tests` |
| 查看分区表格的模拟报告 | `--demo` |
| 手动选择项目，可选压测 | `--menu` |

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

完整输出示例见[模拟报告](vps_diagnostics_demo_v1.6.0.txt)。分享真实报告前请检查其中的公网 IP、主机名和监听信息。
