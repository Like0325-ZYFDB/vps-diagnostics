#!/usr/bin/env python3
"""VPS 一键诊断。服务端为 Linux，客户端支持 Windows/macOS/Linux。报告输出到 stdout。

常见用法
  python3 -B vps_diagnostics.py
  python3 -B vps_diagnostics.py --read-only
  python3 -B vps_diagnostics.py --deep --menu
  python3 -B vps_diagnostics.py --deep --html > vps-report.html
  python3 -B vps_diagnostics.py --menu
  python3 -B vps_diagnostics.py --tests ip,dns,banks,cf-edge
  python3 -B vps_diagnostics.py --demo
  python3 -B vps_diagnostics.py --details
  python3 -B vps_diagnostics.py --offline
  python3 -B vps_diagnostics.py --ip-only --json
  python3 -B vps_diagnostics.py --json --bank-region hk --route 家宽=你的公网IP
  python3 -B vps_diagnostics.py --iperf-host 你有权限的测速服务器 --net-samples 3
  python3 -B vps_diagnostics.py --client-only --inbound-host 你的VPS --inbound-tcp-port 443
  python3 -B vps_diagnostics.py --client-only --client-proxy-port 本机HTTP代理端口 --iperf-host 你的VPS
  python3 -B vps_diagnostics.py --cloudflare-site https://你的域名 --cloudflare-tunnel-port 20241

可选系统工具按现状使用，不会安装。磁盘只使用 Linux O_TMPFILE，
匿名 inode 在最后一个描述符关闭后由内核回收。报告的重定向由调用者负责。
IP 质量默认使用公开来源，SPUR_TOKEN / IPLOCATE_API_KEY 已配置时会补充授权数据。
Python 3.8+。浏览器、iperf3 和 curl 协议扩展使用现有依赖，不安装工具。
首次巡检可用 --read-only，保留轻量网络诊断并跳过主动负载和浏览器。
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import redirect_stdout
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import errno
import gzip
import hashlib
import http.client
from html import escape
from html.parser import HTMLParser
import io
import ipaddress
import json
import math
import mmap
import os
from pathlib import Path
import platform
import queue
import random
import re
import shutil
import signal
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import threading
import time
import unicodedata
from urllib.parse import parse_qs, urljoin, urlencode, urlsplit
import zlib


VERSION = "2.1.0"
MIB = 1024 ** 2
NET_TIMEOUT = 8
PAGE_LIMIT = 64 * 1024
CLOUDFLARE_TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
CLOUDFLARE_SPEED_HOST = "speed.cloudflare.com"
FAMILIES = {"auto": socket.AF_UNSPEC, "4": socket.AF_INET, "6": socket.AF_INET6}
EGRESS_FAMILIES = (("IPv4", socket.AF_INET, "1.1.1.1"),
                   ("IPv6", socket.AF_INET6, "2606:4700:4700::1111"))
REDIRECTS = {301, 302, 303, 307, 308}
HOSTNAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I)

# 银行自己的公开链接。跨域只允许本表中同一家银行的入口主机。
# Chase 和 Wells Fargo 官网的 Sign in / Sign On 链接；BofA 的安全站点。
# HSBC HK /ways-to-bank/internet/、中国银行 /ebanking/、工行安全专区。
BANKS = (
    ("us", "Chase", "https://www.chase.com/", "https://secure.chase.com/"),
    ("us", "Bank of America", "https://www.bankofamerica.com/", "https://secure.bankofamerica.com/"),
    ("us", "Wells Fargo", "https://www.wellsfargo.com/",
     "https://connect.secure.wellsfargo.com/auth/login/present?LOB=CONS&origin=cob"),
    ("hk", "汇丰香港", "https://www.hsbc.com.hk/",
     "https://www.hsbc.com.hk/auth/?returnUrl=https://www.hsbc.com.hk/bin/epep/postback.html?url=/online/dashboard"),
    ("cn", "中国银行", "https://www.boc.cn/", "https://ebsnew.boc.cn/boc15/login.html"),
    ("cn", "中国工商银行", "https://www.icbc.com.cn/",
     "https://mybank.icbc.com.cn/icbc/newperbank/perbank3/frame/frame_index.jsp"),
)
PUBLIC_SITES = (
    ("Cloudflare", "https://www.cloudflare.com/cdn-cgi/trace"),
    ("YouTube", "https://www.youtube.com/"),
    ("Netflix", "https://www.netflix.com/"),
    ("ChatGPT", "https://chatgpt.com/"),
    ("Claude", "https://claude.ai/"),
    ("Gemini", "https://gemini.google.com/"),
)
# 广东三网的样本目的地。经过的运营商与去向以该时刻的实际路径为准。
CHINA_ROUTES = (("广东电信", "202.96.128.86"), ("广东联通", "210.21.196.6"),
                ("广东移动", "211.136.192.6"))
# Fixed public carrier samples from spiritLHLS/ecs (see README). Geography names describe the targets.
CHINA_CITIES = {
    "bj": ("北京", ("219.141.140.10", "202.106.195.68", "221.179.155.161"),
           ("2400:89c0:1053:3::69", "2400:89c0:1013:3::54", "2409:8c00:8421:1303::55")),
    "sh": ("上海", ("202.96.209.133", "210.22.97.1", "211.136.112.200"),
           ("240e:e1:aa00:4000::24", "2408:80f1:21:5003::a", "2409:8c1e:75b0:3003::26")),
    "gz": ("广州", ("58.60.188.222", "210.21.196.6", "120.196.165.24"),
           ("240e:97c:2f:3000::44", "2408:8756:f50:1001::c", "2409:8c54:871:1001::12")),
    "cd": ("成都", ("61.139.2.69", "119.6.6.6", "211.137.96.205"), ()),
}
ROUTE_ASNS = {4809: "电信 CN2", 4134: "电信 163", 9929: "联通 A 网", 10099: "联通国际",
              4837: "联通 169", 58807: "移动 CMIN2", 58453: "移动 CMI", 9808: "移动 CMNET"}
STUN_COOKIE = 0x2112A442
STUN_SERVERS = (("Cloudflare", "stun.cloudflare.com", 3478), ("Google", "stun.l.google.com", 19302))
PLATFORM_TESTS = (
    ("YouTube", "嵌入元数据", "https://www.youtube.com/oembed?format=json&url=https%3A%2F%2Fwww.youtube.com%2Fwatch%3Fv%3DM7lc1UVf-VE", "embed", {}),
    ("Spotify", "嵌入元数据", "https://open.spotify.com/oembed?url=https%3A%2F%2Fopen.spotify.com%2Fepisode%2F7makk4oTQel546B0PZlDM5", "embed", {}),
    ("OpenAI", "模型目录", "https://api.openai.com/v1/models", "api", {}),
    ("Anthropic", "模型目录", "https://api.anthropic.com/v1/models?limit=1", "api", {"anthropic-version": "2023-06-01"}),
    ("Gemini", "模型目录", "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1", "api", {}),
)
MAIL_PORTS = (("SMTP", 25), ("SMTPS", 465), ("Submission", 587), ("POP3", 110),
              ("POP3S", 995), ("IMAP", 143), ("IMAPS", 993))
PUBLIC_RESOLVERS = (
    ("Cloudflare", "https://cloudflare-dns.com/dns-query", "1.1.1.1", "2606:4700:4700::1111"),
    ("Google", "https://dns.google/resolve", "8.8.8.8", "2001:4860:4860::8888"),
)
PUBLIC_DNS_HOSTS = {
    "www.cloudflare.com", CLOUDFLARE_SPEED_HOST, "cloudflare-dns.com", "api.ipify.org", "api6.ipify.org",
    "www.google.com", "ipwho.is", "api.ip2location.io", "proxycheck.io", "stat.ripe.net",
    "lists.blocklist.de", "www.blocklist.de", "mask-api.icloud.com", "ip-ranges.amazonaws.com",
    "www.gstatic.com", "check.torproject.org", "raw.githubusercontent.com", "www.spamhaus.org",
} | {urlsplit(url).hostname for _, _, home, login in BANKS for url in (home, login)} | {
    urlsplit(url).hostname for _, _, url, _, _ in PLATFORM_TESTS
} | {urlsplit(url).hostname for _, url in PUBLIC_SITES} | {host for _, host, _ in STUN_SERVERS}
SYSTEM_DNS_ONLY = False
BANK_SCOPE = ("风险等级描述本次匿名 HTTP/1.1 请求遇到的访问障碍。"
              "账户登录、MFA、设备风控、交易和 App 状态均未知。")
BANK_RISK_LABELS = {"high": "高", "moderate": "中", "low": "低", "unknown": "未知"}
CHALLENGE_HEADER = "响应头明确标明 challenge"
CHALLENGE_TITLE = "页面标题或主标题提示验证"
DENIAL_TITLE = "页面标题或主标题提示拒绝"
MAINTENANCE_TITLE = "页面标题或主标题提示维护或暂不可用"
CHALLENGE_HEADING = re.compile(
    r"^(?:just a moment|attention required!?\s*(?:\|\s*cloudflare)?|"
    r"verify (?:that )?you are human|checking your browser|请验证您是人类)[.！!…\s]*$", re.I
)
DENIAL_HEADING = re.compile(r"^(?:access denied|request blocked|request rejected|forbidden|"
                            r"you don't have permission to access|拒绝访问|访问被拒绝)(?:$|[\s.!。])", re.I)
MAINTENANCE_HEADING = re.compile(
    r"^(?:service unavailable|temporarily unavailable|(?:under|scheduled) maintenance|"
    r"系统维护(?:中)?|服务暂不可用|系统暫停服務|系统繁忙|系統維護(?:中)?)[.。!！\s]*$", re.I
)
QR_LOGIN_ACTION = re.compile(
    r"(?:扫码登录|掃碼登入|掃碼登錄|二维码登录|二維碼登入|(?:scan(?: a| the)? )?qr code (?:to|for) (?:log on|sign in|log in)|"
    r"(?:log on|sign in|log in) (?:with|by scanning)(?: a| the)? qr code)", re.I
)
HTML_VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
STATUS_ZH = {
    "ok": "完成", "partial": "部分完成", "skipped": "跳过", "unavailable": "不可用",
    "http_ok": "匿名请求返回 2xx", "challenge": "页面挑战", "denied": "页面拒绝",
    "authentication_required": "HTTP 要求认证", "rate_limited": "请求被限速",
    "legal_restriction": "服务返回法律限制状态", "missing_or_retired": "端点不存在或已退役",
    "server_error": "服务端错误", "maintenance": "页面提示维护或暂不可用", "http_other": "其他 HTTP 响应",
    "redirect_unverified": "跳转到未配置的目的地", "redirect_incomplete": "跳转链未完成",
    "dns_error": "DNS 失败", "tcp_error": "TCP 连接失败", "tls_error": "TLS 握手或证书失败",
    "http_error": "HTTP 未返回可读响应", "body_error": "已收到 HTTP 响应头，正文读取失败",
    "proxy_error": "本机 HTTP 代理连接失败",
    "not_selected": "未选",
    "listed": "命中", "not_listed": "在该来源未命中", "stale": "来源数据过期",
    "unsupported": "该来源不覆盖此地址族", "inconsistent": "观察到多个出口地址",
}

# The menu numbers and command-line names share this stable ordering.
PROJECTS = (
    ("system", "系统概况"), ("cpu", "CPU 基准"), ("memory", "内存基准"), ("disk", "磁盘基准"),
    ("pressure", "资源争抢与压力"), ("ip", "公网出口与 IP 信誉"), ("dns", "系统 DNS 与 DoH 对照"),
    ("routes", "三网回程与延迟"), ("websites", "公开网站可达性"), ("banks", "银行匿名入口"),
    ("bank-browser", "银行浏览器渲染"), ("https-speed", "HTTPS 吞吐和负载延迟"),
    ("iperf-tcp", "iperf3 持续 TCP"), ("iperf-udp", "iperf3 UDP 丢包与抖动"),
    ("inbound", "入站与监听"), ("mtu", "路径 MTU"), ("smtp", "SMTP 出站"),
    ("cf-edge", "Cloudflare 边缘与 WARP"), ("cf-dns", "Cloudflare DNS 协议"),
    ("cf-http", "Cloudflare HTTP/2 与 HTTP/3"), ("cf-site", "自有 Cloudflare 站点"),
    ("cf-tunnel", "Cloudflare Tunnel"), ("client-proxy", "客户端代理端到端"),
    ("health", "系统健康与资源限制"), ("stability", "IPv4/IPv6 HTTPS 稳定性"),
    ("platforms", "流媒体元数据与 AI API"), ("nat", "UDP 出口与 NAT 映射"),
    ("mail", "邮件协议端口对照"),
)
PROJECT_NAMES = dict(PROJECTS)
CF_PROJECTS = {key for key in PROJECT_NAMES if key.startswith("cf-")}
LOCAL_PROJECTS = {"system", "cpu", "memory", "disk", "pressure", "health"}
CLIENT_PROJECTS = CF_PROJECTS | {"inbound", "mtu", "iperf-tcp", "iperf-udp", "https-speed", "client-proxy", "stability",
                                 "platforms", "nat", "mail"}
STABILITY_TARGETS = (("Cloudflare", CLOUDFLARE_TRACE), ("Google", "https://www.google.com/generate_204"))


@dataclass(frozen=True)
class ReputationFeed:
    name: str
    url: str
    layout: str
    limit_mib: int
    version: int = 0
    max_age_hours: int = 0
    fallback_url: str = ""


def reputation_feeds(versions, include_drop):
    github = "https://raw.githubusercontent.com/"
    x4b = github + "X4BNet/lists_vpn/main/output/"
    spamhaus = "https://www.spamhaus.org/drop/"
    feeds = [
        ReputationFeed("Blocklist.de 近期滥用", "https://lists.blocklist.de/lists/all.txt", "address", 2,
                       max_age_hours=24, fallback_url="https://www.blocklist.de/downloads/export-ips_all.txt"),
        ReputationFeed("Apple iCloud Private Relay", "https://mask-api.icloud.com/egress-ip-ranges.csv", "apple", 24),
        ReputationFeed("AWS 官方网段", "https://ip-ranges.amazonaws.com/ip-ranges.json", "aws", 4),
        ReputationFeed("Google Cloud 官方网段", "https://www.gstatic.com/ipranges/cloud.json", "gcp", 2),
    ]
    if 4 in versions:
        feeds += [
            ReputationFeed("Tor Project 出口", "https://check.torproject.org/torbulkexitlist", "address", 1, 4),
            ReputationFeed("IPsum 公共滥用名单汇总", github + "stamparm/ipsum/master/ipsum.txt", "ipsum", 8, 4, 72),
        ]
    for version in sorted(versions):
        feeds += [
            ReputationFeed(f"X4BNet VPN IPv{version}", x4b + f"vpn/ipv{version}.txt", "prefix", 4, version),
            ReputationFeed(f"X4BNet 托管/VPN IPv{version}", x4b + f"datacenter/ipv{version}.txt", "prefix", 8, version),
        ]
        if include_drop:
            feeds.append(ReputationFeed(f"Spamhaus DROP IPv{version}", spamhaus + f"drop_v{version}.json",
                                        "drop", 2, version, 48))
    if include_drop:
        feeds.append(ReputationFeed("Spamhaus ASN-DROP", spamhaus + "asndrop.json", "asn", 2, max_age_hours=48))
    return feeds


def clean(value, limit=180):
    """外部文本只作为普通可打印文本进入终端。"""
    return " ".join("".join(c if c.isprintable() else " " for c in str(value)).split())[:limit]


def result(status, **details):
    return {"status": status, **details}


def skipped(reason):
    return result("skipped", 原因=reason)


def combined_status(rows):
    present = [row.get("status", "ok") for row in rows if isinstance(row, dict)]
    if not present or all(status in ("skipped", "not_selected") for status in present):
        return "skipped"
    if all(status == "ok" for status in present):
        return "ok"
    return "partial" if any(status in ("ok", "partial") for status in present) else "unavailable"


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def run_tool(argv, timeout):
    # 不经 shell。清除会影响解析或要求 TLS 写调试日志的环境选项。
    env = os.environ.copy()
    env.pop("SSLKEYLOGFILE", None)
    env.pop("MTR_OPTIONS", None)
    env.update(LC_ALL="C", LANG="C")
    try:
        proc = subprocess.run(argv, timeout=timeout, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", env=env)
    except FileNotFoundError:
        return skipped(f"未找到 {argv[0]}")
    except subprocess.TimeoutExpired:
        return result("unavailable", 原因=f"{argv[0]} 超过 {timeout} 秒")
    except OSError as exc:
        return result("unavailable", 原因=clean(exc))
    output = [clean(line, 320) for line in proc.stdout.splitlines() if line.strip()][:80]
    details = {"exit_code": proc.returncode, "输出": output}
    if proc.stderr.strip():
        details["提示"] = clean(proc.stderr, 320)
    return result("ok" if proc.returncode == 0 else "unavailable", **details)


def run_json_tool(argv, timeout, input_text=None, expose_error=True):
    env = os.environ.copy()
    for key in ("SSLKEYLOGFILE", "SPUR_TOKEN", "IPLOCATE_API_KEY"):
        env.pop(key, None)
    env.update(LC_ALL="C", PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
    try:
        run = subprocess.run(argv, input=input_text, capture_output=True, timeout=timeout, text=True,
                             encoding="utf-8", errors="replace", env=env)
    except FileNotFoundError:
        return skipped(f"未找到 {Path(argv[0]).name}"), None
    except subprocess.TimeoutExpired:
        return result("unavailable", 原因="子进程超过时限"), None
    except OSError as exc:
        return result("unavailable", 错误类型=type(exc).__name__), None
    try:
        data = json.loads(run.stdout) if len(run.stdout) < MIB else None
    except (ValueError, RecursionError):
        data = None
    if run.returncode != 0 or not isinstance(data, dict) or data.get("error"):
        info = as_dict(data)
        hint = clean(info.get("error") or run.stderr or "子进程未返回有效的 JSON", 250) if expose_error else None
        return result("unavailable", 子进程退出码=run.returncode, 原因=hint), None
    return result("ok"), data


def proc_kv(text, separator=":"):
    return {key.strip(): value.strip() for line in text.splitlines() if separator in line
            for key, value in [line.split(separator, 1)]}


def disk_capacity(path):
    stats = os.statvfs(path)
    return {"总量_GiB": round(stats.f_blocks * stats.f_frsize / 1024 ** 3, 2),
            "当前用户可用_GiB": round(stats.f_bavail * stats.f_frsize / 1024 ** 3, 2),
            "可用字节": stats.f_bavail * stats.f_frsize}


def cgroup_limits():
    root = Path("/sys/fs/cgroup")
    groups = {}
    for line in read_text("/proc/self/cgroup").splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3 or not parts[2].startswith("/") or ".." in Path(parts[2]).parts:
            continue
        for controller in parts[1].split(","):
            groups[controller] = parts[2].lstrip("/")

    def paths(base, relative):
        if base is None:
            return []
        leaf = base / relative
        current = leaf if leaf.is_dir() else base
        return [path for path in (current, *current.parents) if path == base or base in path.parents]

    def version1_base(*names):
        return next((root / name for name in names if (root / name).is_dir()), None)

    v2 = paths(root, groups[""]) if "" in groups else []
    mem_v1 = paths(version1_base("memory"), groups["memory"]) if "memory" in groups else []
    cpu_v1 = paths(version1_base("cpu", "cpu,cpuacct", "cpuacct,cpu"), groups["cpu"]) if "cpu" in groups else []
    if not (v2 or mem_v1 or cpu_v1):
        return {"版本": "未知", "说明": "没有可读取的 cgroup 控制器"}
    quotas, limits, remaining = [], [], []

    def add_limit(maximum, current):
        if maximum.isdigit() and 0 < int(maximum) < 2 ** 60:
            limit = int(maximum)
            limits.append(limit)
            if current.isdigit():
                remaining.append(max(0, limit - int(current)))

    for path in v2:
        quota = read_text(path / "cpu.max").split()
        if len(quota) == 2 and all(part.isdigit() for part in quota) and int(quota[1]):
            quotas.append(int(quota[0]) / int(quota[1]))
        add_limit(read_text(path / "memory.max"), read_text(path / "memory.current"))
    for path in cpu_v1:
        quota, period = read_text(path / "cpu.cfs_quota_us"), read_text(path / "cpu.cfs_period_us")
        if quota.isdigit() and period.isdigit() and int(period):
            quotas.append(int(quota) / int(period))
    for path in mem_v1:
        add_limit(read_text(path / "memory.limit_in_bytes"), read_text(path / "memory.usage_in_bytes"))
    return {"版本": "混合" if v2 and (mem_v1 or cpu_v1) else 2 if v2 else 1,
            "CPU配额_核": min(quotas, default=None),
            "内存上限_MiB": round(min(limits) / MIB, 2) if limits else None,
            "内存余量_MiB": round(min(remaining) / MIB, 2) if remaining else None}


def available_memory_mib(cgroups):
    mem_info = proc_kv(read_text("/proc/meminfo"))
    room = [cgroups[key] for key in ("内存上限_MiB", "内存余量_MiB") if cgroups.get(key) is not None]
    available = re.fullmatch(r"(\d+) kB", mem_info.get("MemAvailable", ""))
    if available:
        room.append(int(available.group(1)) / 1024)
    return min(room, default=None)


def cpu_counts():
    visible = os.cpu_count() or 1
    try:
        affinity = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else visible
    except OSError:
        affinity = visible
    return visible, affinity


def inventory(disk_dir, cgroups=None):
    os_info = proc_kv(read_text("/etc/os-release"), "=")
    processors = [proc_kv(block) for block in read_text("/proc/cpuinfo").split("\n\n")]
    cpu_info = processors[0]
    mem_info = proc_kv(read_text("/proc/meminfo"))
    visible, affinity = cpu_counts()
    load = read_text("/proc/loadavg").split()
    uptime = read_text("/proc/uptime").split()
    cpu_counters = read_text("/proc/stat").split("\n", 1)[0].split()
    ticks = [int(value) for value in cpu_counters[1:9] if value.isdigit()]
    kernel = {"拥塞控制": "tcp_congestion_control", "可用拥塞控制": "tcp_available_congestion_control",
              "TCP_Fast_Open": "tcp_fastopen", "接收缓冲_字节": "tcp_rmem", "发送缓冲_字节": "tcp_wmem"}
    cores = {(row["physical id"], row["core id"]) for row in processors if "physical id" in row and "core id" in row}
    flags = set((cpu_info.get("flags") or cpu_info.get("Features") or "").split())
    cache = {}
    for folder in sorted(Path("/sys/devices/system/cpu/cpu0/cache").glob("index*")):
        level, kind, size = (read_text(folder / key) for key in ("level", "type", "size"))
        if level and kind and size:
            cache[f"L{level} {kind}"] = size
    try:
        capacity = disk_capacity(disk_dir)
    except (AttributeError, OSError) as exc:
        capacity = result("unavailable", 原因=clean(exc))
    return {
        "系统": os_info.get("PRETTY_NAME", platform.system()).strip('"'),
        "内核": platform.release(), "架构": platform.machine(), "Python": platform.python_version(),
        "运行时长_小时": round(float(uptime[0]) / 3600, 2) if uptime else None,
        "负载_1_5_15分钟": load[:3], "虚拟化": run_tool(["systemd-detect-virt"], 2),
        "CPU": cpu_info.get("model name") or cpu_info.get("Hardware") or platform.processor(),
        "CPU来宾拓扑": len(cores) or None, "CPU首核频率_MHz": cpu_info.get("cpu MHz"), "CPU0缓存": cache,
        "CPU可见指令": [label for label, aliases in (("AES", {"aes"}), ("SHA", {"sha_ni", "sha1", "sha2"}),
                         ("AVX2", {"avx2"}), ("VMX", {"vmx"}), ("SVM", {"svm"})) if flags & aliases],
        "系统报告的逻辑CPU数": visible, "进程可用的逻辑CPU数": affinity,
        "开机至今CPU等待I_O百分比": round(ticks[4] * 100 / sum(ticks), 2) if len(ticks) == 8 and sum(ticks) else None,
        "开机至今CPU被宿主机抢占百分比": round(ticks[7] * 100 / sum(ticks), 2) if len(ticks) == 8 and sum(ticks) else None,
        "cgroup": cgroups if cgroups is not None else cgroup_limits(),
        "内存": {key: mem_info.get(key) for key in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree")},
        "磁盘目录": str(disk_dir), "容量": capacity,
        "挂载": run_tool(["findmnt", "-n", "-o", "TARGET,FSTYPE,OPTIONS", "-T", str(disk_dir)], 2),
        "文件系统": mount_filesystem(disk_dir),
        "块设备": run_tool(["lsblk", "-o", "NAME,TYPE,SIZE,ROTA,MODEL"], 2),
        "TCP": {name: read_text("/proc/sys/net/ipv4/" + setting) for name, setting in kernel.items()},
        "默认队列规则": read_text("/proc/sys/net/core/default_qdisc"),
        "接口地址": run_tool(["ip", "-brief", "address"], 2),
        "IPv4默认路由": run_tool(["ip", "-4", "route", "show", "default"], 2),
        "IPv6默认路由": run_tool(["ip", "-6", "route", "show", "default"], 2),
    }


def mibps(size, seconds):
    return round(size / MIB / max(seconds, 0.000001), 2)


def mbps(size, seconds):
    return round(size * 8 / 1_000_000 / max(seconds, 0.000001), 2)


def cpu_benchmark(workers, seconds, compress=False):
    block = bytes(MIB)
    start_time = 0.0
    deadline = 0.0
    ready = threading.Event()
    cancelled = threading.Event()

    def hash_work():
        ready.wait()
        count = 0
        data = os.urandom(MIB) if compress else block
        while not cancelled.is_set() and time.monotonic() < deadline:
            if compress:
                zlib.compress(data, 1)
            else:
                hashlib.sha256(data).digest()
            count += 1
        return count

    with ThreadPoolExecutor(max_workers=workers) as pool:
        jobs = []
        try:
            for _ in range(workers):
                jobs.append(pool.submit(hash_work))
            start_time = time.monotonic()
            deadline = start_time + seconds
        finally:
            # If thread creation fails, already-started workers wake and exit immediately.
            ready.set()
        try:
            count = sum(job.result() for job in jobs)
        finally:
            cancelled.set()
    return mibps(count * len(block), time.monotonic() - start_time)


def memory_benchmark(seconds, block_mib=16):
    source = os.urandom(block_mib * MIB)
    target = memoryview(bytearray(len(source)))
    target[:] = source
    count = 0
    start = time.monotonic()
    while time.monotonic() < start + seconds:
        target[:] = source
        count += 1
    return mibps(count * len(source), time.monotonic() - start)


def local_benchmarks(system, seconds, available=None, cpu=True, memory=True, compress=False, progress=None):
    if seconds == 0:
        return skipped("基准时长设置为 0")
    quota = system["cgroup"].get("CPU配额_核")
    cap = 2 if available is not None and available < 256 else 4
    workers = max(1, min(cap, system["进程可用的逻辑CPU数"], math.ceil(quota) if quota else cap))
    block_mib = 4 if available is not None and available < 256 else 8
    details, outcomes = {}, {}
    if cpu:
        try:
            if progress:
                progress("正在测单核速度")
            details.update(CPU单线程_SHA256_MiB_s=cpu_benchmark(1, seconds), CPU线程数=workers)
            if workers > 1:
                if progress:
                    progress(f"正在用 {workers} 个线程测多核速度")
                details["CPU并行_SHA256_MiB_s"] = cpu_benchmark(workers, seconds)
            if compress:
                if progress:
                    progress("正在测压缩文件时的 CPU 表现")
                details["CPU并行_DEFLATE_MiB_s"] = cpu_benchmark(workers, seconds, compress=True)
            outcomes["cpu"] = result("ok")
        except (OSError, RuntimeError, MemoryError) as exc:
            status = "partial" if "CPU单线程_SHA256_MiB_s" in details else "unavailable"
            outcomes["cpu"] = result(status, 原因="CPU 基准资源不足", 错误类型=type(exc).__name__)
    if memory:
        try:
            details.update(内存复制_MiB_s=memory_benchmark(seconds, block_mib), 内存缓冲区_MiB=block_mib)
            outcomes["memory"] = result("ok")
        except (OSError, RuntimeError, MemoryError) as exc:
            outcomes["memory"] = result("unavailable", 原因="内存基准资源不足", 错误类型=type(exc).__name__)
    return result(combined_status(outcomes.values()), **details, 分项=outcomes, 每轮目标秒数=seconds,
                  说明="SHA-256 受指令加速影响。内存结果包含缓存影响。")


def discard_file_cache(descriptor, size):
    if not (hasattr(os, "posix_fadvise") and hasattr(os, "POSIX_FADV_DONTNEED")):
        return False
    try:
        os.posix_fadvise(descriptor, 0, size, os.POSIX_FADV_DONTNEED)
        return True
    except OSError:
        return False


def random_disk_io(descriptor, size):
    block_size = 4096
    slots = random.Random(0).sample(range(size // block_size), 256)
    data = memoryview(os.urandom(len(slots) * block_size))
    advised = discard_file_cache(descriptor, size)
    start = time.monotonic()
    for slot in slots:
        if len(os.pread(descriptor, block_size, slot * block_size)) != block_size:
            raise OSError("随机读取提前结束")
    read_seconds = time.monotonic() - start
    start = time.monotonic()
    for index, slot in enumerate(slots):
        block = data[index * block_size:(index + 1) * block_size]
        if os.pwrite(descriptor, block, slot * block_size) != block_size:
            raise OSError("随机写入未完成")
    os.fsync(descriptor)
    write_seconds = time.monotonic() - start
    return {"每方向操作数": len(slots), "读取_IOPS": round(len(slots) / max(read_seconds, 0.000001)),
            "写入含末尾同步_IOPS": round(len(slots) / max(write_seconds, 0.000001)),
            "读取前已请求丢弃本文件页缓存": advised}


def distribution(values):
    if not values:
        return {"样本数": 0}
    ordered = sorted(values)
    metrics = {"样本数": len(ordered), "最小": round(ordered[0], 2), "中位": round(statistics.median(ordered), 2),
               "最大": round(ordered[-1], 2)}
    if len(ordered) >= 20:
        metrics["P05"] = round(ordered[math.ceil(len(ordered) * 0.05) - 1], 2)
        metrics["P95"] = round(ordered[math.ceil(len(ordered) * 0.95) - 1], 2)
    return metrics


def synchronous_write_latency(descriptor, size):
    block = os.urandom(4096)
    slots = random.Random(9).sample(range(size // len(block)), 24)
    times = []
    for slot in slots:
        start = time.monotonic()
        if os.pwrite(descriptor, block, slot * len(block)) != len(block):
            raise OSError("4 KiB 同步写入未完成")
        os.fsync(descriptor)
        times.append((time.monotonic() - start) * 1000)
    return distribution(times)


def direct_disk_io(descriptor, size):
    if not all(hasattr(os, name) for name in ("O_DIRECT", "preadv", "pwritev")):
        return skipped("此平台缺少 O_DIRECT 或矢量 I/O")
    if size < MIB:
        return skipped("直接 I/O 需要至少 1 MiB 的测量空间")
    rows = []
    try:
        direct = os.open(f"/proc/self/fd/{descriptor}", os.O_RDWR | os.O_DIRECT)
        try:
            for block_size, operations in ((4096, 128), (65536, 64), (524288, 24), (MIB, 16)):
                count = min(operations, size // block_size)
                offsets = [index * block_size for index in random.Random(block_size).sample(range(size // block_size), count)]
                with mmap.mmap(-1, block_size) as aligned:
                    aligned[:] = os.urandom(block_size)
                    rates = {}
                    for label, operation in (("读", os.preadv), ("写", os.pwritev)):
                        times = []
                        start = time.monotonic()
                        for index, offset in enumerate(offsets):
                            if label == "写":
                                struct.pack_into("=Q", aligned, 0, index)
                            began = time.monotonic()
                            if operation(direct, [aligned], offset) != block_size:
                                raise OSError("直接 I/O 提前结束")
                            times.append((time.monotonic() - began) * 1000)
                        if label == "写":
                            os.fsync(direct)
                        elapsed = time.monotonic() - start
                        rates.update({f"{label}_MiB_s": mibps(count * block_size, elapsed),
                                      f"{label}_IOPS": round(count / max(elapsed, 0.000001), 2),
                                      f"{label}调用延迟_ms": distribution(times)})
                rows.append({"块_KiB": block_size // 1024, "每方向操作数": count, **rates})
        finally:
            os.close(direct)
    except (OSError, MemoryError, ValueError) as exc:
        return result("partial" if rows else "skipped", 数据=rows, 原因=f"直接 I/O 未完成（{clean(exc, 120)}）")
    return result("ok", 数据=rows, 说明="O_DIRECT、单队列随机偏移。写吞吐含批末同步，单次延迟不含批末同步。")


def mount_filesystem(directory, mountinfo=None):
    location = Path(directory).resolve()
    best = (-1, "")
    if mountinfo is None:
        mountinfo = read_text("/proc/self/mountinfo")
    for line in mountinfo.splitlines():
        mount, separator, fs = line.partition(" - ")
        fields, fs_fields = mount.split(), fs.split()
        if not separator or len(fields) < 5 or not fs_fields:
            continue
        target = Path(re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), fields[4]))
        if (location == target or target in location.parents) and len(target.parts) >= best[0]:
            best = (len(target.parts), fs_fields[0])
    return best[1]


def disk_benchmark(directory, size_mib, direct=False):
    if size_mib == 0:
        return skipped("磁盘数据量设置为 0")
    if not hasattr(os, "O_TMPFILE"):
        return skipped("当前平台缺少 Linux O_TMPFILE")
    size = size_mib * MIB
    try:
        filesystem = mount_filesystem(directory)
        local_filesystems = {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "tmpfs", "overlay", "zfs"}
        if filesystem not in local_filesystems:
            return result("skipped", 文件系统=filesystem or None, 原因="未确认是适合主动写入的本地文件系统")
        capacity = disk_capacity(directory)
        reserve = 32 * MIB if filesystem == "tmpfs" else max(128 * MIB, min(512 * MIB, int(capacity["总量_GiB"] * 1024 ** 3 * 0.05)))
        if capacity["可用字节"] < size + reserve:
            return result("skipped", 文件系统=filesystem, 保留空间_MiB=round(reserve / MIB), 原因="剩余空间不足以保留安全余量")
        descriptor = os.open(directory, os.O_RDWR | os.O_TMPFILE | os.O_EXCL, 0o600)
    except OSError as exc:
        if exc.errno in (errno.EOPNOTSUPP, errno.EINVAL, errno.ENOSYS, errno.EISDIR):
            return skipped("该文件系统不支持匿名临时文件，可用 --disk-dir 指定其他挂载点")
        return result("unavailable", 原因=clean(exc))

    try:
        buffer_mib = min(size_mib, 8)
        data = memoryview(os.urandom(buffer_mib * MIB))
        with os.fdopen(descriptor, "r+b", buffering=0, closefd=False) as file:
            start = time.monotonic()
            for index in range(size_mib):
                offset = (index % buffer_mib) * MIB
                remaining = data[offset:offset + MIB]
                while remaining:
                    written = file.write(remaining)
                    if not written:
                        raise OSError("磁盘写入未推进")
                    remaining = remaining[written:]
            os.fsync(descriptor)
            write_seconds = time.monotonic() - start
            advise = discard_file_cache(descriptor, size)
            file.seek(0)
            buffer = bytearray(MIB)
            received = 0
            start = time.monotonic()
            while received < size:
                length = file.readinto(buffer)
                if not length:
                    raise OSError("磁盘读取提前结束")
                received += length
            read_seconds = time.monotonic() - start
            details = {}
            if direct:
                details["直接随机IO"] = skipped("tmpfs 是内存文件系统") if filesystem == "tmpfs" else direct_disk_io(descriptor, size)
            return result("ok", 数据_MiB=size_mib, 文件系统=filesystem, 顺序写入含同步_MiB_s=mibps(size, write_seconds),
                          顺序读取_MiB_s=mibps(received, read_seconds),
                          已请求丢弃本测试文件的页缓存=advise,
                          随机4KiB_单队列=random_disk_io(descriptor, size),
                          单次4KiB写入加fsync延迟_ms=synchronous_write_latency(descriptor, size),
                          说明="缓冲 I/O。缓存、预读、底层去重和宿主机都会影响结果。", **details)
    except (OSError, MemoryError) as exc:
        return result("unavailable", 原因=clean(exc))
    finally:
        os.close(descriptor)


def monotonic_ms(start):
    return round((time.monotonic() - start) * 1000, 1)


def resolve(host, port, family, timeout):
    # 系统 DNS 可能长于 HTTP 预算。超时后 daemon 线程不会阻塞进程退出。
    completed = queue.Queue(maxsize=1)

    def lookup():
        try:
            completed.put(socket.getaddrinfo(host, port, family, socket.SOCK_STREAM))
        except (OSError, UnicodeError) as exc:
            completed.put(exc)

    threading.Thread(target=lookup, daemon=True).start()
    try:
        records = completed.get(timeout=max(timeout, 0))
    except queue.Empty as exc:
        raise TimeoutError("系统 DNS 超时") from exc
    if isinstance(records, Exception):
        raise records
    return list(dict.fromkeys(records))


def public_ip(value):
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_global and not address.is_multicast and not address.is_reserved


def connect(records, deadline):
    last = None
    for index, (family, kind, proto, _, destination) in enumerate(records):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        attempt = min(remaining, 2.0) if index + 1 < len(records) else remaining
        sock = None
        try:
            sock = socket.socket(family, kind, proto)
            sock.settimeout(attempt)
            sock.connect(destination)
            return sock, destination[0]
        except OSError as exc:
            last = exc
            if sock is not None:
                sock.close()
    raise last or TimeoutError("没有可用连接或 TCP 超时")


def https_url(value):
    if len(value) > 2048 or any(c.isspace() or ord(c) < 32 for c in value) or "\\" in value:
        raise ValueError("URL 包含不支持的字符或过长")
    parsed = urlsplit(value)
    host = parsed.hostname or ""
    if (parsed.scheme != "https" or parsed.username is not None or parsed.password is not None
            or parsed.port not in (None, 443) or not valid_domain(host)):
        raise ValueError("需要不带凭证的公开 HTTPS 域名 URL，端口为 443")
    return parsed


def valid_domain(host):
    labels = host.split(".")
    return (len(labels) >= 2 and len(host) <= 253 and not labels[-1].isdigit()
            and all(HOSTNAME.fullmatch(label) for label in labels))


def tls_context(alpn=("http/1.1",)):
    # 手工加载系统信任，避免 create_default_context 读取 SSLKEYLOGFILE。
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    if alpn:
        context.set_alpn_protocols(list(alpn))
    return context


def interrupt_socket(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def read_sample(response, limit):
    parts = []
    size = 0
    while size < limit:
        part = response.read1(min(64 * 1024, limit - size))
        if not part:
            break
        parts.append(part)
        size += len(part)
    return b"".join(parts)


PUBLIC_DNS_CACHE = {}
PUBLIC_DNS_LOCK = threading.Lock()


def backup_addresses(host, family, deadline):
    key = (host, family)
    with PUBLIC_DNS_LOCK:
        cached = PUBLIC_DNS_CACHE.get(key)
        if cached and cached[0] > time.monotonic():
            return cached[1:]
    addresses, sources = [], []
    types = ((28, 6),) if family == socket.AF_INET6 else ((1, 4),) if family == socket.AF_INET else ((1, 4), (28, 6))
    # A working system route to a resolver may use a different family than the answer being queried.
    for record_type, version in types:
        found = []
        for name, url, ipv4, ipv6 in PUBLIC_RESOLVERS:
            for resolver in (ipv6, ipv4) if family == socket.AF_INET6 else (ipv4, ipv6):
                remaining = deadline - time.monotonic()
                if remaining < 0.25:
                    break
                query = urlencode({"name": host, "type": record_type})
                detail, _, body = https_request(url + "?" + query, socket.AF_UNSPEC, timeout=min(1.5, remaining),
                                                 limit=8192, headers={"Accept": "application/dns-json"}, pinned=resolver)
                data = json_payload(detail, body) or {}
                if data.get("Status") != 0 or data.get("TC") is True:
                    continue
                found = [ip for row in as_list(data.get("Answer")) if isinstance(row, dict) and row.get("type") == record_type
                         if (ip := canonical_ip(row.get("data"), version))]
                if found:
                    addresses.extend(found[:4])
                    sources.append(name)
                    break
            if found:
                break
    answer = (list(dict.fromkeys(addresses)), " / ".join(dict.fromkeys(sources)))
    if addresses:
        with PUBLIC_DNS_LOCK:
            if len(PUBLIC_DNS_CACHE) >= 128:
                PUBLIC_DNS_CACHE.clear()
            PUBLIC_DNS_CACHE[key] = (time.monotonic() + 60, *answer)
    return answer


def socket_record(address, port):
    ipv6 = ":" in address
    endpoint = (address, port, 0, 0) if ipv6 else (address, port)
    return (socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", endpoint)


def resolve_public(host, port, family, deadline, pinned=None):
    if pinned is not None:
        return [socket_record(pinned, port)] if canonical_ip(pinned) else [], {}, None
    fallback = not SYSTEM_DNS_ONLY and host in PUBLIC_DNS_HOSTS
    timing = deadline - time.monotonic()
    error = None
    try:
        resolved = resolve(host, port, family, min(timing, 2.5) if fallback else timing)
    except (OSError, UnicodeError) as exc:
        resolved, error = [], type(exc).__name__
    records = [record for record in resolved if public_ip(record[4][0])]
    if records:
        return records, {"DNS来源": "系统 DNS"}, None
    cause = "系统 DNS 只返回非公网解析结果" if resolved else "系统 DNS 未取得此地址族的地址"
    meta = {"DNS来源": "系统 DNS", "已过滤非公网地址数": len(resolved)}
    if error:
        meta["系统DNS错误"] = error
    if fallback:
        addresses, sources = backup_addresses(host, family, min(deadline, time.monotonic() + 4))
        if addresses:
            meta.update(DNS来源="备用公共 DNS", 备用DNS服务=sources, 系统DNS限制=cause)
            return [socket_record(address, port) for address in addresses], meta, None
        meta["备用DNS尝试"] = True
        cause += "，备用解析也未取得地址"
    return [], meta, cause


def https_request(url, family, timeout=NET_TIMEOUT, limit=PAGE_LIMIT, headers=None,
                  payload=None, transfer=False, raw_response=False, proxy_port=None, pinned=None):
    """一次直接 HTTPS 请求。调用者决定如何处理重定向。"""
    parsed = https_url(url)
    host = parsed.hostname
    target = parsed.path or "/"
    if parsed.query:
        target += "?" + parsed.query
    start = time.monotonic()
    deadline = start + timeout
    detail = {"主机": host}
    stage = "dns_error"
    raw = secure = conn = response = timer = None
    metadata = {}
    try:
        if proxy_port is None:
            records, dns_info, reason = resolve_public(host, 443, family, deadline, pinned)
            detail.update(DNS_ms=monotonic_ms(start), DNS地址=list(dict.fromkeys(r[4][0] for r in records)), **dns_info)
            if not records:
                return result(stage, **detail, 原因=reason or "没有可用公网 DNS 地址"), {}, b""
            stage = "tcp_error"
            phase = time.monotonic()
            raw, peer = connect(records, deadline)
            detail.update(TCP_ms=monotonic_ms(phase), 对端IP=peer)
        else:
            stage = "proxy_error"
            with_proxy = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=min(4, timeout))
            with_proxy.set_tunnel(host, 443)
            try:
                with_proxy.connect()
                raw, with_proxy.sock = with_proxy.sock, None
            finally:
                with_proxy.close()
            detail.update(本机代理端口=proxy_port, 代理_CONNECT_ms=monotonic_ms(start))
        stage = "tls_error"
        phase = time.monotonic()
        raw.settimeout(max(0.001, deadline - phase))
        secure = tls_context().wrap_socket(raw, server_hostname=host)
        cert = secure.getpeercert()
        expiry = cert.get("notAfter")
        detail.update(TLS_ms=monotonic_ms(phase), TLS版本=secure.version(),
                      证书到期_UTC=datetime.fromtimestamp(ssl.cert_time_to_seconds(expiry), timezone.utc).isoformat()
                      if expiry else None)
        stage = "http_error"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("HTTPS 时间预算已用完")
        secure.settimeout(remaining)
        timer = threading.Timer(remaining, interrupt_socket, args=(secure,))
        timer.daemon = True
        timer.start()
        conn = http.client.HTTPConnection(host, 443)
        conn.sock = secure
        request_headers = {"User-Agent": f"VPS-Diagnostics/{VERSION}", "Accept": "*/*",
                           "Accept-Encoding": "identity", "Connection": "close"}
        request_headers.update(headers or {})
        request_time = time.monotonic()
        conn.request("POST" if payload is not None else "GET", target, body=payload, headers=request_headers)
        response = conn.getresponse()
        detail.update(HTTP=response.status, 请求到响应头_ms=monotonic_ms(request_time))
        metadata = {name: response.getheader(name) for name in
                    ("location", "content-type", "content-encoding", "content-length", "last-modified",
                     "cf-mitigated", "retry-after", "cf-ray", "cf-cache-status", "server", "alt-svc", "age")}
        if response.status in REDIRECTS:
            return result("ok", **detail), metadata, b""
        stage = "body_error"
        if transfer and response.status == 200:
            received = 0
            while received < limit:
                part = response.read1(min(64 * 1024, limit - received))
                if not part:
                    break
                received += len(part)
            detail.update(下载字节=received, 下载_Mbps=mbps(received, time.monotonic() - request_time))
            return result("ok", **detail), metadata, b""
        if payload is not None and 200 <= response.status < 300:
            detail.update(上传字节=len(payload), 上传_Mbps=mbps(len(payload), time.monotonic() - request_time))
            return result("ok", **detail), metadata, b""
        encoding = (metadata["content-encoding"] or "identity").lower()
        if raw_response or encoding == "identity":
            body = read_sample(response, limit)
        elif encoding == "gzip":
            with gzip.GzipFile(fileobj=response) as decoded:
                body = decoded.read(limit)
        else:
            body = b""
        declared_length = metadata["content-length"] or ""
        if (encoding == "identity" and response.status not in (204, 304) and not response.chunked
                and len(body) < limit and re.fullmatch(r"[0-9]{1,18}", declared_length)
                and len(body) < int(declared_length)):
            raise http.client.IncompleteRead(body)
        detail["采样字节"] = len(body)
        return result("ok", **detail), metadata, body
    except (OSError, ValueError, UnicodeError, EOFError, zlib.error, http.client.HTTPException) as exc:
        # 不记录可能含请求路径、Cookie 或重定向参数的异常文本。
        return result(stage, **detail, 错误类型=type(exc).__name__, 已耗时_ms=monotonic_ms(start)), metadata, b""
    finally:
        if timer:
            timer.cancel()
        for item in (response, conn, secure, raw):
            if item is not None:
                item.close()


class PageSummary(HTMLParser):
    def __init__(self):
        super().__init__()
        self.capture = None
        self.title = []
        self.headings = []
        self.inactive = []
        self.login_controls = set()
        self.qr_image = False
        self.qr_button = None
        self.qr_action = False

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        hidden = ("hidden" in fields or (fields.get("aria-hidden") or "").lower() == "true"
                  or re.search(r"\b(?:display\s*:\s*none|visibility\s*:\s*hidden)\b", fields.get("style") or "", re.I))
        if self.inactive or hidden or tag in ("template", "noscript"):
            if tag not in HTML_VOID_TAGS:
                self.inactive.append(tag)
            return
        if tag in ("title", "h1"):
            self.capture = tag
            if tag == "h1":
                self.headings.append([])
        if tag in ("input", "button", "img"):
            if "disabled" in fields:
                return
            if tag == "input":
                control = (fields.get("type") or "text").lower()
                autocomplete = (fields.get("autocomplete") or "").lower().split()
                if control == "password" and "new-password" not in autocomplete:
                    self.login_controls.add("密码输入控件")
                if control in ("text", "email") and "username" in autocomplete and autocomplete[-1] == "webauthn":
                    self.login_controls.add("通行密钥输入控件")
            elif tag == "button":
                self.qr_action = self.qr_action or bool(QR_LOGIN_ACTION.fullmatch(clean(fields.get("aria-label") or "")))
                self.qr_button = ""
            elif fields.get("src") and QR_LOGIN_ACTION.fullmatch(clean(fields.get("alt") or "")):
                self.qr_image = True

    def handle_endtag(self, tag):
        if self.inactive:
            if tag in self.inactive:
                index = len(self.inactive) - 1 - self.inactive[::-1].index(tag)
                del self.inactive[index:]
            return
        if tag == "button" and self.qr_button is not None:
            self.qr_action = self.qr_action or bool(QR_LOGIN_ACTION.fullmatch(clean(self.qr_button)))
            self.qr_button = None
        if tag == self.capture:
            self.capture = None

    def handle_data(self, data):
        if self.inactive:
            return
        if self.qr_button is not None and len(self.qr_button) < 160:
            self.qr_button += data[:160 - len(self.qr_button)]
        if self.capture == "title":
            self.title.append(data)
        elif self.capture == "h1":
            self.headings[-1].append(data)


def page_signals(metadata, body):
    content_type = metadata.get("content-type") or ""
    page = PageSummary()
    html_sample = bool(body.strip()) and ("html" in content_type.lower()
                                          or bool(re.match(rb"\s*(?:<!doctype html|<html)", body, re.I)))
    if html_sample:
        encoding = re.search(r"charset\s*=\s*[\"']?([\w-]+)", content_type, re.I)
        if not encoding:
            encoding = re.search(rb"charset\s*=\s*[\"']?([a-z0-9_-]+)", body[:4096], re.I)
            codec = encoding.group(1).decode("ascii") if encoding else "utf-8"
        else:
            codec = encoding.group(1)
        try:
            decoded = body.decode(codec, errors="replace")
        except (LookupError, UnicodeError):
            decoded = body.decode("utf-8", errors="replace")
        try:
            page.feed(decoded)
        except AssertionError:
            pass  # 异常 HTML 声明不影响已收到的 HTTP 状态。
    titles = [clean("".join(page.title)), *(clean("".join(h)) for h in page.headings)]
    if (metadata.get("cf-mitigated") or "").strip().lower() == "challenge":
        signal_name = CHALLENGE_HEADER
    elif any(CHALLENGE_HEADING.search(title) for title in titles):
        signal_name = CHALLENGE_TITLE
    elif any(DENIAL_HEADING.search(title) for title in titles):
        signal_name = DENIAL_TITLE
    elif any(MAINTENANCE_HEADING.search(title) for title in titles):
        signal_name = MAINTENANCE_TITLE
    else:
        signal_name = None
    if page.qr_action and page.qr_image:
        page.login_controls.add("扫码登录控件")
    return signal_name, sorted(page.login_controls), html_sample, any(titles)


def classify_http(code, signal_name):
    if code == 429:
        return "rate_limited"
    if code == 451:
        return "legal_restriction"
    if code == 401:
        return "authentication_required"
    if signal_name in (CHALLENGE_HEADER, CHALLENGE_TITLE):
        return "challenge"
    if code == 403 or (200 <= code < 300 and signal_name == DENIAL_TITLE):
        return "denied"
    if 200 <= code < 300 and signal_name == MAINTENANCE_TITLE:
        return "maintenance"
    if code in (404, 410):
        return "missing_or_retired"
    if 500 <= code < 600:
        return "server_error"
    if 200 <= code < 300:
        return "http_ok"
    return "http_other"


def retry_after_hint(value):
    """Retain only structured seconds or an HTTP date, never arbitrary header text."""
    value = (value or "").strip()
    if not value:
        return {}
    if re.fullmatch(r"[0-9]{1,10}", value):
        return {"服务建议等待_秒": int(value)}
    if len(value) <= 80:
        try:
            stamp = parsedate_to_datetime(value)
        except (TypeError, ValueError, OverflowError):
            return {}
        if stamp.tzinfo is not None:
            return {"服务建议重试时间_UTC": stamp.astimezone(timezone.utc).isoformat()}
    return {}


def probe_page(url, family, allowed_hosts, request=https_request):
    visited = set()
    hops = []
    deadline = time.monotonic() + NET_TIMEOUT * 2
    for _ in range(4):
        visited.add(url)
        timeout = min(NET_TIMEOUT, deadline - time.monotonic())
        if timeout <= 0:
            return result("redirect_incomplete", 跳转链=hops, 原因="达到跳转总时限")
        detail, metadata, body = request(url, family, timeout=timeout)
        hops.append(detail)
        code = detail.get("HTTP")
        if detail["status"] != "ok":
            if detail["status"] == "body_error" and code is not None:
                signal_name = CHALLENGE_HEADER if (metadata.get("cf-mitigated") or "").strip().lower() == "challenge" else None
                status = classify_http(code, signal_name)
                if status in ("challenge", "denied", "rate_limited", "legal_restriction", "authentication_required",
                              "missing_or_retired", "server_error"):
                    return result(status, HTTP=code, 信号=signal_name, 正文状态="读取失败", 跳转链=hops,
                                  **retry_after_hint(metadata.get("retry-after")))
            reason = {"原因": detail["原因"]} if detail.get("原因") else {}
            return result(detail["status"], HTTP=code, 跳转链=hops, **reason)
        if code not in REDIRECTS:
            signal_name, controls, html_sample, heading = page_signals(metadata, body)
            status = classify_http(code, signal_name)
            hint = retry_after_hint(metadata.get("retry-after")) if code in (429, 503) else {}
            return result(status, HTTP=code, 信号=signal_name, HTML可见密码字段="密码输入控件" in controls,
                          HTML登录控件=controls, HTML有正文样本=html_sample, HTML有页面标题或主标题=heading,
                          跳转链=hops, **hint)
        location = metadata.get("location")
        if not location:
            return result("redirect_incomplete", HTTP=code, 跳转链=hops, 原因="响应未给出 Location")
        try:
            next_url = urljoin(url, location).split("#", 1)[0]
            next_url_parts = https_url(next_url)
        except ValueError:
            return result("redirect_unverified", HTTP=code, 跳转链=hops, 原因="跳转地址不属于支持的 HTTPS URL")
        detail["跳转目的主机"] = next_url_parts.hostname
        if next_url_parts.hostname not in allowed_hosts:
            return result("redirect_unverified", HTTP=code, 跳转链=hops)
        if next_url in visited:
            return result("redirect_incomplete", HTTP=code, 跳转链=hops, 原因="跳转循环")
        url = next_url
    return result("redirect_incomplete", HTTP=hops[-1]["HTTP"], 跳转链=hops, 原因="达到单入口请求上限")


BANK_ENDPOINT_RISK = {
    "denied": ("high", "页面拒绝匿名请求。单次响应无法确定是否针对出口 IP。"),
    "legal_restriction": ("high", "服务返回 451 法律限制状态。"),
    "challenge": ("moderate", "匿名请求遇到验证页，正常浏览器能否继续尚未验证。"),
    "rate_limited": ("moderate", "服务返回 429 限速，当前请求受限。"),
    "authentication_required": ("unknown", "HTTP 层要求认证，当前观测无法区分正常认证要求和访问限制。"),
    "dns_error": ("unknown", "DNS 解析未通过，未取得银行 HTTP 响应。"),
    "tcp_error": ("unknown", "TCP 连接未完成，未取得银行 HTTP 响应。"),
    "tls_error": ("unknown", "TLS 握手或证书验证未通过，未取得银行 HTTP 响应。"),
    "http_error": ("unknown", "未收到可读 HTTP 响应。"),
    "body_error": ("unknown", "收到响应头，但页面正文读取失败。"),
    "server_error": ("unknown", "服务端返回 5xx，当前可用性异常。"),
    "maintenance": ("unknown", "页面显示维护或服务暂不可用。"),
    "missing_or_retired": ("unknown", "配置的入口返回 404 或 410，入口可能已更改。"),
    "redirect_unverified": ("unknown", "跳转目标未在本入口已验证范围内，最终页面未观测。"),
    "redirect_incomplete": ("unknown", "跳转链未完成，最终页面未观测。"),
}


def bank_endpoint_risk(page, is_login):
    status = page["status"]
    if status == "http_ok":
        if page.get("HTTP") in (200, 203) and page.get("HTML有正文样本"):
            if is_login and page.get("HTML登录控件"):
                controls = "、".join(page["HTML登录控件"])
                return {"level": "low", "等级": "低", "依据": f"HTML 样本含{controls}，未观察到页面拦截。"}
            if not is_login and page.get("HTML有页面标题或主标题"):
                return {"level": "low", "等级": "低", "依据": "收到有标题的公开 HTML 页面，未观察到页面拦截。"}
        reason = ("收到 2xx，但静态样本未确认登录控件，可能需要浏览器渲染。" if is_login
                  else "收到 2xx，但样本不足以确认公开页面内容。")
        return {"level": "unknown", "等级": "未知", "依据": reason}
    level, reason = BANK_ENDPOINT_RISK.get(status, ("unknown", "收到其他 HTTP 响应，现有证据不足以分级。"))
    return {"level": level, "等级": BANK_RISK_LABELS[level], "依据": reason}


def bank_endpoint_evidence(page, is_login):
    code = page.get("HTTP")
    if page["status"] == "http_ok":
        response = "已返回 HTML" if page["HTML有正文样本"] else "已返回 2xx，未取得可读 HTML"
    elif code is None:
        response = "未取得最终 HTTP 响应"
    else:
        response = bank_response_label(page)
    evidence = {"请求结果": response}
    if is_login:
        controls = page.get("HTML登录控件", []) if page["status"] == "http_ok" else []
        evidence["静态登录控件"] = "、".join(controls) if controls else "未确认"
    return evidence


def bank_http_risk(page, graded_risk):
    if page["status"] == "http_ok" and page.get("HTTP") in (200, 203) and page["HTML有正文样本"]:
        return {"level": "low", "等级": "低", "依据": "匿名请求收到 HTML，未观察到 HTTP 层拒绝或验证页。"}
    return {**graded_risk}


def bank_site_row(name, group, entry_name, entry, home=None):
    is_login = entry_name == "匿名登录入口"
    entry["匿名访问风险"] = bank_endpoint_risk(entry, is_login=is_login)
    entry["观测证据"] = bank_endpoint_evidence(entry, is_login)
    entry["HTTP 层访问风险"] = bank_http_risk(entry, entry["匿名访问风险"])
    row = {"银行": name, "地区": group, entry_name: entry}
    risk = {"评估入口": entry_name, **entry["匿名访问风险"]}
    if home is not None:
        home["匿名访问风险"] = bank_endpoint_risk(home, is_login=False)
        home["观测证据"] = bank_endpoint_evidence(home, is_login=False)
        home["HTTP 层访问风险"] = bank_http_risk(home, home["匿名访问风险"])
        row["公开官网"] = home
        if (home["status"] != entry["status"] or home.get("HTTP") != entry.get("HTTP")
                or home["匿名访问风险"]["level"] != entry["匿名访问风险"]["level"]):
            risk["官网与登录入口对照"] = (f"官网 {bank_response_label(home)}，登录入口 {bank_response_label(entry)}。")
    return {**row, "匿名访问风险": risk, "HTTP 层访问风险": entry["HTTP 层访问风险"], "账户与交易风控": "未知"}


def bank_response_label(page):
    label = STATUS_ZH.get(page["status"], page["status"])
    return f"{label}（HTTP {page['HTTP']}）" if page.get("HTTP") is not None else label


def bank_report(region, custom, family, request=https_request):
    report = []
    for group, name, home, login in BANKS:
        if region not in ("all", group):
            continue
        allowed = {urlsplit(home).hostname, urlsplit(login).hostname}
        home_page = probe_page(home, family, allowed, request=request)
        login_page = probe_page(login, family, allowed, request=request)
        report.append(bank_site_row(name, group, "匿名登录入口", login_page, home=home_page))
    for name, url in custom:
        page = probe_page(url, family, {urlsplit(url).hostname}, request=request)
        report.append(bank_site_row(name, "自定义", "公开入口", page))
    return report


BANK_BROWSER_CHILD = r'''
import ipaddress
import json
import socket
import sys
from urllib.parse import urlsplit

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    print(json.dumps({"unavailable": "当前 Python 未安装 Playwright"}))
    sys.exit(0)

config = json.load(sys.stdin)

def public_host(host):
    if host not in verified:
        try:
            records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            addresses = [ipaddress.ip_address(record[4][0]) for record in records]
            verified[host] = bool(addresses) and all(ip.is_global and not ip.is_multicast for ip in addresses)
        except (OSError, ValueError, UnicodeError):
            verified[host] = False
    return verified[host]

def remember_page(row):
    allowed = set(row["hosts"])
    context = browser.new_context(accept_downloads=False, service_workers="block")
    try:
        def only_public_reads(route):
            request = route.request
            target = urlsplit(request.url)
            host = target.hostname
            if (request.method not in ("GET", "HEAD") or target.scheme != "https" or not host
                    or target.port not in (None, 443) or target.username or target.password
                    or (request.is_navigation_request() and host not in allowed) or not public_host(host)):
                route.abort()
            elif request.is_navigation_request():
                # Playwright routing may only see the first URL of an HTTP redirect chain.
                # Keep the browser request at the checked origin; HTTP preflight already reports redirects.
                try:
                    response = route.fetch(max_redirects=0, timeout=4500)
                except Exception:
                    route.abort()
                    return
                try:
                    if response.status in (301, 302, 303, 307, 308):
                        route.abort()
                    else:
                        route.fulfill(response=response)
                finally:
                    response.dispose()
            else:
                route.continue_()

        context.route("**/*", only_public_reads)
        page = context.new_page()
        last_document = {}

        def remember_response(response):
            request = response.request
            if request.resource_type == "document" and request.frame == page.main_frame:
                last_document.update(url=response.url, code=response.status,
                                     challenge=response.header_value("cf-mitigated") == "challenge")

        page.on("response", remember_response)
        # No clicks, no auth inputs, no downloads, no retry or alternate browser parameters after a block.
        page.goto(row["url"], wait_until="domcontentloaded", timeout=9000)
        page.wait_for_timeout(1200)
        final_url = urlsplit(page.url)
        if final_url.scheme != "https" or final_url.hostname not in allowed:
            return {"index": row["index"], "reason": "浏览器未停在本入口已核验的 HTTPS 主机"}
        document = last_document if last_document.get("url", "").split("#", 1)[0] == page.url.split("#", 1)[0] else {}
        observed = page.evaluate("""() => {
          const visible = e => e.getClientRects().length > 0 && getComputedStyle(e).visibility === 'visible' &&
                               !e.closest('[hidden],[aria-hidden=true]') && !e.disabled;
          const list = (s, f) => Array.from(document.querySelectorAll(s)).filter(visible).slice(0, 10).map(f);
          return {
            title: document.title.slice(0, 180),
            headings: list('h1', e => e.textContent.trim().slice(0, 180)),
            text: Boolean(document.body && document.body.innerText.trim()),
            password: list('input[type=password]:not([autocomplete=new-password])', Boolean).length > 0,
            passkey: list('input[autocomplete~=username][autocomplete~=webauthn]', Boolean).length > 0,
            buttons: list('button', e => (e.getAttribute('aria-label') || e.innerText).trim().slice(0, 160)),
            images: list('img[alt]', e => e.complete && e.naturalWidth > 0 ? e.alt.trim().slice(0, 160) : '')
          };
        }""")
        return {"index": row["index"], "host": final_url.hostname, "code": document.get("code"),
                "challenge": document.get("challenge"), **observed}
    except Exception as error:
        return {"index": row["index"], "error_type": type(error).__name__}
    finally:
        context.close()

try:
    with sync_playwright() as runtime:
        options = dict(headless=True, chromium_sandbox=True, timeout=9000,
                       args=["--disable-background-networking", "--disable-extensions", "--no-proxy-server", "--no-first-run"])
        if config.get("executable"):
            options["executable_path"] = config["executable"]
        browser = runtime.chromium.launch(**options)
        verified = {}
        try:
            rows = [remember_page(row) for row in config["targets"]]
        finally:
            browser.close()
        print(json.dumps({"rows": rows}))
except Exception as error:
    print(json.dumps({"unavailable": "无法启动带浏览器沙箱的 Chromium", "error_type": type(error).__name__}))
'''


def bank_browser_evidence(observed):
    reason = observed.get("reason") or observed.get("error_type")
    if reason:
        return result("unavailable", 原因=clean(reason))
    titles = [clean(observed.get("title") or ""), *string_list(observed.get("headings"))]
    signal_name = None
    if observed.get("challenge") is True:
        signal_name = CHALLENGE_HEADER
    else:
        for pattern, signal_text in ((CHALLENGE_HEADING, CHALLENGE_TITLE), (DENIAL_HEADING, DENIAL_TITLE),
                                     (MAINTENANCE_HEADING, MAINTENANCE_TITLE)):
            if any(pattern.search(title) for title in titles):
                signal_name = signal_text
                break
    controls = []
    if observed.get("password") is True:
        controls.append("可见密码输入控件")
    if observed.get("passkey") is True:
        controls.append("可见通行密钥输入控件")
    if all(any(QR_LOGIN_ACTION.fullmatch(text) for text in string_list(observed.get(key))) for key in ("buttons", "images")):
        controls.append("已渲染扫码登录控件")
    code = observed.get("code")
    status = classify_http(code, signal_name) if type(code) is int else "challenge" if signal_name in (
        CHALLENGE_HEADER, CHALLENGE_TITLE) else "denied" if signal_name == DENIAL_TITLE else "unavailable"
    assessment = bank_endpoint_risk({"status": status, "HTTP": code, "HTML登录控件": controls,
                                     "HTML有正文样本": bool(observed.get("text") or controls)}, is_login=True)
    if assessment["level"] == "low":
        assessment["依据"] = "隔离浏览器渲染后观测到" + "、".join(controls) + "。"
    return result(status, 主机=clean(observed.get("host") or ""), HTTP=code, 信号=signal_name,
                  已渲染登录控件=controls if status == "http_ok" else [], 可见页面正文=bool(observed.get("text")),
                  匿名浏览器访问风险=assessment,
                  范围="隔离的 Chromium 匿名页面观察。未点击、登录或提交数据。")


def bank_browser_run(targets):
    bubblewrap = shutil.which("bwrap")
    if not sys.platform.startswith("linux") or not bubblewrap:
        return skipped("渲染需 Linux 上已有 Bubblewrap 和 Playwright/Chromium"), []
    if os.geteuid() == 0:
        return skipped("当前为 root，浏览器模式保持 Chromium 沙箱，需要普通用户运行"), []
    executable = next((path for name in ("chromium", "google-chrome", "google-chrome-stable", "chromium-browser")
                       if (path := shutil.which(name))), None)
    browser_cache = os.environ.get("PLAYWRIGHT_BROWSERS_PATH") or str(
        Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "ms-playwright")
    # Read-only host mounts and a private tmpfs keep browser state out of the host's persistent filesystem.
    argv = [bubblewrap, "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-ipc", "--ro-bind", "/", "/",
            "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/dev/shm", "--chdir", "/tmp",
            "--unsetenv", "DISPLAY", "--unsetenv", "WAYLAND_DISPLAY", "--unsetenv", "DBUS_SESSION_BUS_ADDRESS",
            "--unsetenv", "SSH_AUTH_SOCK", "--unsetenv", "XAUTHORITY", "--unsetenv", "DBUS_SYSTEM_BUS_ADDRESS",
            *[argument for key in ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
              for argument in ("--unsetenv", key)],
            "--setenv", "XDG_CACHE_HOME", "/tmp/cache", "--setenv", "XDG_CONFIG_HOME", "/tmp/config",
            "--setenv", "XDG_RUNTIME_DIR", "/tmp", "--setenv", "TMPDIR", "/tmp",
            "--setenv", "PLAYWRIGHT_BROWSERS_PATH", browser_cache,
            sys.executable, "-B", "-c", BANK_BROWSER_CHILD]
    probe, data = run_json_tool(argv, 14 + 12 * len(targets), input_text=json.dumps({"targets": targets, "executable": executable}),
                                expose_error=False)
    if data is None:
        return {**probe, "原因": "隔离运行失败、系统限制命名空间，或浏览器超过时限"}, []
    if data.get("unavailable"):
        return skipped(clean(data["unavailable"])), []
    return result("ok"), as_list(data.get("rows"))


def bank_section(args, family, render_browser=bank_browser_run, request=https_request):
    rows = bank_report(args.bank_region, args.bank, family, request=request)
    report = {"边界": BANK_SCOPE, "风险规则": "HTTP 层低风险表示收到 HTML 且未观察到拦截。"
              "静态和浏览器的登录控件证据分别保留，高为拒绝，中为挑战或限速。", "站点": rows}
    finish_project(args, "banks", {"网络": {"银行": report}})
    begin_project(args, "bank-browser")
    configured = [(login, sorted({urlsplit(home).hostname, urlsplit(login).hostname}))
                  for group, _, home, login in BANKS if args.bank_region in ("all", group)]
    configured += [(url, [urlsplit(url).hostname]) for _, url in args.bank]
    tasks = []
    for idx, ((url, allowed), row) in enumerate(zip(configured, rows)):
        page = row[row["匿名访问风险"]["评估入口"]]
        if not args.bank_browser:
            row["浏览器渲染"] = skipped("按参数跳过")
        elif args.family != "auto":
            row["浏览器渲染"] = skipped("此项使用系统默认地址族，仅在 --family auto 时运行")
        elif page["status"] != "http_ok":
            row["浏览器渲染"] = skipped("前置匿名请求未正常完成，保留已有响应")
        elif len(tasks) >= 8:
            row["浏览器渲染"] = skipped("本轮浏览器观测上限为 8 个入口")
        else:
            tasks.append({"index": idx, "url": url, "hosts": allowed})
    if tasks:
        started, observed = render_browser(tasks)
        by_index = {row.get("index"): row for row in observed if isinstance(row, dict)}
        for target in tasks:
            idx = target["index"]
            rows[idx]["浏览器渲染"] = (bank_browser_evidence(by_index[idx]) if idx in by_index else
                                         started if started["status"] != "ok" else result("unavailable", 原因="缺少该入口的浏览器观测"))
    return report


def json_payload(detail, body):
    if detail["status"] != "ok" or detail.get("HTTP") != 200:
        return None
    try:
        value = json.loads(body)
        return value if isinstance(value, dict) else None
    except (ValueError, UnicodeError):
        return None


def canonical_ip(value, version=0):
    try:
        address = ipaddress.ip_address(value) if isinstance(value, str) and "%" not in value else None
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return None
    if address is not None and (not version or address.version == version) and public_ip(address):
        return str(address)
    return None


def egress(family, request=https_request):
    version = 4 if family == socket.AF_INET else 6
    trace, _, body = request("https://www.cloudflare.com/cdn-cgi/trace", family, limit=4096)
    data = proc_kv(body.decode("utf-8", "replace"), "=") if trace["status"] == "ok" and trace.get("HTTP") == 200 else {}
    cf_ip = canonical_ip(data.get("ip"), version)
    ipify_host = "api.ipify.org" if version == 4 else "api6.ipify.org"
    echo, _, body = request(f"https://{ipify_host}/", family, limit=128)
    echo_ip = canonical_ip(body.decode("ascii", "replace").strip(), version) if echo["status"] == "ok" and echo.get("HTTP") == 200 else None
    checks = {"Cloudflare": {"地址": cf_ip, "探测": trace}, "ipify": {"地址": echo_ip, "探测": echo}}
    addresses = list(dict.fromkeys(ip for ip in (cf_ip, echo_ip) if ip))
    by_count = {0: "unavailable", 1: "partial", 2: "inconsistent"}
    status = "ok" if cf_ip and cf_ip == echo_ip else by_count[len(addresses)]
    return result(status, 出口IP=addresses[0] if addresses else None, 出口候选=addresses, 出口观测=checks,
                  Cloudflare边缘点=clean(data.get("colo", "")), 来源地区提示=clean(data.get("loc", "")))


def ipwho_profile(address, family, request):
    lookup, _, body = request("https://ipwho.is/" + address, family)
    meta = json_payload(lookup, body)
    if not meta or meta.get("success") is not True or canonical_ip(meta.get("ip")) != address:
        return result("unavailable", 请求=lookup)
    conn = as_dict(meta.get("connection"))
    return result("ok", 国家地区=country_code(meta.get("country_code")), 城市=clean(meta.get("city") or ""),
                  ASN=asn_number(conn.get("asn")), 运营商=clean(conn.get("isp") or ""), 组织=clean(conn.get("org") or ""))


def as_dict(value):
    return value if isinstance(value, dict) else {}


def as_list(value):
    return value if isinstance(value, list) else []


def country_code(value):
    return value.upper() if isinstance(value, str) and re.fullmatch(r"[A-Za-z]{2}", value) and value.upper() != "ZZ" else None


def asn_number(value):
    match = re.fullmatch(r"(?:AS)?([0-9]{1,10})", str(value), re.I)
    return int(match.group(1)) if match and 0 < int(match.group(1)) < 4294967295 else None


def ip2location_profile(address, family, request):
    query = urlencode({"ip": address, "format": "json"})
    detail, _, body = request("https://api.ip2location.io/?" + query, family)
    meta = json_payload(detail, body)
    if not meta or canonical_ip(meta.get("ip")) != address:
        return result("unavailable", 请求=detail, 开放代理="未知")
    proxy = meta.get("is_proxy")
    proxy_result = "listed" if proxy is True else "not_listed" if proxy is False else "unavailable"
    return result("ok" if proxy_result != "unavailable" else "partial", 国家地区=country_code(meta.get("country_code")),
                  城市=clean(meta.get("city_name") or ""), ASN=asn_number(meta.get("asn")),
                  组织=clean(meta.get("as") or ""), 开放代理=result(proxy_result),
                  说明="免密钥响应的代理字段只按开放代理线索解读。")


def proxycheck_profile(address, family, request):
    detail, _, body = request(f"https://proxycheck.io/v3/{address}?tag=0", family, headers={"Accept": "application/json"})
    data = json_payload(detail, body) or {}
    api_status = data.get("status")
    if api_status not in ("ok", "warning"):
        return result("unavailable", 请求=detail, API状态=clean(api_status or "") or None)
    row = next((row for key, row in data.items() if canonical_ip(key) == address), None)
    if not isinstance(row, dict):
        return result("unavailable", 请求=detail, API状态=api_status, 原因="响应没有此 IP 的数据")
    detections = as_dict(row.get("detections"))
    flags = {name: detections.get(key) if type(detections.get(key)) is bool else None for key, name in (
        ("proxy", "代理"), ("vpn", "VPN"), ("tor", "Tor"), ("anonymous", "匿名化"),
        ("hosting", "托管"), ("compromised", "疑似失陷"), ("scraper", "抓取流量"))}

    def score(key):
        value = detections.get(key)
        return value if type(value) is int and 0 <= value <= 100 else None

    network = as_dict(row.get("network"))
    location = as_dict(row.get("location"))
    operator = as_dict(row.get("operator"))
    attack_history = {clean(key, 60): value for key, value in as_dict(row.get("attack_history")).items()
                      if type(value) is int and value > 0}
    state = "ok" if any(value is not None for value in flags.values()) else "partial"
    return result(state, API状态=api_status, 标记=flags, 供应商风险分_0至100=score("risk"),
                  供应商检测置信度_0至100=score("confidence"), 网络类型=clean(network.get("type") or "") or None,
                  ASN=asn_number(network.get("asn")), 组织=clean(network.get("organisation") or ""),
                  国家地区=country_code(location.get("country_code") or location.get("isocode")),
                  运营方=clean(operator.get("name") or "") or None, 运营方服务=string_list(operator.get("services")),
                  供应商攻击记录=attack_history, 说明="分数与分类来自 Proxycheck.io。机房属性会影响其分数。")


def ripe_lookup(endpoint, family, request, **params):
    url = f"https://stat.ripe.net/data/{endpoint}/data.json?" + urlencode(params)
    detail, _, body = request(url, family)
    envelope = json_payload(detail, body)
    return as_dict((envelope or {}).get("data")) if (envelope or {}).get("status") == "ok" else {}, detail


def bgp_profile(address, family, request):
    data, detail = ripe_lookup("network-info", family, request, resource=address)
    origins = sorted({number for value in as_list(data.get("asns")) if (number := asn_number(value))})
    try:
        prefix = ipaddress.ip_network(data.get("prefix") or "")
        valid = ipaddress.ip_address(address) in prefix
    except ValueError:
        valid = False
    if not valid or not origins:
        return result("unavailable", 请求=detail, 原因="RIPE RIS 未返回有效的覆盖前缀和起源 ASN")
    validations = []
    for origin in origins[:3]:
        rpki, request_info = ripe_lookup("rpki-validation", family, request, resource=origin, prefix=str(prefix))
        state = rpki.get("status")
        if state in ("valid", "invalid_asn", "invalid_length", "unknown"):
            validations.append(result("ok", ASN=origin, 验证=state))
        else:
            validations.append(result("unavailable", ASN=origin, 请求=request_info))
    primary = origins[0]
    overview, _ = ripe_lookup("as-overview", family, request, resource=f"AS{primary}")
    identity = {}
    # Validate the returned resource before presenting its holder or registry.
    if asn_number(overview.get("resource")) == primary:
        holder = overview.get("holder")
        registry = as_dict(overview.get("block")).get("name")
        if isinstance(holder, str) and holder.strip():
            identity["ASN登记组织"] = clean(holder, 90)
        if isinstance(registry, str) and registry.strip():
            identity["ASN分配机构"] = clean(registry, 60)
    return result("ok", BGP前缀=str(prefix), 起源ASN=origins, RPKI=validations,
                  未验证起源数=max(0, len(origins) - len(validations)), **identity)


def doh_records(name, record_type, family, request):
    # DNSBL 仍通过系统配置的解析器，公开 ASN 归属使用 TXT。
    query = urlencode({"name": name, "type": record_type})
    detail, _, body = request("https://cloudflare-dns.com/dns-query?" + query, family,
                              headers={"Accept": "application/dns-json"})
    data = json_payload(detail, body) or {}
    answers = [item.get("data") for item in as_list(data.get("Answer"))
               if isinstance(item, dict) and item.get("type") == record_type and isinstance(item.get("data"), str)]
    return data.get("Status"), answers


def ptr_profile(address, family, request):
    ip = ipaddress.ip_address(address)
    state, names = doh_records(ip.reverse_pointer, 12, family, request)
    if state not in (0, 3):
        return result("unavailable", DNS响应码=state)
    names = list(dict.fromkeys(name.rstrip(".").lower() for name in names if valid_domain(name.rstrip("."))))[:4]
    matches = []
    for name in names:
        state, forward = doh_records(name, 1 if ip.version == 4 else 28, family, request)
        confirmed = any(canonical_ip(item) == address for item in forward) if state in (0, 3) else None
        matches.append({"PTR": name, "正向解析回原IP": confirmed, "DNS响应码": state})
    return result("ok", 反向DNS=matches, 说明="PTR 缺失或名称像住宅网，只能作为命名线索。")


def provider_token(name):
    value = os.environ.get(name, "").strip()
    return value if re.fullmatch(r"[!-~]{1,1024}", value) else None


def spur_profile(address, family, request, token):
    if not token:
        return skipped("未配置 Spur Context API 授权，专有代理服务和共享客户端行为未知")
    detail, _, body = request("https://api.spur.us/v2/context/" + address, family,
                              headers={"Token": token, "Accept": "application/json"})
    data = json_payload(detail, body)
    if not data or canonical_ip(data.get("ip")) != address:
        return result("unavailable", 请求=detail)
    client = as_dict(data.get("client"))
    location = as_dict(data.get("location"))
    tunnels = [{"类型": clean(item.get("type") or ""), "运营方": clean(item.get("operator") or ""),
                "匿名": item.get("anonymous") is True} for item in as_list(data.get("tunnels"))[:20]
               if isinstance(item, dict) and item]
    return result("ok", 基础设施=clean(data.get("infrastructure") or ""), 国家地区=country_code(location.get("country")),
                  城市=clean(location.get("city") or ""), 隧道=tunnels, 客户端代理=string_list(client.get("proxies")),
                  客户端行为=string_list(client.get("behaviors")), 风险标签=string_list(data.get("risks")),
                  服务=string_list(data.get("services")), 观测客户端数=client.get("count") if type(client.get("count")) is int else None)


def string_list(value):
    return [clean(item, 80) for item in as_list(value)[:25] if isinstance(item, str) and item]


def iplocate_profile(address, family, request, token):
    if not token:
        return skipped("未配置 IPLocate API 授权")
    detail, _, body = request("https://iplocate.io/api/lookup/" + address, family,
                              headers={"X-API-Key": token, "Accept": "application/json"})
    data = json_payload(detail, body)
    if not data or canonical_ip(data.get("ip")) != address:
        return result("unavailable", 请求=detail)
    privacy = as_dict(data.get("privacy"))
    indicators = {label: privacy.get(key) if type(privacy.get(key)) is bool else None for key, label in (
        ("is_hosting", "托管"), ("is_proxy", "代理"), ("is_tor", "Tor"), ("is_vpn", "VPN"),
        ("is_icloud_relay", "苹果中继"), ("is_abuser", "滥用"))}
    return result("ok" if any(value is not None for value in indicators.values()) else "partial",
                  国家地区=country_code(data.get("country_code")), 城市=clean(data.get("city") or ""), 标记=indicators)


def dns_sample(family):
    name = "www.cloudflare.com"
    start = time.monotonic()
    try:
        records = resolve(name, 443, socket.AF_UNSPEC, NET_TIMEOUT)
        addresses = list(dict.fromkeys(r[4][0] for r in records))
        usable = sum(public_ip(address) for address in addresses)
        local = result("ok" if usable else "partial" if addresses else "unavailable", 耗时_ms=monotonic_ms(start),
                       地址=addresses, 公网地址数=usable, **(
                           {"原因": "系统 DNS 只返回非公网解析结果"} if addresses and not usable else {}))
    except (OSError, UnicodeError) as exc:
        local = result("unavailable", 耗时_ms=monotonic_ms(start), 错误类型=type(exc).__name__)
    comparisons = {"系统DNS": local}
    for kind, code in (("A", 1), ("AAAA", 28)):
        query = urlencode({"name": name, "type": kind})
        start = time.monotonic()
        detail, _, body = https_request("https://cloudflare-dns.com/dns-query?" + query, family,
                                        limit=8192, headers={"Accept": "application/dns-json"})
        data = json_payload(detail, body)
        records = (data or {}).get("Answer")
        answers = [clean(item.get("data", "")) for item in (records if isinstance(records, list) else [])
                   if isinstance(item, dict) and item.get("type") == code]
        comparisons["Cloudflare_DoH_" + kind] = result("ok" if answers else "unavailable", 地址=answers, 耗时_ms=monotonic_ms(start),
                                                       DNS响应码=(data or {}).get("Status"), 请求=detail)
    return {"样本域名": name, "说明": "DNS/CDN 的答案可能随递归器和位置变化。DoH 连接本身使用系统 DNS。",
            **comparisons}


def dns_report(family, rounds=1):
    samples = [dns_sample(family) for _ in range(rounds)]
    if rounds == 1:
        return samples[0]
    report = dict(samples[0])
    for name, row in samples[0].items():
        if not isinstance(row, dict):
            continue
        attempts = [sample[name] for sample in samples]
        timings = []
        for attempt in attempts:
            if attempt["status"] == "ok":
                timing = attempt.get("耗时_ms", attempt.get("请求", {}).get("已耗时_ms"))
                if timing is not None:
                    timings.append(timing)
        report[name] = result(combined_status(attempts), 计划轮数=rounds,
                              成功轮数=sum(attempt["status"] == "ok" for attempt in attempts),
                              地址=list(dict.fromkeys(address for attempt in attempts for address in attempt.get("地址", []))),
                              耗时分布_ms=distribution(timings), 轮次=attempts,
                              **({"原因": next(row["原因"] for row in attempts if row.get("原因"))}
                                 if any(row.get("原因") for row in attempts) and not timings else {}))
    report["说明"] += " 重复查询同一名称，结果含缓存影响。"
    return report


def dnsbl_query(name):
    probe = run_tool(["dig", "-r", "+time=2", "+tries=1", "+noall", "+comments", "+answer", "-q", name, "-t", "A"], 4)
    if probe["status"] == "skipped":
        # NSS 不暴露 DNS 响应码。已知正反样本通过后，才使用其无地址结果。
        try:
            records = resolve(name, 25, socket.AF_INET, 4)
        except socket.gaierror as exc:
            no_address = (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME))
            return "NSS", "NO_A" if exc.errno in no_address else None, []
        except OSError:
            return "NSS", None, []
        return "NSS", "NOERROR", sorted({row[4][0] for row in records})
    output = "\n".join(probe.get("输出", []))
    header = re.search(r"\bstatus: ([A-Z]+)", output)
    answers = sorted(set(re.findall(r"\bIN A ([0-9.]+)\s*$", output, re.M)))
    return "DNS", header.group(1) if header else None, answers


ZEN_CODES = {"127.0.0.2": "SBL", "127.0.0.3": "CSS", "127.0.0.4": "XBL", "127.0.0.5": "XBL",
             "127.0.0.6": "XBL", "127.0.0.7": "XBL", "127.0.0.9": "DROP",
             "127.0.0.10": "PBL", "127.0.0.11": "PBL"}


def zen_controls(query=dnsbl_query):
    mode, state, answers = query("2.0.0.127.zen.spamhaus.org.")
    positive = state == "NOERROR" and "127.0.0.2" in answers and all(answer in ZEN_CODES for answer in answers)
    if not positive:
        return result("unavailable", 查询方式=mode, 控制返回=answers, 控制状态=state, 原因="已知列入样本未通过")
    mode, state, answers = query("1.0.0.127.zen.spamhaus.org.")
    if state not in ("NXDOMAIN", "NO_A") or answers:
        return result("unavailable", 查询方式=mode, 控制返回=answers, 控制状态=state, 原因="已知未列入样本未通过")
    return result("ok", 查询方式=mode, 验证="已知列入与未列入样本均通过")


def zen_reputation(address, control, query=dnsbl_query):
    if control["status"] != "ok":
        return result("unavailable", 控制查询=control)
    name = ipaddress.ip_address(address).reverse_pointer.rsplit(".", 2)[0] + ".zen.spamhaus.org."
    mode, state, answers = query(name)
    if state == "NOERROR" and answers and all(code in ZEN_CODES for code in answers):
        verdict = "listed"
    elif state in ("NXDOMAIN", "NO_A") and not answers:
        verdict = "not_listed"
    else:
        verdict = "unavailable"
    return result(verdict, 查询方式=mode, DNS响应码=state, 返回地址=answers,
                  子名单=sorted({ZEN_CODES[code] for code in answers if code in ZEN_CODES}),
                  说明="PBL 只表示邮件直发策略。127.255.255.* 响应是查询错误。")


def feed_document(feed, family, request):
    limit = feed.limit_mib * MIB
    detail, headers, body = request(feed.url, family, timeout=22, limit=limit + 1,
                                    headers={"Accept-Encoding": "gzip, identity"}, raw_response=True)
    if detail["status"] != "ok" or detail.get("HTTP") != 200:
        return result("unavailable", 请求=detail), b""
    meta = {"HTTP最后修改": clean(headers.get("last-modified") or "") or None}
    length = headers.get("content-length") or ""
    if len(body) > limit or (length.isdigit() and int(length) != len(body)):
        return result("unavailable", **meta, 原因="数据超过上限或未完整接收"), b""
    encoding = (headers.get("content-encoding") or "identity").casefold()
    if encoding == "gzip" or body.startswith(b"\x1f\x8b"):
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
                body = stream.read(limit + 1)
        except (OSError, EOFError, ValueError, zlib.error):
            return result("unavailable", **meta, 原因="无法完整解压来源数据"), b""
    elif encoding != "identity":
        return result("unavailable", **meta, 原因="不支持的数据压缩格式"), b""
    if len(body) > limit:
        return result("unavailable", **meta, 原因="解压后超过读取上限"), b""
    return result("ok", **meta), body


def feed_timestamp(value):
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return datetime.fromtimestamp(value, timezone.utc)
        if isinstance(value, str) and value.strip():
            try:
                timestamp = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
            except ValueError:
                if re.fullmatch(r"\d{4}(?:-\d{2}){5}", value):
                    timestamp = datetime.strptime(value, "%Y-%m-%d-%H-%M-%S")
                else:
                    timestamp = parsedate_to_datetime(value)
            return timestamp.replace(tzinfo=timezone.utc) if timestamp.tzinfo is None else timestamp.astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError, TypeError):
        pass
    return None


def feed_items(feed, body, meta):
    """Yield only the lookup key and the source's explanation for that row."""
    if feed.layout in ("aws", "gcp"):
        data = json.loads(body)
        if not isinstance(data, dict):
            raise ValueError("需要对象")
        meta["源发布时间"] = data.get("createDate") or data.get("creationTime")
        for row in as_list(data.get("prefixes")) + as_list(data.get("ipv6_prefixes")):
            row = as_dict(row)
            prefix = row.get("ip_prefix") or row.get("ipv6_prefix") or row.get("ipv4Prefix") or row.get("ipv6Prefix")
            yield prefix, clean(f"{row.get('service', '')} {row.get('region', row.get('scope', ''))}")
        return
    for raw in io.BytesIO(body):
        if len(raw) > 4096:
            raise ValueError("单行超过读取上限")
        line = raw.decode("utf-8").strip().lstrip("\ufeff")
        if not line or line.startswith(("#", ";")):
            if feed.layout == "ipsum" and line.startswith("# Last update:"):
                meta["源发布时间"] = line.split(":", 1)[1].strip()
            continue
        if feed.layout in ("drop", "asn"):
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("需要对象")
            if row.get("type") or "timestamp" in row:
                meta.update(源发布时间=row.get("timestamp"), 数据版权=clean(row.get("copyright") or ""))
                continue
            key = "asn" if feed.layout == "asn" else "cidr"
            yield row.get(key), clean(row.get("sblid") or row.get("asname") or "")
        elif feed.layout == "ipsum":
            parts = line.split()
            if len(parts) != 2 or not parts[1].isascii() or not parts[1].isdigit() or len(parts[1]) > 3 or int(parts[1]) < 1:
                raise ValueError("无效的 IPsum 计数")
            yield parts[0], int(parts[1])
        elif feed.layout == "apple":
            prefix = line.split(",", 1)[0].strip('"')
            if prefix.casefold() not in ("ip prefix", "ip_prefix", "network", "cidr", "prefix"):
                yield prefix, "Apple 公布的中继出口网段"
        else:
            yield line, None


def scan_feed(feed, addresses, origins, family, request, now):
    fetched, body = feed_document(feed, family, request)
    primary_failure = None
    if fetched["status"] != "ok" and feed.fallback_url:
        primary_failure = {"URL": feed.url, **fetched}
        feed = replace(feed, url=feed.fallback_url)
        fetched, body = feed_document(feed, family, request)
    common = {"来源": feed.name, "来源URL": feed.url, "采集时间_UTC": now.isoformat(),
              **{key: value for key, value in fetched.items() if key != "status"}}
    if primary_failure:
        common["主地址失败"] = primary_failure
    if fetched["status"] != "ok":
        return result("unavailable", **common), {}, Counter()
    matches, counts = {}, Counter()
    meta = {}
    addresses = tuple(ipaddress.ip_address(address) for address in addresses)
    exact = {str(address) for address in addresses}
    invalid = 0
    try:
        for entry, note in feed_items(feed, body, meta):
            if feed.layout == "asn":
                number = asn_number(entry)
                if number is None:
                    invalid += 1
                    continue
                counts[0] += 1
                if number in origins:
                    matches[number] = [{"ASN": number, "来源记录": note}]
                continue
            try:
                if not isinstance(entry, str):
                    raise ValueError("缺少 IP 条目")
                if feed.layout in ("address", "ipsum"):
                    ip = ipaddress.ip_address(entry)
                    key = str(ip)
                    counts[ip.version] += 1
                    if key in exact:
                        matches[key] = [{"IP": key, **({"来源名单数": note} if note else {})}]
                    continue
                if "/" not in entry:
                    raise ValueError("需要显式 CIDR")
                network = ipaddress.ip_network(entry)
            except ValueError:
                invalid += 1
                continue
            counts[network.version] += 1
            for address in addresses:
                if address.version == network.version and address in network:
                    rows = matches.setdefault(str(address), [])
                    hit = {"网段": str(network), "来源记录": note, "前缀长度": network.prefixlen}
                    if hit not in rows:
                        rows.append(hit)
                        rows.sort(key=lambda row: row["前缀长度"], reverse=True)
                        del rows[4:]
    except (TypeError, ValueError, UnicodeError) as exc:
        return result("unavailable", **common, 原因=f"数据格式无法验证 ({type(exc).__name__})"), {}, Counter()
    published = feed_timestamp(meta.get("源发布时间")) or feed_timestamp(fetched.get("HTTP最后修改"))
    common.update(源更新时间_UTC=published.isoformat() if published else None)
    if meta.get("数据版权"):
        common["数据版权"] = meta["数据版权"]
    if not counts or invalid > max(3, sum(counts.values()) // 100):
        return result("unavailable", **common, 原因="缺少有效条目或解析错误过多", 无效行数=invalid), {}, Counter()
    if published is None and feed.layout in ("drop", "asn", "ipsum"):
        return result("unavailable", **common, 原因="来源更新时间缺失"), {}, counts
    if published and feed.max_age_hours:
        age_hours = (now - published).total_seconds() / 3600
        if age_hours > feed.max_age_hours or age_hours < -6:
            return result("stale", **common, 数据年龄_小时=round(age_hours, 1)), {}, counts
    return result("ok", **common, 解析条目数=sum(counts.values())), matches, counts


def feed_result(feed, scan, address, bgp):
    info, matches, counts = scan
    if info["status"] != "ok":
        return info
    if feed.layout == "asn":
        origins = bgp.get("起源ASN", [])
        if not origins:
            return result("unavailable", 来源=feed.name, 原因="未取得 BGP 起源 ASN")
        hits = [hit for origin in origins for hit in matches.get(origin, [])]
    else:
        if not counts[ipaddress.ip_address(address).version]:
            return result("unsupported", 来源=feed.name, 原因="本次数据未包含此地址族的有效条目")
        hits = matches.get(address, [])
    return {**info, "status": "listed" if hits else "not_listed", "命中详情": hits}


def evidence_coverage(successful, zen, providers, egress_state, geography, bgp):
    def checked(*prefixes):
        return [name for name in successful if name.startswith(prefixes)]

    def coverage(names, enough, scope):
        return result("ok" if enough else "partial" if names else "unavailable", 来源=names, 可支持判断=scope)

    abuse = checked("Blocklist.de", "IPsum")
    prefixes = checked("Spamhaus DROP IPv")
    asns = checked("Spamhaus ASN-DROP")
    mail = ["Spamhaus ZEN"] if zen["status"] in ("listed", "not_listed") else []
    proxies = checked("X4BNet VPN", "Apple iCloud", "Tor Project")
    proxycheck = providers["Proxycheck.io"]
    api_proxy = []
    for name in ("Proxycheck.io", "IPLocate"):
        flags = providers[name].get("标记", {})
        if all(type(flags.get(field)) is bool for field in ("代理", "VPN", "Tor")):
            api_proxy.append(name)
    open_proxy = as_dict(providers["IP2Location.io"].get("开放代理")).get("status") in ("listed", "not_listed")
    if open_proxy:
        proxies.append("IP2Location.io 开放代理")
    if providers["Spur"]["status"] == "ok":
        api_proxy.append("Spur")
    anonymity_checked = bool(api_proxy or (open_proxy and checked("X4BNet VPN")))
    hosting = checked("X4BNet 托管", "AWS 官方", "Google Cloud 官方")
    if proxycheck.get("网络类型") or type(proxycheck.get("标记", {}).get("托管")) is bool:
        hosting.append("Proxycheck.io")
    if type(providers["IPLocate"].get("标记", {}).get("托管")) is bool:
        hosting.append("IPLocate")
    if providers["Spur"].get("基础设施"):
        hosting.append("Spur")
    locations = list(geography["各来源国家地区"])
    has_bgp = bgp["status"] == "ok"
    validated = {row["ASN"] for row in bgp.get("RPKI", []) if row.get("status") == "ok"}
    origins = set(bgp.get("起源ASN", []))
    return {
        "出口观测": coverage(["Cloudflare / ipify"] if egress_state == "ok" else ["可用的回显响应"],
                             egress_state in ("ok", "inconsistent"), "已观测的地址及回显站一致性。"),
        "近期IP滥用": coverage(abuse, bool(abuse), "至少一个近期滥用数据源中的命中情况。"),
        "网段威胁名单": coverage(prefixes, bool(prefixes), "公开 DROP 网段名单命中情况。"),
        "起源ASN威胁名单": coverage(asns, bool(asns), "观测到的 BGP 起源 ASN 在 ASN-DROP 中的命中情况。"),
        "邮件信誉": coverage(mail, bool(mail), "通过控制查询后，核对 ZEN 邮件子名单。"),
        "代理与中继": coverage(api_proxy + proxies, anonymity_checked, "已查供应商和公开名单观测到的代理、VPN、Tor 或中继。"),
        "机房与托管": coverage(hosting, bool(hosting), "已查云厂商和数据库中的托管归属线索。"),
        "地理位置": coverage(locations, len(locations) >= 2, "地理库或回显站的国家地区及分歧。"),
        "路由与验证": coverage((["RIPE RIS"] if has_bgp else []) + (["RIPE RPKI"] if validated else []),
                              bool(has_bgp and origins and origins <= validated), "起源路由和已返回的 RPKI 状态。"),
    }


def strict_ip_summary(sources, zen, providers, egress_state, geography, bgp):
    abuse, relay, hosting = [], [], []
    for name, row in sources.items():
        if row["status"] != "listed":
            continue
        if name.startswith(("Spamhaus", "Blocklist.de", "IPsum")):
            abuse.append(name)
        elif name.startswith(("Tor Project", "Apple", "X4BNet VPN")):
            relay.append(name)
        else:
            hosting.append(name)
    if zen["status"] == "listed" and set(zen.get("子名单", [])) - {"PBL"}:
        abuse.append("Spamhaus ZEN " + "/".join(zen["子名单"]))
    ip2location, spur, iplocate = (providers[name] for name in ("IP2Location.io", "Spur", "IPLocate"))
    proxycheck = providers["Proxycheck.io"]
    if as_dict(ip2location.get("开放代理")).get("status") == "listed":
        relay.append("IP2Location.io 观察到开放代理标记")
    if spur.get("客户端代理") or any(tunnel["匿名"] for tunnel in spur.get("隧道", [])):
        relay.append("Spur 客户端代理或匿名隧道")
    if spur.get("基础设施") == "DATACENTER":
        hosting.append("Spur 基础设施分类")
    privacy = iplocate.get("标记", {})
    relay_types = [label for label in ("代理", "Tor", "VPN", "苹果中继") if privacy.get(label) is True]
    if relay_types:
        relay.append("IPLocate " + "/".join(relay_types))
    if privacy.get("托管") is True:
        hosting.append("IPLocate 托管标记")
    if privacy.get("滥用") is True:
        abuse.append("IPLocate 滥用标记")
    proxy_flags = proxycheck.get("标记", {})
    proxy_types = [name for name in ("代理", "VPN", "Tor", "匿名化") if proxy_flags.get(name) is True]
    if proxy_types:
        relay.append("Proxycheck.io " + "/".join(proxy_types))
    if proxy_flags.get("托管") is True or proxycheck.get("网络类型") == "Hosting":
        hosting.append("Proxycheck.io 托管分类")

    successful = [name for name, row in sources.items() if row["status"] in ("listed", "not_listed")]
    incomplete = [name for name, row in sources.items() if row["status"] in ("unavailable", "stale", "skipped")]
    if zen["status"] not in ("listed", "not_listed"):
        incomplete.append("Spamhaus ZEN")
    if as_dict(ip2location.get("开放代理")).get("status") not in ("listed", "not_listed"):
        incomplete.append("IP2Location.io 开放代理")
    if proxycheck["status"] != "ok":
        incomplete.append("Proxycheck.io 代理与风险分类")
    coverage = evidence_coverage(successful, zen, providers, egress_state, geography, bgp)
    recent_covered = coverage["近期IP滥用"]["status"] == "ok"
    anonymity_covered = coverage["代理与中继"]["status"] == "ok"
    conflicts = []
    if egress_state == "inconsistent":
        conflicts.append("两个回显站观察到不同出口，已逐个查询")
    if geography["是否存在国家地区分歧"]:
        conflicts.append("地区来源不一致")
    if any(row.get("验证", "").startswith("invalid_") for row in bgp.get("RPKI", [])):
        conflicts.append("RPKI 起源或前缀长度验证失败")
    if proxy_flags.get("疑似失陷") is True:
        conflicts.append("Proxycheck.io 有疑似失陷分类")
    if hosting and proxycheck.get("网络类型") == "Residential":
        conflicts.append("Proxycheck.io 标为住宅，但另有机房或托管证据")
    spur_risks = spur.get("风险标签", [])
    if abuse or relay:
        verdict = "存在名单或代理关联信号"
    elif spur_risks or conflicts:
        verdict = "存在风险标签或归属异常，需留意"
    elif hosting:
        verdict = "有机房或托管关联，已查近期名单未见命中" if recent_covered else "有机房或托管关联，近期滥用名单未核实"
    elif zen["status"] == "listed":
        verdict = "观察到邮件直发策略名单命中"
    elif recent_covered and anonymity_covered:
        verdict = "已核查的近期滥用与代理来源未见命中，未公开行为未知"
    elif recent_covered:
        verdict = "已查近期滥用名单未见命中，代理覆盖有限"
    elif anonymity_covered:
        verdict = "已查代理来源未见关联，近期滥用名单未核实"
    else:
        verdict = "近期滥用名单或代理的可用观测不足，按分项结果解读"
    return {"结论": verdict, "滥用与威胁证据": abuse, "代理与中继证据": relay, "机房托管证据": hosting,
            "其他需留意的信号": conflicts, "Spur风险标签": spur_risks,
            "Proxycheck网络分类": proxycheck.get("网络类型"),
            "Proxycheck风险分_0至100": proxycheck.get("供应商风险分_0至100"),
            "邮件仅PBL": zen.get("子名单") == ["PBL"],
            "公开名单成功核对数": len(successful), "公开名单成功核对": successful, "数据缺失": incomplete,
            "分项数据覆盖": coverage,
            "住宅与共享代理": "仅汇报观测到的标签，公开名单和开放代理查询无法验证住宅或排除共享代理。",
            "无统一纯净度百分比": "单站屏蔽、名单命中、托管属性和归属差异各有独立含义。"}


def geography_report(egress_row, address, providers):
    countries = {name: row["国家地区"] for name, row in providers.items() if row.get("国家地区")}
    if egress_row["出口观测"]["Cloudflare"]["地址"] == address:
        country = country_code(egress_row.get("来源地区提示"))
        if country:
            countries["Cloudflare 回显"] = country
    return {"各来源国家地区": countries, "是否存在国家地区分歧": len(set(countries.values())) > 1,
            "说明": "地理库和回显站提供各自估计，边缘节点位置与实际所在地可能不同。"}


def checked_egress_families(family):
    return [entry for entry in EGRESS_FAMILIES if family in (socket.AF_UNSPEC, entry[1])]


def ip_quality_report(egresses, family, include_drop=True, request=https_request, dnsbl=dnsbl_query, now=None,
                      use_credentials=True, feed_cap=24, workers=6):
    now = now or datetime.now(timezone.utc)
    owners = {address: (label, row) for label, row in egresses.items() for address in row.get("出口候选", [])}
    if not owners:
        return result("unavailable", 原因="未观测到公网出口地址", 出口列表=[])
    versions = {ipaddress.ip_address(address).version for address in owners}
    feeds = [replace(feed, limit_mib=min(feed.limit_mib, feed_cap)) for feed in reputation_feeds(versions, include_drop)]
    spur_token = provider_token("SPUR_TOKEN") if use_credentials else None
    locate_token = provider_token("IPLOCATE_API_KEY") if use_credentials else None
    rows = []
    # Separate feed workers from provider lookups, cap overlapping buffers and decompression.
    with ThreadPoolExecutor(max_workers=workers) as pool, ThreadPoolExecutor(max_workers=1 if feed_cap < 24 else 2) as feed_pool:
        controls = pool.submit(zen_controls, dnsbl)
        jobs = {
            address: {
                "BGP": pool.submit(bgp_profile, address, family, request),
                "IPWho": pool.submit(ipwho_profile, address, family, request),
                "IP2Location.io": pool.submit(ip2location_profile, address, family, request),
                "Proxycheck.io": pool.submit(proxycheck_profile, address, family, request),
                "PTR": pool.submit(ptr_profile, address, family, request),
                "Spur": pool.submit(spur_profile, address, family, request, spur_token),
                "IPLocate": pool.submit(iplocate_profile, address, family, request, locate_token),
            } for address in owners
        }
        scans = {feed: feed_pool.submit(scan_feed, feed, owners, set(), family, request, now)
                 for feed in feeds if feed.layout != "asn"}
        bgps = {address: address_jobs["BGP"].result() for address, address_jobs in jobs.items()}
        origins = {origin for bgp in bgps.values() for origin in bgp.get("起源ASN", [])}
        for feed in feeds:
            if feed.layout == "asn" and origins:
                scans[feed] = feed_pool.submit(scan_feed, feed, (), origins, family, request, now)
        zen = {address: pool.submit(zen_reputation, address, controls.result(), dnsbl) for address in owners}
        for address, (label, egress_row) in owners.items():
            version = ipaddress.ip_address(address).version
            providers = {name: job.result() for name, job in jobs[address].items() if name not in ("BGP", "PTR")}
            bgp = bgps[address]
            net_sources = {feed.name: feed_result(feed, scans[feed].result(), address, bgp)
                           for feed in feeds if feed in scans and feed.version in (0, version)}
            if version == 6:
                net_sources["Tor Project 出口"] = result("unsupported", 原因="本脚本使用的 Tor 出口观测名单为 IPv4")
                net_sources["IPsum 公共滥用名单汇总"] = result("unsupported", 原因="本脚本只使用该来源的 IPv4 数据")
            if not include_drop:
                net_sources["Spamhaus DROP / ASN-DROP"] = skipped("按参数跳过，以便短时间内重复诊断")
            elif not origins:
                net_sources["Spamhaus ASN-DROP"] = result("unavailable", 原因="未取得 BGP 起源 ASN")
            geo = geography_report(egress_row, address, providers)
            mail = zen[address].result()
            summary = strict_ip_summary(net_sources, mail, providers, egress_row["status"], geo, bgp)
            rows.append({"IP": address, "地址族": label, "严格评估": summary, "路由归属": bgp, "位置交叉核对": geo,
                         "反向DNS": jobs[address]["PTR"].result(), "地址数据库": providers,
                         "公开网段和黑名单": net_sources, "邮件信誉 Spamhaus ZEN": mail})
    covered = all(dimension["status"] == "ok" for row in rows
                  for dimension in row["严格评估"]["分项数据覆盖"].values())
    return result("ok" if covered else "partial", 出口列表=rows,
                  数据来源署名="VPS Diagnostics uses IP2Location.io IP geolocation web service (https://www.ip2location.io). "
                             "Spamhaus DROP 数据由 The Spamhaus Project 提供。",
                  说明="逐个核对两个回显服务观测到的出口。各网站的实时匿名响应在服务检测中独立显示。")


def ping_target(target, family, count):
    selector = "-6" if family == socket.AF_INET6 else "-4"
    probe = run_tool(["ping", selector, "-n", "-c", str(count), "-i", "0.5", "-W", "2", target], count + 5)
    output = "\n".join(probe.get("输出", []))
    packets = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", output)
    if not packets:
        return probe
    sent, received = (int(number) for number in packets.groups())
    times = [float(x) for x in re.findall(r"time[=<]([\d.]+)\s*ms", output)]
    deltas = [abs(next_rtt - rtt) for rtt, next_rtt in zip(times, times[1:])]
    stats = result("ok" if received else "unavailable", 发出=sent, 收到=received,
                   丢包百分比=round((sent - received) * 100 / max(1, sent), 2),
                   RTT样本_ms=times, RTT分布_ms=distribution(times),
                   相邻RTT差绝对值均值_ms=round(statistics.mean(deltas), 2) if deltas else None)
    if times:
        stats.update(最小_ms=min(times), 中位_ms=statistics.median(times), 最大_ms=max(times))
    return stats


def parse_route_hops(tool, lines):
    hops = []
    for line in lines:
        fields = line.split()
        if len(fields) < 2:
            continue
        if tool == "MTR":
            index = re.fullmatch(r"(\d+)\.\|--", fields[0])
            if not index:
                continue
            row = {"跳": int(index[1]), "IP": None, "平均_ms": None, "跳点丢包百分比": None}
            if len(fields) >= 6:
                for key, token in (("平均_ms", fields[5]), ("跳点丢包百分比", fields[2].rstrip("%"))):
                    if re.fullmatch(r"\d+(?:\.\d+)?", token):
                        row[key] = float(token)
        else:
            if not fields[0].isdigit():
                continue
            row = {"跳": int(fields[0]), "IP": None}
            if len(fields) >= 4 and fields[3] == "ms" and re.fullmatch(r"\d+(?:\.\d+)?", fields[2]):
                row["单次_ms"] = float(fields[2])
        try:
            row["IP"] = str(ipaddress.ip_address(fields[1].split("%", 1)[0]))
        except ValueError:
            # An unanswered hop remains visible, but MTR's displayed zero is not a latency measurement.
            row.pop("平均_ms", None)
        hops.append(row)
    return hops


def route_origin(address, family, query=doh_records):
    ip = ipaddress.ip_address(address)
    reverse = ip.reverse_pointer.split(".in-addr.arpa" if ip.version == 4 else ".ip6.arpa", 1)[0]
    zone = "origin.asn.cymru.com" if ip.version == 4 else "origin6.asn.cymru.com"
    query_status, answers = query(reverse + "." + zone, 16, family, https_request)
    if query_status != 0:
        return []
    return sorted({number for answer in answers for token in answer.strip('"').split("|", 1)[0].split()
                   if (number := asn_number(token))})


def add_route_origins(routes, family):
    targets = {}
    for route in routes:
        for hop in route.get("逐跳", []):
            address = hop.get("IP")
            if address and public_ip(address):
                targets.setdefault(address, None)
    with ThreadPoolExecutor(max_workers=6) as pool:
        pending = {address: pool.submit(route_origin, address, family) for address in list(targets)[:48]}
        for address, task in pending.items():
            targets[address] = task.result()
    for route in routes:
        for hop in route.get("逐跳", []):
            if origins := targets.get(hop.get("IP")):
                hop["ASN"] = origins
    return {"公开跳点IP数": len(targets), "尝试归属查询数": len(pending),
            "取得ASN数": sum(bool(origins) for origins in targets.values())}


def ipv6_route_available():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            probe.connect(("2606:4700:4700::1111", 53))
            return True
    except OSError:
        return False


def carrier_routes(args, family):
    if not args.china_routes:
        return []
    regional = args.deep or args.read_only
    if not regional and not args.china_cities and family != socket.AF_INET6:
        return [(label, host, socket.AF_INET, True) for label, host in CHINA_ROUTES]
    cities = args.china_cities or (tuple(CHINA_CITIES) if regional else ("gz",))
    kinds = set(FAMILIES.values()) if family == socket.AF_UNSPEC else {family}
    rows = []
    for key in cities:
        city, ipv4, ipv6 = CHINA_CITIES[key]
        for label, kind, hosts in (("IPv4", socket.AF_INET, ipv4), ("IPv6", socket.AF_INET6, ipv6)):
            if kind in kinds:
                rows.extend((f"{city}{carrier} {label}", address, kind, True)
                            for carrier, address in zip(("电信", "联通", "移动"), hosts))
    return rows


def route_probe(label, host, family, samples, trace):
    try:
        addresses = resolve(host, 443, family, NET_TIMEOUT)
        selected, _, _, _, endpoint = addresses[0]
    except (OSError, UnicodeError, IndexError) as exc:
        return result("dns_error", 目标=label, 主机=host, 错误类型=type(exc).__name__)
    target = endpoint[0]
    result_row = {"目标": label, "主机": host, "选用IP": target, "ICMP": ping_target(target, selected, samples)}
    if not trace:
        return result_row
    selector = "-6" if selected == socket.AF_INET6 else "-4"
    cycles = min(samples, 20) if samples > 12 else 6
    mtr = run_tool(["mtr", selector, "-n", "-r", "-w", "-c", str(cycles), "-m", "24", target], cycles + 22)
    result_row["MTR"] = mtr
    result_row["逐跳"] = parse_route_hops("MTR", mtr.get("输出", []))
    result_row["追踪方式"] = "MTR"
    if mtr["status"] != "ok":
        result_row["Traceroute"] = run_tool(["traceroute", selector, "-n", "-q", "1", "-w", "1",
                                               "-m", "24", target], 28)
        result_row["逐跳"] = parse_route_hops("Traceroute", result_row["Traceroute"].get("输出", []))
        result_row["追踪方式"] = "Traceroute"
    result_row["追踪到达目标"] = any(hop.get("IP") == target for hop in result_row["逐跳"])
    return result_row


def tcp_service(host, port, family):
    deadline = time.monotonic() + 5
    stage = "dns_error"
    try:
        records = resolve(host, port, family, deadline - time.monotonic())
        stage = "tcp_error"
        start = time.monotonic()
        sock, peer = connect(records, deadline)
        with sock:
            return result("ok", 目标=host, 端口=port, 对端IP=peer, TCP连接_ms=monotonic_ms(start))
    except (OSError, UnicodeError) as exc:
        return result(stage, 目标=host, 端口=port, 错误类型=type(exc).__name__)


def tcp_latency_samples(records, stop, count, interval):
    timings, attempts, consecutive_failures = [], 0, 0
    for _ in range(count):
        if stop.is_set():
            break
        start = time.monotonic()
        attempts += 1
        try:
            sock, _ = connect(records, start + 1)
            with sock:
                timings.append(monotonic_ms(start))
            consecutive_failures = 0
        except OSError:
            consecutive_failures += 1
            if consecutive_failures >= 4:
                break
        stop.wait(max(0, interval - (time.monotonic() - start)))
    return result("ok" if timings else "unavailable", 尝试数=attempts, 成功数=len(timings),
                  失败数=attempts - len(timings), TCP连接_ms=distribution(timings))


def latency_baseline(host, port, family, count):
    try:
        if host in PUBLIC_DNS_HOSTS:
            records, dns_info, _ = resolve_public(host, port, family, time.monotonic() + 5)
        else:
            records, dns_info = resolve(host, port, family, 4), {}
        if not records:
            raise OSError("没有可用解析")
        # 固定同一个已连通地址，避免 DNS 轮询或 IPv4/IPv6 回退混入前后对比。
        sock, peer = connect(records, time.monotonic() + 3)
        sock.close()
        records = [item for item in records if item[4][0] == peer][:1]
        baseline = tcp_latency_samples(records, threading.Event(), count, 0.25)
        return dict(目标=host, 端口=port, 对端IP=peer, **dns_info, **baseline), records
    except (OSError, UnicodeError) as exc:
        return result("unavailable", 目标=host, 端口=port, 错误类型=type(exc).__name__), []


def sample_under_load(operation, baseline, records):
    if not records:
        return operation(), skipped("空载阶段未建立测量用 TCP 连接")
    stop = threading.Event()
    with ThreadPoolExecutor(max_workers=1) as pool:
        job = pool.submit(tcp_latency_samples, records, stop, 240, 0.5)
        try:
            value = operation()
        finally:
            stop.set()
        loaded = job.result()
    idle_ms = baseline.get("TCP连接_ms", {})
    load_ms = loaded["TCP连接_ms"]
    if min(idle_ms.get("样本数", 0), load_ms["样本数"]) >= 3:
        loaded["相比空载_中位增加_ms"] = round(load_ms["中位"] - idle_ms["中位"], 2)
    if "P95" in idle_ms and "P95" in load_ms:
        loaded["相比空载_P95增加_ms"] = round(load_ms["P95"] - idle_ms["P95"], 2)
    if load_ms["样本数"] < 3:
        loaded["说明"] = "成功样本少于 3，保留原始测量范围，省略延迟增量。"
    return value, loaded


def speed_report(family, size_mib, samples, proxy_port=None, collect_latency=True, progress=None):
    if size_mib == 0:
        return skipped("HTTPS 吞吐数据量设置为 0")
    down_size = size_mib * MIB
    up_size = min(size_mib, 8) * MIB
    body = os.urandom(up_size)
    down_rows, up_rows = [], []
    if collect_latency:
        baseline, records = latency_baseline(CLOUDFLARE_SPEED_HOST, 443, family, 24 if samples > 3 else 8)
    else:
        baseline, records = skipped("代理链路独立计时，直连握手延迟不用于该链路"), []
    for index in range(samples):
        if progress:
            progress(f"Cloudflare HTTPS 吞吐 · 第 {index + 1}/{samples} 轮")
        down_url = f"https://{CLOUDFLARE_SPEED_HOST}/__down?bytes={down_size}"
        (down, _, _), down_latency = sample_under_load(
            lambda: https_request(down_url, family, timeout=35, limit=down_size, transfer=True, proxy_port=proxy_port),
            baseline, records)
        if down.get("HTTP") != 200 or down.get("下载字节") != down_size:
            down["status"] = "unavailable"
            down.pop("下载_Mbps", None)
        if collect_latency:
            down["负载中TCP延迟"] = down_latency
        down_rows.append(down)
        (up, _, _), up_latency = sample_under_load(
            lambda: https_request(f"https://{CLOUDFLARE_SPEED_HOST}/__up", family, timeout=35, limit=0,
                                  headers={"Content-Type": "application/octet-stream"}, payload=body, proxy_port=proxy_port),
            baseline, records)
        if "上传_Mbps" not in up:
            up["status"] = "unavailable"
        if collect_latency:
            up["负载中TCP延迟"] = up_latency
        up_rows.append(up)

    def median_of(rows, metric):
        values = [row[metric] for row in rows if metric in row]
        return round(statistics.median(values), 2) if values else None

    valid = sum(row["status"] == "ok" for row in [*down_rows, *up_rows])
    status = "ok" if valid == 2 * samples else "partial" if valid else "unavailable"
    return result(status, 端点="speed.cloudflare.com", 每轮下载目标字节=down_size, 每轮上传目标字节=up_size,
                  下载中位_Mbps=median_of(down_rows, "下载_Mbps"), 上传中位_Mbps=median_of(up_rows, "上传_Mbps"),
                  计划轮数=samples, 下载速率分布_Mbps=distribution([row["下载_Mbps"] for row in down_rows if "下载_Mbps" in row]),
                  上传速率分布_Mbps=distribution([row["上传_Mbps"] for row in up_rows if "上传_Mbps" in row]),
                  空载TCP延迟=baseline, 下载=down_rows, 上传=up_rows,
                  说明="单连接 HTTPS 短测。TCP 连接延迟仅用于所列测点和样本。")


def numeric(value):
    return type(value) in (int, float) and abs(value) < 10 ** 18


def legacy_udp_receiver(data):
    # iperf3 3.7 end.sum combines sender rate with receiver loss/jitter. Read receiver-side evidence separately.
    line_format = re.compile(r"([0-9.]+)\s+([KMG]?bits/sec)\s+([0-9.]+)\s+ms\s+(\d+)\s*/\s*(\d+)\s+\(([0-9.]+)%\)\s+receiver\s*$")
    server_text = data.get("server_output_text")
    for line in (server_text if isinstance(server_text, str) else "").splitlines():
        match = line_format.search(line)
        if match:
            rate, unit, jitter, lost, packets, loss = match.groups()
            try:
                return {"bits_per_second": float(rate) * {"bits/sec": 1, "Kbits/sec": 1000, "Mbits/sec": 10 ** 6,
                                                        "Gbits/sec": 10 ** 9}[unit],
                        "jitter_ms": float(jitter), "lost_packets": int(lost), "packets": int(packets),
                        "lost_percent": float(loss)}, "远端接收汇总"
            except ValueError:
                continue
    for origin in (data, as_dict(data.get("server_output_json"))):
        samples = [as_dict(as_dict(interval).get("sum")) for interval in as_list(origin.get("intervals"))]
        samples = [sample for sample in samples if sample.get("sender") is False and not sample.get("omitted")
                   and numeric(sample.get("seconds")) and sample["seconds"] > 0 and numeric(sample.get("bytes"))]
        if samples:
            duration = sum(sample["seconds"] for sample in samples)
            return {"bits_per_second": 8 * sum(sample["bytes"] for sample in samples) / duration}, "接收侧已报告区间聚合"
    return {}, None


def iperf_metrics(data, udp):
    end = as_dict(data.get("end"))
    sender, receiver = as_dict(end.get("sum_sent")), as_dict(end.get("sum_received"))
    fallback = as_dict(end.get("sum"))
    metrics = {}
    if udp and not receiver and fallback:
        sender = sender or fallback
        receiver, basis = legacy_udp_receiver(data)
        receiver = {**{key: fallback[key] for key in ("jitter_ms", "lost_percent", "packets", "lost_packets") if key in fallback},
                    **receiver}
        metrics["接收端速率依据"] = basis or "旧版 JSON 未提供可归属于接收端的速率"
    for source, key in ((sender, "发送端_Mbps"), (receiver, "接收端_Mbps")):
        value = source.get("bits_per_second")
        if numeric(value):
            metrics[key] = round(value / 1_000_000, 2)
    for source, key, label in ((sender, "retransmits", "TCP重传"), (receiver, "jitter_ms", "UDP抖动_ms"),
                               (receiver, "lost_percent", "UDP丢包百分比"), (receiver, "packets", "UDP接收端样本包"),
                               (receiver, "lost_packets", "UDP丢失包")):
        if numeric(source.get(key)):
            metrics[label] = round(source[key], 3)
    intervals = []
    for item in as_list(data.get("intervals")):
        sample = as_dict(as_dict(item).get("sum"))
        if sample.get("omitted") or not numeric(sample.get("seconds")) or sample["seconds"] < 0.75:
            continue
        if numeric(sample.get("bits_per_second")):
            intervals.append(round(sample["bits_per_second"] / 1_000_000, 2))
    if intervals:
        metrics.update(本端逐秒_Mbps=intervals, 本端速率分布_Mbps=distribution(intervals))
    enough = ("接收端_Mbps" in metrics and (not udp or "UDP丢包百分比" in metrics))
    return result("ok" if enough else "partial" if metrics else "unavailable", **metrics)


def iperf_report(args, family):
    if not args.iperf_host:
        return skipped("可用 --iperf-host 指定已有且有权限使用的测速服务")
    if not shutil.which("iperf3"):
        return skipped("未找到 iperf3，不会安装测速组件")
    selector = ["-4"] if family == socket.AF_INET else ["-6"] if family == socket.AF_INET6 else []
    base = ["iperf3", *selector, "-c", args.iperf_host, "-p", str(args.iperf_port), "-J", "-i", "1"]
    selected = getattr(args, "selected_projects", {"iperf-tcp", "iperf-udp"})
    probe_host = args.latency_host or CLOUDFLARE_SPEED_HOST
    if "iperf-tcp" not in selected:
        baseline, records = result("not_selected"), []
    elif probe_host.casefold() == args.iperf_host.casefold() and args.latency_port == args.iperf_port:
        baseline, records = skipped("延迟探测需要与 iperf3 控制端口分开"), []
    else:
        baseline, records = latency_baseline(probe_host, args.latency_port, family, 20)
    directions = (("本端→测速端", []), ("测速端→本端", ["-R"]))
    tcp, udp = [], []
    for label, flags in (directions if "iperf-tcp" in selected else []):
        command = [*base, *flags, "-t", str(args.iperf_seconds), "-b", f"{args.iperf_mbps}M"]
        (probe, data), loaded = sample_under_load(lambda: run_json_tool(command, args.iperf_seconds + 12), baseline, records)
        tcp.append({"方向": label, **(iperf_metrics(data, udp=False) if data is not None else probe), "负载中TCP延迟": loaded})
    if args.udp_mbps and "iperf-udp" in selected:
        for label, flags in directions:
            for payload_size in (1200, 1400):
                command = [*base, *flags, "-u", "--get-server-output", "-l", str(payload_size), "-t", "5", "-b", f"{args.udp_mbps}M"]
                probe, data = run_json_tool(command, 16)
                udp.append({"方向": label, "报文负载字节": payload_size,
                            **(iperf_metrics(data, udp=True) if data is not None else probe)})
    return result(combined_status(tcp + udp),
                  目标=args.iperf_host, 端口=args.iperf_port, TCP限速_Mbps=args.iperf_mbps, TCP每方向秒数=args.iperf_seconds,
                  UDP限速_Mbps=args.udp_mbps, 空载TCP延迟=baseline, TCP=tcp,
                  UDP=udp if udp else skipped("UDP 速率设为 0") if "iperf-udp" in selected else [],
                  说明="负载延迟写明取样端点；UDP 报文大小比较可受分片等因素影响，路径 MTU 另测。")


def iperf_targets(args, family):
    targets = ([("主测点", args.iperf_host)] if args.iperf_host else []) + args.iperf_peer
    if not targets:
        return iperf_report(args, family)
    data = []
    for name, host in targets:
        report_progress(args, f"iperf3 · {name} · {host}")
        data.append({**iperf_report(argparse.Namespace(**{**vars(args), "iperf_host": host}), family), "测点": name})
    report = dict(data[0])
    if len(data) > 1:
        report["其他测点"] = data[1:]
    return report


def mtu_report(host, family):
    if not host:
        return skipped("指定 --inbound-host 或 --iperf-host 后可测对应路径")
    try:
        kind, _, _, _, endpoint = resolve(host, 443, family, 4)[0]
    except (OSError, UnicodeError, IndexError) as exc:
        return result("dns_error", 目标=host, 错误类型=type(exc).__name__)
    address = endpoint[0]
    ipv4 = kind == socket.AF_INET
    payloads = (1200, 1360, 1400, 1472 if ipv4 else 1452)
    rows = []
    for size in payloads:
        if sys.platform.startswith("linux"):
            flags = ["-4" if ipv4 else "-6", "-n", "-c", "1", "-W", "1", "-M", "do", "-s", str(size)]
        elif sys.platform == "win32" and ipv4:
            flags = ["-4", "-n", "1", "-w", "1000", "-f", "-l", str(size)]
        elif sys.platform == "darwin" and ipv4:
            flags = ["-n", "-c", "1", "-W", "1000", "-D", "-s", str(size)]
        else:
            return skipped("当前客户端没有适用的该地址族禁止分片 ICMP 命令")
        observation = run_tool(["ping", *flags, address], 3)
        message = " ".join(observation.get("输出", []) + [observation.get("提示", "")])
        replied = observation["status"] == "ok" and bool(re.search(r"[=<]\s*[\d.]+\s*ms", message, re.I))
        rows.append({"ICMP负载字节": size, "IP包字节": size + (28 if ipv4 else 48),
                     "收到回显": replied, "探测": observation})
    passed = [row["IP包字节"] for row in rows if row["收到回显"]]
    return result("ok" if passed else "unavailable", 目标=host, 目标地址=address,
                  最大已观测通过的IP包字节=max(passed, default=None), 样本=rows,
                  说明="ICMP 通过只给出观测下限；无应答可能是 ICMP 策略或丢包。")


def recv_exact(sock, size, deadline):
    output = bytearray()
    while len(output) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("DNS 回包超过时限")
        sock.settimeout(remaining)
        part = sock.recv(size - len(output))
        if not part:
            raise OSError("对端提前关闭")
        output.extend(part)
    return bytes(output)


def cloudflare_dns_query(identifier):
    question = b"\x0acloudflare\x03com\x00\x00\x01\x00\x01"
    return struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 0) + question


def dns_wire_result(query, reply):
    if len(reply) < len(query) or reply[12:len(query)] != query[12:]:
        return result("unavailable", 原因="DNS 回包未包含匹配的问题")
    received_id, flags, questions, answers, _, _ = struct.unpack("!6H", reply[:12])
    if received_id != int.from_bytes(query[:2], "big") or flags & 0xf800 != 0x8000 or questions != 1:
        return result("unavailable", 原因="DNS 回包标识或类型无效")
    rcode = flags & 15
    truncated = bool(flags & 0x0200)
    if rcode or truncated or not answers:
        return result("partial" if truncated else "unavailable", DNS响应码=rcode, 回答数=answers, 回包截断=truncated)
    index = len(query)
    addresses = []
    try:
        for _ in range(answers):
            while True:
                length = reply[index]
                index += 1
                if length == 0:
                    break
                if length & 0xc0 == 0xc0:
                    pointer = ((length & 63) << 8) | reply[index]
                    if pointer >= index - 1:
                        raise ValueError("DNS 压缩偏移无效")
                    index += 1
                    break
                if length > 63:
                    raise ValueError("DNS 标签长度无效")
                index += length
            answer_type, answer_class, _, rdata_len = struct.unpack_from("!HHIH", reply, index)
            index += 10
            end = index + rdata_len
            if end > len(reply):
                raise ValueError("DNS 资源记录未完整返回")
            if (answer_type, answer_class, rdata_len) == (1, 1, 4):
                addresses.append(str(ipaddress.IPv4Address(reply[index:end])))
            index = end
    except (IndexError, ValueError, struct.error):
        return result("unavailable", DNS响应码=rcode, 原因="DNS 资源记录无效")
    return result("ok" if addresses else "unavailable", DNS响应码=rcode, 回答数=answers, A记录=addresses)


def cloudflare_wire_dns(address, family, transport):
    start = time.monotonic()
    query = cloudflare_dns_query(int.from_bytes(os.urandom(2), "big"))
    port = 853 if transport == "DoT" else 53
    datagram = transport == "UDP"
    try:
        with socket.socket(family, socket.SOCK_DGRAM if datagram else socket.SOCK_STREAM) as raw:
            raw.settimeout(3)
            raw.connect((address, port))
            if datagram:
                raw.send(query)
                reply = raw.recv(4096)
            else:
                def exchange(sock):
                    sock.sendall(struct.pack("!H", len(query)) + query)
                    deadline = time.monotonic() + 3
                    length = int.from_bytes(recv_exact(sock, 2, deadline), "big")
                    if not 12 <= length <= 4096:
                        raise OSError("DNS 帧长度不在采样范围内")
                    return recv_exact(sock, length, deadline)

                if transport == "DoT":
                    with tls_context(()).wrap_socket(raw, server_hostname="one.one.one.one") as secured:
                        reply = exchange(secured)
                else:
                    reply = exchange(raw)
        return {**dns_wire_result(query, reply), "耗时_ms": monotonic_ms(start)}
    except (OSError, ValueError) as exc:
        return result("unavailable", 错误类型=type(exc).__name__, 耗时_ms=monotonic_ms(start))


def curl_features():
    probe = run_tool(["curl", "-q", "--version"], 3)
    if probe["status"] != "ok":
        return set()
    for line in probe["输出"]:
        if line.startswith("Features:"):
            return set(line.partition(":")[2].split())
    return set()


def curl_protocol(url, family, version, features):
    if "HTTP" + str(version) not in features:
        return skipped(f"当前 curl 未声明 HTTP/{version} 支持")
    address_flag = ["-4"] if family == socket.AF_INET else ["-6"] if family == socket.AF_INET6 else []
    flag = "--http3-only" if version == 3 else "--http2"
    output = r"%{http_version}\t%{http_code}\t%{remote_ip}\t%{time_connect}\t%{time_appconnect}\t%{time_starttransfer}"
    # 使用 HEAD 避免下载任意正文。不跟随跳转，保留协议协商和响应状态。
    probe = run_tool(["curl", "-q", *address_flag, flag, "--head", "--silent", "--show-error", "--noproxy", "*",
                      "--connect-timeout", "4", "--max-time", "7", "--output", os.devnull, "--write-out", output,
                      "--url", url], 9)
    values = (probe.get("输出") or [""])[-1].split()
    if probe["status"] != "ok" or len(values) != 6:
        if any(term in probe.get("提示", "").lower() for term in ("unknown option", "not supported", "does not support")):
            return skipped(f"当前 curl 无法执行 HTTP/{version} 指定选项")
        return result("unavailable", 探测=probe)
    negotiated, code, peer, tcp, tls, first = values
    try:
        return result("ok" if negotiated.split(".", 1)[0] == str(version) and int(code) >= 100 else "partial",
                      请求协议=f"HTTP/{version}", 实际协商协议=f"HTTP/{negotiated}", HTTP=int(code), 对端IP=peer,
                      建连_ms=round(float(tcp) * 1000, 1), TLS完成_ms=round(float(tls) * 1000, 1),
                      首字节_ms=round(float(first) * 1000, 1))
    except ValueError:
        return result("unavailable", 原因="curl 未返回可识别的协议数据")


def cloudflare_trace(url, family, request=https_request, proxy_port=None):
    keywords = {"proxy_port": proxy_port} if proxy_port is not None else {}
    probe, metadata, body = request(url, family, limit=4096, **keywords)
    data = proc_kv(body.decode("utf-8", "replace"), "=") if probe.get("HTTP") == 200 and probe["status"] == "ok" else {}
    visible_ip = canonical_ip(data.get("ip"))
    fields = {key: clean(data.get(key) or "", 64) for key in ("colo", "loc", "warp", "gateway", "http", "tls")}
    return result("ok" if visible_ip and fields["colo"] else "unavailable", 出口IP=visible_ip, 边缘节点=fields["colo"],
                  估计国家地区=fields["loc"], WARP=fields["warp"], Gateway=fields["gateway"],
                  Trace协议=fields["http"], Trace_TLS=fields["tls"], CF_Ray=clean(metadata.get("cf-ray") or ""), 探测=probe)


def cloudflare_site(url, family, features):
    detail, headers, body = https_request(url, family)
    code = detail.get("HTTP")
    trace_url = f"https://{urlsplit(url).hostname}/cdn-cgi/trace"
    title_signal = page_signals(headers, body)[0] if code is not None else None
    fields = {key: clean(headers[key], 150) for key in ("cf-ray", "cf-cache-status", "server", "alt-svc", "age", "cf-mitigated")
              if headers.get(key)}
    return result("ok" if code is not None else "unavailable", 主机=urlsplit(url).hostname,
                  页面结果=classify_http(code, title_signal) if code is not None else detail["status"],
                  边缘响应头=fields, HTTPS=detail, 专属Trace=cloudflare_trace(trace_url, family),
                  HTTP2=curl_protocol(url, family, 2, features), HTTP3=curl_protocol(url, family, 3, features))


CLOUDFLARED_METRICS = ("cloudflared_tunnel_ha_connections", "cloudflared_tunnel_active_streams",
                       "cloudflared_tunnel_request_errors", "cloudflared_tcp_active_sessions")


def tunnel_metrics(body):
    totals = {}
    targets = "|".join(CLOUDFLARED_METRICS)
    pattern = re.compile(rf"^({targets})(?:\{{.*?\}})?\s+([0-9.+eE-]+)(?:\s+\d+)?$", re.M)
    for key, raw in pattern.findall(body):
        try:
            value = float(raw)
        except ValueError:
            continue
        if numeric(value):
            totals[key] = totals.get(key, 0.0) + value
    return totals


def loopback_get(port, path, limit):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", path)
        with conn.getresponse() as response:
            return response.status, read_sample(response, limit)
    except (OSError, http.client.HTTPException):
        return None, b""
    finally:
        conn.close()


def cloudflare_tunnel(port):
    version = run_tool(["cloudflared", "--version"], 3)
    service = run_tool(["systemctl", "is-active", "cloudflared"], 3) if sys.platform.startswith("linux") else skipped("客户端平台未使用 systemd")
    if not port:
        return {"程序": version, "服务": service, "本地指标": skipped("用 --cloudflare-tunnel-port 指定实际回环指标端口")}
    ready, _ = loopback_get(port, "/ready", 512)
    code, body = loopback_get(port, "/metrics", 512 * 1024)
    metrics = tunnel_metrics(body.decode("utf-8", "replace")) if code == 200 else {}
    return {"程序": version, "服务": service,
            "本地指标": result("ok" if metrics and ready == 200 else "partial" if metrics or ready == 200 else "unavailable",
                            回环端口=port, 就绪HTTP=ready, 指标HTTP=code, 已识别指标=metrics,
                            说明="本地连接或就绪状态与公网域名的端到端响应分别显示。")}


def cloudflare_report(args, family):
    selected = getattr(args, "selected_projects", CF_PROJECTS)
    features = curl_features() if selected & {"cf-http", "cf-site"} else set()

    def check_family(entry):
        label, kind, address = entry
        with ThreadPoolExecutor(max_workers=5) as pool:
            trace_job = pool.submit(cloudflare_trace, CLOUDFLARE_TRACE, kind) if "cf-edge" in selected else None
            protocols = ({name: pool.submit(cloudflare_wire_dns, address, kind, name) for name in ("UDP", "TCP", "DoT")}
                         if "cf-dns" in selected else {})
            doh = pool.submit(doh_records, "cloudflare.com", 1, kind, https_request) if protocols else None
            http = ({f"HTTP{version}": pool.submit(curl_protocol, CLOUDFLARE_TRACE, kind, version, features) for version in (2, 3)}
                    if "cf-http" in selected else {})
            values = {}
            if trace_job:
                values["边缘Trace"] = trace_job.result()
            if doh:
                state, answers = doh.result()
                dns = {key: job.result() for key, job in protocols.items()}
                dns["DoH"] = result("ok" if state == 0 and answers else "unavailable", DNS响应码=state, 地址=answers)
                values.update(公共DNS目标=address, DNS协议=dns)
            values.update({key: job.result() for key, job in http.items()})
            return label, values

    with ThreadPoolExecutor(max_workers=4) as pool:
        checks = ([pool.submit(check_family, entry) for entry in checked_egress_families(family)]
                  if selected & {"cf-edge", "cf-dns", "cf-http"} else [])
        zone = pool.submit(cloudflare_site, args.cloudflare_site, family, features) if "cf-site" in selected and args.cloudflare_site else None
        tunnel = pool.submit(cloudflare_tunnel, args.cloudflare_tunnel_port) if "cf-tunnel" in selected else None
        families = dict(job.result() for job in checks)
        report = {"地址族": families, "说明": "WARP 字段仅描述本次 Trace 请求；HTTP/3 用不允许 TCP 回退的探测。"}
        if "cf-site" in selected:
            report["自有站点"] = zone.result() if zone else skipped("可用 --cloudflare-site 指定自己的站点")
        if tunnel:
            report["Tunnel"] = tunnel.result()
        return report


def cgroup_v2_path():
    leaf = Path("/sys/fs/cgroup")
    for line in read_text("/proc/self/cgroup").splitlines():
        if line.startswith("0::/"):
            parts = Path(line[4:].lstrip("/")).parts
            if ".." not in parts:
                leaf = leaf.joinpath(*parts)
            break
    return leaf


def resource_snapshot():
    counters = read_text("/proc/stat").split("\n", 1)[0].split()[1:9]
    if len(counters) != 8 or not all(value.isdigit() for value in counters):
        return None
    pressure = {}
    for name in ("cpu", "memory", "io"):
        for kind, total in re.findall(r"^(some|full)\b[^\n]*\btotal=(\d+)", read_text(f"/proc/pressure/{name}"), re.M):
            if (name, kind) != ("cpu", "full"):
                pressure[f"{name}.{kind}"] = int(total)
    throttling = {key: int(value) for key, value in proc_kv(read_text(cgroup_v2_path() / "cpu.stat"), " ").items()
                  if key in ("nr_periods", "nr_throttled", "throttled_usec") and value.isdigit()}
    return time.monotonic(), [int(value) for value in counters], pressure, throttling


def resource_delta(before, after):
    if before is None or after is None:
        return skipped("本机没有可读取的 Linux CPU 计数器")
    start, old_cpu, old_pressure, old_cgroup = before
    stop, new_cpu, new_pressure, new_cgroup = after
    duration = stop - start
    if duration < 0.25:
        return skipped("测量窗口过短")
    ticks = [new - old for old, new in zip(old_cpu, new_cpu)]
    elapsed_ticks = sum(ticks) if all(value >= 0 for value in ticks) else 0
    pressure = {key: round((value - old_pressure[key]) / (duration * 10_000), 3)
                for key, value in new_pressure.items() if key in old_pressure and value >= old_pressure[key]}
    cgroup = {key: value - old_cgroup[key] for key, value in new_cgroup.items()
              if key in old_cgroup and value >= old_cgroup[key]}
    return result("ok", 采样窗口_秒=round(duration, 3), CPU被宿主机抢占百分比=round(ticks[7] * 100 / elapsed_ticks, 3)
                  if elapsed_ticks else None, 等待IO百分比=round(ticks[4] * 100 / elapsed_ticks, 3) if elapsed_ticks else None,
                  PSI阻塞百分比=pressure if pressure else skipped("未读到 PSI 累计计数"),
                  当前cgroup_CPU限流计数增量=cgroup if cgroup else skipped("未读到 cgroup v2 cpu.stat 计数"),
                  说明="CPU 与 PSI 基于测量窗口内增量，宿主机全局情况可能未暴露给虚拟机。")


def health_report(directory, groups):
    vm = proc_kv(read_text("/proc/vmstat"), " ")
    cgroup = cgroup_v2_path()
    memory_events = proc_kv(read_text(cgroup / "memory.events"), " ")
    network = {}
    for line in read_text("/proc/net/dev").splitlines()[2:]:
        interface, _, counters = line.partition(":")
        fields = counters.split()
        if interface.strip() != "lo" and len(fields) == 16 and all(field.isdigit() for field in fields):
            network[interface.strip()] = {label: int(fields[index]) for index, label in (
                (2, "接收错误"), (3, "接收丢弃"), (10, "发送错误"), (11, "发送丢弃"))}
    try:
        inode = os.statvfs(directory)
        space = result("ok", inode总数=inode.f_files or None, 当前用户可用inode数=inode.f_favail if inode.f_files else None)
    except OSError as exc:
        space = result("unavailable", 原因=clean(exc))
    clock = run_tool(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], 3)
    oom = int(vm["oom_kill"]) if vm.get("oom_kill", "").isdigit() else None
    memory = {key: int(value) for key, value in memory_events.items()
              if key in ("high", "max", "oom", "oom_kill") and value.isdigit()}
    reads = [value for value in (oom, memory if memory else None, network if network else None,
                                  space.get("inode总数")) if value is not None]
    return result("ok" if len(reads) == 4 else "partial" if reads else "unavailable",
                  系统OOM终止总数=oom, 当前cgroup内存事件=memory, 资源限制=groups, 接口错误和丢弃累计计数=network,
                  磁盘inode=space, 时钟同步=clock,
                  说明="累计值可能包含历史事件。接口统计和系统 OOM 计数的可见范围取决于虚拟化。")


def inbound_report(args, family, outside=False):
    listener = (skipped("客户端不会读取 VPS 的监听表") if outside else
                run_tool(["ss", "-H", "-lntu"], 4))
    tcp = tcp_service(args.inbound_host, args.inbound_tcp_port, family) if args.inbound_host else skipped(
        "用 --inbound-host 和 --inbound-tcp-port 指定自己 VPS 的单个现有服务端口")
    quic = curl_protocol(args.inbound_http3_url, family, 3, curl_features()) if args.inbound_http3_url else skipped(
        "用 --inbound-http3-url 指定自有 HTTPS/3 服务；Hysteria2 使用自己的 QUIC 协议")
    return {"测量位置": "当前客户端" if outside else "当前 VPS 或其网络命名空间",
            "本机监听": listener, "显式目标TCP连接": tcp, "显式HTTPS服务QUIC": quic,
            "说明": "TCP 仅完成建连。外部入站以客户端模式的结果为准；HTTP/3 只代表指定 HTTPS 服务。"}


def client_proxy_report(args, family):
    if not args.client_proxy_port:
        return skipped("用 --client-proxy-port 指定本机已运行的 HTTP CONNECT 代理")
    trace = cloudflare_trace(CLOUDFLARE_TRACE, family, proxy_port=args.client_proxy_port)
    if trace["status"] != "ok":
        return result("unavailable", Trace=trace, 原因="没有完成本机代理的端到端 Trace")
    expected = args.expected_exit
    actual = trace["出口IP"]
    speed_trace = cloudflare_trace(f"https://{CLOUDFLARE_SPEED_HOST}/cdn-cgi/trace", family, proxy_port=args.client_proxy_port)
    return result("ok", Trace=trace, 预期出口IP=expected, 预期地址匹配=(expected == actual) if expected else None,
                  测速域名Trace=speed_trace, 两目的地出口一致=speed_trace["出口IP"] == actual if speed_trace["status"] == "ok" else None,
                  HTTPS吞吐=speed_report(family, args.net_mib, args.net_samples, proxy_port=args.client_proxy_port,
                                         collect_latency=False),
                  说明="使用现有客户端 HTTP CONNECT 决策路由，目标地址族由代理配置决定。Trace 显示该目的地所见出口，测速目的地可走不同规则。")


def mail_port(host, family):
    deadline = time.monotonic() + NET_TIMEOUT
    try:
        records = resolve(host, 25, family, deadline - time.monotonic())
        sock, peer = connect(records, deadline)
        with sock:
            return result("ok", 目标=host, 对端IP=peer, 端口=25, 说明="仅完成 TCP 连接")
    except (OSError, UnicodeError) as exc:
        return result("unavailable", 目标=host, 端口=25, 错误类型=type(exc).__name__)


def mail_protocol_probe(host, label, family, protocol, port):
    details = {"协议": protocol, "端口": port, "地址族": label}
    deadline = time.monotonic() + 4
    stage = "dns_error"
    try:
        records = resolve(host, port, family, 4)
        stage = "tcp_error"
        start = time.monotonic()
        sock, _ = connect(records, deadline)
        with sock:
            details["TCP_ms"] = monotonic_ms(start)
            if port in (465, 995, 993):
                stage = "tls_error"
                sock.settimeout(max(0.001, deadline - time.monotonic()))
                with tls_context().wrap_socket(sock, server_hostname=host) as secure:
                    details["TLS"] = secure.version()
        return result("ok", **details)
    except (ValueError, OSError, UnicodeError) as exc:
        return result(stage, **details, 错误类型=type(exc).__name__)


def mail_protocol_report(host, family):
    work = [(host, label, kind, protocol, port) for label, kind, _ in checked_egress_families(family)
            for protocol, port in MAIL_PORTS]
    with ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(lambda item: mail_protocol_probe(*item), work))
    return result(combined_status(rows), 目标=host, 结果=rows,
                  说明="仅连接已指定的邮件服务器。465/995/993 校验证书，其他端口记录 TCP。")


def stun_mapping(data, transaction):
    if len(data) < 20:
        return None
    kind, length, cookie, identity = struct.unpack_from("!HHI12s", data)
    if kind != 0x0101 or cookie != STUN_COOKIE or identity != transaction or length % 4 or length != len(data) - 20:
        return None
    offset = 20
    while offset + 4 <= len(data):
        attribute, size = struct.unpack_from("!HH", data, offset)
        start = offset + 4
        padded = (size + 3) & ~3
        offset = start + padded
        if offset > len(data):
            return None
        if attribute != 0x0020 or size not in (8, 20) or data[start] != 0:
            continue
        address_family, encoded_port = struct.unpack_from("!BH", data, start + 1)
        if (address_family, size) not in ((1, 8), (2, 20)):
            continue
        port = encoded_port ^ (STUN_COOKIE >> 16)
        mask = struct.pack("!I", STUN_COOKIE) + transaction
        ip = ipaddress.ip_address(bytes(a ^ b for a, b in zip(data[start + 4:start + size], mask)))
        return (str(ip), port) if port and canonical_ip(str(ip)) else None
    return None


def stun_probe(sock, family, server):
    label, host, port = server
    details = {"服务": label, "测点": host, "端口": port}
    try:
        addresses, dns_info, reason = resolve_public(host, port, family, time.monotonic() + 5)
        details.update(dns_info)
        target = addresses[0][4] if addresses else None
        if target is None:
            return result("dns_error", **details, 原因=reason or "未取得可用公网地址")
        sock.settimeout(2)
        sock.connect(target)
        source_ip, source_port = sock.getsockname()[:2]
        details.update(本地地址=source_ip, 本地端口=source_port)
        transaction = os.urandom(12)
        started = time.monotonic()
        sock.send(struct.pack("!HHI12s", 1, 0, STUN_COOKIE, transaction))
        mapped = stun_mapping(sock.recv(2048), transaction)
        if not mapped or ipaddress.ip_address(mapped[0]).version != (4 if family == socket.AF_INET else 6):
            return result("unavailable", **details, 原因="未收到与事务及地址族匹配的映射")
        return result("ok", **details, 公网地址=mapped[0], 公网端口=mapped[1], 往返_ms=monotonic_ms(started))
    except (OSError, ValueError) as exc:
        return result("unavailable", **details, 错误类型=type(exc).__name__)


def nat_report(family):
    data = {}
    for label, kind, _ in checked_egress_families(family):
        try:
            with socket.socket(kind, socket.SOCK_DGRAM) as probe:
                probe.bind(("::" if kind == socket.AF_INET6 else "0.0.0.0", 0))
                samples = [stun_probe(probe, kind, server) for server in STUN_SERVERS]
        except OSError as exc:
            data[label] = result("unavailable", 失败=type(exc).__name__)
            continue
        ok = [row for row in samples if row["status"] == "ok"]
        local = {(row["本地地址"], row["本地端口"]) for row in ok}
        external = {(row["公网地址"], row["公网端口"]) for row in ok}
        if len(ok) < 2:
            behavior = "需要两个有效测点"
        elif len(local) != 1:
            behavior = "本地出站地址或端口不同"
        else:
            behavior = "两个测点看到相同映射" if len(external) == 1 else "映射随目的地变化"
        data[label] = result(combined_status(samples), 映射对照=behavior,
                             地址或端口改写=any((row["本地地址"], row["本地端口"]) !=
                                                 (row["公网地址"], row["公网端口"]) for row in ok) if ok else None, 样本=samples)
    return result(combined_status(data.values()), 地址族=data,
                  说明="STUN 只观测当前 UDP 映射。入站过滤、回环转发和其他目的地的行为需独立验证。")


def platform_probe(test, label, family, request=https_request):
    name, purpose, url, kind, headers = test
    detail, meta, body = request(url, family, headers={"Accept": "application/json", **headers}, limit=8192)
    code = detail.get("HTTP")
    about = dict(平台=name, 测项=purpose, 主机=urlsplit(url).hostname, 地址族=label, HTTP=code,
                 TCP_ms=detail.get("TCP_ms"), TLS_ms=detail.get("TLS_ms"))
    if detail.get("DNS来源"):
        about["DNS来源"] = detail["DNS来源"]
    if code is None:
        return result(detail["status"], **about, 观测=STATUS_ZH.get(detail["status"], detail["status"]),
                      原因=detail.get("原因") or detail.get("错误类型"))
    try:
        payload = as_dict(json.loads(body))
    except (ValueError, UnicodeError):
        payload = {}
    error = as_dict(payload.get("error"))
    signature = " ".join(str(error.get(key) or "")[:500].lower() for key in ("code", "type", "status", "message"))
    if re.search(r"unsupported_country_region_territory|not (?:available|supported) in (?:your|this) (?:country|region)", signature):
        status, meaning = "denied", "接口明确返回地区限制"
    elif kind == "embed" and code == 200 and payload.get("provider_name") == name and isinstance(payload.get("html"), str) and payload["html"]:
        status, meaning = "ok", "取得有效嵌入元数据"
    elif kind == "api" and ((code == 401 and error) or
                            (code == 403 and re.search(r"api key|unregistered callers|authentication", signature))):
        status, meaning = "ok", "已到 API，要求认证"
    elif kind == "api" and code == 200 and any(isinstance(payload.get(key), list) for key in ("data", "models")):
        status, meaning = "ok", "已到 API，返回目录结构"
    elif code in REDIRECTS:
        status, meaning = "redirect_unverified", "接口返回重定向"
    else:
        signal, _, _, _ = page_signals(meta, body)
        status = classify_http(code, signal)
        meaning = "HTTP 可达，未核实预期结构" if status == "http_ok" else STATUS_ZH.get(status, status)
        if status == "http_ok":
            status = "partial"
    return result(status, **about, 观测=meaning)


def platform_report(family):
    work = [(test, label, kind) for label, kind, _ in checked_egress_families(family) for test in PLATFORM_TESTS]
    with ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(lambda item: platform_probe(*item), work))
    return result(combined_status(rows), 结果=rows, 说明="嵌入元数据和模型目录请求为公开匿名观测，账户、播放和生成能力需分别验证。")


def public_report(family, workers=4):
    def check_site(site):
        label, url = site
        return {"站点": label, **probe_page(url, family, {urlsplit(url).hostname})}

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(check_site, PUBLIC_SITES))


def stability_sample(target, count, request=https_request):
    name, url, label, family = target
    rows, failures = [], 0
    for index in range(count):
        began = time.monotonic()
        row, _, _ = request(url, family, limit=0, timeout=6)
        rows.append({**row, "端到端_ms": monotonic_ms(began)})
        failures = failures + 1 if row["status"] == "dns_error" else 0
        if failures >= 2:
            break
        if index + 1 < count:
            time.sleep(0.5)
    valid = [row for row in rows if row.get("HTTP") is not None]
    usable = [row for row in valid if 200 <= row["HTTP"] < 400]
    timings = {metric: distribution([row[metric] for row in valid if metric in row]) for metric in
               ("DNS_ms", "TCP_ms", "TLS_ms", "请求到响应头_ms", "端到端_ms")}
    expiries = [row["证书到期_UTC"] for row in rows if row.get("证书到期_UTC")]
    return result("ok" if len(usable) == count else "partial" if valid else "unavailable",
                  测点=name, 主机=urlsplit(url).hostname, 地址族=label, 计划次数=count, 尝试次数=len(rows),
                  取得HTTP次数=len(valid), 成功HTTP次数=len(usable),
                  HTTP状态=dict(Counter(str(row["HTTP"]) for row in valid)),
                  失败阶段=dict(Counter(row["status"] for row in rows if row.get("HTTP") is None)),
                  失败原因=list(dict.fromkeys(row["原因"] for row in rows if row.get("原因"))),
                  时延分布=timings, 最早证书到期_UTC=min(expiries, default=None), 样本=rows)


def stability_report(args, family):
    targets = STABILITY_TARGETS + tuple(args.https_target)
    work = [(name, url, label, kind) for name, url in targets for label, kind, _ in checked_egress_families(family)]
    with ThreadPoolExecutor(max_workers=2 if args.read_only else 4) as pool:
        rows = list(pool.map(lambda target: stability_sample(target, args.stability_samples), work))
    return result(combined_status(rows), 测点=rows, 说明="按地址族建立新 HTTPS 连接，统计 2xx/3xx、失败阶段和经验证证书的到期时间。")


def ip_report(family, include_drop, feed_cap=24, workers=6):
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = {label: pool.submit(egress, kind) for label, kind, _ in checked_egress_families(family)}
        exits = {label: job.result() for label, job in jobs.items()}
    quality = ip_quality_report(exits, family, include_drop=include_drop, feed_cap=feed_cap, workers=workers)
    for row in quality.get("出口列表", []):
        exit_row = exits[row["地址族"]]
        if exit_row.get("出口IP") == row["IP"]:
            exit_row["IP数据库"] = row["地址数据库"]["IPWho"]
    return {"公网出口": exits, "IP质量": quality}


def routes_report(args, family, workers):
    families = checked_egress_families(family)
    routes = [(f"Cloudflare {label}", target, kind, False) for label, kind, target in families]
    if args.deep:
        google = {"IPv4": "8.8.8.8", "IPv6": "2001:4860:4860::8888"}
        routes.extend((f"Google DNS {label}", google[label], kind, False) for label, kind, _ in families)
    routes.extend(carrier_routes(args, family))
    routes.extend((label, host, family, True) for label, host in args.route)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        jobs = {pool.submit(route_probe, label, host, kind, args.ping_count, trace): index
                for index, (label, host, kind, trace) in enumerate(routes)}
        paths = [None] * len(jobs)
        for done, future in enumerate(as_completed(jobs), 1):
            paths[jobs[future]] = future.result()
            if args.deep and (done == len(jobs) or done % 3 == 0):
                report_progress(args, f"回程测点已测 {done}/{len(jobs)}")
    report = {"样本": paths, "说明": "VPS 到目标的路径。中间跳丢包需结合末跳判断。"}
    if args.deep or args.read_only:
        report_progress(args, "正在核对回程途经的运营商")
        report["ASN查询"] = add_route_origins(paths, family)
    return report


def merge_cloudflare(current, section):
    for key, value in section.items():
        if key == "地址族":
            families = current.setdefault(key, {})
            for label, details in value.items():
                families.setdefault(label, {}).update(details)
        else:
            current[key] = value


def merge_iperf(tcp, udp):
    peers_tcp, peers_udp = tcp.get("其他测点", []), udp.get("其他测点", [])
    def combine(first, second):
        return {**second, **first, "UDP": second.get("UDP", []),
                "status": combined_status((first, second))}
    merged = combine(tcp, udp)
    if peers_tcp:
        merged["其他测点"] = [combine(first, second) for first, second in zip(peers_tcp, peers_udp)]
    return merged


def network_report(args, client=False):
    family = FAMILIES[args.family]
    selected = args.selected_projects
    workers = 2 if args.read_only or args.feed_cap < 24 else 5
    report = {}
    if family == socket.AF_UNSPEC and not ipv6_route_available():
        family = socket.AF_INET
        report["地址族说明"] = {"IPv6": "这台机器没有 IPv6 出站路由，本轮检查 IPv4"}
        report_progress(args, report["地址族说明"]["IPv6"])

    with ThreadPoolExecutor(max_workers=workers) as pool:
        jobs = {}

        def run_job(key, operation, values):
            begin_project(args, key)
            return operation(*values)

        def queue_test(key, field, operation, *values):
            if key in selected:
                jobs[pool.submit(run_job, key, operation, values)] = (key, field)

        queue_test("ip", None, ip_report, family, not args.skip_spamhaus_drop, args.feed_cap, workers)
        if selected & {"banks", "bank-browser"}:
            bank_key = "banks" if "banks" in selected else "bank-browser"
            jobs[pool.submit(run_job, bank_key, bank_section, (args, family))] = (bank_key, "银行")
        queue_test("dns", "DNS", dns_report, family, args.dns_rounds)
        queue_test("websites", "公开服务", public_report, family, min(4, workers))
        queue_test("stability", "HTTPS稳定性", stability_report, args, family)
        queue_test("platforms", "平台端点", platform_report, family)
        queue_test("nat", "UDP映射", nat_report, family)
        if args.mail_host:
            queue_test("mail", "邮件协议", mail_protocol_report, args.mail_host, family)
        elif "mail" in selected:
            report["邮件协议"] = skipped("未指定邮件服务器，可用 --mail-host")
            finish_project(args, "mail", {"网络": report})
        for key in PROJECT_NAMES:
            if key in selected and key in CF_PROJECTS:
                options = argparse.Namespace(**{**vars(args), "selected_projects": {key}})
                queue_test(key, "Cloudflare", cloudflare_report, options, family)
        queue_test("inbound", "公网入站对照" if client else "公网入站和监听", inbound_report, args, family, client)
        mtu_target = args.inbound_host or args.iperf_host or (args.iperf_peer[0][1] if args.iperf_peer else None)
        queue_test("mtu", "路径MTU", mtu_report, mtu_target, family)
        if args.smtp_host:
            queue_test("smtp", "SMTP出站", mail_port, args.smtp_host, family)
        elif "smtp" in selected:
            report["SMTP出站"] = skipped("未指定邮件服务器，可用 --smtp-host")
            finish_project(args, "smtp", {"网络": report})
        queue_test("routes", "延迟及回程", routes_report, args, family, min(3, workers))
        for future in as_completed(jobs):
            key, field = jobs[future]
            data = future.result()
            if field is None:
                report.update(data)
            elif field == "Cloudflare":
                merge_cloudflare(report.setdefault(field, {}), data)
            else:
                report[field] = data
            finish_project(args, key, {"网络": {"Cloudflare": data} if field == "Cloudflare" else report})
            if field == "银行":
                finish_project(args, "bank-browser", {"网络": report})
    # 常规线路检查先完成，测速阶段独立取样。
    capture_pressure = "pressure" in selected and bool(selected & {"https-speed", "iperf-tcp", "iperf-udp"})
    before_speed = resource_snapshot() if capture_pressure else None
    if "https-speed" in selected:
        begin_project(args, "https-speed")
        progress = (lambda message: report_progress(args, message)) if args.deep else None
        report["直连HTTPS吞吐" if client else "HTTPS吞吐"] = speed_report(
            family, args.net_mib, args.net_samples, progress=progress)
        finish_project(args, "https-speed", {"网络": report})
    iperf_field = "持续双向与UDP" if client else "iperf3吞吐"
    for key in ("iperf-tcp", "iperf-udp"):
        if key in selected:
            begin_project(args, key)
            options = argparse.Namespace(**{**vars(args), "selected_projects": {key}})
            check = iperf_targets(options, family)
            report[iperf_field] = merge_iperf(report[iperf_field], check) if iperf_field in report else check
            finish_project(args, key, {"网络": report})
    if "client-proxy" in selected:
        begin_project(args, "client-proxy")
        report["客户端代理端到端"] = client_proxy_report(args, family)
        finish_project(args, "client-proxy", {"网络": report})
    if capture_pressure:
        report["测速阶段资源争抢"] = resource_delta(before_speed, resource_snapshot())
    return report


def protected_options(args, available):
    protected = argparse.Namespace(**vars(args))
    notes = []
    protected.feed_cap = 24
    if args.read_only:
        protected.bench_seconds = protected.disk_mib = protected.net_mib = 0
        protected.iperf_host = None
        protected.iperf_peer = []
        protected.bank_browser = False
        protected.feed_cap = 2
        notes.append("只读巡检跳过主动 CPU、磁盘、网络吞吐和浏览器负载；信誉数据每份最多 2 MiB。")
    elif available is not None and available < 256:
        protected.feed_cap = 2
        protected.disk_mib = min(protected.disk_mib, 16)
        protected.net_mib = min(protected.net_mib, 8)
        protected.bench_seconds = min(protected.bench_seconds, 1)
        protected.local_rounds = 1
        protected.direct_io = False
        protected.net_samples = min(protected.net_samples, 2)
        notes.append("可用内存少于 256 MiB，限制并发、名单缓冲和测试数据量。")
        if available < 96:
            protected.bench_seconds = protected.disk_mib = protected.net_mib = 0
            protected.iperf_host = None
            protected.iperf_peer = []
            notes.append("可用内存少于 96 MiB，跳过主动负载。")
    elif args.deep and available is None:
        protected.bench_seconds = min(protected.bench_seconds, 1)
        protected.local_rounds = 1
        protected.disk_mib = min(protected.disk_mib, 16)
        protected.direct_io = False
        notes.append("无法核实内存余量，回退至短时本机基准。")
    if protected.bank_browser and (available is None or available < 512):
        protected.bank_browser = False
        notes.append("浏览器需确认至少 512 MiB 可用内存，本次跳过。")
    return protected, {"只读巡检": args.read_only, "深度测试": args.deep,
                       "本机计划轮数": protected.local_rounds, "CPU与内存每阶段目标_秒": protected.bench_seconds,
                       "每轮HTTPS下载上限_MiB": protected.net_mib, "HTTPS计划轮数": protected.net_samples,
                       "可用内存_MiB": round(available, 1) if available is not None else None,
                       "磁盘有效上限_MiB": protected.disk_mib,
                       "信誉单份上限_MiB": protected.feed_cap, "自动调整": notes}


def project_scope(args):
    if args.offline:
        return LOCAL_PROJECTS
    if args.ip_only:
        return {"ip"}
    if args.cloudflare_only:
        return CF_PROJECTS
    if args.client_only:
        return CLIENT_PROJECTS
    return set(PROJECT_NAMES) - {"client-proxy"}


def default_projects(args):
    selected = project_scope(args).copy()
    if not (args.deep or args.read_only):
        selected -= {"health", "platforms", "nat"}
        if not args.https_target:
            selected.discard("stability")
        if not args.mail_host:
            selected.discard("mail")
    if not args.bank_browser:
        selected.discard("bank-browser")
    if not args.demo:
        for key, target in (("smtp", args.smtp_host), ("mail", args.mail_host), ("cf-site", args.cloudflare_site),
                            ("cf-tunnel", args.cloudflare_tunnel_port), ("iperf-tcp", args.iperf_host or args.iperf_peer),
                            ("iperf-udp", args.iperf_host or args.iperf_peer)):
            if not target:
                selected.discard(key)
        if not (args.inbound_host or args.inbound_http3_url):
            selected.discard("inbound")
        if not (args.inbound_host or args.iperf_host or args.iperf_peer):
            selected.discard("mtu")
    if args.client_only and args.client_proxy_port:
        selected.discard("https-speed")
    if args.read_only:
        selected -= {"cpu", "memory", "disk", "https-speed", "iperf-tcp", "iperf-udp", "bank-browser"}
    return selected


def parse_project_selection(value, args):
    allowed = project_scope(args)
    selected = set()
    for token in re.split(r"[,，\s]+", value.strip().lower()):
        exclude = token.startswith("-")
        token = token[1:] if exclude else token
        numbers = re.fullmatch(r"([0-9]{1,2})(?:-([0-9]{1,2}))?", token)
        if token == "all":
            group = allowed
        elif token == "default":
            group = default_projects(args)
        elif numbers:
            first, last = int(numbers[1]), int(numbers[2] or numbers[1])
            if not 1 <= first <= last <= len(PROJECTS):
                raise ValueError(f"无效项目编号 {token}")
            group = {key for key, _ in PROJECTS[first - 1:last]}
        elif token in PROJECT_NAMES:
            group = {token}
        else:
            raise ValueError(f"无法识别项目 {clean(token, 40) or '空值'}")
        outside = group - allowed
        if outside:
            raise ValueError("当前运行模式不支持 " + ", ".join(sorted(outside)))
        selected = selected - group if exclude else selected | group
    if not selected:
        raise ValueError("至少选择一个项目")
    return selected


def print_project_menu(args, stream):
    allowed = project_scope(args)
    defaults = default_projects(args)
    print("VPS 诊断项目    [*] 默认选中", file=stream)
    print("回车运行默认项目，也可以输入编号选测。", file=stream)
    if args.deep:
        print(f"深度模式 · 本机基准 {args.local_rounds} 轮，每阶段 {args.bench_seconds} 秒，按项目产生真实负载。", file=stream)
    for index, (key, title) in enumerate(PROJECTS, 1):
        if key in allowed:
            mark = "*" if key in defaults else " "
            print(f"{index:2}  [{mark}]  {PLAIN_NAMES[key]}  {key if args.list_tests else ''}".rstrip(), file=stream)
    if "bank-browser" in allowed:
        print("浏览器需要已有隔离环境；选中后会先做公开 HTTPS 核对。", file=stream)
    print("iperf3、SMTP、自有站点等项目需要相应的目标参数。", file=stream)


def choose_projects(args, input_stream, output_stream):
    print_project_menu(args, output_stream)
    while True:
        print("输入编号或范围（如 6,10,18-20），all,-4 可全选后排除，回车选默认，q 退出 > ",
              file=output_stream, end="", flush=True)
        line = input_stream.readline()
        if not line or line.strip().lower() in ("q", "quit"):
            return None
        try:
            return parse_project_selection(line.strip() or "default", args)
        except ValueError as exc:
            print(str(exc), file=output_stream)


def project_results(report, args, selected):
    net = report["网络"]
    cf = net.get("Cloudflare", {})
    families = list(cf.get("地址族", {}).values())
    bank = net.get("银行", {}).get("站点", [])
    hardware = report.get("CPU与内存基准", {})
    pressure = [row for row in (report.get("空载资源观测"), report.get("本机测试阶段资源争抢"),
                                net.get("测速阶段资源争抢")) if row]
    iperf = net.get("iperf3吞吐", net.get("持续双向与UDP", {}))
    inbound = net.get("公网入站和监听", net.get("公网入站对照", {}))

    def fold(rows, count_http=False, optional=False):
        values = []
        reasons = []
        for row in rows:
            if not row:
                continue
            status = row.get("status", "ok")
            if count_http and row.get("HTTP") is not None and status not in ("body_error", "redirect_incomplete", "redirect_unverified"):
                status = "ok"
            values.append(result(status))
            if row.get("原因"):
                reasons.append(row["原因"])
        tested = [row for row in values if row["status"] not in ("skipped", "not_selected")]
        status = combined_status((tested or values) if optional else values)
        return result(status, **({"原因": reasons[0]} if status == "skipped" and reasons else {}))

    def iperf_row(key):
        checks = []
        for site in (iperf, *iperf.get("其他测点", [])):
            values = site.get(key, site)
            checks.append(fold(values) if isinstance(values, list) else values)
        return checks[0] if len(checks) == 1 else fold(checks)

    available = {
        "system": report.get("系统概况"), "cpu": hardware.get("分项", {}).get("cpu", hardware),
        "memory": hardware.get("分项", {}).get("memory", hardware), "disk": report.get("磁盘基准"),
        "pressure": fold(pressure, optional=True),
        "health": report.get("系统健康"), "stability": net.get("HTTPS稳定性"),
        "platforms": net.get("平台端点"), "nat": net.get("UDP映射"), "mail": net.get("邮件协议"),
        "ip": net.get("IP质量"), "dns": fold(row for row in net.get("DNS", {}).values() if isinstance(row, dict)),
        "routes": fold(item.get("ICMP", item) for item in net.get("延迟及回程", {}).get("样本", [])),
        "websites": fold(net.get("公开服务", []), count_http=True),
        "banks": fold((row[row["匿名访问风险"]["评估入口"]] for row in bank), count_http=True),
        "bank-browser": fold((row.get("浏览器渲染") for row in bank), count_http=True),
        "https-speed": net.get("HTTPS吞吐", net.get("直连HTTPS吞吐")), "iperf-tcp": iperf_row("TCP"),
        "iperf-udp": iperf_row("UDP"), "inbound": fold(
            (inbound.get(key) for key in ("本机监听", "显式目标TCP连接", "显式HTTPS服务QUIC")), optional=True),
        "mtu": net.get("路径MTU"), "smtp": net.get("SMTP出站"),
        "cf-edge": fold(row.get("边缘Trace") for row in families),
        "cf-dns": fold(value for row in families for value in row.get("DNS协议", {}).values()),
        "cf-http": fold((row.get(key) for row in families for key in ("HTTP2", "HTTP3")), optional=True),
        "cf-site": cf.get("自有站点"),
        "cf-tunnel": fold(cf.get("Tunnel", {}).values()), "client-proxy": net.get("客户端代理端到端"),
    }
    rows = []
    scoped = project_scope(args)
    for index, (key, title) in enumerate(PROJECTS, 1):
        if key not in scoped:
            continue
        row = (available.get(key) or skipped("缺少运行条件")) if key in selected else result("not_selected")
        rows.append({"编号": index, "项目": title, "参数名": key, "status": row.get("status", "ok"),
                     **({"原因": row["原因"]} if row.get("原因") else {})})
    return rows


def make_report(args):
    start = time.monotonic()
    started = datetime.now(timezone.utc).isoformat()
    selected = getattr(args, "selected_projects", None)
    if selected is None:
        selected = parse_project_selection(args.tests, args) if args.tests is not None else default_projects(args)
    if args.demo:
        return demo_report(args, selected)
    groups = cgroup_limits()
    available = available_memory_mib(groups)
    args = argparse.Namespace(**vars(args))
    args.bank_browser = "bank-browser" in selected and not args.browser_forbidden
    args, safeguards = protected_options(args, available)
    args.selected_projects = selected

    mode = "VPS 本机直连"
    for enabled, label in ((args.client_only, "客户端端到端"), (args.ip_only, "仅 IP 诊断"),
                           (args.cloudflare_only, "Cloudflare 专项"), (args.offline, "离线")):
        if enabled:
            mode = label
    report = {"版本": VERSION, "启动时间_UTC": started, "网络模式": mode if args.offline else f"{mode} / {args.family}",
              "运行保护": safeguards, "网络": {}}
    if "system" in selected:
        begin_project(args, "system")
        report["系统概况"] = inventory(args.disk_dir, groups)
        finish_project(args, "system", report)
    if "health" in selected:
        begin_project(args, "health")
        report["系统健康"] = health_report(args.disk_dir, groups)
        finish_project(args, "health", report)
    begin_project(args, "pressure")
    before = resource_snapshot() if "pressure" in selected else None
    if args.deep and before is not None:
        report_progress(args, "收集 15 秒空载资源基线")
        time.sleep(15)
        after = resource_snapshot()
        report["空载资源观测"] = resource_delta(before, after)
        before = after
    if selected & {"cpu", "memory"}:
        cpu_input = report.get("系统概况") or {"cgroup": groups, "进程可用的逻辑CPU数": cpu_counts()[1]}
        parts = []
        for key, metrics in (("cpu", ("CPU单线程_SHA256_MiB_s", "CPU并行_SHA256_MiB_s", "CPU并行_DEFLATE_MiB_s")),
                             ("memory", ("内存复制_MiB_s",))):
            if key not in selected:
                continue
            begin_project(args, key)
            progress = (lambda text: report_progress(args, text)) if args.deep else None
            operation = lambda: local_benchmarks(cpu_input, args.bench_seconds, available, cpu=key == "cpu",
                                                 memory=key == "memory", compress=args.deep and args.local_rounds > 1,
                                                 progress=progress)
            outcome = repeated_local(args, PROJECT_NAMES[key], operation, metrics, args.bench_seconds > 0)
            outcome.setdefault("分项", {}).setdefault(key, result(outcome["status"], **({"原因": outcome["原因"]} if outcome.get("原因") else {})))
            parts.append(outcome)
            report["CPU与内存基准"] = merge_local_benchmarks(parts)
            finish_project(args, key, report)
    if "disk" in selected:
        begin_project(args, "disk")
        operation = lambda: disk_benchmark(args.disk_dir, args.disk_mib, args.direct_io)
        report["磁盘基准"] = repeated_local(args, "匿名磁盘 I/O", operation,
                                           ("顺序写入含同步_MiB_s", "顺序读取_MiB_s"), args.disk_mib > 0)
        finish_project(args, "disk", report)
    if "pressure" in selected:
        report["本机测试阶段资源争抢"] = resource_delta(before, resource_snapshot())
        if not selected & {"https-speed", "iperf-tcp", "iperf-udp"}:
            finish_project(args, "pressure", report)
    report["网络"] = (skipped("离线模式") if args.offline else network_report(args, client=args.client_only)
                    if selected - LOCAL_PROJECTS else result("not_selected"))
    report["项目结果"] = project_results(report, args, selected)
    report["耗时_秒"] = round(time.monotonic() - start, 1)
    finish_project(args, "pressure", report)
    return report


def merge_local_benchmarks(parts):
    if len(parts) == 1:
        return parts[0]
    merged = {}
    for part in parts:
        merged.update(part)
    merged["status"] = combined_status(parts)
    merged["分项"] = {key: value for part in parts for key, value in part.get("分项", {}).items()}
    if any("轮次" in part for part in parts):
        groups = [part.get("轮次", []) for part in parts]
        merged["轮间分布"] = {key: value for part in parts for key, value in part.get("轮间分布", {}).items()}
        rounds = []
        for index in range(max(map(len, groups))):
            rows = [group[index] for group in groups if index < len(group)]
            sample = {}
            for row in rows:
                sample.update(row)
            sample["分项"] = {key: value for row in rows for key, value in row.get("分项", {}).items()}
            sample["耗时_秒"] = round(sum(row["耗时_秒"] for row in rows), 2)
            sample["status"] = combined_status(rows)
            rounds.append(sample)
        merged["轮次"] = rounds
    return merged


def begin_project(args, key):
    view = getattr(args, "live_report", None)
    if view is not None:
        view.begin(key)


def finish_project(args, key, data):
    view = getattr(args, "live_report", None)
    if view is not None:
        view.finish(key, data)


def report_progress(args, message):
    view = getattr(args, "live_report", None)
    if view is not None:
        view.message(message)


def repeated_local(args, name, operation, metrics, enabled):
    if args.local_rounds == 1 or not enabled:
        return operation()
    samples, reason = [], None
    for index in range(args.local_rounds):
        remaining = available_memory_mib(cgroup_limits())
        if remaining is not None and remaining < 256:
            reason = "本轮开始前可用内存低于 256 MiB，提前结束"
            break
        report_progress(args, f"{name} · 第 {index + 1}/{args.local_rounds} 轮")
        started = time.monotonic()
        sample = operation()
        samples.append({**sample, "耗时_秒": round(time.monotonic() - started, 2)})
        if sample["status"] == "skipped":
            reason = sample.get("原因")
            break
    if not samples:
        return skipped(reason or "没有可运行的采样轮次")
    representative = next((sample for sample in samples if sample["status"] == "ok"), samples[0])
    values = {key: distribution([sample[key] for sample in samples if sample.get(key) is not None]) for key in metrics}
    rates = {key: stats["中位"] for key, stats in values.items() if stats["样本数"]}
    status = combined_status(samples)
    if status == "ok" and len(samples) < args.local_rounds:
        status = "partial"
    summary = {**representative, **rates, "status": status, "计划轮数": args.local_rounds, "轮次": samples, "轮间分布": values}
    if reason:
        summary["原因"] = reason
    if "分项" in representative:
        parts = {}
        for key in representative["分项"]:
            children = [sample["分项"][key] for sample in samples if key in sample.get("分项", {})]
            state = combined_status(children)
            if state == "ok" and len(children) < args.local_rounds:
                state = "partial"
            parts[key] = result(state, **({"原因": reason} if reason else {}))
        summary["分项"] = parts
    return summary


def demo_report(args, selected):
    # Documentation-only addresses and synthetic observations. Never call a live probe from this function.
    report = {"版本": VERSION, "网络模式": "演示 / 全部数据为模拟", "启动时间_UTC": "模拟未启动测量",
              "运行保护": {"只读巡检": args.read_only, "深度测试": args.deep,
                           "说明": "演示不联网，不启动浏览器，不执行基准。"},
              "耗时_秒": 0.0, "网络": {}}
    if "system" in selected:
        report["系统概况"] = {"系统": "Ubuntu 24.04 LTS", "架构": "x86_64", "CPU": "AMD EPYC 7B13",
                           "进程可用的逻辑CPU数": 2, "系统报告的逻辑CPU数": 2, "CPU来宾拓扑": 2,
                           "CPU首核频率_MHz": "2450.0", "CPU0缓存": {"L1 Data": "32K", "L2 Unified": "512K"},
                           "CPU可见指令": ["AES", "SHA", "AVX2"], "文件系统": "ext4",
                           "内存": {"MemTotal": "2097152 kB", "MemAvailable": "1572864 kB",
                                  "SwapTotal": "1048576 kB", "SwapFree": "983040 kB"},
                           "容量": {"总量_GiB": 48, "当前用户可用_GiB": 36.8},
                           "虚拟化": result("ok", 输出=["kvm"]), "默认队列规则": "fq",
                           "TCP": {"拥塞控制": "bbr", "接收缓冲_字节": "4096 131072 6291456", "发送缓冲_字节": "4096 16384 4194304"},
                           "运行时长_小时": 71.2, "负载_1_5_15分钟": ["0.04", "0.07", "0.09"]}
    if selected & {"cpu", "memory"}:
        parts = {key: skipped("只读巡检") if args.read_only else result("ok") for key in ("cpu", "memory") if key in selected}
        speeds = {}
        if not args.read_only and "cpu" in parts:
            speeds.update(CPU单线程_SHA256_MiB_s=647.2, CPU并行_SHA256_MiB_s=1112.8)
        if not args.read_only and "memory" in parts:
            speeds["内存复制_MiB_s"] = 11600.5
        if args.deep and "cpu" in parts:
            speeds["CPU并行_DEFLATE_MiB_s"] = 122.5
        if args.deep:
            speeds["计划轮数"] = 3
            speeds["轮间分布"] = {key: distribution([value * 0.96, value, value * 1.02])
                                 for key, value in speeds.items() if key != "计划轮数"}
        report["CPU与内存基准"] = result(combined_status(parts.values()), 分项=parts, **speeds)
    if "disk" in selected:
        report["磁盘基准"] = skipped("只读巡检或数据量设为 0") if args.read_only or not args.disk_mib else result("ok", 数据_MiB=32, 文件系统="ext4",
            顺序写入含同步_MiB_s=291.4, 顺序读取_MiB_s=512.7, 随机4KiB_单队列={"读取_IOPS": 8100, "写入含末尾同步_IOPS": 10500},
            单次4KiB写入加fsync延迟_ms={"样本数": 24, "P95": 3.8})
        if args.deep and args.disk_mib:
            report["磁盘基准"].update(数据_MiB=args.disk_mib, 计划轮数=3, 轮间分布={
                "顺序写入含同步_MiB_s": distribution([265.8, 291.4, 305.2]),
                "顺序读取_MiB_s": distribution([491.5, 512.7, 520.2])}, 直接随机IO=result("ok", 数据=[
                {"块_KiB": size, "读_MiB_s": read, "写_MiB_s": write, **(
                    {"读调用延迟_ms": {"P95": latency}, "写调用延迟_ms": {"P95": latency + 0.2}}
                    if latency is not None else {}), "每方向操作数": operations, "读_IOPS": round(read * 1024 / size),
                 "写_IOPS": round(write * 1024 / size)}
                for size, read, write, latency, operations in ((4, 55.8, 48.5, 0.21, 128), (64, 276.3, 159.4, 0.64, 64),
                                                                (512, 445.8, 272.1, 1.28, 24), (1024, 516, 311.2, None, 16))]))
    if "pressure" in selected:
        report["本机测试阶段资源争抢"] = skipped("只读巡检") if args.read_only else result("ok", CPU被宿主机抢占百分比=1.4, PSI阻塞百分比={"io.some": 2.7})
        if args.deep:
            report["空载资源观测"] = result("ok", 采样窗口_秒=15.0, CPU被宿主机抢占百分比=0.4, 等待IO百分比=0.1)
    if "health" in selected:
        report["系统健康"] = result("ok", 系统OOM终止总数=0, 当前cgroup内存事件={"oom": 0, "oom_kill": 0},
                                资源限制={"CPU配额_核": 2, "内存余量_MiB": 1536},
                                磁盘inode={"当前用户可用inode数": 1956480}, 时钟同步=result("ok", 输出=["yes"]),
                                接口错误和丢弃累计计数={"eth0": {"接收错误": 0, "接收丢弃": 7, "发送错误": 0, "发送丢弃": 0}})

    net = report["网络"]
    if "ip" in selected:
        ip = "2001:db8::42" if args.family == "6" else "198.51.100.42"
        family_label = "IPv6" if args.family == "6" else "IPv4"
        coverage = {name: result("unavailable" if name == "邮件信誉" else "ok", 来源=[source]) for name, source in
                    (("出口观测", "Cloudflare / ipify"), ("近期IP滥用", "Blocklist.de"), ("网段威胁名单", "Spamhaus DROP"),
                     ("起源ASN威胁名单", "Spamhaus ASN-DROP"), ("邮件信誉", "Spamhaus ZEN"), ("代理与中继", "Proxycheck.io"),
                     ("机房与托管", "Proxycheck.io"), ("地理位置", "IPWho"), ("路由与验证", "RIPE RIS"))}
        quality = {"结论": "有机房或托管关联，已查近期名单未见命中", "分项数据覆盖": coverage,
                   "机房托管证据": ["Proxycheck.io 托管分类"],
                   "公开名单成功核对数": 8, "数据缺失": ["Spamhaus ZEN 控制查询未通过"]}
        net["公网出口"] = {family_label: result("ok", 出口IP=ip)}
        net["IP质量"] = result("partial", 出口列表=[{"IP": ip, "地址族": family_label, "严格评估": quality,
            "路由归属": result("ok", BGP前缀="2001:db8::/32" if args.family == "6" else "198.51.100.0/24", 起源ASN=[64500],
                            ASN登记组织="示例云服务商", ASN分配机构="示例注册机构",
                            RPKI=[result("ok", ASN=64500, 验证="valid")]),
            "地址数据库": {"IPWho": result("ok", 国家地区="US", 城市="San Jose", 运营商="示例云服务商"),
                        "Proxycheck.io": result("ok", 国家地区="US", 网络类型="Hosting", 标记={"托管": True}),
                        "Spur": skipped("未配置授权查询")},
            "反向DNS": result("ok", 反向DNS=[{"PTR": "vps.example.net", "正向解析回原IP": True}]),
            "公开网段和黑名单": {"Spamhaus DROP": result("not_listed"), "Blocklist.de": result("not_listed")},
            "邮件信誉 Spamhaus ZEN": result("unavailable", 原因="控制查询未通过")}])
    if selected & {"banks", "bank-browser"}:
        samples = ((200, "http_ok", True), (200, "http_ok", False), (403, "denied", False), (403, "challenge", False),
                   (429, "rate_limited", False), (None, "tls_error", False))
        banks = []
        for (group, name, _, _), (code, status, controls) in zip(BANKS, samples):
            if args.bank_region not in (group, "all"):
                continue
            home = result("http_ok", HTTP=200, HTML有正文样本=True, HTML有页面标题或主标题=True)
            page = result(status, HTTP=code, HTML有正文样本=status == "http_ok", HTML登录控件=["密码输入控件"] if controls else [])
            row = bank_site_row(name, group, "匿名登录入口", page, home=home)
            if "bank-browser" in selected:
                row["浏览器渲染"] = (bank_browser_evidence({"code": 200, "password": True, "text": True}) if controls and not args.read_only and not args.browser_forbidden
                                   else skipped("演示中保留静态观测"))
            banks.append(row)
        for name, _ in args.bank:
            banks.append(bank_site_row(name, "自定义", "公开入口", result("http_ok", HTTP=200, HTML有正文样本=True, HTML有页面标题或主标题=True)))
        net["银行"] = {"边界": BANK_SCOPE, "站点": banks}
    if "dns" in selected:
        net["DNS"] = {"系统DNS": result("ok", 耗时_ms=9.3, 地址=["192.0.2.20"]), "Cloudflare_DoH_A": result("ok", DNS响应码=0)}
    if "routes" in selected:
        samples = (("Cloudflare IPv6", 19.8, 0),) if args.family == "6" else (
            ("广东电信", 157.2, 0), ("广东联通", 169.1, 0), ("广东移动", 186.3, 1.7))
        if (args.deep or args.read_only) and args.china_routes is not False:
            label = "IPv6" if args.family == "6" else "IPv4"
            samples = tuple((f"{CHINA_CITIES[key][0]}{carrier} {label}", base + offset, 0 if offset != 24 else 1)
                            for key, base in zip(CHINA_CITIES, (155, 149, 157, 182))
                            if key in (args.china_cities or CHINA_CITIES) and (args.family != "6" or CHINA_CITIES[key][2])
                            for carrier, offset in (("电信", 0), ("联通", 12), ("移动", 24)))
        net["延迟及回程"] = {"样本": [{"目标": carrier, "ICMP": result("ok", 中位_ms=rtt, 丢包百分比=3.33 if args.deep and loss else loss,
                                 **({"发出": 30, "收到": 30 if not loss else 29,
                                     "RTT分布_ms": {"P95": rtt + 15}, "相邻RTT差绝对值均值_ms": 3.4} if args.deep else {}))}
                                        for carrier, rtt, loss in samples]}
        if args.deep:
            demo_paths = net["延迟及回程"]["样本"]
            for index, row in enumerate(demo_paths, 1):
                target = f"192.0.2.{10 + index}" if args.family != "6" else f"2001:db8::{10 + index}"
                reached = index % 3 != 0
                row.update(选用IP=target, 追踪方式="MTR", 追踪到达目标=reached, MTR=result("ok"))
                first = "198.51.100.1" if args.family != "6" else "2001:db8::1"
                row["逐跳"] = [{"跳": 1, "IP": first, "ASN": [64500]}, {"跳": 2, "IP": None},
                             {"跳": 3, "IP": target if reached else None,
                              **({"ASN": [4809 if index % 3 == 1 else 4837]} if reached else {})}]
            unique = {hop["IP"] for route in demo_paths for hop in route["逐跳"] if hop["IP"]}
            net["延迟及回程"]["ASN查询"] = {"取得ASN数": len(unique), "尝试归属查询数": len(unique), "公开跳点IP数": len(unique)}
    if "platforms" in selected:
        label = "IPv6" if args.family == "6" else "IPv4"
        net["平台端点"] = result("ok",
            结果=[result("ok", 平台=name, 测项=purpose, 地址族=label, HTTP=200 if kind == "embed" else 401,
                       观测="取得有效嵌入元数据" if kind == "embed" else "已到 API，要求认证")
                for name, purpose, _, kind, _ in PLATFORM_TESTS],
            说明="嵌入和 API 端点是匿名样本。")
    if "nat" in selected:
        label, address = ("IPv6", "2001:db8::42") if args.family == "6" else ("IPv4", "198.51.100.42")
        net["UDP映射"] = result("ok", 地址族={label: result("ok", 映射对照="两个测点看到相同映射", 地址或端口改写=True,
            样本=[result("ok", 服务=name, 公网地址=address, 公网端口=40572, 往返_ms=delay)
                for name, delay in (("Cloudflare", 16.2), ("Google", 21.9))])}, 说明="STUN 观测当前 UDP 映射。")
    if "mail" in selected:
        net["邮件协议"] = skipped("示例未指定邮件服务器") if not args.mail_host else result("partial", 目标=args.mail_host,
            结果=[result("tcp_error" if port == 25 else "ok", 地址族="IPv4", 协议=protocol, 端口=port,
                       TCP_ms=14.7 if port != 25 else None, TLS="TLSv1.3" if port in (465, 995, 993) else None)
                for protocol, port in MAIL_PORTS], 说明="示例仅显示获准测试的邮件服务器。")
    if "stability" in selected:
        net["HTTPS稳定性"] = result("partial", 测点=[
            result("ok", 测点="Cloudflare", 地址族="IPv4", 计划次数=8, 尝试次数=8, 成功HTTP次数=8, HTTP状态={"200": 8},
                   时延分布={key: distribution(values) for key, values in (("端到端_ms", [24, 26, 27, 27, 30, 31, 33, 35]),
                            ("DNS_ms", [4, 4, 5, 5, 5, 5, 6, 6]), ("TCP_ms", [2, 2, 3, 3, 3, 3, 3, 4]),
                            ("TLS_ms", [9, 10, 10, 12, 12, 13, 14, 15]),
                            ("请求到响应头_ms", [6, 7, 8, 8, 9, 9, 10, 12]))}, 最早证书到期_UTC="2027-02-15T18:00:00+00:00"),
            result("partial", 测点="Google", 地址族="IPv4", 计划次数=8, 尝试次数=8, 成功HTTP次数=7,
                   HTTP状态={"204": 7}, 失败阶段={"tcp_error": 1}, 时延分布={"端到端_ms": distribution([38, 41, 41, 45, 45, 52, 68])})])
    if "websites" in selected:
        net["公开服务"] = [{"站点": name, **result("http_ok" if code == 200 else "challenge", HTTP=code)} for name, code in
                         (("Cloudflare", 200), ("YouTube", 200), ("Netflix", 200), ("ChatGPT", 403), ("Claude", 200), ("Gemini", 200))]
    if "https-speed" in selected:
        net["直连HTTPS吞吐" if args.client_only else "HTTPS吞吐"] = (skipped("只读巡检") if args.read_only else
             result("ok", 下载中位_Mbps=286.4, 上传中位_Mbps=75.8, 空载TCP延迟_ms=17.3, 负载中TCP延迟中位_ms=28.6))
        if args.deep:
            net["直连HTTPS吞吐" if args.client_only else "HTTPS吞吐"].update(
                计划轮数=5, 下载速率分布_Mbps=distribution([252.4, 260.8, 286.4, 289.3, 306.7]),
                上传速率分布_Mbps=distribution([69.1, 72.8, 75.8, 76.1, 80.1]))
    if selected & {"iperf-tcp", "iperf-udp"}:
        net["持续双向与UDP" if args.client_only else "iperf3吞吐"] = skipped("只读巡检") if args.read_only else {
            "TCP": [result("ok", 方向="本端→测速端", 接收端_Mbps=273.8, TCP重传=4),
                    result("ok", 方向="测速端→本端", 接收端_Mbps=290.1, TCP重传=2)] if "iperf-tcp" in selected else [],
            "UDP": [result("ok", 方向="本端→测速端", 报文负载字节=1200, UDP丢包百分比=0, UDP抖动_ms=1.1),
                    result("ok", 方向="本端→测速端", 报文负载字节=1400, UDP丢包百分比=0.4, UDP抖动_ms=1.9)]
            if "iperf-udp" in selected else [],
            "目标": "192.0.2.18"}
    if "inbound" in selected:
        net["公网入站对照" if args.client_only else "公网入站和监听"] = {"本机监听": result("ok", 输出=["tcp LISTEN 0.0.0.0:443"]) if not args.client_only else skipped("客户端无法读 VPS 监听"),
                                                                      "显式目标TCP连接": skipped("示例未指定入站目标")}
    if "mtu" in selected:
        net["路径MTU"] = result("ok", 最大已观测通过的IP包字节=1500, 目标="192.0.2.18")
    for project, field, cause in (("smtp", "SMTP出站", "示例未配置自有邮件服务器"),
                                  ("client-proxy", "客户端代理端到端", "示例未指定已有本机代理端口")):
        if project in selected:
            net[field] = skipped(cause)
    if selected & CF_PROJECTS:
        entry = {}
        if "cf-edge" in selected:
            entry["边缘Trace"] = result("ok", 边缘节点="SJC", WARP="off")
        if "cf-dns" in selected:
            entry["DNS协议"] = {"UDP": result("ok"), "TCP": result("ok"), "DoT": result("ok"), "DoH": result("ok")}
        if "cf-http" in selected:
            entry.update(HTTP2=result("ok", 实际协商协议="HTTP/2"), HTTP3=skipped("示例 curl 未声明 HTTP/3 支持"))
        cf = {"地址族": {"IPv6" if args.family == "6" else "IPv4": entry} if entry else {}}
        if "cf-site" in selected:
            cf["自有站点"] = skipped("示例未配置自有域名")
        if "cf-tunnel" in selected:
            cf["Tunnel"] = {"本地指标": skipped("示例未配置 Tunnel 指标端口")}
        net["Cloudflare"] = cf
    report["项目结果"] = project_results(report, args, selected)
    return report


def render_tree(value, indent=""):
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(child, (dict, list)):
                print(f"{indent}{key}")
                render_tree(child, indent + "  ")
            elif child is not None:
                text = STATUS_ZH.get(child, child) if key == "status" else child
                print(f"{indent}{'结果' if key == 'status' else key}  {text}")
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, (dict, list)):
                print(f"{indent}-")
                render_tree(item, indent + "  ")
            else:
                print(f"{indent}- {item}")


def cell_width(char):
    if unicodedata.category(char) in ("Mn", "Me", "Cf"):
        return 0
    return 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1


def text_width(text):
    return sum(map(cell_width, text))


def wrap_cell(text, width):
    lines, start, length, last_space = [], 0, 0, -1
    for index, char in enumerate(text):
        size = cell_width(char)
        if length + size > width:
            if last_space > start and text_width(text[last_space + 1:index + 1]) <= width:
                lines.append(text[start:last_space].strip())
                start = last_space + 1
                length = text_width(text[start:index])
            else:
                lines.append(text[start:index].strip())
                start, length = index, 0
            last_space = -1
        length += size
        if char.isspace():
            last_space = index
    return lines + [text[start:].strip()]


@dataclass(frozen=True)
class ColoredCell:
    text: str
    color: str


class TextReport:
    def __init__(self, stream=None):
        self.stream = sys.stdout if stream is None else stream
        terminal = self.stream.isatty()
        self.width = max(40, min(100, shutil.get_terminal_size().columns)) if terminal else 80
        self.color = terminal and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"

    def style(self, text, code):
        return f"\x1b[{code}m{text}\x1b[0m" if self.color and code else text

    def section(self, title):
        divider = "─" * (self.width - text_width(title) - 4)
        print("\n" + self.style(f"── {title} {divider}", "1;36"), file=self.stream)

    def note(self, text):
        for line in wrap_cell(clean(text, 1000), self.width - 2):
            print("  " + line, file=self.stream)

    def table(self, headers, rows):
        rows = [tuple(value if isinstance(value, ColoredCell) else ColoredCell(clean(value) if value is not None else "—", "")
                      for value in row) for row in rows]
        if not rows:
            return
        heading = tuple(ColoredCell(value, "1;36") for value in headers)
        columns = list(zip(heading, *rows))
        widths = [min(max(text_width(cell.text) for cell in column), self.width - 2) for column in columns]
        budget = self.width - 2 * len(widths)
        while sum(widths) > budget:
            index = widths.index(max(widths))
            widths[index] -= 1
        colors = {"可用": "32", "完成": "32", "命中": "31", "不可用": "31", "部分完成": "33",
                  "受限": "33", "未测到": "90", "高": "31", "中": "33", "低": "32", "未知": "90",
                  "未测": "90", "跳过": "90"}
        for row in (heading, *rows):
            wrapped = [wrap_cell(cell.text, width) for cell, width in zip(row, widths)]
            for line_index in range(max(map(len, wrapped))):
                parts = []
                for cell, lines, width in zip(row, wrapped, widths):
                    text = lines[line_index] if line_index < len(lines) else ""
                    parts.append(self.style(text, cell.color or colors.get(cell.text)) +
                                 " " * (width - text_width(text)))
                print("  " + "  ".join(parts).rstrip(), file=self.stream)


def measure(value, unit):
    return f"{value:g}{unit}" if value is not None else "—"


def memory_size(value):
    match = re.fullmatch(r"(\d+) kB", value or "")
    if not match:
        return value
    mib = int(match[1]) / 1024
    return f"{mib / 1024:.2f} GiB" if mib >= 1024 else f"{mib:.2f} MiB"


def memory_used(total, free):
    pair = [re.fullmatch(r"(\d+) kB", value or "") for value in (total, free)]
    if not all(pair):
        return None
    used = max(0, int(pair[0][1]) - int(pair[1][1]))
    return f"{memory_size(f'{used} kB')} / {memory_size(total)}"


def status_text(row):
    state = row.get("status")
    return STATUS_ZH.get(state, state) if state else "—"


def sample_range(row, unit):
    if not row.get("样本数"):
        return "—"
    return f"{row['最小']:g}–{row['最大']:g}{unit}"


def render_hardware(view, report, summary_only):
    system = report.get("系统概况")
    if system:
        view.section("系统与硬件")
        memory, capacity, tcp = (system.get(key, {}) for key in ("内存", "容量", "TCP"))
        virtual = ", ".join(system.get("虚拟化", {}).get("输出", []))
        mount = system.get("文件系统")
        rows = [
            ("操作系统", " · ".join(filter(None, (system.get("系统"), system.get("架构"))))),
            ("CPU 型号", system.get("CPU")),
            ("逻辑 CPU 可用/可见", f"{system.get('进程可用的逻辑CPU数', '—')} / {system.get('系统报告的逻辑CPU数', '—')}"),
            ("内存总量", memory_size(memory.get("MemTotal"))),
            ("磁盘总量", measure(capacity.get("总量_GiB"), " GiB")),
            ("磁盘可用", measure(capacity.get("当前用户可用_GiB"), " GiB")),
            ("文件系统", mount),
            ("TCP 拥塞控制 / 队列", " / ".join(filter(None, (tcp.get("拥塞控制"), system.get("默认队列规则"))))),
            ("虚拟化", virtual),
        ]
        if not summary_only:
            rows.extend((("来宾核心拓扑", system.get("CPU来宾拓扑")),
                         ("首逻辑核频率样本 MHz", system.get("CPU首核频率_MHz")),
                         ("CPU0 缓存", " / ".join(f"{key} {val}" for key, val in system.get("CPU0缓存", {}).items())),
                         ("CPU 可见扩展", " / ".join(system.get("CPU可见指令", []))),
                         ("内存已用估计 / 总量", memory_used(memory.get("MemTotal"), memory.get("MemAvailable"))),
                         ("Swap 已用 / 总量", memory_used(memory.get("SwapTotal"), memory.get("SwapFree"))),
                         ("TCP 接收缓冲 字节", tcp.get("接收缓冲_字节")), ("TCP 发送缓冲 字节", tcp.get("发送缓冲_字节")),
                         ("内存可用", memory_size(memory.get("MemAvailable"))), ("内核", system.get("内核")),
                         ("在线时长", measure(system.get("运行时长_小时"), " 小时")),
                         ("负载 1/5/15 分钟", " / ".join(system.get("负载_1_5_15分钟", [])))))
        view.table(("项目", "观测"), [row for row in rows if row[1] not in (None, "", "—")])
    local = report.get("CPU与内存基准", {})
    disk = report.get("磁盘基准", {})
    pressure = report.get("本机测试阶段资源争抢", {})
    rows = [(label, measure(local[key], " MiB/s"), local.get("轮间分布", {}).get(key, {})) for key, label in (
        ("CPU单线程_SHA256_MiB_s", "CPU 单线程 SHA-256"), ("CPU并行_SHA256_MiB_s", "CPU 并行 SHA-256"),
        ("CPU并行_DEFLATE_MiB_s", "CPU 并行 DEFLATE"), ("内存复制_MiB_s", "内存复制")) if local.get(key) is not None]
    if disk.get("status") in ("ok", "partial"):
        rows.extend((label, measure(disk.get(key), " MiB/s"), disk.get("轮间分布", {}).get(key, {})) for key, label in (
            ("顺序读取_MiB_s", "磁盘顺序读"), ("顺序写入含同步_MiB_s", "磁盘顺序写（含同步）")))
        if not summary_only:
            random_io = disk.get("随机4KiB_单队列", {})
            rows.extend((("磁盘 4 KiB 随机读", measure(random_io.get("读取_IOPS"), " IOPS"), {}),
                         ("磁盘 4 KiB 随机写（含末尾同步）", measure(random_io.get("写入含末尾同步_IOPS"), " IOPS"), {}),
                         ("4 KiB 写入并同步 P95", measure(disk.get("单次4KiB写入加fsync延迟_ms", {}).get("P95"), " ms"), {})))
    if pressure.get("CPU被宿主机抢占百分比") is not None:
        rows.append(("测试期间 CPU 被宿主机抢占", measure(pressure["CPU被宿主机抢占百分比"], "%"), {}))
    if rows:
        view.section("本机性能")
        if any(stats for _, _, stats in rows):
            view.table(("指标", "数值／中位", "轮数", "轮间范围 MiB/s"), [
                (label, value, stats.get("样本数"), sample_range(stats, "")) for label, value, stats in rows if value != "—"])
        else:
            view.table(("指标", "实测数值"), [(label, value) for label, value, _ in rows if value != "—"])
    direct = disk.get("直接随机IO")
    if direct:
        view.section("磁盘直接 I/O")
        view.table(("块大小", "方向", "MiB/s", "IOPS", "P95 延迟", "操作数"), [
            (f"{row['块_KiB']} KiB", direction, row.get(f"{direction}_MiB_s"), row.get(f"{direction}_IOPS"),
             measure(row.get(f"{direction}调用延迟_ms", {}).get("P95"), " ms"), row.get("每方向操作数"))
            for row in direct.get("数据", []) for direction in ("读", "写")])
        if direct.get("原因"):
            view.note(direct["原因"])
        if direct.get("数据"):
            view.note("单轮分块结果。P95 至少需要 20 个样本，写入速率包含批末同步。")


def render_health(view, report, net, summary_only):
    local = report.get("系统健康", {})
    baseline = report.get("空载资源观测", {})
    loaded = report.get("本机测试阶段资源争抢", {})
    network_load = net.get("测速阶段资源争抢", {})
    if not (local or baseline or network_load or loaded):
        return
    view.section("资源与系统健康")
    if local:
        limits = local.get("资源限制", {})
        clock = local.get("时钟同步", {})
        clock_value = as_list(clock.get("输出"))
        view.table(("项目", "观测"), [
            ("cgroup CPU 配额", measure(limits.get("CPU配额_核"), " 核")),
            ("cgroup 内存余量", measure(limits.get("内存余量_MiB"), " MiB")),
            ("系统 OOM 终止累计", local.get("系统OOM终止总数")),
            ("当前 cgroup OOM 终止累计", local.get("当前cgroup内存事件", {}).get("oom_kill")),
            ("磁盘可用 inode", local.get("磁盘inode", {}).get("当前用户可用inode数")),
            ("时钟同步", {"yes": "已同步", "no": "未同步"}.get(clock_value[0], "未知") if clock_value else status_text(clock)),
        ])
        if not summary_only:
            view.table(("接口", "接收错误", "接收丢弃", "发送错误", "发送丢弃"), [
                (interface, row.get("接收错误"), row.get("接收丢弃"), row.get("发送错误"), row.get("发送丢弃"))
                for interface, row in local.get("接口错误和丢弃累计计数", {}).items()])
    view.table(("采样阶段", "时长", "CPU 抢占", "I/O 等待", "PSI I/O"), [
        (label, measure(row.get("采样窗口_秒"), " s"), measure(row.get("CPU被宿主机抢占百分比"), "%"),
         measure(row.get("等待IO百分比"), "%"), measure(row.get("PSI阻塞百分比", {}).get("io.some"), "%"))
        for label, row in (("空载", baseline), ("本机基准", loaded), ("网络吞吐", network_load))
        if row.get("status") == "ok"])


def render_ip(view, net, summary_only):
    exits = net.get("公网出口", {})
    if not exits:
        return
    view.section("公网出口与网络归属")
    quality_report = net.get("IP质量", {})
    quality = quality_report.get("出口列表", [])
    checked_families = {row["地址族"] for row in quality}
    rows = []
    for label, observed in exits.items():
        if label not in checked_families:
            rows.append((label, observed.get("出口IP") or "未观测到公网出口", None, None, status_text(observed)))
    for row in quality:
        routing = row.get("路由归属", {})
        origins = " / ".join(f"AS{asn}" for asn in routing.get("起源ASN", []))
        databases = row.get("地址数据库", {})
        provider = next((data for data in (databases.get("IPWho", {}), databases.get("IP2Location.io", {}))
                         if data.get("运营商") or data.get("组织")), {})
        location = " / ".join(filter(None, (provider.get("国家地区"), provider.get("城市"))))
        rows.append((row["地址族"], row["IP"], origins or None, location or None, provider.get("运营商") or provider.get("组织")))
    view.table(("地址族", "公网 IP", "起源 ASN", "地区 / 城市", "运营商或观测"), rows)
    if quality:
        view.section("IP 信誉与来源对照")
    for row in quality:
        routing = row.get("路由归属", {})
        view.note(" · ".join(filter(None, (f"{row['地址族']} {row['IP']}", routing.get("BGP前缀")))))
        identity = " · ".join(filter(None, (routing.get("ASN登记组织"), routing.get("ASN分配机构"))))
        if identity:
            view.note(f"ASN 登记  {identity}")
        result_row = row["严格评估"]
        dimensions = result_row["分项数据覆盖"]
        covered = sum(item["status"] == "ok" for item in dimensions.values())
        view.note(f"{result_row['结论']}  ·  分项覆盖 {covered}/{len(dimensions)}")
        if not summary_only:
            evidence = []
            for key, label in (("滥用与威胁证据", "滥用/威胁"), ("代理与中继证据", "代理/中继"), ("机房托管证据", "机房/托管"),
                               ("其他需留意的信号", "异常/冲突"), ("Spur风险标签", "Spur 风险")):
                evidence.extend((label, detail) for detail in result_row.get(key, []))
            view.table(("信号", "实际证据"), evidence)
            view.table(("覆盖项", "结果", "依据来源"), [
                (key, status_text(value), " / ".join(as_list(value.get("来源"))) or None) for key, value in dimensions.items()])
            providers = []
            for name, data in row.get("地址数据库", {}).items():
                tags = [label for label, flag in data.get("标记", {}).items() if flag is True]
                tags.extend(extra for extra in (data.get("网络类型"), data.get("基础设施")) if extra)
                if isinstance(data.get("开放代理"), dict):
                    tags.append(f"开放代理 {status_text(data['开放代理'])}")
                if (score := data.get("供应商风险分_0至100")) is not None:
                    tags.append(f"供应商风险 {score}/100")
                location = " / ".join(filter(None, (data.get("国家地区"), data.get("城市"))))
                providers.append((name, location or None, " / ".join(tags) or None, status_text(data)))
            view.table(("数据库", "位置", "来源结果与标签", "状态"), providers)
            lists = dict(row.get("公开网段和黑名单", {}))
            if row.get("邮件信誉 Spamhaus ZEN"):
                lists["Spamhaus ZEN（邮件）"] = row["邮件信誉 Spamhaus ZEN"]
            view.table(("名单", "结果", "命中/缺失说明"), [
                (name, status_text(value), " / ".join(value.get("子名单", [])) or value.get("原因"))
                for name, value in lists.items()])
            for ptr in row.get("反向DNS", {}).get("反向DNS", []):
                match = {True: "回指一致", False: "未回指", None: "正向核对未完成"}
                view.note(f"PTR {ptr['PTR']} · {match[ptr.get('正向解析回原IP')]}")
            for validation in routing.get("RPKI", []):
                state = {"valid": "有效", "invalid_asn": "起源不匹配", "invalid_length": "前缀长度不匹配", "unknown": "无覆盖证明"}
                view.note(f"RPKI AS{validation['ASN']} · {state.get(validation.get('验证'), '未取得验证')}")
            for missing in result_row.get("数据缺失", []):
                view.note(f"未核实 · {missing}")
    if not summary_only and quality_report.get("数据来源署名"):
        view.note(quality_report["数据来源署名"])


def render_banks(view, bank, summary_only):
    view.section("银行公开入口")
    sites = bank.get("站点", [])
    if not sites:
        view.note("本次未配置银行入口。")
        return
    counts = Counter(site["匿名访问风险"]["level"] for site in sites)
    view.note("匿名访问风险  " + "  /  ".join(f"{label} {counts[level]}" for level, label in BANK_RISK_LABELS.items()))
    states = {"challenge": "遇到验证页", "denied": "拒绝访问", "rate_limited": "请求限速",
              "tls_error": "TLS 失败", "maintenance": "维护或服务暂不可用"}
    rows, reasons = [], {}
    for site in sites:
        risk = site["匿名访问风险"]
        page = site[risk["评估入口"]]
        if page.get("原因"):
            reasons[page["原因"]] = None
        home = site.get("公开官网", {})
        browser = site.get("浏览器渲染", {})
        state = page["status"]
        observation = states.get(state, status_text(page))
        if state == "http_ok":
            if risk["评估入口"] == "匿名登录入口":
                controls = page.get("HTML登录控件", [])
                observation = "、".join(controls) if controls else "未确认登录控件"
            else:
                observation = page.get("观测证据", {}).get("请求结果") or observation
        if not summary_only:
            http_risk = site["HTTP 层访问风险"]["等级"]
            if http_risk != risk["等级"]:
                observation += " · HTTP 层风险 " + http_risk
            browser_risk = browser.get("匿名浏览器访问风险")
            if browser_risk:
                observation += " · 浏览器风险 " + browser_risk["等级"]
        rows.append((site["银行"], home.get("HTTP") if home.get("HTTP") is not None else status_text(home),
                     page.get("HTTP"), risk["等级"], observation))
    view.table(("银行", "官网", "入口", "风险", "入口观测"), rows)
    if not summary_only:
        for reason in reasons:
            view.note(f"入口观测受限 · {reason}")
    view.note("风险级别对应本次匿名入口观测。账户登录、交易和设备风控仍未知。")


def render_routes(view, net, summary_only):
    report = net.get("延迟及回程", {})
    routes = report.get("样本", [])
    if routes:
        view.section("到各测点的延迟与丢包")
        expanded = not summary_only and any(row.get("ICMP", {}).get("发出", 0) >= 20 for row in routes)
        headers = ("测点", "中位延迟", "丢包", "P95", "相邻波动", "收到/发出") if expanded else ("测点", "中位延迟", "丢包", "结果")
        rows = []
        for row in routes:
            ping = row.get("ICMP", row)
            main = (row["目标"], measure(ping.get("中位_ms"), " ms"), measure(ping.get("丢包百分比"), "%"))
            if expanded:
                packet_count = f"{ping['收到']}/{ping['发出']}" if "收到" in ping else status_text(ping)
                rows.append(main + (measure(ping.get("RTT分布_ms", {}).get("P95"), " ms"),
                                    measure(ping.get("相邻RTT差绝对值均值_ms"), " ms"), packet_count))
            else:
                rows.append(main + (status_text(ping),))
        view.table(headers, rows)
    for note in report.get("运行说明", []):
        view.note(note)
    traces = [row for row in routes if "追踪方式" in row]
    if not traces:
        return
    view.section("三网回程与逐跳证据")
    rows = []
    notes = []
    for route in traces:
        hops = route.get("逐跳", [])
        observed = [hop for hop in hops if hop.get("IP")]
        chains = []
        for hop in observed:
            values = hop.get("ASN", [])
            if values:
                signature = "/".join(f"AS{value}" for value in values)
                if not chains or chains[-1] != signature:
                    chains.append(signature)
        target = "追踪到达" if route.get("追踪到达目标") else "未观察到末跳"
        status = status_text(route.get(route["追踪方式"], {}))
        rows.append((route["目标"], route.get("选用IP"), f"{len(observed)}/{len(hops)}" if hops else None,
                     target if hops else status))
        if chains:
            names = " / ".join(dict.fromkeys(ROUTE_ASNS[asn] for hop in observed for asn in hop.get("ASN", [])
                                                if asn in ROUTE_ASNS))
            notes.append((route["目标"], " → ".join(chains) + (f" · 见 {names}" if names else "")))
        elif observed:
            labels = " → ".join(hop["IP"] for hop in observed[:4])
            notes.append((route["目标"], f"已响应跳点 {labels}" + (f" · 共 {len(observed)} 跳" if len(observed) > 4 else "")))
    view.table(("测点", "目标地址", "响应跳/总跳", "路径观测"), rows)
    if notes and not summary_only:
        view.table(("测点", "观测到的路径顺序"), notes)
    if not summary_only and "ASN查询" in report:
        coverage = report["ASN查询"]
        view.note(f"已取得 {coverage['取得ASN数']}/{coverage['尝试归属查询数']} 个公开跳点 ASN，"
                  f"共观测 {coverage['公开跳点IP数']} 个公开跳点。ASN 为归属线索，完整逐跳可用 --details 查看。")


def render_network(view, net, summary_only):
    render_routes(view, net, summary_only)
    speed = net.get("HTTPS吞吐", net.get("直连HTTPS吞吐", {}))
    iperf = net.get("iperf3吞吐", net.get("持续双向与UDP", {}))
    iperf_sites = [site for site in (iperf, *iperf.get("其他测点", [])) if as_list(site.get("TCP")) or as_list(site.get("UDP"))]
    if speed.get("status") not in (None, "skipped") or iperf_sites:
        view.section("网络吞吐")
        if speed.get("status") not in (None, "skipped"):
            view.table(("测点", "下载", "上传", "结果"), [
                (speed.get("端点", "Cloudflare HTTPS"), measure(speed.get("下载中位_Mbps"), " Mbps"),
                 measure(speed.get("上传中位_Mbps"), " Mbps"), status_text(speed))])
            rounds = speed.get("计划轮数", 1)
            if rounds > 1:
                view.table(("方向", "成功/计划", "速率范围 Mbps"), [
                    (label, f"{stats.get('样本数', 0)}/{rounds}", sample_range(stats, ""))
                    for key, label in (("下载速率分布_Mbps", "下载"), ("上传速率分布_Mbps", "上传"))
                    for stats in [speed.get(key, {})]])
            if not summary_only and speed["status"] != "ok":
                for reason in dict.fromkeys(row["原因"] for direction in ("下载", "上传") for row in speed.get(direction, [])
                                             if row.get("原因")):
                    view.note(f"吞吐测点受限 · {reason}")
        for site in iperf_sites:
            if site.get("目标"):
                view.note(f"{site.get('测点', 'iperf3')} · {site['目标']}")
            tcp, udp = as_list(site.get("TCP")), as_list(site.get("UDP"))
            view.table(("iperf3 TCP", "接收速率", "重传", "结果"), [
                (row["方向"], measure(row.get("接收端_Mbps"), " Mbps"), row.get("TCP重传"), status_text(row)) for row in tcp])
            view.table(("iperf3 UDP", "负载 B", "丢包", "抖动", "结果"), [
                (row["方向"], row.get("报文负载字节"), measure(row.get("UDP丢包百分比"), "%"),
                 measure(row.get("UDP抖动_ms"), " ms"), status_text(row)) for row in udp])
            if not summary_only:
                view.table(("TCP 延迟对照", "负载 P95 增量", "负载中位增量"), [
                    (row["方向"], measure(latency.get("相比空载_P95增加_ms"), " ms"),
                     measure(latency.get("相比空载_中位增加_ms"), " ms"))
                    for row in tcp for latency in [row.get("负载中TCP延迟", {})] if latency.get("status") == "ok"])
    sites = net.get("公开服务", [])
    if sites:
        view.section("公开网站")
        view.table(("站点", "HTTP", "观测"), [(row["站点"], row.get("HTTP"), status_text(row)) for row in sites])
    dns = net.get("DNS", {})
    if dns:
        view.section("DNS 解析")
        view.table(("查询方式", "中位耗时", "成功/计划", "结果"), [
            (name.replace("_", " "), measure(row.get("耗时分布_ms", {}).get("中位", row.get("耗时_ms")), " ms"),
             f"{row['成功轮数']}/{row['计划轮数']}" if "计划轮数" in row else None, status_text(row))
            for name, row in dns.items() if isinstance(row, dict)])
    stability = net.get("HTTPS稳定性", {}).get("测点", [])
    if stability:
        view.section("HTTPS 稳定性")
        view.table(("测点", "地址族", "成功/计划", "端到端中位", "端到端范围", "结果"), [
            (row["测点"], row["地址族"], f"{row['成功HTTP次数']}/{row['计划次数']}", measure(timing.get("中位"), " ms"),
             sample_range(timing, " ms"), status_text(row)) for row in stability
            for timing in [row.get("时延分布", {}).get("端到端_ms", {})]])
        if not summary_only:
            view.table(("测点", "地址族", "解析", "TCP", "TLS", "响应头"), [
                (row["测点"], row["地址族"], *(measure(row.get("时延分布", {}).get(metric, {}).get("中位"), " ms")
                  for metric in ("DNS_ms", "TCP_ms", "TLS_ms", "请求到响应头_ms"))) for row in stability])
            for row in stability:
                observed = [f"{status_text(result(key))} {value} 次" for key, value in row.get("失败阶段", {}).items()]
                observed += [f"HTTP {key} × {value}" for key, value in row.get("HTTP状态", {}).items()]
                observed.extend(row.get("失败原因", []))
                if row.get("最早证书到期_UTC"):
                    observed.append("证书到期 " + row["最早证书到期_UTC"][:10] + " UTC")
                if row["尝试次数"] < row["计划次数"]:
                    observed.append(f"实际尝试 {row['尝试次数']} 次")
                if observed:
                    view.note(f"{row['测点']} {row['地址族']} · " + " / ".join(observed))


def render_platforms(view, platforms, summary_only):
    rows = platforms.get("结果", [])
    if not rows:
        return
    view.section("流媒体与 AI 服务端点")
    view.table(("平台", "地址族", "实测入口", "HTTP", "观测"), [
        (row["平台"], row["地址族"], row["测项"], row.get("HTTP"), row["观测"]) for row in rows])
    view.note(platforms["说明"])
    if not summary_only:
        for reason in dict.fromkeys(row["原因"] for row in rows if row.get("原因")):
            view.note(f"测量受限 · {reason}")


def render_nat(view, nat):
    families = nat.get("地址族", {})
    if not families:
        return
    view.section("UDP 出口与 NAT 映射")
    rows = []
    for label, data in families.items():
        for row in data.get("样本", []):
            address, port = row.get("公网地址"), row.get("公网端口")
            endpoint = f"[{address}]:{port}" if address and ":" in address else f"{address}:{port}" if address else None
            rows.append((label, row["服务"], endpoint, measure(row.get("往返_ms"), " ms"),
                         row.get("原因") or row.get("错误类型") or status_text(row)))
    view.table(("地址族", "测点", "看到的公网映射", "往返延迟", "结果"), rows)
    for label, data in families.items():
        change = {True: "观测到地址或端口改写", False: "观测到地址与端口保留", None: "映射改写未知"}
        view.note(f"{label} · {data.get('映射对照', status_text(data))} · {change[data.get('地址或端口改写')]}")
    view.note(nat["说明"])


def render_mail(view, mail):
    if not mail.get("结果"):
        return
    view.section("邮件协议连通性")
    view.note(mail["目标"])
    view.table(("地址族", "协议", "端口", "TCP 耗时", "TLS", "结果"), [
        (row["地址族"], row["协议"], row["端口"], measure(row.get("TCP_ms"), " ms"), row.get("TLS"), status_text(row))
        for row in mail["结果"]])
    view.note(mail["说明"])


def render_cloudflare(view, cloudflare):
    view.section("Cloudflare")
    rows = []
    for family, row in cloudflare.get("地址族", {}).items():
        trace = row.get("边缘Trace")
        if trace is not None:
            rows.append((family, "边缘 / WARP", f"{trace.get('边缘节点') or '—'} / {trace.get('WARP') or '—'}",
                         status_text(trace)))
        for key, protocol in (("HTTP2", "HTTP/2"), ("HTTP3", "HTTP/3")):
            if key in row:
                data = row[key]
                rows.append((family, protocol, data.get("实际协商协议") or data.get("原因"), status_text(data)))
        for kind, data in row.get("DNS协议", {}).items():
            rows.append((family, f"DNS {kind}", measure(data.get("耗时_ms"), " ms"), status_text(data)))
    site = cloudflare.get("自有站点")
    if site:
        rows.append(("—", "自有站点", site.get("主机") or site.get("原因"), status_text(site)))
    tunnel = cloudflare.get("Tunnel", {}).get("本地指标")
    if tunnel:
        info = f"就绪 HTTP {tunnel['就绪HTTP']}" if tunnel.get("就绪HTTP") is not None else tunnel.get("原因")
        rows.append(("—", "Tunnel 本地指标", info, status_text(tunnel)))
    view.table(("地址族", "项目", "观测", "结果"), rows)


def render_connections(view, net):
    inbound = net.get("公网入站和监听", net.get("公网入站对照", {}))
    checks = [(label, inbound[key]) for key, label in (("本机监听", "本机监听"),
              ("显式目标TCP连接", "TCP 入站"), ("显式HTTPS服务QUIC", "HTTPS/3 入站")) if key in inbound]
    checks.extend((label, net[key]) for key, label in (("路径MTU", "路径 MTU"), ("SMTP出站", "SMTP 出站"),
                  ("客户端代理端到端", "客户端代理")) if key in net)
    rows = []
    for label, row in checks:
        if row.get("status") == "skipped":
            continue
        value = next((measure(row[key], unit) for key, unit in (("最大已观测通过的IP包字节", " 字节"),
                      ("TCP连接_ms", " ms")) if row.get(key) is not None), None)
        if label == "本机监听" and row.get("status") == "ok":
            value = f"{len(row.get('输出', []))} 条监听记录"
        rows.append((label, value or row.get("Trace", {}).get("出口IP") or row.get("目标"), status_text(row)))
    if rows:
        view.section("端口与连接")
        view.table(("项目", "观测", "结果"), rows)


def render(report, as_json, summary_only=False, show_details=False):
    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return
    view = TextReport()
    print(view.style(f"VPS 综合诊断 v{report['版本']}", "1;36"))
    mode = report["网络模式"]
    if report["运行保护"].get("只读巡检"):
        mode += "  ·  只读巡检"
    elif report["运行保护"].get("深度测试"):
        mode += "  ·  深度测试"
    view.note(mode)
    if report.get("启动时间_UTC") and not report["网络模式"].startswith("演示"):
        view.note(f"开始时间 {report['启动时间_UTC'][:19].replace('T', ' ')} UTC")
    selected = [row for row in report["项目结果"] if row["status"] != "not_selected"]
    counts = Counter(row["status"] for row in selected)
    results = "  /  ".join(f"{STATUS_ZH.get(key, key)} {count}" for key, count in counts.items())
    view.note(f"项目汇总  已选 {len(selected)}  ·  {results}  ·  耗时 {report['耗时_秒']:g} 秒")
    net = report["网络"]
    render_hardware(view, report, summary_only)
    render_health(view, report, net, summary_only)
    render_ip(view, net, summary_only)
    render_nat(view, net.get("UDP映射", {}))
    render_network(view, net, summary_only)
    render_platforms(view, net.get("平台端点", {}), summary_only)
    if "银行" in net:
        render_banks(view, net["银行"], summary_only)
    render_mail(view, net.get("邮件协议", {}))
    if "Cloudflare" in net:
        render_cloudflare(view, net["Cloudflare"])
    render_connections(view, net)
    exceptions = [(row["项目"], status_text(row), row.get("原因")) for row in selected if row["status"] != "ok"]
    if exceptions:
        view.section("未完成项目")
        view.table(("项目", "结果", "原因"), exceptions)
    if show_details:
        view.section("详细观测")
        render_tree(report)


PLAIN_NAMES = {
    "system": "机器配置", "cpu": "处理器速度", "memory": "内存速度", "disk": "硬盘速度", "pressure": "高负载时会不会卡",
    "health": "系统健康", "ip": "公网 IP 和信誉", "dns": "域名能不能解析", "routes": "到各地的延迟和掉包",
    "websites": "常用网站能不能打开", "banks": "银行入口能不能打开", "bank-browser": "浏览器打开银行入口",
    "https-speed": "下载和上传速度", "iperf-tcp": "自有测点双向网速", "iperf-udp": "自有测点掉包和波动",
    "inbound": "外部能不能连进来", "mtu": "网络能通过多大的包", "smtp": "邮件能否直发（端口 25）",
    "cf-edge": "能不能连接 Cloudflare", "cf-dns": "Cloudflare DNS 能不能用", "cf-http": "Cloudflare 网页连接协议",
    "cf-site": "自己的 Cloudflare 网站", "cf-tunnel": "Cloudflare Tunnel 本机状态", "client-proxy": "本机代理能不能用",
    "stability": "网页连接稳不稳定", "platforms": "流媒体和 AI 服务入口", "nat": "能不能发出 UDP 数据",
    "mail": "自有邮件服务端口",
}
PLAIN_LABELS = {"ok": "可用", "limited": "受限", "unknown": "未测到", "skipped": "未测", "read": "已测"}
PLAIN_COLORS = {"ok": "32", "limited": "33", "unknown": "31", "skipped": "90", "read": "36"}
LIMIT_TEXT = {
    "challenge": "出现验证页", "denied": "站点拒绝访问", "rate_limited": "站点限速",
    "authentication_required": "需要登录或密钥", "legal_restriction": "站点返回地区或法律限制",
    "maintenance": "站点提示维护", "server_error": "站点服务异常",
}
UNKNOWN_TEXT = {
    "dns_error": "未解析出可用地址", "tcp_error": "连不上服务器", "tls_error": "安全连接未建立",
    "proxy_error": "本机代理连不上", "http_error": "未收到网页响应", "body_error": "收到响应，页面内容未读完",
    "redirect_unverified": "跳转后的页面未核实", "redirect_incomplete": "跳转未完成",
    "missing_or_retired": "该入口返回不存在",
}


def plain_status(row):
    state = row.get("status")
    if state in ("ok", "http_ok", "not_listed"):
        return "ok", ""
    if state in LIMIT_TEXT or state == "listed":
        return "limited", LIMIT_TEXT.get(state, "有名单命中")
    if state in ("skipped", "not_selected"):
        return "skipped", row.get("原因", "本轮未执行")
    return "unknown", UNKNOWN_TEXT.get(state, row.get("原因") or "没有足够的实测结果")


def plain_http(row):
    state, detail = plain_status(row)
    code = row.get("HTTP")
    if code is not None:
        detail = " · ".join(filter(None, (detail, f"HTTP {code}")))
    return state, detail


def plain_group(rows, empty="本轮没有测到结果"):
    if not rows:
        return "unknown", empty
    counts = Counter(state for _, state, _ in rows)
    observed = [key for key in ("ok", "limited", "unknown", "skipped") if counts[key]]
    status = "limited" if counts["limited"] else "ok" if counts["ok"] else "unknown" if counts["unknown"] else "skipped"
    return status, " / ".join(f"{PLAIN_LABELS[key]} {counts[key]} 项" for key in observed)


def backup_used(data):
    if isinstance(data, dict):
        return data.get("DNS来源") == "备用公共 DNS" or any(backup_used(value) for value in data.values())
    return isinstance(data, list) and any(backup_used(value) for value in data)


def plain_project(key, report, project):
    net = report["网络"]
    rows, scoped = [], {}
    state, reason = plain_status(project)
    if state == "skipped":
        return state, reason, rows, scoped
    if key == "system":
        data = report.get("系统概况", {})
        ram = memory_size(data.get("内存", {}).get("MemTotal")) or "未读到"
        storage = measure(data.get("容量", {}).get("当前用户可用_GiB"), " GiB")
        return "read", f"{data.get('系统', '系统未知')} · {data.get('进程可用的逻辑CPU数', '未知')} 核 · 内存 {ram} · 硬盘可用 {storage}", rows, data
    if key in ("cpu", "memory", "disk"):
        data = report.get("磁盘基准" if key == "disk" else "CPU与内存基准", {})
        metrics = {"cpu": (("单核", "CPU单线程_SHA256_MiB_s"), ("多核", "CPU并行_SHA256_MiB_s")),
                   "memory": (("内存搬运", "内存复制_MiB_s"),),
                   "disk": (("读", "顺序读取_MiB_s"), ("写", "顺序写入含同步_MiB_s"))}
        measured = [f"{name} {measure(data[field], ' MiB/s')}" for name, field in metrics[key] if data.get(field) is not None]
        return ("read" if measured else state), " / ".join(measured) or reason, rows, data
    if key == "health":
        data = report.get("系统健康", {})
        deaths = data.get("系统OOM终止总数")
        text = f"系统历史上因内存用尽终止进程 {deaths} 次" if deaths is not None else "读到了部分系统健康数据"
        return ("read" if data.get("status") in ("ok", "partial") else state), text, rows, data
    if key == "pressure":
        local = report.get("本机测试阶段资源争抢", report.get("空载资源观测", {}))
        steal = local.get("CPU被宿主机抢占百分比")
        text = f"测试期间，CPU 有 {steal:g}% 的时间被宿主机占用" if steal is not None else "已记录可读取的负载数据"
        return ("read" if local.get("status") == "ok" else state), text if state == "ok" else reason, rows, local
    if key == "ip":
        scoped = {"出口": net.get("公网出口", {}), "信誉": net.get("IP质量", {})}
        for label, row in scoped["出口"].items():
            address = row.get("出口IP")
            rows.append((label, "ok" if address else "unknown", address or "未找到公网出口"))
        flags = []
        for item in scoped["信誉"].get("出口列表", []):
            judgement = item["严格评估"]
            flags.append(bool(judgement.get("滥用与威胁证据") or judgement.get("代理与中继证据") or judgement.get("其他需留意的信号")))
            rows.append((f"{item['地址族']} 信誉", "limited" if flags[-1] else "read", judgement["结论"]))
        has_ip = any(row[1] == "ok" for row in rows)
        return ("limited" if any(flags) else "ok" if has_ip else "unknown"), (
            "公网出口可用，信誉有需留意的信号" if any(flags) else "确认有公网出口，信誉按来源显示" if has_ip else "未找到公网出口"), rows, scoped
    if key in ("websites", "banks", "bank-browser", "platforms"):
        scoped = {"websites": net.get("公开服务", []), "banks": net.get("银行", {}).get("站点", []),
                  "bank-browser": net.get("银行", {}).get("站点", []), "platforms": net.get("平台端点", {}).get("结果", [])}[key]
        for row in scoped:
            if key in ("banks", "bank-browser"):
                risk = row["匿名访问风险"]
                page = row.get("浏览器渲染", {}) if key == "bank-browser" else row[risk["评估入口"]]
                outcome, proof = plain_http(page)
                if key == "banks":
                    label = risk["等级"]
                    if outcome == "ok":
                        proof = ("登录入口能打开" if label == "低" else "页面能打开，登录控件未核实") + (f" · {proof}" if proof else "")
                    proof += f" · 匿名风险 {label}"
                rows.append((row["银行"], outcome, proof))
            elif key == "platforms":
                outcome, proof = plain_http(row)
                text = {"已到 API，要求认证": "服务有回应，继续使用需要密钥",
                        "取得有效嵌入元数据": "能读取公开内容信息"}.get(row["观测"], row["观测"])
                label = row["平台"] + " " + row["地址族"]
                rows.append((label, outcome, (f"{text} · HTTP {row['HTTP']}" if row.get("HTTP") is not None else text)))
            else:
                outcome, proof = plain_http(row)
                rows.append((row["站点"], outcome, "网页能打开 · " + proof if outcome == "ok" else proof))
        state, reason = plain_group(rows, "本轮没有配置可检测的入口")
        if key == "banks":
            rows.append(("检测范围", "read", "只检查匿名入口，账户能否登录或交易仍未知"))
        elif key == "platforms":
            rows.append(("检测范围", "read", "本项检查公开入口，实际播放和使用需另行验证"))
        return state, reason, rows, scoped
    if key == "dns":
        scoped = net.get("DNS", {})
        for name, row in scoped.items():
            if isinstance(row, dict):
                outcome, proof = plain_status(row)
                rows.append((name.replace("Cloudflare_DoH_", "公共 DNS "), outcome, proof or "域名能正常解析"))
        first = scoped.get("系统DNS", {})
        if first.get("status") == "ok":
            return "ok", "系统 DNS 能解析域名", rows, scoped
    elif key == "routes":
        scoped = net.get("延迟及回程", {})
        for item in scoped.get("样本", []):
            ping = item.get("ICMP", item)
            rtt, loss = ping.get("中位_ms"), ping.get("丢包百分比")
            if rtt is None:
                rows.append((item["目标"], "unknown", "测点未回测速包"))
            else:
                rows.append((item["目标"], "limited" if loss else "ok",
                             f"延迟 {rtt:g} 毫秒 · 掉包 {measure(loss, '%')}"))
    elif key == "stability":
        scoped = net.get("HTTPS稳定性", {})
        for item in scoped.get("测点", []):
            count, total = item["成功HTTP次数"], item["计划次数"]
            rows.append((item["测点"] + " " + item["地址族"], "ok" if count == total else "limited" if count else "unknown",
                         f"{count}/{total} 次正常响应"))
    elif key in CF_PROJECTS:
        scoped = net.get("Cloudflare", {})
        for label, item in scoped.get("地址族", {}).items():
            if key == "cf-edge" and "边缘Trace" in item:
                trace = item["边缘Trace"]
                outcome, proof = plain_status(trace)
                rows.append((label, outcome, proof or f"连接成功，节点 {trace.get('边缘节点') or '未知'}"))
            elif key == "cf-dns":
                for name, data in item.get("DNS协议", {}).items():
                    rows.append((f"{label} {name}", *plain_status(data)))
            elif key == "cf-http":
                for name, field in (("HTTP/2", "HTTP2"), ("HTTP/3", "HTTP3")):
                    if field in item:
                        rows.append((f"{label} {name}", *plain_status(item[field])))
        if key == "cf-site" and scoped.get("自有站点"):
            rows.append(("自己的网站", *plain_status(scoped["自有站点"])))
        elif key == "cf-tunnel" and scoped.get("Tunnel"):
            rows.extend((name, *plain_status(value)) for name, value in scoped["Tunnel"].items())
    elif key == "nat":
        scoped = net.get("UDP映射", {})
        for family, item in scoped.get("地址族", {}).items():
            for sample in item.get("样本", []):
                rows.append((f"{family} {sample['服务']}", *plain_status(sample)))
            if item.get("status") == "unavailable" and not item.get("样本"):
                rows.append((family, *plain_status(item)))
    elif key == "mail":
        scoped = net.get("邮件协议", {})
        rows = [(f"{row['协议']} {row['端口']} {row['地址族']}", *plain_status(row)) for row in scoped.get("结果", [])]
    elif key == "https-speed":
        scoped = net.get("HTTPS吞吐", net.get("直连HTTPS吞吐", {}))
        values = []
        for label, field in (("下载", "下载中位_Mbps"), ("上传", "上传中位_Mbps")):
            if scoped.get(field) is not None:
                values.append(f"{label} {measure(scoped[field], ' Mbps')}")
            else:
                values.append(f"{label}未测到")
        status = "ok" if len([key for key in ("下载中位_Mbps", "上传中位_Mbps") if scoped.get(key) is not None]) == 2 else state
        return status, " / ".join(values), rows, scoped
    elif key in ("iperf-tcp", "iperf-udp"):
        scoped = net.get("iperf3吞吐", net.get("持续双向与UDP", {}))
        for site in (scoped, *scoped.get("其他测点", [])):
            for item in as_list(site.get("TCP" if key.endswith("tcp") else "UDP")):
                val = measure(item.get("接收端_Mbps"), " Mbps") if key.endswith("tcp") else measure(item.get("UDP丢包百分比"), "% 掉包")
                outcome, proof = plain_status(item)
                rows.append((f"{site.get('测点', '测速端')} {item['方向']}", outcome, proof or val))
    elif key == "inbound":
        scoped = net.get("公网入站和监听", net.get("公网入站对照", {}))
        for label, field in (("本机正在监听", "本机监听"), ("当前测点的 TCP 连接", "显式目标TCP连接"), ("当前测点的 HTTP/3", "显式HTTPS服务QUIC")):
            if field in scoped:
                rows.append((label, *plain_status(scoped[field])))
        external = [row for row in rows if row[0] != "本机正在监听"]
        if not any(row[1] != "skipped" for row in external):
            return "skipped", "已看本机监听，外部能否连入需从另一台设备检查", rows, scoped
    elif key in ("smtp", "mtu", "client-proxy"):
        scoped = net.get({"smtp": "SMTP出站", "mtu": "路径MTU", "client-proxy": "客户端代理端到端"}[key], {})
        if state == "ok":
            reason = {"smtp": "端口 25 能连接，邮件能否投递仍未知",
                      "mtu": f"已确认能经过 {scoped.get('最大已观测通过的IP包字节', '一定大小的')} 字节的数据包",
                      "client-proxy": "已通过本机代理连接公网测点"}[key]
    if rows:
        state, reason = plain_group(rows)
    return state, reason or ("本轮已验证连接" if state == "ok" else "没有足够的实测结果"), rows, scoped


class LiveReport:
    def __init__(self, args, stream=None):
        self.args, self.view = args, TextReport(stream)
        self.lock = threading.Lock()
        self.running, self.completed = {}, {}
        self.total = len(args.selected_projects)
        title = "模拟演示" if args.demo else "深度检测" if args.deep else "只读巡检" if args.read_only else "普通检测"
        print(self.view.style(f"VPS 体检 v{VERSION}  ·  {title}", "1;36"), file=self.view.stream)
        self.view.note(f"已选 {self.total} 项。每项测完立刻显示结果。")
        self.view.stream.flush()

    def progress(self):
        done = len(self.completed)
        fill = done * 18 // self.total
        return f"[{'#' * fill}{'-' * (18 - fill)}] {done * 100 // self.total:3d}%  {done}/{self.total}"

    def message(self, text):
        with self.lock:
            self.view.note(text)
            self.view.stream.flush()

    def begin(self, key):
        with self.lock:
            if key in self.args.selected_projects and key not in self.running and key not in self.completed:
                self.running[key] = time.monotonic()
                self.view.note(f"{self.progress()}  正在测 · {PLAIN_NAMES[key]}")
                self.view.stream.flush()

    def finish(self, key, data):
        with self.lock:
            if key not in self.args.selected_projects or key in self.completed:
                return
            project = next(row for row in project_results(data, self.args, {key}) if row["参数名"] == key)
            state, summary, rows, scoped = plain_project(key, data, project)
            self.completed[key] = state
            started = self.running.pop(key, None)
            print(f"\n{self.progress()}  {self.view.style(PLAIN_LABELS[state], PLAIN_COLORS[state])} · {PLAIN_NAMES[key]}",
                  file=self.view.stream)
            self.view.note(summary)
            if not self.args.summary:
                for name, outcome, text in rows:
                    self.view.note(" · ".join(filter(None, (name, PLAIN_LABELS[outcome], text))))
            if backup_used(scoped):
                self.view.note("本项有请求用备用公共 DNS 取得地址。")
            if started is not None and not self.args.demo and (elapsed := time.monotonic() - started) >= 5:
                self.view.note(f"本项耗时 {elapsed:.0f} 秒")
            self.view.stream.flush()

    def close(self, report):
        for key in PROJECT_NAMES:
            if self.args.demo:
                self.begin(key)
            self.finish(key, report)
        counts = Counter(self.completed.values())
        self.view.section("体检完成")
        self.view.note(" / ".join(f"{label} {counts[key]} 项" for key, label in PLAIN_LABELS.items() if counts[key]) +
                       f"  ·  共 {report['耗时_秒']:g} 秒")
        attention = [PLAIN_NAMES[key] for key, state in self.completed.items() if state in ("limited", "unknown")]
        if attention:
            self.view.note("需留意 · " + "、".join(attention))
        self.view.stream.flush()


TERMINAL_SECTIONS = (
    ("基本信息", {"system", "cpu", "memory", "disk", "health"}),
    ("IP 质量", {"ip"}),
    ("网络质量", {"dns", "https-speed", "iperf-tcp", "iperf-udp", "stability", "nat", "cf-edge", "cf-dns", "cf-http",
                  "cf-site", "cf-tunnel", "client-proxy", "inbound", "mtu", "pressure", "websites", "platforms",
                  "banks", "bank-browser", "smtp", "mail"}),
    ("回程路由", {"routes"}),
)


def terminal_status(row, http=False):
    state, why = plain_status(row)
    labels = {"challenge": "需验证", "denied": "拒绝", "rate_limited": "限速", "tls_error": "安全连接失败",
              "dns_error": "域名未解析", "tcp_error": "连接失败", "authentication_required": "需认证",
              "server_error": "服务异常", "maintenance": "维护中", "missing_or_retired": "入口不存在",
              "legal_restriction": "地区或法律限制", "redirect_unverified": "跳转未核实"}
    label = labels.get(row.get("status")) or PLAIN_LABELS[state]
    if http and row.get("status") == "http_ok":
        label = "能打开"
    if http and row.get("HTTP") is not None:
        label += f" {row['HTTP']}"
    color = "31" if row.get("status") in ("denied", "legal_restriction") else PLAIN_COLORS[state]
    return ColoredCell(label, color), why


def terminal_services(view, net):
    if sites := net.get("公开服务", []):
        view.section("网站访问")
        view.table(("网站", "公开网页"), [(row["站点"], terminal_status(row, http=True)[0]) for row in sites])
    if platforms := net.get("平台端点", {}).get("结果", []):
        view.section("平台服务入口")
        interpretations = {"已到 API，要求认证": "服务有回应，使用需密钥", "取得有效嵌入元数据": "能读取公开内容信息"}
        view.table(("平台", "地址族", "结果", "观测"), [
            (row["平台"], row["地址族"], terminal_status(row, http=True)[0], interpretations.get(row["观测"], row["观测"]))
            for row in platforms])
    if banks := net.get("银行", {}).get("站点", []):
        view.section("银行公开入口")
        rows = []
        for row in banks:
            risk = row["匿名访问风险"]
            home = row.get("公开官网") or skipped("未测")
            page = row[risk["评估入口"]]
            observation = "登录控件未核实" if risk["等级"] == "未知" and page["status"] == "http_ok" else None
            rows.append((row["银行"], terminal_status(home, http=True)[0], terminal_status(page, http=True)[0],
                         risk["等级"], observation))
        view.table(("银行", "官网", "登录入口", "匿名风险", "补充观测"), rows)
        view.note("风险针对本次公开入口测试，账号登录和交易风险仍未知。")
        browser = [(row["银行"], terminal_status(row["浏览器渲染"], http=True)[0])
                   for row in banks if row.get("浏览器渲染", {}).get("status") not in (None, "skipped")]
        view.table(("银行", "浏览器实测"), browser)


def terminal_cloudflare(view, cloudflare):
    protocols = []
    for family, tests in cloudflare.get("地址族", {}).items():
        edge = tests.get("边缘Trace")
        if edge is not None:
            value, _ = terminal_status(edge)
            info = " / ".join(filter(None, (edge.get("边缘节点"), f"WARP {edge['WARP']}" if edge.get("WARP") else None)))
            protocols.append((family, "边缘连接", value, info or None))
        for name, data in tests.get("DNS协议", {}).items():
            protocols.append((family, "DNS / " + name, terminal_status(data)[0], None))
        for key, name in (("HTTP2", "HTTP/2"), ("HTTP3", "HTTP/3")):
            if key in tests:
                status, reason = terminal_status(tests[key])
                protocols.append((family, name, status, reason if status.text == "未测" else None))
    for title, data in (("自有站点", cloudflare.get("自有站点")),
                        ("Tunnel 本地指标", cloudflare.get("Tunnel", {}).get("本地指标"))):
        if data:
            protocols.append(("—", title, terminal_status(data)[0], data.get("原因")))
    if protocols:
        view.section("Cloudflare")
        view.table(("地址族", "项目", "结果", "观测"), protocols)


CARRIER_LABEL = re.compile(r"(.+?)(电信|联通|移动)(?: (IPv[46]))?")


def terminal_routes(view, routes, summary_only, details):
    samples = routes.get("样本", [])
    if not samples:
        view.note("本轮没有获得回程测点结果。")
        return
    cities, other = {}, []
    trace_rows = []
    for row in samples:
        label = row["目标"]
        ping = row.get("ICMP", row)
        latency = ping.get("中位_ms")
        loss = ping.get("丢包百分比")
        color = "90" if latency is None else "33" if loss else "32"
        delay = "未回包" if latency is None else f"{latency:.1f} ms"
        loss_note = f" / {loss:g}%" if loss is not None else ""
        matched = CARRIER_LABEL.fullmatch(label)
        if matched:
            city, carrier, family = matched.groups()
            cities.setdefault((city, family or "IPv4"), {})[carrier] = ColoredCell(delay + loss_note, color)
        else:
            other.append((label, ColoredCell(delay, color), measure(loss, "%")))
        if row.get("追踪方式"):
            hops = [hop for hop in row.get("逐跳", []) if hop.get("IP")]
            path = []
            for hop in hops:
                origin = "/".join(f"AS{asn}" for asn in hop.get("ASN", []))
                if origin and (not path or path[-1] != origin):
                    path.append(origin)
            traced = row.get("逐跳", [])
            conclusion = ("已到目标" if row.get("追踪到达目标") else "末跳未回应") if traced else "未取得追踪"
            trace_rows.append((label, f"{len(hops)}/{len(traced)}", conclusion, " → ".join(path) or "未取得 ASN"))
    if cities:
        view.section("三网延迟 / 掉包")
        carriers = ("电信", "联通", "移动")
        view.table(("城市", "地址族", *carriers), [(city, family, *(results.get(operator) for operator in carriers))
                                                     for (city, family), results in cities.items()])
    view.table(("其他测点", "中位延迟", "掉包"), other)
    if not summary_only and trace_rows:
        view.section("回程路径")
        view.table(("测点", "回应跳/总跳", "追踪结果", "观测到的 ASN 路径"), trace_rows)
        if coverage := routes.get("ASN查询"):
            view.note(f"公网跳点归属已核实 {coverage['取得ASN数']}/{coverage['公开跳点IP数']} 个；中间跳未回应不等于终点掉包。")
    if details:
        for row in samples:
            if hops := row.get("逐跳", []):
                view.section(f"{row['目标']} · {row.get('追踪方式', '追踪')}")
                view.table(("跳", "回应 IP", "ASN", "耗时", "掉包"), [
                    (hop["跳"], hop.get("IP"), "/".join(f"AS{asn}" for asn in hop.get("ASN", [])) or None,
                     measure(hop.get("平均_ms", hop.get("单次_ms")), " ms"), measure(hop.get("跳点丢包百分比"), "%"))
                    for hop in hops])


class TerminalReport:
    def __init__(self, args, stream=None):
        self.args = args
        self.view = TextReport(stream)
        self.stream = self.view.stream
        self.lock = threading.Lock()
        self.pending = [(title, keys & args.selected_projects) for title, keys in TERMINAL_SECTIONS
                        if keys & args.selected_projects]
        self.completed, self.active = {}, {}
        self.report = {"网络": {}}
        self.drawing = False
        self.stopped = False
        self.basic_started = False
        mode = "模拟数据" if args.demo else "深度检测" if args.deep else "只读巡检" if args.read_only else "普通检测"
        self.banner("VPS 综合体检报告")
        self.view.note(f"v{VERSION}  ·  {mode}  ·  共 {len(args.selected_projects)} 项")
        self.stream.flush()

    def banner(self, title):
        remaining = max(2, self.view.width - text_width(title) - 2)
        left = remaining // 2
        print("\n" + self.view.style("=" * left + " " + title + " " + "=" * (remaining - left), "1;36"), file=self.stream)

    def clear(self):
        if self.drawing:
            self.stream.write("\r\x1b[2K")
            self.drawing = False

    def progress(self, hint=""):
        if not self.view.color or self.args.demo or self.stopped:
            return
        self.clear()
        done, total = len(self.completed), len(self.args.selected_projects)
        active = hint or (PLAIN_NAMES[next(reversed(self.active))] if self.active else "正在整理")
        label = f"检测 {done}/{total}（{done * 100 // total}%） ·  {active}"
        self.stream.write(self.view.style(wrap_cell(label, self.view.width - 1)[0], "90"))
        self.stream.flush()
        self.drawing = True

    def begin(self, key):
        with self.lock:
            if key in self.args.selected_projects and key not in self.completed:
                self.active[key] = None
                self.progress()

    def message(self, text):
        with self.lock:
            self.progress(text)

    def finish(self, key, data):
        with self.lock:
            if key not in self.args.selected_projects or key in self.completed:
                return
            project = next(row for row in project_results(data, self.args, {key}) if row["参数名"] == key)
            state, _, _, _ = plain_project(key, data, project)
            self.completed[key] = state
            self.active.pop(key, None)
            self.report.update({field: value for field, value in data.items() if field != "网络"})
            net = self.report["网络"]
            for field, value in data.get("网络", {}).items():
                if field == "Cloudflare":
                    merge_cloudflare(net.setdefault(field, {}), value)
                else:
                    net[field] = value
            if self.pending and self.pending[0][0] == "基本信息" and key in self.pending[0][1]:
                self.clear()
                if not self.basic_started:
                    self.banner("基本信息")
                    self.basic_started = True
                self.render_basic(key)
            while self.pending and self.pending[0][1] <= self.completed.keys():
                title, _ = self.pending.pop(0)
                if title != "基本信息":
                    self.clear()
                    self.render_section(title)
            if self.pending:
                self.progress()
            self.stream.flush()

    def render_basic(self, key):
        view, report = self.view, self.report
        if key == "system":
            render_hardware(view, {"系统概况": report.get("系统概况", {})}, self.args.summary)
        elif key == "health":
            render_health(view, {"系统健康": report.get("系统健康", {})}, {}, self.args.summary)
        elif key == "disk":
            disk = report.get("磁盘基准", {})
            if disk.get("顺序读取_MiB_s") is not None or disk.get("顺序写入含同步_MiB_s") is not None:
                render_hardware(view, {"磁盘基准": disk}, self.args.summary)
        else:
            data = report.get("CPU与内存基准", {})
            metrics = (("单核 SHA-256", "CPU单线程_SHA256_MiB_s"), ("多核 SHA-256", "CPU并行_SHA256_MiB_s"),
                       ("压缩 DEFLATE", "CPU并行_DEFLATE_MiB_s")) if key == "cpu" else (("内存复制", "内存复制_MiB_s"),)
            if rows := [(title, measure(data[field], " MiB/s")) for title, field in metrics if data.get(field) is not None]:
                view.section("CPU 测试" if key == "cpu" else "内存测试")
                view.table(("项目", "实测速率"), rows)

    def render_section(self, title):
        view, report, net = self.view, self.report, self.report["网络"]
        self.banner(title)
        if title == "IP 质量":
            render_ip(view, net, self.args.summary)
        elif title == "网络质量":
            telemetry = {key: value for key, value in net.items() if key not in ("公开服务", "延迟及回程")}
            render_network(view, telemetry, self.args.summary)
            render_nat(view, net.get("UDP映射", {}))
            terminal_cloudflare(view, net.get("Cloudflare", {}))
            terminal_services(view, net)
            render_connections(view, net)
            render_mail(view, net.get("邮件协议", {}))
            if "pressure" in self.completed:
                render_health(view, {key: value for key, value in report.items() if key != "系统健康"}, net, self.args.summary)
            for note in net.get("地址族说明", {}).values():
                view.note(note)
        else:
            terminal_routes(view, net.get("延迟及回程", {}), self.args.summary, self.args.details)

    def close(self, report):
        self.stopped = True
        for key in PROJECT_NAMES:
            self.finish(key, report)
        self.clear()
        self.banner("检测汇总")
        counts = Counter(self.completed.values())
        totals = " / ".join(f"{label} {counts[key]} 项" for key, label in PLAIN_LABELS.items() if counts[key])
        self.view.note(f"{totals}  ·  耗时 {report['耗时_秒']:g} 秒")
        omitted = [PLAIN_NAMES[key] for key, state in self.completed.items() if state in ("unknown", "skipped")]
        if omitted:
            self.view.note("本轮未测或未取得结果 · " + "、".join(omitted))
        self.stream.flush()

    def interrupt(self):
        with self.lock:
            self.stopped = True
            self.clear()
            self.view.note("检测已停止。已完成的分区保留在上方。")
            self.stream.flush()


REPORT_STYLE = """
:root{color-scheme:dark;--page:#0b111c;--panel:#131d2c;--panel-soft:#182438;--line:#2a3a52;
--text:#edf3fb;--muted:#a8b8ce;--accent:#77ddca;--blue:#98baff;--green:#81e4ae;--amber:#ffd183;--grey:#bcc8da}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--page);color:var(--text);font:16px/1.65 system-ui,"Microsoft YaHei","PingFang SC",sans-serif}
body:has(:target){scroll-padding-top:82px}
a{color:var(--accent)}
button,summary{font:inherit}
a:focus-visible,summary:focus-visible,button:focus-visible{outline:2px solid var(--accent);outline-offset:4px}
.report{width:min(1080px,calc(100% - 48px));margin:0 auto;padding:32px 0 52px}
.top{display:flex;justify-content:space-between;align-items:center;gap:14px;margin-bottom:18px;color:var(--muted);font-size:14px}
.top strong{color:var(--text);font-size:16px}
.hero{border:1px solid var(--line);border-radius:20px;background:linear-gradient(125deg,#1b2d45,#141e2f 58%,#122c30);padding:30px}
.hero-row{display:flex;justify-content:space-between;align-items:flex-start;gap:24px}
.hero h1{margin:7px 0 6px;font-size:clamp(28px,4.5vw,48px);letter-spacing:-.035em;line-height:1.14}
.hero p{margin:0;color:#c5d1e3}
.badge{display:inline-block;border:1px solid currentColor;border-radius:6px;padding:1px 8px;font-weight:650;font-size:.83rem;white-space:nowrap}
.badge.ok{color:var(--green);background:#123129}
.badge.limited{color:var(--amber);background:#362a17}
.badge.unknown,.badge.skipped{color:var(--grey);background:#243044}
.badge.read{color:#bbd2ff;background:#203454}
.actions{min-width:114px;text-align:right}
.actions button{border:1px solid #6b8d9a;background:#172c37;color:#defaf2;cursor:pointer;
padding:8px 12px;border-radius:9px;white-space:nowrap;font-weight:620}
.actions button:hover{background:#264755}
.actions output{display:block;max-width:150px;color:var(--muted);font-size:13px;margin-top:6px}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%, 220px),1fr));gap:12px;margin-top:21px}
.metric{min-width:0;border-radius:12px;border:1px solid #37516a;background:#111c2bb8;padding:14px 15px}
.metric small{color:#aebfd6;font-size:14px}
.metric strong{display:block;margin:3px 0;font-size:clamp(17px,2.25vw,24px);line-height:1.3;font-weight:720;overflow-wrap:anywhere}
.metric span{display:block;color:var(--muted);font-size:13px;overflow-wrap:anywhere}
.copybox{margin-top:14px}
.copybox textarea{width:100%;min-height:110px;font:inherit;color:var(--text);background:var(--page);border:1px solid var(--line);padding:10px}
.toc{display:flex;gap:5px;position:sticky;top:0;z-index:2;background:var(--page);padding:11px 0;margin:12px 0;overflow-x:auto}
.toc a{white-space:nowrap;text-decoration:none;color:var(--text);background:#162335;border:1px solid var(--line);padding:5px 11px;border-radius:7px;font-size:14px}
.toc a:hover{color:var(--accent);border-color:var(--accent)}
.panel{border:1px solid var(--line);border-radius:14px;background:var(--panel);margin:16px 0;padding:21px 24px;scroll-margin-top:66px;min-width:0}
.panel:target{border-color:var(--accent)}
h2,h3,h4{line-height:1.35}
h2{font-size:23px;margin:0 0 7px}
h3{font-size:17px;margin:16px 0 8px}
h4{font-size:15px;margin:14px 0 6px}
.why,.note,.panel .empty{margin:4px 0 12px;color:var(--muted);font-size:14px;overflow-wrap:anywhere}
.findings{padding:0;margin:8px 0 0;list-style:none}
.findings li{padding:8px 0;display:grid;grid-template-columns:max-content 1fr;gap:10px;align-items:baseline}
.findings li+li{border-top:1px solid var(--line)}
.findings strong{padding-right:5px}
.table-wrap{width:100%;overflow-x:auto;margin:9px 0 12px}
table{width:100%;border-collapse:collapse;font-size:14px;text-align:left;font-variant-numeric:tabular-nums}
th,td{padding:8px 10px;vertical-align:top;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
thead th{background:var(--panel-soft);color:#cfdbed;font-weight:650;white-space:nowrap}
tbody th{font-weight:620}
tbody tr:hover{background:#182539}
tbody td .badge{font-size:.79rem}
.route-meter{min-width:138px;display:grid;grid-template-columns:1fr auto;gap:8px;align-items:center;white-space:nowrap}
.route-meter i{height:7px;border-radius:6px;background:#283c55;overflow:hidden}
.route-meter b{display:block;height:100%;width:var(--length);border-radius:6px;background:var(--accent)}
details{border:1px solid var(--line);border-radius:9px;background:#101927;margin-top:10px}
summary{cursor:pointer;padding:8px 11px;color:var(--blue);font-weight:620;font-size:14px}
.details-body{padding:2px 10px 10px}
footer{color:var(--muted);font-size:13px;margin-top:20px;overflow-wrap:anywhere}
@media(max-width:640px){
 .report{width:calc(100% - 24px);padding-top:18px}.top{font-size:12px}
 .hero{padding:17px}.hero-row{display:block}.actions{text-align:left;margin-top:12px}.actions output{max-width:none}
 .metrics{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px;margin-top:14px}.metric{padding:10px}
 .panel{padding:14px 12px;scroll-margin-top:12px}
 .toc{margin:7px 0;padding:8px 0;position:static;flex-wrap:wrap;overflow:visible}
 .toc a{padding:4px 8px}.table-wrap th,.table-wrap td{padding:7px 8px}
}
@media(max-width:360px){.metrics{grid-template-columns:1fr}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
@media print{
 :root{color-scheme:light;--page:white;--panel:white;--panel-soft:#f0f4f9;--line:#a7b2c0;--text:#182233;--muted:#344459;--accent:#166557;--blue:#24416d}
 .report{width:100%;padding:0}.toc,.actions,.copybox{display:none}.hero,.metric,details,tbody tr:hover{background:white}
 .hero p,.metric small,thead th{color:var(--muted)}.badge.ok,.badge.limited,.badge.unknown,.badge.skipped,.badge.read{color:#222;background:white}
 h2{break-after:avoid}tr{break-inside:avoid}
}
"""

REPORT_COPY_SCRIPT = """
const button = document.querySelector("#copy-summary");
const field = document.querySelector("#summary-text");
const feedback = document.querySelector("#copy-feedback");
button.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(field.value);
    feedback.textContent = "已复制";
  } catch {
    field.closest("details").hidden = false;
    field.closest("details").open = true;
    field.focus();
    field.select();
    feedback.textContent = "已选中摘要，可复制";
  }
});
"""

REPORT_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F:.]*(?:%[\w.-]+)?")
REPORT_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")


def mask_report_ips(value):
    def replace_ip(match):
        token = match[0]
        base = token.rstrip(".")
        try:
            address = ipaddress.ip_address(base.split("%", 1)[0])
        except ValueError:
            return token
        if address.version == 6:
            prefix = ":".join(part.lstrip("0") or "0" for part in address.exploded.split(":")[:2])
            return prefix + ":…" + token[len(base):]
        octets = str(address).split(".")
        return ".".join(octets[:2]) + ".*.*" + token[len(base):]
    return REPORT_IPV4.sub(replace_ip, REPORT_IPV6.sub(replace_ip, value))


class HtmlEvidence:
    def __init__(self, full_ips):
        self.full_ips = full_ips
        self.parts = []

    def text(self, value):
        if value is None or value == "":
            return "—"
        text = str(value)
        return escape(text if self.full_ips else mask_report_ips(text), quote=True)

    def badge(self, state, label=None):
        return f'<span class="badge {state}">{self.text(label or PLAIN_LABELS[state])}</span>'

    def section(self, title):
        self.parts.append(f"<h3>{self.text(title)}</h3>")

    def note(self, text):
        self.parts.append(f'<p class="note">{self.text(text)}</p>')

    def table(self, headers, rows):
        rows = list(rows)
        if not rows:
            return
        heading = "".join(f'<th scope="col">{self.text(title)}</th>' for title in headers)
        body = []
        for row in rows:
            cells = [f'<th scope="row">{self.text(row[0])}</th>']
            for cell in row[1:]:
                value = self.badge(*cell) if isinstance(cell, tuple) else self.text(cell)
                cells.append(f"<td>{value}</td>")
            body.append("<tr>" + "".join(cells) + "</tr>")
        self.parts.append('<div class="table-wrap"><table><thead><tr>' + heading +
                          "</tr></thead><tbody>" + "".join(body) + "</tbody></table></div>")

    def details(self, title, populate):
        evidence = HtmlEvidence(self.full_ips)
        populate(evidence)
        if evidence.parts:
            self.parts.extend((f'<details><summary>{self.text(title)}</summary><div class="details-body">',
                               *evidence.parts, "</div></details>"))


REPORT_SECTIONS = (
    ("hardware", "硬件与性能", "核对套餐配置，并看 CPU、内存或硬盘的实测表现。",
     ("system", "cpu", "memory", "disk", "health", "pressure")),
    ("ip", "公网 IP", "看这台机器怎样连出去，以及各来源看到的出口和信誉线索。", ("ip", "nat")),
    ("network", "网络质量", "看下载、上传和网页连接稳不稳定。Cloudflare 的不同协议分开显示。",
     ("dns", "https-speed", "iperf-tcp", "iperf-udp", "stability", "cf-edge", "cf-dns", "cf-http", "cf-site", "cf-tunnel",
      "client-proxy", "inbound", "mtu")),
    ("routes", "回程路由", "延迟越短，来回等待越少。掉包表示发出的测速包有多少没收到回复。", ("routes",)),
    ("services", "网站与银行", "同一台 VPS 可以打开某些服务，也可能在另一些服务上遇到验证或拒绝。",
     ("websites", "platforms", "banks", "bank-browser", "smtp", "mail")),
)


def report_metric_cards(report, outcomes):
    net = report["网络"]
    system = report.get("系统概况", {})
    speed = net.get("HTTPS吞吐", net.get("直连HTTPS吞吐", {}))
    cards = []
    if system:
        ram = memory_size(system.get("内存", {}).get("MemTotal"))
        specs = [f"{system['进程可用的逻辑CPU数']} vCPU"] if system.get("进程可用的逻辑CPU数") else []
        if ram:
            specs.append(ram + " 内存")
        cards.append(("机器配置", " · ".join(specs) or "已读取", system.get("系统")))
    if "ip" in outcomes:
        families = [family for family, row in net.get("公网出口", {}).items() if row.get("出口IP")]
        cards.append(("公网出口", " / ".join(families) or "未测到", outcomes["ip"][1]))
    if "https-speed" in outcomes:
        down, up = speed.get("下载中位_Mbps"), speed.get("上传中位_Mbps")
        headline = measure(down, " Mbps") if down is not None else measure(up, " Mbps") if up is not None else "未测到网速"
        caption = "下载中位数" if down is not None else "上传中位数" if up is not None else None
        if down is not None and up is not None:
            caption += f" · 上传 {measure(up, ' Mbps')}"
        cards.append(("实测网速", headline, caption or outcomes["https-speed"][1]))
    if "banks" in outcomes:
        observed = [entry for entry in outcomes["banks"][2] if entry[1] != "read"]
        if observed:
            good = sum(state == "ok" for _, state, _ in observed)
            cards.append(("银行公开入口", f"{good}/{len(observed)} 能打开", outcomes["banks"][1]))
    return cards


def html_project_overview(view, keys, outcomes):
    view.table(("检查项目", "结果", "看到什么"),
               [(PLAIN_NAMES[key], (outcomes[key][0], None), outcomes[key][1]) for key in keys if key in outcomes])


def html_route_overview(view, routes):
    samples = routes.get("样本", [])
    if not samples:
        return
    delays = [row.get("ICMP", {}).get("中位_ms") for row in samples]
    maximum = max([value for value in delays if value is not None] or [1])
    maximum = max(maximum, 1)
    body = []
    for row, delay in zip(samples, delays):
        ping = row.get("ICMP", {})
        loss = ping.get("丢包百分比")
        state = "unknown" if delay is None else "limited" if loss else "ok"
        label = {"ok": "收到回复", "limited": "有掉包", "unknown": "未测到延迟"}[state]
        text = view.text(measure(delay, " 毫秒"))
        if delay is not None:
            length = min(100, max(0, round(delay * 100 / maximum)))
            text = f'<span class="route-meter"><i aria-hidden="true"><b style="--length:{length}%"></b></i>{text}</span>'
        body.append(f'<tr><th scope="row">{view.text(row["目标"])}</th><td>{text}</td>'
                    f'<td>{view.text(measure(loss, "%"))}</td><td>{view.badge(state, label)}</td></tr>')
    view.parts.append('<div class="table-wrap"><table><thead><tr><th scope="col">测点</th>'
                      '<th scope="col">中位延迟</th><th scope="col">掉包</th><th scope="col">结果</th>'
                      '</tr></thead><tbody>' + "".join(body) + "</tbody></table></div>")
    view.note("条形长度按本次测到的延迟比较。测点未回测速包时，网页或其他服务仍可能可用。")


def html_route_hops(view, routes):
    for row in routes.get("样本", []):
        if not row.get("追踪方式"):
            continue
        hops = row.get("逐跳", [])
        target = row.get("选用IP")
        proved = row.get("追踪到达目标")
        method = row["追踪方式"]

        def populate(box):
            box.note(f"目标地址 {target or '未取得'} · {method} · {'已看到目标回应' if proved else '没有看到目标回应'}")
            box.table(("第几跳", "回应地址", "网络归属", "延迟", "该跳掉包"), [
                (hop["跳"], hop.get("IP") or "未回应",
                 " / ".join("AS" + str(asn) + (" " + ROUTE_ASNS[asn] if asn in ROUTE_ASNS else "") for asn in hop.get("ASN", [])) or None,
                 measure(hop.get("平均_ms", hop.get("单次_ms")), " ms"), measure(hop.get("跳点丢包百分比"), "%"))
                for hop in hops])
        view.details(row["目标"], populate)
    if coverage := routes.get("ASN查询"):
        view.note(f"共看到 {coverage['公开跳点IP数']} 个公网回应地址，其中 {coverage['取得ASN数']} 个查到了网络归属。"
                  "某一中间跳未回应，只说明测不到那一跳。")


def html_speed_overview(view, net):
    row = net.get("HTTPS吞吐", net.get("直连HTTPS吞吐", {}))
    values = (("下载", row.get("下载中位_Mbps"), "下载速率分布_Mbps"),
              ("上传", row.get("上传中位_Mbps"), "上传速率分布_Mbps"))
    maximum = max([value for _, value, _ in values if value is not None] or [0])
    if not maximum:
        return
    output = []
    for direction, value, distribution_key in values:
        measured = row.get(distribution_key, {}).get("样本数")
        count = f"{measured}/{row['计划轮数']}" if measured is not None and row.get("计划轮数") else "—"
        if value is None:
            speed_label = "未测到"
        else:
            length = min(100, max(0, round(value * 100 / maximum)))
            speed_label = (f'<span class="route-meter"><i aria-hidden="true"><b style="--length:{length}%"></b></i>'
                           f'{view.text(measure(value, " Mbps"))}</span>')
        output.append(f'<tr><th scope="row">{direction}</th><td>{speed_label}</td><td>{view.text(count)}</td></tr>')
    view.parts.append('<div class="table-wrap"><table aria-label="实测下载和上传"><thead><tr><th scope="col">方向</th>'
                      '<th scope="col">实测速率</th><th scope="col">成功轮数</th></tr></thead><tbody>' +
                      "".join(output) + "</tbody></table></div>")
    view.note("测速只代表到这次测速站点的速度。回程一栏显示 VPS 到各测点的延迟和掉包。")


def html_service_overview(view, net, keys, outcomes):
    if "websites" in keys:
        view.section("常用网站")
        view.table(("网站", "公开网页", "观察"), [
            (name, (state, None), note) for name, state, note in outcomes["websites"][2]])
    if "banks" in keys:
        view.section("银行公开入口")
        bank = net.get("银行", {})
        rows = []
        for item in bank.get("站点", []):
            risk = item["匿名访问风险"]
            page = item[risk["评估入口"]]
            home = item.get("公开官网")
            state, proof = plain_http(page)
            home_result = plain_http(home) if home is not None else ("skipped", "")
            result_label = ("能打开" if risk.get("等级") == "低" else "页面能打开") if state == "ok" else None
            observation = proof
            if state == "ok" and risk.get("等级") == "未知":
                observation = " · ".join(filter(None, (proof, "未确认有登录控件")))
            rows.append((item["银行"], (home_result[0], home_result[1] or None), (state, result_label), observation, risk["等级"]))
        view.table(("银行", "官网", "登录入口", "观察", "匿名访问风险"), rows)
        if rows:
            view.note("这一项能看出公开入口能否打开。登录账号、交易和银行账户风控需另行确认。")
    for key in ("platforms", "bank-browser", "mail"):
        if key in keys:
            view.details(PLAIN_NAMES[key], lambda box: box.table(
                ("测点", "结果", "观察"), [(name, (state, None), note) for name, state, note in outcomes[key][2]]))


def html_findings(outcomes, report):
    findings = []
    for key in ("banks", "websites", "platforms", "stability", "cf-http", "ip", "routes", "dns"):
        if key not in outcomes:
            continue
        state, summary, rows = outcomes[key][:3]
        notable = [(name, outcome, note) for name, outcome, note in rows if outcome in ("limited", "unknown", "skipped")]
        if notable:
            for name, outcome, note in notable[:3]:
                # An absent optional protocol is meaningful, but has lower priority than an observed service refusal.
                findings.append((outcome, name, note or summary))
        elif state in ("limited", "unknown"):
            findings.append((state, PLAIN_NAMES[key], summary))
    if family := report["网络"].get("地址族说明", {}).get("IPv6"):
        findings.append(("skipped", "IPv6", family))
    order = {"limited": 0, "unknown": 1, "skipped": 2}
    return sorted(dict.fromkeys(findings), key=lambda item: order[item[0]])[:5]


def render_html(report, full_ips=False):
    renderer = HtmlEvidence(full_ips)
    net = report["网络"]
    selected = [row for row in report["项目结果"] if row["status"] != "not_selected"]
    outcomes = {row["参数名"]: plain_project(row["参数名"], report, row) for row in selected}
    sections = [(section, title, caption, tuple(key for key in keys if key in outcomes))
                for section, title, caption, keys in REPORT_SECTIONS if any(key in outcomes for key in keys)]
    states = Counter(value[0] for value in outcomes.values())
    overview = " · ".join(f"{label} {states[state]} 项" for state, label in PLAIN_LABELS.items() if states[state])
    demo = report["网络模式"].startswith("演示")
    safeguards = report.get("运行保护", {})
    mode = ("模拟数据" if demo else "只读巡检" if safeguards.get("只读巡检") else
            "深度检测" if safeguards.get("深度测试") else "普通检测")
    started = report.get("启动时间_UTC")
    date = f'{started[:19].replace("T", " ")} UTC' if not demo and started else ""
    cards = report_metric_cards(report, outcomes)
    findings = html_findings(outcomes, report)
    copy = [f"VPS 体检报告 · {mode}", overview]
    copy.extend(" · ".join(str(value) for value in metric if value) for metric in cards)
    copy.extend(f"{PLAIN_LABELS[state]} · {name} · {note}" for state, name, note in findings)
    renderer.parts.extend((
        '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; '
        'script-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
        "<title>VPS 体检报告</title><style>", REPORT_STYLE, "</style></head><body><main class=\"report\">",
        f'<header class="top"><strong>VPS 体检</strong><span>{renderer.text("v" + report["版本"] + (" · " + date if date else ""))}</span></header>',
        '<section class="hero" id="overview" aria-label="体检总览"><div class="hero-row"><div>',
        renderer.badge("read", mode), "<h1>VPS 体检报告</h1>",
        f"<p>{renderer.text(overview)} · 共 {report['耗时_秒']:g} 秒</p></div>",
        '<div class="actions"><button type="button" id="copy-summary">复制摘要</button><output id="copy-feedback" aria-live="polite"></output></div></div>',
    ))
    if cards:
        renderer.parts.append('<div class="metrics">')
        for label, value, detail in cards:
            caption = f"<span>{renderer.text(detail)}</span>" if detail else ""
            renderer.parts.append(f'<div class="metric"><small>{renderer.text(label)}</small><strong>{renderer.text(value)}</strong>{caption}</div>')
        renderer.parts.append("</div>")
    renderer.parts.extend(('<details class="copybox" hidden><summary>报告摘要</summary><div class="details-body">',
                           '<textarea readonly id="summary-text" aria-label="报告摘要">' + renderer.text("\n".join(copy)) +
                           '</textarea></div></details></section>',
                           '<nav class="toc" aria-label="报告分区"><a href="#overview">总览</a>'))
    renderer.parts.extend(f'<a href="#{section}">{renderer.text(title)}</a>' for section, title, _, _ in sections)
    renderer.parts.append("</nav>")
    if findings:
        renderer.parts.append('<section class="panel" aria-labelledby="findings"><h2 id="findings">先看这些</h2><ul class="findings">')
        renderer.parts.extend(f"<li>{renderer.badge(state)}<span><strong>{renderer.text(name)}</strong>{renderer.text(note)}</span></li>"
                              for state, name, note in findings)
        renderer.parts.append("</ul></section>")
    for section, title, caption, keys in sections:
        renderer.parts.append(f'<section class="panel" id="{section}" aria-label="{renderer.text(title)}">'
                              f"<h2>{renderer.text(title)}</h2><p class=\"why\">{renderer.text(caption)}</p>")
        if section == "routes":
            routes = net.get("延迟及回程", {})
            if routes.get("样本"):
                html_route_overview(renderer, routes)
                renderer.details("查看测点和逐跳记录", lambda view: html_route_hops(view, routes))
            else:
                html_project_overview(renderer, keys, outcomes)
        elif section == "services":
            html_service_overview(renderer, net, keys, outcomes)
            remaining = tuple(key for key in keys if key not in ("websites", "banks"))
            html_project_overview(renderer, remaining, outcomes)
        else:
            if section == "network":
                html_speed_overview(renderer, net)
                for note in net.get("地址族说明", {}).values():
                    renderer.note(note)
            html_project_overview(renderer, keys, outcomes)
            if section == "hardware":
                renderer.details("查看配置、读写速度和采样数据",
                                 lambda view: (render_hardware(view, report, False), render_health(view, report, net, False)))
            elif section == "ip":
                detail_net = net if full_ips else {**net, "IP质量": {**net.get("IP质量", {}), "出口列表": [
                    {key: value for key, value in row.items() if key != "反向DNS"}
                    for row in net.get("IP质量", {}).get("出口列表", [])]}}
                renderer.details("查看地址归属、名单证据和检测范围",
                                 lambda view: (render_ip(view, detail_net, False), render_nat(view, net.get("UDP映射", {}))))
            else:
                speed_net = {key: value for key, value in net.items() if key not in ("延迟及回程", "公开服务")}
                renderer.details("查看测速、Cloudflare 协议和连接细节",
                                 lambda view: (render_network(view, speed_net, False),
                                               render_cloudflare(view, net["Cloudflare"]) if "Cloudflare" in net else None,
                                               render_connections(view, net)))
        renderer.parts.append("</section>")
    if backup_used(net):
        renderer.parts.append("<footer>部分内置公网测点使用了备用公共 DNS 取得地址。")
    else:
        renderer.parts.append("<footer>")
    renderer.parts.append(" 公网地址按你的设置保留。" if full_ips else " IP 地址已做遮挡。")
    renderer.parts.extend(("</footer></main><script>", REPORT_COPY_SCRIPT, "</script></body></html>"))
    return "\n".join(renderer.parts)


def bounded_int(minimum, maximum):
    def parse(text):
        value = int(text)
        if not minimum <= value <= maximum:
            raise argparse.ArgumentTypeError(f"允许 {minimum} 到 {maximum}")
        return value
    return parse


def net_host(value):
    if "%" not in value:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            if valid_domain(value):
                return value
    raise argparse.ArgumentTypeError("输入不带接口区域的 IP 地址或完整域名")


def named_destination(text, validator):
    name, sep, destination = text.partition("=")
    if not sep or not name or name != clean(name, 64) or not destination:
        raise argparse.ArgumentTypeError("输入 名称=目标，名称长度为 1 到 64 个字符")
    return name, validator(destination)


def bank_destination(value):
    try:
        parsed = https_url(value)
        if parsed.query or parsed.fragment:
            raise ValueError("自定义入口只接受无查询参数和片段的公开 URL")
        value.encode("ascii")
    except (ValueError, UnicodeError) as exc:
        raise argparse.ArgumentTypeError(clean(exc)) from None
    return value


def global_ip_arg(value):
    address = canonical_ip(value)
    if address is None:
        raise argparse.ArgumentTypeError("请输入一个有效的公网 IP 地址")
    return address


def route_cities(value):
    keys = tuple(dict.fromkeys(value.lower().split(",")))
    if keys == ("all",):
        return tuple(CHINA_CITIES)
    if not all(key in CHINA_CITIES for key in keys):
        raise argparse.ArgumentTypeError("使用 bj,sh,gz,cd 或 all")
    return keys


class DiagnosticsParser(argparse.ArgumentParser):
    def parse_args(self, args=None, namespace=None):
        options = super().parse_args(args, namespace)
        defaults = (
            ("disk_mib", 32, 128), ("bench_seconds", 1, 25), ("net_mib", 16, 32), ("net_samples", 1, 5),
            ("ping_count", 6, 30), ("iperf_seconds", 30, 60), ("iperf_mbps", 300, 50), ("stability_samples", 3, 8),
        )
        for key, quick, deep in defaults:
            if getattr(options, key) is None:
                setattr(options, key, deep if options.deep else quick)
        options.local_rounds = 3 if options.deep else 1
        options.direct_io = options.deep
        options.dns_rounds = 5 if options.deep else 1
        if len(options.iperf_peer) > 2 or len(options.https_target) > 4:
            self.error("最多追加 2 个 iperf3 测点和 4 个 HTTPS 测点")
        return options


def parser():
    cli = DiagnosticsParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--offline", action="store_true", help="只运行本机检测，便于离线巡检")
    mode.add_argument("--ip-only", action="store_true", help="仅核对出口、IP归属、代理与信誉，不做银行和性能测试")
    mode.add_argument("--client-only", action="store_true", help="在真实使用端运行，检查客户端线路、代理和外部入站")
    mode.add_argument("--cloudflare-only", action="store_true", help="仅运行 Cloudflare 边缘、协议、DNS 和 Tunnel 诊断")
    picker = cli.add_mutually_exclusive_group()
    picker.add_argument("--menu", action="store_true", help="显示按编号选择项目的交互菜单")
    picker.add_argument("--no-menu", action="store_true", help="终端中也直接执行默认项目")
    picker.add_argument("--tests", metavar="项目列表", help="逗号分隔编号、范围或参数名，例如 6,10,18-20 或 all,-4")
    picker.add_argument("--list-tests", action="store_true", help="列出编号和参数名，不执行检测")
    cli.add_argument("--demo", action="store_true", help="输出明确标注的模拟报告，不执行实际检测")
    detail = cli.add_mutually_exclusive_group()
    detail.add_argument("--summary", action="store_true", help="只输出分区表格和主要结论")
    detail.add_argument("--details", action="store_true", help="在分区报告后追加完整观测明细")
    depth = cli.add_mutually_exclusive_group()
    depth.add_argument("--read-only", action="store_true", help="跳过主动性能负载和浏览器，保留轻量巡检")
    depth.add_argument("--deep", action="store_true", help="启用多轮本机性能、直接 I/O 和网络稳定性检测")
    output = cli.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="报告以 JSON 输出到 stdout")
    output.add_argument("--html", action="store_true", help="输出独立网页报告，实时进度另行显示")
    cli.add_argument("--html-full-ips", action="store_true", help="在网页报告中保留完整 IP 地址")
    cli.add_argument("--system-dns-only", action="store_true", help="内置公网测点也只用系统 DNS")
    cli.add_argument("--disk-dir", type=Path, default=Path.cwd(), help="匿名磁盘基准的挂载目录，默认当前目录")
    cli.add_argument("--disk-mib", type=bounded_int(0, 1024), help="每轮匿名磁盘数据量 MiB，普通 32，深度 128，0 跳过")
    cli.add_argument("--bench-seconds", type=bounded_int(0, 30), help="每项 CPU/内存负载秒数，普通 1，深度 25，0 跳过")
    cli.add_argument("--family", choices=FAMILIES, default="auto", help="公网请求地址族，默认 auto")
    cli.add_argument("--skip-spamhaus-drop", action="store_true",
                     help="跳过 DROP 和 ASN-DROP 下载，适合一小时内重复诊断；仍查询 ZEN")
    cli.add_argument("--net-mib", type=bounded_int(0, 95), help="每轮 HTTPS 下载 MiB，普通 16，深度 32，上传最多 8 MiB，0 跳过")
    cli.add_argument("--net-samples", type=bounded_int(1, 5), help="HTTPS 吞吐轮数，普通 1，深度 5")
    cli.add_argument("--ping-count", type=bounded_int(2, 60), help="每个目标的 ICMP 样本数，普通 6，深度 30")
    china_routes = cli.add_mutually_exclusive_group()
    china_routes.add_argument("--china-routes", action="store_true", default=None,
                              help="探测中国三网。深度模式默认覆盖京沪广成 IPv4 与有路由时的京沪广 IPv6")
    china_routes.add_argument("--no-china-routes", dest="china_routes", action="store_false", help="跳过内置中国三网测点")
    cli.add_argument("--china-cities", type=route_cities, metavar="bj,sh,gz,cd", help="仅选择指定城市的三网测点")
    cli.add_argument("--route", action="append", default=[], type=lambda s: named_destination(s, net_host),
                     metavar="名称=IP或域名", help="追加回程目标，可重复")
    cli.add_argument("--https-target", action="append", default=[], type=lambda s: named_destination(s, bank_destination),
                     metavar="名称=https://站点", help="追加 HTTPS 稳定性测点，最多 4 个")
    cli.add_argument("--stability-samples", type=bounded_int(2, 20), help="每地址族每站点的 HTTPS 样本数，普通 3，深度 8")
    cli.add_argument("--bank-region", choices=("all", "us", "hk", "cn", "none"), default="all",
                     help="银行默认组，美港中大陆，可选 none")
    cli.add_argument("--bank", action="append", default=[], type=lambda s: named_destination(s, bank_destination),
                     metavar="名称=https://公开入口", help="追加一个匿名入口，可重复")
    bank_browser = cli.add_mutually_exclusive_group()
    bank_browser.add_argument("--bank-browser", action="store_true", default=False, help="显式启用 Linux 上可选的匿名浏览器渲染")
    bank_browser.add_argument("--no-bank-browser", action="store_true", dest="browser_forbidden", help="即使项目被选中也跳过渲染")
    cli.add_argument("--smtp-host", type=net_host, help="指定自己的邮件服务器，检查 TCP/25 出站")
    cli.add_argument("--mail-host", type=net_host, help="指定获准检测的邮件服务器，核对七种邮件端口")
    cli.add_argument("--iperf-host", type=net_host, help="指定有权限的现有 iperf3 服务，双向 TCP 和限速 UDP")
    cli.add_argument("--iperf-peer", action="append", default=[], type=lambda s: named_destination(s, net_host),
                     metavar="名称=主机", help="追加已获授权的 iperf3 测点，最多 2 个，使用相同 --iperf-port")
    cli.add_argument("--iperf-port", type=bounded_int(1, 65535), default=5201, help="iperf3 服务端口")
    cli.add_argument("--iperf-seconds", type=bounded_int(5, 120), help="iperf3 每方向秒数，普通 30，深度 60")
    cli.add_argument("--iperf-mbps", type=bounded_int(1, 2500), help="TCP 目标限速 Mbps，普通 300，深度 50")
    cli.add_argument("--udp-mbps", type=bounded_int(0, 100), default=5, help="UDP 测试目标限速，默认 5 Mbps，0 跳过")
    cli.add_argument("--latency-host", type=net_host, help="iperf3 期间独立的 TCP 延迟测点，默认 speed.cloudflare.com")
    cli.add_argument("--latency-port", type=bounded_int(1, 65535), default=443, help="延迟测点的现有 TCP 端口")
    cli.add_argument("--inbound-host", type=net_host, help="明确指定可测试的自有入站主机，同时测路径 MTU")
    cli.add_argument("--inbound-tcp-port", type=bounded_int(1, 65535), default=443, help="自有入站 TCP 服务端口")
    cli.add_argument("--inbound-http3-url", type=bank_destination, help="自有公开 HTTPS/3 URL，用于入站 QUIC 检查")
    cli.add_argument("--client-proxy-port", type=bounded_int(1, 65535), help="仅客户端模式，使用现有回环 HTTP CONNECT 代理")
    cli.add_argument("--expected-exit", type=global_ip_arg, help="仅搭配客户端本地代理，核对该测点观测到的公网出口")
    cli.add_argument("--cloudflare-site", type=bank_destination, help="自有 Cloudflare 公开 HTTPS URL，可测边缘和协议")
    cli.add_argument("--cloudflare-tunnel-port", type=bounded_int(1, 65535), help="本机已有 cloudflared 指标的回环端口")
    cli.add_argument("--self-test", action="store_true", help=argparse.SUPPRESS)
    cli.add_argument("--self-test-live", action="store_true", help=argparse.SUPPRESS)
    cli.add_argument("--version", action="version", version=VERSION)
    return cli


def smoke_ip_quality(check, live, live_request):
    now = datetime(2026, 11, 27, 2, 0, tzinfo=timezone.utc)
    v4, alt, v6 = "8.8.4.4", "1.1.1.1", "2600:1900:8000::1"

    def reply(value, status=200):
        body = value if isinstance(value, bytes) else json.dumps(value).encode("utf-8")
        return result("ok", HTTP=status), {"content-length": str(len(body))}, body

    feeds = reputation_feeds({4, 6}, True)
    sources = {feed.url: feed for feed in feeds}
    sources.update({feed.fallback_url: feed for feed in feeds if feed.fallback_url})

    def fixture(url, family, **kwargs):
        parsed = urlsplit(url)
        if parsed.hostname == "www.cloudflare.com":
            return reply(f"ip={v4 if family == socket.AF_INET else v6}\nloc=US\ncolo=LAX\n".encode())
        if parsed.hostname in ("api.ipify.org", "api6.ipify.org"):
            return reply((alt if family == socket.AF_INET else v6).encode())
        if url in sources:
            feed = sources[url]
            if feed.fallback_url and url == feed.url:
                return reply(b"Forbidden", status=403)
            if feed.layout == "asn":
                return reply(b'{"asn":64501,"sblid":"SBL202"}\n{"type":"metadata","timestamp":1795741200,"copyright":"Spamhaus"}\n')
            if feed.layout == "drop":
                cidr = "8.8.4.0/24" if feed.version == 4 else "2400:cb00::/32"
                rows = ({"cidr": cidr, "sblid": "SBL101"}, {"type": "metadata", "timestamp": 1795741200})
                return reply("\n".join(json.dumps(row) for row in rows).encode())
            if feed.layout == "ipsum":
                return reply(b"# Last update: Fri, 27 Nov 2026 00:00:00 +0000\n8.8.4.4\t3\n")
            if feed.layout == "address":
                return reply(b"8.8.4.4\n2606:4700:4700::1111\n" if not feed.version else b"9.9.9.9\n")
            if feed.layout == "apple":
                return reply(b"ip_prefix,country,region,city\n9.9.9.0/24,US,,\n2600:1900:8000::/44,US,,\n")
            if feed.layout in ("aws", "gcp"):
                data = {"prefixes": [{"ip_prefix": "9.9.9.0/24", "service": "AMAZON"}]} if feed.layout == "aws" else {
                    "prefixes": [{"ipv4Prefix": "8.8.0.0/16"}, {"ipv6Prefix": "2600:1900:8000::/44"}]}
                return reply(data)
            return reply(b"8.8.4.0/24\n" if feed.version == 4 else b"2600:1900:8000::/44\n")
        args = parse_qs(parsed.query)
        if parsed.hostname == "stat.ripe.net":
            if "network-info" in parsed.path:
                address = args["resource"][0]
                prefixes = {v4: ("8.8.4.0/24", "64501"), alt: ("1.1.1.0/24", "13335"),
                            v6: ("2600:1900:8000::/44", "15169")}
                prefix, origin = prefixes[address]
                return reply({"status": "ok", "data": {"prefix": prefix, "asns": [origin]}})
            if "as-overview" in parsed.path:
                return reply({"status": "ok", "data": {"resource": args["resource"][0], "holder": "Example Network",
                                                       "block": {"name": "Example RIR"}}})
            state = "invalid_asn" if args["resource"] == ["64501"] else "valid"
            return reply({"status": "ok", "data": {"status": state}})
        if parsed.hostname == "ipwho.is":
            return reply({"success": True, "ip": parsed.path.strip("/"), "country_code": "US", "connection": {"asn": 15169}})
        if parsed.hostname == "api.ip2location.io":
            address = args["ip"][0]
            return reply({"ip": address, "country_code": "CA" if address == v4 else "US", "is_proxy": address == v4})
        if parsed.hostname == "proxycheck.io":
            address = parsed.path.rsplit("/", 1)[-1]
            return reply({"status": "ok", address: {"network": {"type": "Hosting" if address == v4 else "Business"},
                         "detections": {"proxy": address == v4, "risk": 100 if address == v4 else 10}}})
        if parsed.hostname == "cloudflare-dns.com":
            if args["type"] == ["12"]:
                return reply({"Status": 0, "Answer": [{"type": 12, "data": "dns.example.com."}]})
            return reply({"Status": 0, "Answer": [{"type": 1, "data": v4}, {"type": 28, "data": v6}]})
        raise RuntimeError("冒烟夹具缺少主机 " + parsed.hostname)

    def dnsbl_fixture(name):
        if name == "2.0.0.127.zen.spamhaus.org.":
            return "DNS", "NOERROR", ["127.0.0.2"]
        if name == "1.1.1.1.zen.spamhaus.org.":
            return "DNS", "NOERROR", ["127.0.0.10"]
        return "DNS", "NXDOMAIN", []

    exits = {label: egress(family, fixture) for label, family, _ in EGRESS_FAMILIES}
    check(exits["IPv4"]["status"], "inconsistent")
    check(exits["IPv6"]["status"], "ok")
    report = ip_quality_report(exits, socket.AF_UNSPEC, request=fixture, dnsbl=dnsbl_fixture, now=now, use_credentials=False)
    rows = {row["IP"]: row for row in report["出口列表"]}
    check(set(rows), {v4, alt, v6})
    first = rows[v4]
    checks = first["公开网段和黑名单"]
    check(checks["Spamhaus DROP IPv4"]["status"], "listed")
    check(checks["Blocklist.de 近期滥用"]["status"], "listed")
    check(checks["Blocklist.de 近期滥用"]["来源URL"], "https://www.blocklist.de/downloads/export-ips_all.txt")
    check(checks["Spamhaus ASN-DROP"]["命中详情"][0]["ASN"], 64501)
    check(checks["IPsum 公共滥用名单汇总"]["命中详情"][0]["来源名单数"], 3)
    check(first["严格评估"]["结论"], "存在名单或代理关联信号")
    check(first["严格评估"]["Proxycheck风险分_0至100"], 100)
    check(first["位置交叉核对"]["是否存在国家地区分歧"], True)
    check(first["路由归属"]["RPKI"][0]["验证"], "invalid_asn")
    check(first["路由归属"]["ASN登记组织"], "Example Network")
    check(first["反向DNS"]["反向DNS"][0]["正向解析回原IP"], True)
    check(rows[alt]["严格评估"]["邮件仅PBL"], True)
    check(rows[alt]["严格评估"]["滥用与威胁证据"], [])
    check(rows[v6]["公开网段和黑名单"]["Tor Project 出口"]["status"], "unsupported")
    check(rows[v6]["公开网段和黑名单"]["Apple iCloud Private Relay"]["status"], "listed")
    check(rows[v6]["地址数据库"]["Spur"]["status"], "skipped")
    check(first["严格评估"]["分项数据覆盖"]["近期IP滥用"]["status"], "ok")
    check(first["严格评估"]["分项数据覆盖"]["网段威胁名单"]["status"], "ok")
    check(first["严格评估"]["分项数据覆盖"]["代理与中继"]["status"], "ok")
    check(zen_controls(lambda _: ("DNS", "NOERROR", ["127.255.255.254"]))["status"], "unavailable")
    check(zen_reputation(v6, result("ok"), lambda name: ("DNS", "NOERROR", ["127.0.0.4"])
                         if name == ipaddress.ip_address(v6).reverse_pointer.split("ip6.arpa")[0] + "zen.spamhaus.org."
                         else ("DNS", "SERVFAIL", []))["子名单"], ["XBL"])
    test_feed = ReputationFeed("样本", "https://example.com/", "ipsum", 1, 4, 72)
    stale = lambda *_args, **_kwargs: reply(b"# Last update: Fri, 20 Nov 2026 00:00:00 +0000\n8.8.4.4\t4\n")
    check(scan_feed(test_feed, [v4], set(), socket.AF_INET, stale, now)[0]["status"], "stale")
    malformed = lambda *_args, **_kwargs: reply(b"<html>Limit reached</html>")
    check(scan_feed(test_feed, [v4], set(), socket.AF_INET, malformed, now)[0]["status"], "unavailable")
    compressed = gzip.compress(b"# Last update: Fri, 27 Nov 2026 00:00:00 +0000\n8.8.4.4\t2\n")
    check(scan_feed(test_feed, [v4], set(), socket.AF_INET, lambda *_a, **_kw: reply(compressed), now)[0]["status"], "ok")
    check(scan_feed(test_feed, [v4], set(), socket.AF_INET, lambda *_a, **_kw: reply(compressed[:-5]), now)[0]["status"], "unavailable")

    def spur_fixture(_url, _family, **kwargs):
        check(kwargs["headers"]["Token"], "fixture-token")
        return reply({"ip": v4, "infrastructure": "DATACENTER", "client": {"proxies": ["EXAMPLE_PROXY"]},
                      "tunnels": [{"type": "VPN", "anonymous": True, "operator": "EXAMPLE"}]})

    spur = spur_profile(v4, socket.AF_INET, spur_fixture, "fixture-token")
    check(spur["客户端代理"], ["EXAMPLE_PROXY"])
    check("fixture-token" in json.dumps(spur), False)
    json.dumps(report, ensure_ascii=False)

    fallback_sources = {"Blocklist.de 近期滥用": result("not_listed"), "IPsum 汇总": result("stale"),
                        "X4BNet VPN IPv4": result("not_listed"), "Spamhaus DROP IPv4": result("unavailable")}
    fallback_providers = {"Proxycheck.io": result("unavailable"), "IP2Location.io": result("ok", 开放代理=result("not_listed")),
                          "Spur": skipped("无授权"), "IPLocate": skipped("无授权")}
    fallback = strict_ip_summary(fallback_sources, result("unavailable"), fallback_providers, "ok",
                                 {"各来源国家地区": {}, "是否存在国家地区分歧": False}, result("unavailable"))
    check(fallback["分项数据覆盖"]["近期IP滥用"]["status"], "ok")
    check(fallback["分项数据覆盖"]["代理与中继"]["status"], "ok")
    check(fallback["分项数据覆盖"]["网段威胁名单"]["status"], "unavailable")
    check(fallback["结论"], "已核查的近期滥用与代理来源未见命中，未公开行为未知")

    if live:
        # 选用 GCP 公布的两段示例前缀，只向上游查询该公开样本，不打印本机出口。
        live_exits = {label: {"status": "partial", "出口候选": [address], "出口观测": {"Cloudflare": {"地址": None}}}
                      for label, address in (("IPv4", "34.80.0.1"), ("IPv6", v6))}
        observed = ip_quality_report(live_exits, socket.AF_UNSPEC, include_drop=False, request=live_request, use_credentials=False)
        for row in observed["出口列表"]:
            sources = row["公开网段和黑名单"]
            statuses = ", ".join(f"{name}={info['status']}" for name, info in sources.items())
            print(f"实源 {row['地址族']}  BGP={row['路由归属']['status']}  "
                  f"Proxycheck.io={row['地址数据库']['Proxycheck.io']['status']}  "
                  f"IP2Location.io={row['地址数据库']['IP2Location.io']['status']}  {statuses}", flush=True)
            for name in ("Google Cloud 官方网段", "Blocklist.de 近期滥用"):
                if sources[name]["status"] not in ("listed", "not_listed"):
                    print(json.dumps(sources[name], ensure_ascii=False), flush=True)
            check(sources["Google Cloud 官方网段"]["status"], "listed")
            check(sources["Blocklist.de 近期滥用"]["status"] in ("listed", "not_listed"), True)
            measures = row["严格评估"]["分项数据覆盖"]
            adequate = sum(dimension["status"] == "ok" for dimension in measures.values())
            print(f"实源 {row['地址族']} 分项覆盖 {adequate}/{len(measures)}", flush=True)


def smoke_bank_coverage(check, live, live_request):
    html = {"content-type": "text/html; charset=utf-8"}
    title = b"<html><title>Online Banking</title>"
    shell = title + b"<main id=app></main>"
    password = title + b"<input type=password autocomplete=current-password>"
    passkey = title + b"<input type=text autocomplete='username webauthn'>"
    qr = title + b'<button aria-label="Scan QR code to log on">Open</button><img src="/qr" alt="Scan QR code to log on">'
    cases = {
        "Chase": (result("ok", HTTP=200), html, password, "low"),
        "Bank of America": (result("ok", HTTP=200), html, shell, "unknown"),
        "Wells Fargo": (result("ok", HTTP=403), html, b"<title>Access Denied</title>", "high"),
        "汇丰香港": (result("ok", HTTP=200), html, qr, "low"),
        "中国银行": (result("ok", HTTP=429), {**html, "retry-after": "45"}, b"", "moderate"),
        "中国工商银行": (result("tls_error"), {}, b"", "unknown"),
    }
    homes = {home for _, _, home, _ in BANKS}
    endpoints = {login: name for _, name, _, login in BANKS}
    requests = Counter()

    def simulated_request(url, _family, timeout):
        requests[url] += 1
        if url in homes:
            return result("ok", HTTP=200), html, title
        return cases[endpoints[url]][:3]

    sites = bank_report("all", [], socket.AF_INET, request=simulated_request)
    for site in sites:
        check(site["匿名访问风险"]["level"], cases[site["银行"]][3])
        check(site["账户与交易风控"], "未知")
    check(len(requests), len(BANKS) * 2)
    check(max(requests.values()), 1)
    check(sites[1]["匿名登录入口"]["观测证据"], {"请求结果": "已返回 HTML", "静态登录控件": "未确认"})
    check(sites[1]["HTTP 层访问风险"]["level"], "low")
    check(sites[1]["匿名访问风险"]["level"], "unknown")
    check(sites[2]["HTTP 层访问风险"]["level"], "high")
    check(sites[4]["HTTP 层访问风险"]["level"], "moderate")
    check(sites[5]["HTTP 层访问风险"]["level"], "unknown")
    check(sites[3]["匿名登录入口"]["HTML登录控件"], ["扫码登录控件"])
    check(page_signals(html, passkey)[1], ["通行密钥输入控件"])
    check(page_signals(html, title + b'<button>Scan QR code to log on</button>')[1], [])
    check(page_signals(html, title + b'<div hidden><div><input type=password></div></div>')[1], [])
    check(page_signals(html, title + b'<input type=password autocomplete=new-password>')[1], [])
    totals = Counter(site["匿名访问风险"]["level"] for site in sites)
    summary = " / ".join(f"{label} {totals[level]}" for level, label in BANK_RISK_LABELS.items())
    print(f"模拟银行 {len(sites)} 家  {summary}", flush=True)

    if live:
        with ThreadPoolExecutor(max_workers=3) as pool:
            jobs = [pool.submit(bank_report, region, [], socket.AF_UNSPEC, live_request) for region in ("us", "hk", "cn")]
            sites = [site for job in jobs for site in job.result()]
        for site in sites:
            page = site["匿名登录入口"]
            print(f"实际公开响应 {site['银行']}  官网 {bank_response_label(site['公开官网'])}  "
                  f"登录入口 {bank_response_label(page)}  HTTP 层 {site['HTTP 层访问风险']['等级']}  "
                  f"入口风险 {site['匿名访问风险']['等级']}  {page['观测证据']['请求结果']}", flush=True)


def smoke_extended(check):
    from unittest.mock import patch

    query = cloudflare_dns_query(0x1234)
    rdata = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\xcb\x00\x71\x20"
    reply = struct.pack("!6H", 0x1234, 0x8180, 1, 1, 0, 0) + query[12:] + rdata
    check(dns_wire_result(query, reply)["A记录"], ["203.0.113.32"])
    check(dns_wire_result(query, b"\x00\x00" + reply[2:])["status"], "unavailable")
    check(dns_wire_result(query, reply[:-1])["status"], "unavailable")
    check(dns_wire_result(query, reply[:2] + b"\x83\x80" + reply[4:len(query)])["status"], "partial")
    check(distribution(range(1, 21))["P95"], 19)
    check("P95" in distribution([1, 2, 3]), False)

    def trace_fixture(url, family, **kwargs):
        check(kwargs.get("proxy_port"), 9080)
        return result("ok", HTTP=200), {"cf-ray": "sample-SJC"}, b"ip=8.8.4.4\ncolo=SJC\nwarp=on\nloc=US\nhttp=http/2\n"

    trace = cloudflare_trace(CLOUDFLARE_TRACE, socket.AF_INET, request=trace_fixture, proxy_port=9080)
    check((trace["出口IP"], trace["边缘节点"], trace["WARP"]), ("8.8.4.4", "SJC", "on"))
    check(curl_protocol(CLOUDFLARE_TRACE, socket.AF_INET, 3, set())["status"], "skipped")

    def curl_fixture(argv, timeout):
        check("--http3-only" in argv, True)
        check("--noproxy" in argv, True)
        return result("ok", 输出=["3 200 1.1.1.1 0.001 0.02 0.04"])

    with patch.dict(globals(), run_tool=curl_fixture):
        h3 = curl_protocol(CLOUDFLARE_TRACE, socket.AF_INET, 3, {"HTTP3"})
        check((h3["status"], h3["实际协商协议"], h3["首字节_ms"]), ("ok", "HTTP/3", 40))
    metrics = tunnel_metrics('cloudflared_tunnel_ha_connections{protocol="quic"} 2\n'
                             'cloudflared_tunnel_ha_connections{protocol="http2"} 1\n'
                             'cloudflared_tunnel_active_streams 9\nsecret_label{token="do-not-report"} 8\n')
    check(metrics, {"cloudflared_tunnel_ha_connections": 3.0, "cloudflared_tunnel_active_streams": 9.0})

    tcp = iperf_metrics({"end": {"sum_sent": {"bits_per_second": 10 ** 8, "retransmits": 2},
                                  "sum_received": {"bits_per_second": 9 * 10 ** 7}},
                         "intervals": [{"sum": {"seconds": 1, "bits_per_second": index * 10 ** 6}} for index in range(1, 21)]},
                        udp=False)
    check((tcp["TCP重传"], tcp["接收端_Mbps"], tcp["本端速率分布_Mbps"]["P05"]), (2, 90, 1))
    udp = iperf_metrics({"end": {"sum_received": {"bits_per_second": 5 * 10 ** 6, "jitter_ms": 4.25,
                                                  "packets": 100, "lost_packets": 3, "lost_percent": 3}}}, udp=True)
    check((udp["status"], udp["UDP抖动_ms"], udp["UDP丢包百分比"]), ("ok", 4.25, 3))
    older = iperf_metrics({"end": {"sum": {"sender": True, "bits_per_second": 5 * 10 ** 6,
                                         "jitter_ms": 3, "lost_percent": 2}},
                           "server_output_text": "[SUM] 0.00-5.00 sec 2.90 MBytes 4.8 Mbits/sec 3.0 ms 3/150 (2%) receiver"}, udp=True)
    check((older["status"], older["发送端_Mbps"], older["接收端_Mbps"]), ("ok", 5, 4.8))
    pressure = resource_delta((0, [0] * 8, {"memory.some": 0}, {"nr_throttled": 1}),
                              (2, [50, 0, 10, 24, 6, 0, 0, 10], {"memory.some": 10_000}, {"nr_throttled": 4}))
    check((pressure["CPU被宿主机抢占百分比"], pressure["PSI阻塞百分比"]["memory.some"],
           pressure["当前cgroup_CPU限流计数增量"]["nr_throttled"]), (10, 0.5, 3))

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        port = listener.getsockname()[1]
        observed = tcp_service("127.0.0.1", port, socket.AF_INET)
        check(observed["status"], "ok")
        baseline, records = latency_baseline("127.0.0.1", port, socket.AF_INET, 3)
        check(baseline["成功数"], 3)
        value, loaded = sample_under_load(lambda: threading.Event().wait(1.2), baseline, records)
        check(loaded["成功数"] >= 2, True)
        check(value, False)
        configs = parser().parse_args(["--client-only", "--inbound-host", "127.0.0.1", "--inbound-tcp-port", str(port), "--net-mib", "0"])
        with patch.dict(globals(), cloudflare_report=lambda *_a: {"地址族": {}}, mtu_report=lambda *_a: skipped("样本")):
            client = make_report(configs)
        check(client["网络"]["公网入站对照"]["显式目标TCP连接"]["status"], "ok")
        check(client["网络"]["直连HTTPS吞吐"]["status"], "skipped")

    rendered = bank_browser_evidence({"host": "bank.example", "code": 200, "password": True, "text": True})
    check(rendered["匿名浏览器访问风险"]["level"], "low")
    check(bank_browser_evidence({"code": 403, "challenge": True})["匿名浏览器访问风险"]["level"], "moderate")
    observed_tasks = []

    def browser_probe(tasks):
        observed_tasks.extend(tasks)
        return result("ok"), [{"index": item["index"], "code": 200, "password": True, "text": True} for item in tasks]

    def bank_request(url, family, timeout):
        denied = urlsplit(url).hostname == "blocked.example"
        return result("ok", HTTP=403 if denied else 200), {"content-type": "text/html"}, b"<html><title>Bank</title>"

    default_args = parser().parse_args([])
    check(default_args.bank_browser, False)
    check((default_args.disk_mib, default_args.net_mib, default_args.bench_seconds), (32, 16, 1))
    args = parser().parse_args(["--bank-browser", "--bank-region", "none", "--bank", "拦截=https://blocked.example/",
                                "--bank", "可达=https://online.example/"])
    banks = bank_section(args, socket.AF_UNSPEC, browser_probe, bank_request)["站点"]
    check([item["index"] for item in observed_tasks], [1])
    check(banks[0]["浏览器渲染"]["status"], "skipped")
    check(banks[1]["浏览器渲染"]["已渲染登录控件"], ["可见密码输入控件"])
    original_pool = ThreadPoolExecutor

    class LimitedPool:
        def __init__(self, max_workers):
            self.inner = original_pool(max_workers=1)
            self.submits = 0

        def __enter__(self):
            self.inner.__enter__()
            return self

        def __exit__(self, *details):
            return self.inner.__exit__(*details)

        def submit(self, function):
            self.submits += 1
            if self.submits > 1:
                raise RuntimeError("test thread quota")
            return self.inner.submit(function)

    with patch.dict(globals(), ThreadPoolExecutor=LimitedPool):
        split = local_benchmarks({"cgroup": {}, "进程可用的逻辑CPU数": 2}, 0.05)
    check(split["status"], "partial")
    settings = parser().parse_args(["--read-only", "--offline", "--tests", "system,cpu,disk", "--disk-mib", "32", "--net-mib", "32", "--bank-browser",
                                    "--iperf-host", "127.0.0.1"])
    live, notes = protected_options(settings, 1024)
    check((live.disk_mib, live.net_mib, live.bench_seconds, live.iperf_host, live.bank_browser, live.feed_cap),
          (0, 0, 0, None, False, 2))
    check(notes["只读巡检"], True)
    tiny, _ = protected_options(parser().parse_args(["--iperf-host", "127.0.0.1"]), 80)
    check((tiny.bench_seconds, tiny.disk_mib, tiny.net_mib, tiny.iperf_host), (0, 0, 0, None))
    safe_offline = make_report(settings)
    check(safe_offline["磁盘基准"]["status"], "skipped")
    check(safe_offline["CPU与内存基准"]["status"], "skipped")
    mounts = "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 8:2 / /tmp rw - nfs example rw\n"
    if sys.platform.startswith("linux"):
        check(mount_filesystem("/tmp", mounts), "nfs")
    print("新增模块冒烟通过  客户端真实回环建连、空载/负载采样、iperf3 TCP/UDP、资源压力量化、Cloudflare DNS/HTTP3/Tunnel、银行浏览器门槛。")


def smoke_menu(check):
    from unittest.mock import patch

    default = parser().parse_args([])
    check(parse_project_selection("6，10, 18-20", default), {"ip", "banks", "cf-edge", "cf-dns", "cf-http"})
    all_except_disk = parse_project_selection("all,-4", default)
    check("disk" in all_except_disk, False)
    check("bank-browser" in all_except_disk, True)
    check("bank-browser" in parse_project_selection("default", default), False)
    check(len(PROJECTS), len(set(PROJECT_NAMES)))
    menu_text = io.StringIO()
    selected = choose_projects(default, io.StringIO("99\n6,10\n"), menu_text)
    check(selected, {"ip", "banks"})
    check("无效项目编号 99" in menu_text.getvalue(), True)
    check(choose_projects(default, io.StringIO("q\n"), io.StringIO()), None)
    try:
        parse_project_selection("banks", parser().parse_args(["--offline"]))
    except ValueError:
        pass
    else:
        raise RuntimeError("离线模式接受了银行网络项目")

    def unexpected(*_a, **_kw):
        raise RuntimeError("未选中的操作被调用")

    dns_args = parser().parse_args(["--tests", "dns"])
    with patch.dict(globals(), inventory=unexpected, disk_benchmark=unexpected, ip_report=unexpected,
                    bank_section=unexpected, cloudflare_report=unexpected, speed_report=unexpected,
                    dns_report=lambda _family, _rounds: {"系统DNS": result("ok")}):
        report = make_report(dns_args)
    check(set(report["网络"]) - {"地址族说明"}, {"DNS"})
    check([row["参数名"] for row in report["项目结果"] if row["status"] != "not_selected"], ["dns"])
    check("系统概况" in report, False)

    cf_args = parser().parse_args(["--cloudflare-only", "--family", "4", "--tests", "cf-edge"])
    with patch.dict(globals(), curl_features=unexpected, curl_protocol=unexpected, cloudflare_site=unexpected,
                    cloudflare_tunnel=unexpected, cloudflare_wire_dns=unexpected, doh_records=unexpected,
                    cloudflare_trace=lambda *_a: result("ok", 边缘节点="SJC", WARP="off")):
        report = make_report(cf_args)
    check(set(report["网络"]["Cloudflare"]["地址族"]["IPv4"]), {"边缘Trace"})
    commands = []

    def udp_json(argv, _timeout):
        commands.append(argv)
        data = {"end": {"sum_received": {"bits_per_second": 1_000_000, "lost_percent": 0}}}
        return result("ok"), data

    iperf_args = parser().parse_args(["--client-only", "--tests", "iperf-udp", "--iperf-host", "192.0.2.18"])
    with patch.object(shutil, "which", return_value="iperf3"), patch.dict(globals(), run_json_tool=udp_json, latency_baseline=unexpected):
        report = make_report(iperf_args)
    check(len(commands), 4)
    check(all("-u" in command for command in commands), True)
    check(report["网络"]["持续双向与UDP"]["TCP"], [])

    demo = parser().parse_args(["--demo", "--tests", "all,-4"])
    with patch.dict(globals(), cgroup_limits=unexpected, inventory=unexpected, network_report=unexpected):
        report = make_report(demo)
    check("磁盘基准" in report, False)
    check(report["网络模式"], "演示 / 全部数据为模拟")
    with redirect_stdout(io.StringIO()) as capture:
        render(report, as_json=False, summary_only=True)
    check("项目汇总" in capture.getvalue(), True)
    check("详细观测" in capture.getvalue(), False)
    check("未核实 · Spamhaus ZEN" in capture.getvalue(), False)
    with redirect_stdout(io.StringIO()) as capture:
        render(report, as_json=False)
    formatted = capture.getvalue()
    for snippet in ("系统与硬件", "2.00 GiB", "未核实 · Spamhaus ZEN", "银行公开入口",
                    "Wells Fargo", "拒绝访问", "HTTP/3", "未完成项目"):
        check(snippet in formatted, True)
    check("详细观测" in formatted or "\x1b" in formatted, False)
    check(max(map(text_width, formatted.splitlines())) <= 80, True)
    with redirect_stdout(io.StringIO()) as capture:
        view = TextReport()
        view.width = 40
        render_banks(view, report["网络"]["银行"], summary_only=True)
    check(max(map(text_width, capture.getvalue().splitlines())) <= 40, True)
    with redirect_stdout(io.StringIO()) as capture:
        render(report, as_json=False, show_details=True)
    check("详细观测" in capture.getvalue() and "HTML登录控件" in capture.getvalue(), True)
    with redirect_stdout(io.StringIO()) as capture:
        render(report, as_json=True)
    check(json.loads(capture.getvalue())["运行保护"]["说明"].startswith("演示不联网"), True)
    print("菜单冒烟通过  多选、范围、排除、取消、模式隔离、选择后只执行对应项目，以及零实测演示。")


def smoke_deep(check):
    from unittest.mock import patch

    deep = parser().parse_args(["--deep", "--bench-seconds", "0", "--ping-count", "21", "--iperf-peer", "边缘=127.0.0.1"])
    check((deep.local_rounds, deep.bench_seconds, deep.disk_mib, deep.net_samples, deep.ping_count), (3, 0, 128, 5, 21))
    check({"health", "stability"} <= default_projects(deep), True)
    safe, _ = protected_options(deep, 90)
    check((safe.local_rounds, safe.direct_io, safe.disk_mib, safe.net_mib, safe.iperf_peer), (1, False, 0, 0, []))
    check({"health", "stability"} & default_projects(parser().parse_args([])), set())
    with patch.dict(globals(), available_memory_mib=lambda _: 1024, cgroup_limits=lambda: {}):
        observations = iter([result("ok", speed=10), result("unavailable"), result("ok", speed=30)])
        series = repeated_local(deep, "fixture", lambda: next(observations), ("speed",), True)
    check((series["status"], len(series["轮次"]), series["speed"], series["轮间分布"]["speed"]["样本数"]),
          ("partial", 3, 20, 2))
    measurements = iter([result("ok", HTTP=204, TLS_ms=1), result("tls_error"), result("ok", HTTP=403, TLS_ms=2)])
    with patch.object(time, "sleep"):
        probe = stability_sample(("Fixture", "https://example.com/", "IPv6", socket.AF_INET6), 3,
                                 request=lambda *_a, **_k: (next(measurements), {}, b""))
    check((probe["status"], probe["成功HTTP次数"], probe["取得HTTP次数"], probe["HTTP状态"], probe["失败阶段"]),
          ("partial", 1, 2, {"204": 1, "403": 1}, {"tls_error": 1}))
    response = lambda args, _family: result("ok", 目标=args.iperf_host, TCP=[result("ok")])
    with patch.dict(globals(), iperf_report=response):
        multiple = iperf_targets(parser().parse_args(["--iperf-host", "192.0.2.1", "--iperf-peer", "备用=192.0.2.2"]), socket.AF_INET)
    check((multiple["目标"], multiple["其他测点"][0]["测点"], multiple["其他测点"][0]["目标"]),
          ("192.0.2.1", "备用", "192.0.2.2"))
    example = make_report(parser().parse_args(["--deep", "--demo"]))
    with redirect_stdout(io.StringIO()) as capture:
        render(example, as_json=False)
    formatted = capture.getvalue()
    for snippet in ("深度测试", "磁盘直接 I/O", "1024 KiB", "接口", "证书到期", "7/8", "成功/计划"):
        check(snippet in formatted, True)
    check(max(map(text_width, formatted.splitlines())) <= 80, True)
    print("深度冒烟通过  预设与覆盖、降载保护、部分成功聚合、HTTPS 失败分层、多测点和终端排版。")


def smoke_evidence_report(check):
    hops = parse_route_hops("MTR", ["1.|-- 192.0.2.1 0.0% 20 1.1 1.2 1.0 1.8 0.2",
                                    "2.|-- ??? 100.0% 20 0.0 0.0 0.0 0.0 0.0"])
    check((hops[0]["IP"], hops[0]["平均_ms"], hops[1]["IP"], hops[1].get("平均_ms")),
          ("192.0.2.1", 1.2, None, None))
    check(parse_route_hops("Traceroute", ["1 2001:db8::1 0.540 ms", "2 *"])[0]["单次_ms"], 0.54)
    city = parser().parse_args(["--deep", "--china-routes", "--china-cities", "bj,cd,bj"])
    check(len(carrier_routes(city, socket.AF_UNSPEC)), 9)
    check(route_origin("8.8.4.4", socket.AF_INET, lambda *_: (0, ['"15169 | 8.8.4.0/24 | US"'])), [15169])
    transaction = bytes(range(12))
    for address, family in (("8.8.4.4", 1), ("2001:4860:4860::8888", 2)):
        port = 4567
        mask = struct.pack("!I", STUN_COOKIE) + transaction
        packed = bytes(value ^ key for value, key in zip(ipaddress.ip_address(address).packed, mask))
        value = struct.pack("!BBH", 0, family, port ^ (STUN_COOKIE >> 16)) + packed
        attribute = struct.pack("!HH", 0x0020, len(value)) + value
        packet = struct.pack("!HHI12s", 0x0101, len(attribute), STUN_COOKIE, transaction) + attribute
        check(stun_mapping(packet, transaction), (address, port))
        check(stun_mapping(packet[:-1], transaction), None)
        check(stun_mapping(packet, bytes(12)), None)
    scenarios = [
        (PLATFORM_TESTS[1], 200, {"provider_name": "Spotify", "html": "<iframe></iframe>"}, "ok"),
        (PLATFORM_TESTS[2], 401, {"error": {"type": "invalid_request_error"}}, "ok"),
        (PLATFORM_TESTS[2], 403, {"error": {"code": "unsupported_country_region_territory"}}, "denied"),
        (PLATFORM_TESTS[1], 200, {"html": "<iframe></iframe>"}, "partial"),
    ]
    for test, code, payload, expected in scenarios:
        response = lambda *_a, **_k: (result("ok", HTTP=code), {}, json.dumps(payload).encode())
        check(platform_probe(test, "IPv4", socket.AF_INET, request=response)["status"], expected)
    example = make_report(parser().parse_args(["--demo", "--deep", "--mail-host", "mail.example.net"]))
    with redirect_stdout(io.StringIO()) as capture:
        render(example, as_json=False)
    text = capture.getvalue()
    for sample in ("CPU0 缓存", "Swap 已用", "San Jose", "Spur", "PTR vps.example.net", "三网回程与逐跳",
                   "AS4809", "响应跳/总跳", "NAT 映射", "Spotify", "模型目录", "邮件协议连通性", "IMAPS", "IOPS"):
        check(sample in text, True)
    check(max(map(text_width, text.splitlines())) <= 80, True)
    print("报告冒烟通过  三网逐跳、ASN、双地址族 STUN、平台端点分级、来源对照、邮件和终端宽度。")


def smoke_live_report(check):
    from unittest.mock import patch

    args = parser().parse_args(["--family", "4", "--tests", "websites,banks"])
    args.selected_projects = {"websites", "banks"}
    args.feed_cap = 24
    website_shown = threading.Event()
    sample = make_report(parser().parse_args(["--demo", "--tests", "banks"]))

    class VerifyOrder(LiveReport):
        def finish(self, key, data):
            super().finish(key, data)
            if key == "websites":
                website_shown.set()

    def slow_banks(*_args):
        if not website_shown.wait(3):
            raise RuntimeError("A slow bank job delayed a completed website test")
        return sample["网络"]["银行"]

    web = [{"站点": "测试网站", **result("http_ok", HTTP=200)}]
    with redirect_stdout(io.StringIO()) as capture, patch.dict(globals(), bank_section=slow_banks, public_report=lambda *_: web):
        view = args.live_report = VerifyOrder(args)
        report = {"网络": network_report(args), "耗时_秒": 0}
        view.close(report)
    text = capture.getvalue()
    check(text.index("可用 · 常用网站") < text.index("受限 · 银行入口"), True)
    check(("50%" in text, "100%" in text, "页面能打开，登录控件未核实" in text), (True, True, True))
    check((text.count("测试网站 · 可用"), text.count("受限 · 银行入口")), (1, 1))

    with patch.dict(globals(), resolve=lambda *_a: [socket_record("198.18.0.2", 443)],
                    backup_addresses=lambda *_a: (["1.1.1.1"], "Cloudflare")):
        records, info, error = resolve_public("www.cloudflare.com", 443, socket.AF_INET, time.monotonic() + 5)
        check((records[0][4][0], info["DNS来源"], error), ("1.1.1.1", "备用公共 DNS", None))
        records, info, error = resolve_public("internal.example", 443, socket.AF_INET, time.monotonic() + 5)
        check((records, info["DNS来源"], error), ([], "系统 DNS", "系统 DNS 只返回非公网解析结果"))
    cf = {"网络": {"Cloudflare": {"地址族": {"IPv4": {"HTTP2": result("ok"), "HTTP3": skipped("缺少测试工具")}}}}}
    cf_args = parser().parse_args(["--tests", "cf-http"])
    project = next(row for row in project_results(cf, cf_args, {"cf-http"}) if row["参数名"] == "cf-http")
    status, _, rows, _ = plain_project("cf-http", cf, project)
    check((project["status"], status, [row[1] for row in rows]), ("ok", "ok", ["ok", "skipped"]))
    print("实时报告通过  快项目先发布、没有重复结果、备用解析校验、未测协议单列。")


def smoke_html_report(check):
    from contextlib import redirect_stderr
    from unittest.mock import patch

    args = parser().parse_args(["--demo", "--deep", "--tests", "system,ip,routes,banks,websites,cf-http,https-speed"])
    report = make_report(args)
    injected = "<img src=x onerror=alert(1)> fe80::abcd:9876%eth0"
    report["网络"]["公开服务"][0]["站点"] = injected
    html = render_html(report)
    check(html.startswith("<!doctype html>"), True)
    for anchor in ("overview", "hardware", "ip", "network", "routes", "services"):
        check(html.count(f'id="{anchor}"'), 1)
        check(f'href="#{anchor}"' in html, True)
    for snippet in ("模拟数据", "复制摘要", "Wells Fargo", "100.42", "198.51.*.*", "HTTP/3", "查看测点和逐跳记录"):
        check(snippet in html, snippet != "100.42")
    check((injected in html, "&lt;img src=x onerror=alert(1)&gt;" in html), (False, True))
    check(("fe80::abcd:9876" in html, "fe80:0:…" in html), (False, True))
    explicit = render_html(report, full_ips=True)
    check(("198.51.100.42" in explicit, "fe80::abcd:9876%eth0" in explicit), (True, True))
    check(mask_report_ips("[2001:db8::42]:443, 198.51.100.42/24."), "[2001:db8:…]:443, 198.51.*.*/24.")
    with patch.object(sys, "argv", ["vps_diagnostics.py", "--html", "--demo", "--tests", "system"]):
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as progress:
            check(main(), 0)
    check((output.getvalue().startswith("<!doctype html>"), "100%" in progress.getvalue(),
           'id="services"' in output.getvalue()), (True, True, False))
    print("网页报告通过  所选分区、HTML 转义、IP 遮挡、逐跳记录与独立输出。")


def smoke_terminal_report(check):
    from unittest.mock import patch

    args = parser().parse_args(["--demo", "--deep", "--tests", "system,cpu,ip,banks,cf-http,routes"])
    args.selected_projects = parse_project_selection(args.tests, args)
    report = make_report(args)
    output = io.StringIO()
    view = TerminalReport(args, stream=output)
    view.finish("system", report)
    check(("系统与硬件" in output.getvalue(), "CPU 测试" in output.getvalue()), (True, False))
    view.finish("ip", report)
    check("= IP 质量 =" in output.getvalue(), False)
    view.finish("cpu", report)
    view.close(report)
    text = output.getvalue()
    positions = [text.index("= " + title + " =") for title in ("基本信息", "IP 质量", "网络质量", "回程路由", "检测汇总")]
    check(positions, sorted(positions))
    for sample in ("北京", "电信", "0%", "Wells Fargo", "拒绝 403", "登录控件未核实", "HTTP/3", "ASN 登记"):
        check(sample in text, True)
    check((text.count("= 基本信息 ="), "[####" in text, "正在测" in text, "\x1b" in text), (1, False, False, False))
    check(max(map(text_width, text.splitlines())) <= 80, True)

    class TestTTY(io.StringIO):
        def isatty(self):
            return True

    live_args = parser().parse_args(["--read-only", "--tests", "system"])
    live_args.selected_projects = {"system"}
    tty = TestTTY()
    with patch.dict(os.environ, TERM="xterm"):
        with patch.object(shutil, "get_terminal_size", return_value=os.terminal_size((68, 32))):
            view = TerminalReport(live_args, stream=tty)
            view.view.color = True
            view.begin("system")
            view.message("读取配置")
            view.finish("system", report)
            view.close(report)
    raw = tty.getvalue()
    check(("\r\x1b[2K" in raw, raw.index("检测 0/1") < raw.index("系统与硬件")), (True, True))
    check(("inbound" in default_projects(live_args), "mtu" in default_projects(live_args)), (False, False))
    live_args.china_routes = True
    check(len(carrier_routes(live_args, socket.AF_INET)), 12)
    print("分区终端通过  配置即时输出、顺序、对齐、银行状态、三网矩阵和单行进度。")


def smoke_test(live=False, live_request=https_request):
    def check(actual, expected):
        if actual != expected:
            raise RuntimeError(f"冒烟失败，实际 {actual!r}，期望 {expected!r}")

    # 在内存中送入匿名 HTTP 观测，验证分类、同主机跳转及跳转参数脱敏。
    host = "bank.example"
    url = "https://" + host + "/"
    family = socket.AF_INET

    def simulate(sequence):
        steps = iter(sequence)

        def request(_url, _family, timeout):
            return next(steps)

        return probe_page(url, family, {host}, request=request)

    html = {"content-type": "text/html; charset=utf-8"}
    redirected = simulate([(result("ok", HTTP=302), {"location": "/login?state=secret"}, b""),
                           (result("ok", HTTP=200), html, b"<title>Log in</title><input type=password>")])
    check(redirected["status"], "http_ok")
    check(redirected["HTML可见密码字段"], True)
    check("secret" in json.dumps(redirected), False)
    scenarios = (
        (200, html, b"<title>Just a moment...</title>", "challenge"),
        (200, html, b"<title>Access Denied</title>", "denied"),
        (200, html, "<title>系统维护中</title>".encode("utf-8"), "maintenance"),
        (200, html, b"<title>Online banking</title><script>captcha</script>", "http_ok"),
        (403, html, b"", "denied"), (429, html, b"", "rate_limited"),
        (451, html, b"", "legal_restriction"), (503, html, b"", "server_error"),
        (302, {"location": "https://elsewhere.example/path"}, b"", "redirect_unverified"),
        (302, {"location": "/"}, b"", "redirect_incomplete"),
    )
    for code, headers, body, expected in scenarios:
        check(simulate([(result("ok", HTTP=code), headers, body)])["status"], expected)
    check(simulate([(result("tls_error"), {}, b"")])["status"], "tls_error")

    check(bank_endpoint_risk(redirected, is_login=True)["level"], "low")
    grade_cases = (
        (result("ok", HTTP=200), html, b"<title>System</title><template><input type=password></template>", "unknown"),
        (result("ok", HTTP=200), html, b"<title>System</title><input type=password hidden>", "unknown"),
        (result("ok", HTTP=200), html, "<title>系统维护中</title>".encode("utf-8"), "unknown"),
        (result("ok", HTTP=204), html, b"", "unknown"),
        (result("ok", HTTP=403), html, b"", "high"),
        (result("ok", HTTP=451), html, b"", "high"),
        (result("ok", HTTP=401), html, b"", "unknown"),
        (result("ok", HTTP=429), {**html, "retry-after": "45"}, b"", "moderate"),
        (result("ok", HTTP=503), html, b"", "unknown"),
        (result("body_error", HTTP=403), {"cf-mitigated": "challenge"}, b"", "moderate"),
        (result("body_error", HTTP=403), {}, b"", "high"),
        (result("body_error", HTTP=200), {}, b"", "unknown"),
        (result("dns_error"), {}, b"", "unknown"),
    )
    for detail, headers, body, expected in grade_cases:
        page = simulate([(detail, headers, body)])
        check(bank_endpoint_risk(page, is_login=True)["level"], expected)
        if detail.get("HTTP") == 429:
            check(page["服务建议等待_秒"], 45)
    check(retry_after_hint("Wed, 21 Oct 2015 07:28:00 GMT")["服务建议重试时间_UTC"], "2015-10-21T07:28:00+00:00")
    check(retry_after_hint("invalid header"), {})

    def sample_bank_request(url, _family, timeout):
        if urlsplit(url).hostname == "www.hsbc.com.hk" and urlsplit(url).path == "/auth/":
            return result("ok", HTTP=403), html, b"<title>Access Denied</title>"
        return result("ok", HTTP=200), html, b"<html><title>Home</title></html>"

    banks = bank_report("hk", [("样本", "https://bank.example/")], family, request=sample_bank_request)
    check([item["匿名访问风险"]["等级"] for item in banks], ["高", "低"])
    check(banks[0]["公开官网"]["匿名访问风险"]["level"], "low")
    check("HTTP 403" in banks[0]["匿名访问风险"]["官网与登录入口对照"], True)
    check(banks[0]["账户与交易风控"], "未知")
    bank_sample = {"站点": banks}
    with redirect_stdout(io.StringIO()) as rendered:
        render_banks(TextReport(), bank_sample, summary_only=False)
    check("匿名访问风险 高 1 / 中 0 / 低 1 / 未知 0" in rendered.getvalue(), True)
    check(re.search(r"汇丰香港\s+200\s+403\s+高\s+拒绝访问", rendered.getvalue()) is not None, True)
    with redirect_stdout(io.StringIO()) as rendered:
        render({"网络": {"银行": bank_sample}}, as_json=True)
    check(json.loads(rendered.getvalue())["网络"]["银行"]["站点"][0]["匿名访问风险"]["level"], "high")
    check(public_ip("127.0.0.1"), False)
    check(public_ip("::ffff:192.168.0.1"), False)
    check(public_ip("1.1.1.1"), True)
    smoke_bank_coverage(check, live, live_request)
    smoke_ip_quality(check, live, live_request)
    smoke_extended(check)
    smoke_menu(check)
    smoke_deep(check)
    smoke_evidence_report(check)
    smoke_live_report(check)
    smoke_html_report(check)
    smoke_terminal_report(check)
    configs = parser().parse_args(["--offline", "--disk-mib", "1", "--bench-seconds", "1"])
    check(configs.china_routes, None)
    before = set(configs.disk_dir.iterdir())
    offline = make_report(configs)
    check(offline["网络"]["status"], "skipped")
    check(offline["CPU与内存基准"]["CPU单线程_SHA256_MiB_s"] > 0, True)
    check(offline["磁盘基准"]["status"] in ("skipped", "ok"), True)
    if offline["磁盘基准"]["status"] == "ok":
        check(offline["磁盘基准"]["随机4KiB_单队列"]["每方向操作数"], 256)
        check(offline["磁盘基准"]["单次4KiB写入加fsync延迟_ms"]["样本数"], 24)
    check(set(configs.disk_dir.iterdir()), before)
    json.dumps(offline, ensure_ascii=False)
    print(f"冒烟通过  银行风险分级、出口差异、IP信誉、文本与 JSON 报告、目录无新增项。磁盘状态 {offline['磁盘基准']['status']}。")


def main():
    global SYSTEM_DNS_ONLY
    cli = parser()
    args = cli.parse_args()
    SYSTEM_DNS_ONLY = args.system_dns_only
    if args.html_full_ips and not args.html:
        cli.error("--html-full-ips 需要搭配 --html")
    if args.self_test:
        smoke_test(args.self_test_live)
        return 0
    if args.list_tests:
        print_project_menu(args, sys.stdout)
        return 0
    if not args.demo and not sys.platform.startswith("linux") and not (args.client_only or args.cloudflare_only):
        cli.error("完整 VPS 诊断需要 Linux，当前平台可用 --client-only 或 --cloudflare-only")
    if args.client_proxy_port and not args.client_only:
        cli.error("--client-proxy-port 只用于 --client-only")
    if args.expected_exit and not args.client_proxy_port:
        cli.error("--expected-exit 需要搭配 --client-proxy-port")
    if args.china_routes is None:
        args.china_routes = True
    if args.china_cities and not args.china_routes:
        cli.error("--china-cities 不能与 --no-china-routes 同用")
    specialized = args.offline or args.ip_only or args.client_only or args.cloudflare_only
    use_menu = args.menu or (not args.no_menu and args.tests is None and not args.demo and not (args.json or args.html)
                             and not specialized and sys.stdin.isatty())
    if use_menu:
        if not sys.stdin.isatty():
            cli.error("交互菜单需要可读终端。用 SSH 管道传脚本时请用 --tests 选择项目。")
        args.selected_projects = choose_projects(args, sys.stdin, sys.stderr)
        if args.selected_projects is None:
            print("已取消，未运行检测。", file=sys.stderr)
            return 0
    else:
        try:
            args.selected_projects = parse_project_selection(args.tests, args) if args.tests is not None else default_projects(args)
        except ValueError as exc:
            cli.error(str(exc))
    if not args.demo and args.selected_projects & {"system", "disk"} and not args.disk_dir.is_dir():
        cli.error("--disk-dir 必须指向现有目录")
    if not args.json:
        args.live_report = LiveReport(args, stream=sys.stderr) if args.html else TerminalReport(args)
    try:
        report = make_report(args)
    except KeyboardInterrupt:
        if not args.json:
            if args.html:
                args.live_report.message("已停止。上面已完成的结果仍可查看。")
            else:
                args.live_report.interrupt()
        return 130
    if args.json:
        render(report, as_json=True)
    else:
        args.live_report.close(report)
        if args.html:
            print(render_html(report, full_ips=args.html_full_ips))
        elif args.details:
            TextReport().section("原始观测")
            render_tree(report)
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    signal.signal(signal.SIGTERM, lambda _signal, _frame: sys.exit(143))
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
